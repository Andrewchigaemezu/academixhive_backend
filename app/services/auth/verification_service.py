import hashlib
import logging
import re
import secrets
import string
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional, Union

import sqlalchemy as sa
from flask import current_app, has_app_context
from werkzeug.security import generate_password_hash, check_password_hash

from app.extensions import db
from app.integrations.ses import send_email, EmailDeliveryError
from app.models.verification_code import VerificationCode, VerificationPurpose

logger = logging.getLogger(__name__)


class VerificationService:
    """
    Shared infrastructure service for secure email verification workflows:
    - Generates CSPRNG numeric verification codes.
    - Stores verification codes as secure cryptographic hashes (Werkzeug).
    - Supports string and enum verification purposes without domain coupling.
    - Enforces purpose isolation, exact scope matching, email binding, and single-use consumption.
    - Tracks failed verification attempts and invalidates codes exceeding attempt thresholds.
    - Resolves expiration and attempt limits configurably from application settings.
    - Provides high-level email dispatch with automatic cleanup on delivery failure.
    - Coordinates concurrent code generation and invalidation requests via PostgreSQL advisory locks.
    - Employs row-level locking during verification in db.session to guarantee single-use consumption under concurrency.
    - Persists failed verification attempts atomically via an independent database transaction.

    Transaction Contract:
    - On successful verification with commit=False, db.session retains the row lock and uncommitted used_at update,
      allowing the caller to bundle code consumption atomically with domain operations (e.g., password reset, user creation).
    - On failed verification, db.session is rolled back to release the candidate row lock before persisting the failed
      attempt out-of-band. Callers MUST invoke verify_code() before staging uncommitted domain writes in db.session.
    """

    DEFAULT_EXPIRATION_MINUTES: int = 15
    DEFAULT_CODE_LENGTH: int = 6
    DEFAULT_MAX_ATTEMPTS: int = 5
    EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

    @classmethod
    def _resolve_expiration_minutes(cls, explicit_minutes: Optional[int] = None) -> int:
        """Resolves expiration duration with explicit parameter > config > default precedence."""
        if explicit_minutes is not None:
            if isinstance(explicit_minutes, bool) or not isinstance(explicit_minutes, int) or explicit_minutes <= 0:
                raise ValueError("expires_in_minutes must be a positive integer.")
            return explicit_minutes

        if has_app_context():
            cfg_val = current_app.config.get("VERIFICATION_CODE_EXPIRES_MINUTES")
            if cfg_val is not None:
                try:
                    parsed = int(cfg_val)
                    if parsed > 0:
                        return parsed
                except (ValueError, TypeError):
                    pass

        return cls.DEFAULT_EXPIRATION_MINUTES

    @classmethod
    def _resolve_max_attempts(cls, explicit_max: Optional[int] = None) -> int:
        """Resolves maximum permitted attempts with explicit parameter > config > default precedence."""
        if explicit_max is not None:
            if isinstance(explicit_max, bool) or not isinstance(explicit_max, int) or explicit_max <= 0:
                raise ValueError("max_attempts must be a positive integer.")
            return explicit_max

        if has_app_context():
            cfg_val = current_app.config.get("VERIFICATION_CODE_MAX_ATTEMPTS")
            if cfg_val is not None:
                try:
                    parsed = int(cfg_val)
                    if parsed > 0:
                        return parsed
                except (ValueError, TypeError):
                    pass

        return cls.DEFAULT_MAX_ATTEMPTS

    @classmethod
    def _normalize_email(cls, email: str) -> str:
        """Validates and normalizes an email address string."""
        if not email or not isinstance(email, str):
            raise ValueError("Email is required.")
        normalized = email.strip().lower()
        if not normalized or not cls.EMAIL_REGEX.match(normalized) or len(normalized) > 255:
            raise ValueError("Valid email address is required.")
        return normalized

    @classmethod
    def _normalize_purpose(cls, purpose: Union[str, VerificationPurpose]) -> str:
        """Normalizes a verification purpose to its canonical string representation."""
        if purpose is None:
            raise ValueError("Verification purpose is required.")
        if isinstance(purpose, VerificationPurpose):
            return purpose.value
        if isinstance(purpose, str):
            cleaned = purpose.strip().lower()
            if not cleaned:
                raise ValueError("Verification purpose is required.")
            if len(cleaned) > 64:
                raise ValueError("Verification purpose must not exceed 64 characters.")
            return cleaned
        raise ValueError(f"Invalid verification purpose: {purpose}")

    @classmethod
    def _build_scope_filter(
        cls,
        school_id: Optional[int],
        exact_scope: bool = True,
    ) -> Optional[Any]:
        """
        Constructs an explicit SQLAlchemy scope filter for verification records.

        Semantics:
        - If school_id is an integer: matches VerificationCode.school_id == school_id.
        - If school_id is None and exact_scope is True: matches VerificationCode.school_id.is_(None) (exact global scope).
        - If school_id is None and exact_scope is False: returns None (scope-spanning query, matches across all schools).
        - If school_id is invalid (not int and not None): raises ValueError.
        """
        if school_id is not None:
            if isinstance(school_id, bool) or not isinstance(school_id, int):
                raise ValueError("school_id must be an integer or None.")
            return VerificationCode.school_id == school_id
        if exact_scope:
            return VerificationCode.school_id.is_(None)
        return None

    @classmethod
    def _acquire_advisory_lock(
        cls,
        normalized_email: str,
        normalized_purpose: str,
    ) -> None:
        """
        Acquires a transaction-level PostgreSQL advisory lock on the logical verification key
        (email, purpose) to serialize concurrent code generation and invalidation across all scopes.
        The lock is bound to the current transaction (pg_advisory_xact_lock) and automatically
        released when the transaction commits or rolls back.

        On non-PostgreSQL database dialects (e.g. SQLite), advisory locking is safely skipped.
        Any database errors during PostgreSQL lock acquisition are propagated to the caller.
        """
        bind = db.session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            lock_str = f"academixhive_vc:{normalized_email}:{normalized_purpose}"
            lock_key = int.from_bytes(
                hashlib.sha256(lock_str.encode("utf-8")).digest()[:8],
                byteorder="big",
                signed=True,
            )
            db.session.execute(
                sa.text("SELECT pg_advisory_xact_lock(:key)"),
                {"key": lock_key},
            )

    @classmethod
    def _persist_failed_attempt(
        cls,
        record_id: int,
        now: datetime,
    ) -> None:
        """
        Persists a failed verification attempt and optional lockout state out-of-band.

        Transaction Lifecycle & Row Lock Release:
        1. Calls db.session.rollback() to release candidate row locks held by db.session.
           Architectural Contract: Callers MUST NOT stage uncommitted domain writes in
           db.session prior to calling verify_code(), as verification failure rolls back
           db.session to release row locks before the out-of-band transaction updates attempts.
        2. Executes a single atomic SQL UPDATE on an independent database connection (db.engine.begin()).
        3. Atomically increments attempts (capped at max_attempts) and marks used_at at the threshold.
        4. Checks affected-row count: handles zero-row update safely if the code was concurrently
           consumed or invalidated.
        5. Any database errors during the update propagate directly to the caller.
        """
        db.session.rollback()

        stmt = (
            sa.update(VerificationCode)
            .where(
                VerificationCode.id == record_id,
                VerificationCode.used_at.is_(None),
            )
            .values(
                attempts=sa.case(
                    (VerificationCode.attempts < VerificationCode.max_attempts, VerificationCode.attempts + 1),
                    else_=VerificationCode.attempts,
                ),
                used_at=sa.case(
                    (VerificationCode.attempts + 1 >= VerificationCode.max_attempts, now),
                    else_=VerificationCode.used_at,
                ),
            )
        )

        with db.engine.begin() as conn:
            result = conn.execute(stmt)
            if result.rowcount == 0:
                logger.debug(
                    "Failed attempt counter for verification code %s not updated "
                    "(record was concurrently consumed, invalidated, or not found).",
                    record_id,
                )

    @classmethod
    def invalidate_previous_code(
        cls,
        email: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        exact_scope: bool = True,
        commit: bool = True,
        acquire_lock: bool = True,
    ) -> int:
        """
        Invalidates previous unused verification codes for the given email, purpose, and scope.
        Returns the number of invalidated codes.

        Concurrency & Coordination:
        - When acquire_lock=True (default for standalone calls), acquires a PostgreSQL advisory lock
          on (email, purpose) to prevent racing with concurrent generation.
        - When called internally by generate_code(), acquire_lock=False is passed to avoid redundant lock acquisition.
        """
        normalized_email = cls._normalize_email(email)
        normalized_purpose = cls._normalize_purpose(purpose)

        if normalized_purpose == VerificationPurpose.REGISTRATION.value and school_id is None:
            raise ValueError("school_id is required for registration verification codes.")

        if acquire_lock:
            cls._acquire_advisory_lock(
                normalized_email=normalized_email,
                normalized_purpose=normalized_purpose,
            )

        now = datetime.now(timezone.utc)

        filters = [
            VerificationCode.email == normalized_email,
            VerificationCode.purpose == normalized_purpose,
            VerificationCode.used_at.is_(None),
        ]
        scope_filter = cls._build_scope_filter(school_id=school_id, exact_scope=exact_scope)
        if scope_filter is not None:
            filters.append(scope_filter)

        unused_codes = (
            VerificationCode.query.filter(*filters)
            .with_for_update()
            .all()
        )

        for record in unused_codes:
            record.used_at = now

        if commit and unused_codes:
            db.session.commit()

        return len(unused_codes)

    @classmethod
    def generate_code(
        cls,
        email: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        user_id: Optional[int] = None,
        expires_in_minutes: Optional[int] = None,
        code_length: int = DEFAULT_CODE_LENGTH,
        max_attempts: Optional[int] = None,
        exact_scope: bool = True,
    ) -> tuple[str, int]:
        """
        Generates a secure numeric verification code, invalidates any existing unused codes,
        hashes the code using Werkzeug, stores the record in the database, and returns a tuple
        of (plaintext_code, verification_record.id).

        Security guarantees:
        - Plaintext codes are generated via CSPRNG and never persisted directly.
        - Previous unused codes for the same email and purpose are immediately marked as used.
        - Coordinates concurrent requests using PostgreSQL transaction advisory locks.
        """
        normalized_email = cls._normalize_email(email)
        normalized_purpose = cls._normalize_purpose(purpose)

        # Enforce legacy requirement for REGISTRATION purpose
        if normalized_purpose == VerificationPurpose.REGISTRATION.value and school_id is None:
            raise ValueError("school_id is required for registration verification codes.")

        if isinstance(code_length, bool) or not isinstance(code_length, int) or code_length < 4 or code_length > 12:
            raise ValueError("code_length must be an integer between 4 and 12.")

        resolved_expiry_mins = cls._resolve_expiration_minutes(expires_in_minutes)
        resolved_max_attempts = cls._resolve_max_attempts(max_attempts)

        # 1. Acquire transaction-level advisory lock to coordinate concurrent generation / resend
        cls._acquire_advisory_lock(
            normalized_email=normalized_email,
            normalized_purpose=normalized_purpose,
        )

        # 2. Invalidate previous unused codes for the same email, purpose, and scope
        cls.invalidate_previous_code(
            email=normalized_email,
            purpose=normalized_purpose,
            school_id=school_id,
            exact_scope=exact_scope,
            commit=False,
            acquire_lock=False,
        )

        # 3. Securely generate numeric verification code using CSPRNG
        plaintext_code = "".join(secrets.choice(string.digits) for _ in range(code_length))

        # 4. Hash code using Werkzeug's security utilities
        code_hash = generate_password_hash(plaintext_code)

        # 5. Calculate expiration timestamp
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=resolved_expiry_mins)

        # 6. Create and save verification code record
        verification_record = VerificationCode(
            school_id=school_id,
            email=normalized_email,
            user_id=user_id,
            code_hash=code_hash,
            purpose=normalized_purpose,
            attempts=0,
            max_attempts=resolved_max_attempts,
            expires_at=expires_at,
        )

        db.session.add(verification_record)
        db.session.commit()

        return plaintext_code, verification_record.id

    @classmethod
    def send_verification_email(
        cls,
        email: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        user_id: Optional[int] = None,
        expires_in_minutes: Optional[int] = None,
        subject: Optional[str] = None,
        text_body: Optional[str] = None,
        html_body: Optional[str] = None,
        code_length: int = DEFAULT_CODE_LENGTH,
        max_attempts: Optional[int] = None,
        exact_scope: bool = True,
    ) -> tuple[bool, int]:
        """
        High-level orchestrator that generates a verification code, dispatches the email
        via the application's email integration, and cleans up on transmission failure.

        If email transmission fails:
        - Invalidates the newly created verification record.
        - Preserves secrets and re-raises EmailDeliveryError.
        """
        normalized_email = cls._normalize_email(email)
        normalized_purpose = cls._normalize_purpose(purpose)

        resolved_expiry_mins = cls._resolve_expiration_minutes(expires_in_minutes)

        code, record_id = cls.generate_code(
            email=normalized_email,
            purpose=normalized_purpose,
            school_id=school_id,
            user_id=user_id,
            expires_in_minutes=resolved_expiry_mins,
            code_length=code_length,
            max_attempts=max_attempts,
            exact_scope=exact_scope,
        )

        email_subject = subject.strip() if subject and isinstance(subject, str) and subject.strip() else "AcademixHive Verification Code"
        email_text = (
            text_body.replace("{code}", code)
            if text_body and "{code}" in text_body
            else (
                f"Hello,\n\n"
                f"Your AcademixHive verification code is: {code}\n\n"
                f"This code will expire in {resolved_expiry_mins} minutes.\n\n"
                f"If you did not initiate this request, please ignore this email.\n"
            )
        )
        email_html = (
            html_body.replace("{code}", code)
            if html_body and "{code}" in html_body
            else (
                f"<h2>AcademixHive Verification</h2>\n"
                f"<p>Hello,</p>\n"
                f"<p>Your AcademixHive verification code is: <strong>{code}</strong></p>\n"
                f"<p>This code will expire in {resolved_expiry_mins} minutes.</p>\n"
                f"<p>If you did not initiate this request, please ignore this email.</p>\n"
            )
        )

        try:
            send_email(
                to_email=normalized_email,
                subject=email_subject,
                text_body=email_text,
                html_body=email_html,
            )
            return True, record_id
        except EmailDeliveryError:
            logger.warning("Verification email delivery failed for %s (purpose=%s).", normalized_email, normalized_purpose)
            try:
                record = db.session.get(VerificationCode, record_id)
                if record is not None and record.used_at is None:
                    record.used_at = datetime.now(timezone.utc)
                    db.session.commit()
            except Exception:
                db.session.rollback()
                logger.exception("Failed to invalidate verification code %s after delivery failure.", record_id)
            raise

    @classmethod
    def verify_code(
        cls,
        email: str,
        code: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        exact_scope: bool = True,
        commit: bool = True,
    ) -> bool:
        """
        Verifies a submitted code against active, unused, unexpired verification codes.
        Enforces failed-attempt limits and invalidates codes that exceed the threshold.

        Security guarantees & Transaction Boundaries:
        - Evaluates only unexpired, unused codes matching exact email, purpose, and scope.
        - Acquires row-level locks via db.session with_for_update() to prevent concurrent double-use.
        - On successful verification with commit=False, preserves row lock and staged used_at for caller transaction.
        - On verification failure, releases db.session row locks and atomically persists failed attempt via independent transaction.
        - Preserves exact scope semantics and legacy registration requirements.

        Caller Invariant:
        - Callers MUST invoke verify_code() before staging uncommitted domain writes in db.session.
        """
        if not email or not isinstance(email, str):
            return False
        try:
            normalized_email = cls._normalize_email(email)
        except ValueError:
            return False

        if not code or not isinstance(code, str) or not str(code).strip():
            return False
        clean_code = str(code).strip()
        if not clean_code.isdigit() or len(clean_code) < 4 or len(clean_code) > 12:
            return False

        try:
            normalized_purpose = cls._normalize_purpose(purpose)
        except ValueError:
            return False

        if normalized_purpose == VerificationPurpose.REGISTRATION.value and school_id is None:
            raise ValueError("school_id is required for registration verification codes.")

        now = datetime.now(timezone.utc)

        filters = [
            VerificationCode.email == normalized_email,
            VerificationCode.purpose == normalized_purpose,
            VerificationCode.used_at.is_(None),
            VerificationCode.expires_at > now,
        ]
        try:
            scope_filter = cls._build_scope_filter(school_id=school_id, exact_scope=exact_scope)
            if scope_filter is not None:
                filters.append(scope_filter)
        except ValueError:
            return False

        # 1. Query candidate active verification codes with row-level locking in db.session
        candidate_codes = (
            VerificationCode.query.filter(*filters)
            .with_for_update()
            .order_by(VerificationCode.created_at.desc())
            .all()
        )

        if not candidate_codes:
            return False

        for record in candidate_codes:
            # Check if record has already reached maximum attempts
            if record.attempts >= record.max_attempts:
                cls._persist_failed_attempt(record_id=record.id, now=now)
                return False

            # Validate code hash
            if check_password_hash(record.code_hash, clean_code):
                # SUCCESS: Mark used in db.session
                record.used_at = now
                if commit:
                    db.session.commit()
                # If commit=False, row lock remains held by db.session until caller commits
                return True
            else:
                # FAILURE: Mismatch -> persist attempt counter atomically via independent transaction
                cls._persist_failed_attempt(record_id=record.id, now=now)
                return False

        return False

    @classmethod
    def get_active_code_status(
        cls,
        email: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        exact_scope: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """
        Returns metadata about an active, unexpired verification code without exposing secrets.
        Useful for resend throttling and frontend timer synchronization.
        """
        try:
            normalized_email = cls._normalize_email(email)
            normalized_purpose = cls._normalize_purpose(purpose)
        except ValueError:
            return None

        now = datetime.now(timezone.utc)
        filters = [
            VerificationCode.email == normalized_email,
            VerificationCode.purpose == normalized_purpose,
            VerificationCode.used_at.is_(None),
            VerificationCode.expires_at > now,
        ]
        try:
            scope_filter = cls._build_scope_filter(school_id=school_id, exact_scope=exact_scope)
            if scope_filter is not None:
                filters.append(scope_filter)
        except ValueError:
            return None

        record = (
            VerificationCode.query.filter(*filters)
            .order_by(VerificationCode.created_at.desc())
            .first()
        )
        if not record or record.attempts >= record.max_attempts:
            return None

        return {
            "id": record.id,
            "purpose": record.purpose,
            "created_at": record.created_at.isoformat() if record.created_at else None,
            "expires_at": record.expires_at.isoformat() if record.expires_at else None,
            "attempts": record.attempts,
            "max_attempts": record.max_attempts,
        }
