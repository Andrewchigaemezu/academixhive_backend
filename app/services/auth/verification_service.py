import hashlib
import logging
import secrets
import string
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional, Union

import sqlalchemy as sa
from flask import current_app, has_app_context
from werkzeug.security import generate_password_hash, check_password_hash

from app.config import has_crlf_or_control_chars, is_valid_email_syntax
from app.extensions import db
from app.integrations.ses import EmailConfigurationError, EmailDeliveryError, send_email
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
        """Validates and normalizes an email address using the shared configuration contract."""
        if email is None or not isinstance(email, str):
            raise ValueError("Email is required.")
        if has_crlf_or_control_chars(email):
            raise ValueError("Email must not contain newline, carriage return, or control characters.")
        normalized = email.strip().lower()
        if not normalized:
            raise ValueError("Email is required.")
        if not is_valid_email_syntax(normalized):
            raise ValueError("Valid email address is required.")
        return normalized

    @classmethod
    def _normalize_purpose(cls, purpose: Union[str, VerificationPurpose]) -> str:
        """Normalizes a verification purpose without echoing invalid caller input."""
        if purpose is None:
            raise ValueError("Verification purpose is required.")
        if isinstance(purpose, VerificationPurpose):
            return purpose.value
        if isinstance(purpose, str):
            if has_crlf_or_control_chars(purpose):
                raise ValueError("Invalid verification purpose.")
            cleaned = purpose.strip().lower()
            if not cleaned:
                raise ValueError("Verification purpose is required.")
            if len(cleaned) > 64:
                raise ValueError("Verification purpose must not exceed 64 characters.")
            return cleaned
        raise ValueError("Invalid verification purpose.")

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
            if isinstance(school_id, bool) or not isinstance(school_id, int) or school_id <= 0:
                raise ValueError("school_id must be a positive integer or None.")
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
    def _build_verify_advisory_lock_key(
        cls,
        normalized_email: str,
        normalized_purpose: str,
    ) -> int:
        lock_str = f"academixhive_vc_verify:{normalized_email}:{normalized_purpose}"
        return int.from_bytes(
            hashlib.sha256(lock_str.encode("utf-8")).digest()[:8],
            byteorder="big",
            signed=True,
        )

    @classmethod
    def _invalidate_lock_connection(cls, lock_conn: Any) -> None:
        """
        Best-effort invalidation of a dedicated lock connection so a session with an
        uncertain or unreleased PostgreSQL advisory lock never returns to pool use.
        """
        try:
            lock_conn.invalidate()
        except Exception as inv_exc:
            logger.error(
                "Failed to invalidate verification lock connection (error_category=%s).",
                type(inv_exc).__name__,
            )
            try:
                lock_conn.detach()
            except Exception as detach_exc:
                logger.error(
                    "Failed to detach verification lock connection after invalidation error (error_category=%s).",
                    type(detach_exc).__name__,
                )

    @classmethod
    def _release_verify_advisory_lock(
        cls,
        lock_conn: Any,
        verify_lock_key: Optional[int],
        lock_acquired: bool,
        lock_uncertain: bool,
    ) -> None:
        """
        Safely unlocks and closes (or invalidates) the dedicated PostgreSQL verification
        advisory-lock connection without masking any caller exception.
        """
        try:
            if lock_uncertain:
                logger.warning(
                    "Verification advisory lock acquisition ended in uncertain state; invalidating connection."
                )
                cls._invalidate_lock_connection(lock_conn)
            elif lock_acquired:
                try:
                    lock_conn.rollback()
                    unlock_result = lock_conn.execute(
                        sa.text("SELECT pg_advisory_unlock(:key)"),
                        {"key": verify_lock_key},
                    )
                    if unlock_result.scalar() is not True:
                        raise RuntimeError("pg_advisory_unlock did not return explicit TRUE.")
                    lock_conn.commit()
                except Exception as unlock_exc:
                    logger.error(
                        "Failed to cleanly release verification advisory lock (error_category=%s).",
                        type(unlock_exc).__name__,
                    )
                    cls._invalidate_lock_connection(lock_conn)
        finally:
            try:
                lock_conn.close()
            except Exception as close_exc:
                logger.error(
                    "Failed to close verification advisory-lock connection (error_category=%s).",
                    type(close_exc).__name__,
                )

    @classmethod
    def _persist_failed_attempt(
        cls,
        record_id: int,
        now: datetime,
        conn: Optional[Any] = None,
    ) -> None:
        """
        Persists a failed verification attempt and optional lockout state out-of-band.

        Transaction Lifecycle & Row Lock Release:
        1. Calls db.session.rollback() to release candidate row locks held by db.session
           and discard any accidental uncommitted writes without committing them.
        2. Executes a single atomic SQL UPDATE on an independent database connection
           (the pinned verification advisory-lock connection when provided on PostgreSQL,
           or db.engine.begin() otherwise). On PostgreSQL inside verify_code_and_get_record(),
           the pinned session-level advisory lock remains held across rollback and UPDATE
           until after the increment commits, preventing concurrent verifiers from exploiting
           the interval between row-lock release and attempt persistence.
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

        if conn is not None:
            try:
                result = conn.execute(stmt)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        else:
            with db.engine.begin() as out_conn:
                result = out_conn.execute(stmt)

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

        # Deterministic id ASC lock ordering prevents ABBA deadlocks with verify_code_and_get_record().
        unused_codes = (
            VerificationCode.query.filter(*filters)
            .populate_existing()
            .with_for_update()
            .order_by(VerificationCode.id.asc())
            .all()
        )

        for record in unused_codes:
            record.used_at = now

        if commit:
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

        if text_body is not None:
            if not isinstance(text_body, str):
                raise ValueError("text_body must be a string or None.")
            if text_body.strip() and "{code}" not in text_body:
                raise ValueError("Custom text_body must include '{code}' placeholder.")
        if html_body is not None:
            if not isinstance(html_body, str):
                raise ValueError("html_body must be a string or None.")
            if html_body.strip() and "{code}" not in html_body:
                raise ValueError("Custom html_body must include '{code}' placeholder.")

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
        except Exception as exc:
            if isinstance(exc, EmailConfigurationError):
                logger.error(
                    "Verification email configuration error (record_id=%s, user_id=%s, purpose=%s, error_category=%s).",
                    record_id,
                    user_id,
                    normalized_purpose,
                    type(exc).__name__,
                )
            elif isinstance(exc, EmailDeliveryError):
                logger.warning(
                    "Verification email delivery failed (record_id=%s, user_id=%s, purpose=%s, error_category=%s).",
                    record_id,
                    user_id,
                    normalized_purpose,
                    type(exc).__name__,
                )
            now = datetime.now(timezone.utc)
            try:
                record = (
                    db.session.query(VerificationCode)
                    .filter(VerificationCode.id == record_id, VerificationCode.used_at.is_(None))
                    .populate_existing()
                    .first()
                )
                if record is not None:
                    record.used_at = now
                    db.session.commit()
            except Exception as session_cleanup_exc:
                db.session.rollback()
                logger.warning(
                    "Session cleanup failed for undelivered verification code; attempting out-of-band invalidation "
                    "(record_id=%s, purpose=%s, error_category=%s).",
                    record_id,
                    normalized_purpose,
                    type(session_cleanup_exc).__name__,
                )
                try:
                    stmt = (
                        sa.update(VerificationCode)
                        .where(
                            VerificationCode.id == record_id,
                            VerificationCode.used_at.is_(None),
                        )
                        .values(used_at=now)
                    )
                    with db.engine.begin() as out_conn:
                        out_conn.execute(stmt)
                except Exception as fallback_cleanup_exc:
                    logger.error(
                        "Failed to invalidate undelivered verification code via fallback transaction "
                        "(record_id=%s, purpose=%s, error_category=%s).",
                        record_id,
                        normalized_purpose,
                        type(fallback_cleanup_exc).__name__,
                    )
            raise

    @classmethod
    def verify_code_and_get_record(
        cls,
        email: str,
        code: str,
        purpose: Union[str, VerificationPurpose],
        school_id: Optional[int] = None,
        exact_scope: bool = True,
        commit: bool = True,
    ) -> Optional[VerificationCode]:
        """
        Verifies a submitted code against active, unused, unexpired verification codes
        and returns the consumed VerificationCode ORM instance (locked in db.session when
        commit=False), or None when verification fails.

        Caller Invariant:
        - Callers MUST invoke this before staging uncommitted domain writes in db.session,
          as verification failure rolls back db.session to release row locks.
        """
        if not email or not isinstance(email, str):
            return None
        try:
            normalized_email = cls._normalize_email(email)
        except ValueError:
            return None

        if not code or not isinstance(code, str) or not str(code).strip():
            return None
        clean_code = str(code).strip()
        if not clean_code.isdigit() or len(clean_code) < 4 or len(clean_code) > 12:
            return None

        try:
            normalized_purpose = cls._normalize_purpose(purpose)
        except ValueError:
            return None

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
            return None

        # 1. Coordinate PostgreSQL verification attempts across row-lock release and failed-attempt persistence
        bind = db.session.get_bind()
        use_pg_lock = bind is not None and bind.dialect.name == "postgresql"
        lock_conn = None
        lock_acquired = False
        lock_uncertain = False
        verify_lock_key = None

        try:
            if use_pg_lock:
                verify_lock_key = cls._build_verify_advisory_lock_key(
                    normalized_email=normalized_email,
                    normalized_purpose=normalized_purpose,
                )
                lock_conn = db.engine.connect()
                lock_uncertain = True
                lock_conn.execute(sa.text("SELECT pg_advisory_lock(:key)"), {"key": verify_lock_key})
                lock_acquired = True
                lock_uncertain = False
                lock_conn.commit()

            # Lock rows deterministically by VerificationCode.id ASC to match invalidate_previous_code()
            # and prevent ABBA deadlocks, then evaluate candidates newest-first.
            candidate_codes = (
                VerificationCode.query.filter(*filters)
                .populate_existing()
                .with_for_update()
                .order_by(VerificationCode.id.asc())
                .all()
            )
            candidate_codes.sort(key=lambda r: (r.created_at, r.id), reverse=True)

            if not candidate_codes:
                return None

            for record in candidate_codes:
                if record.attempts >= record.max_attempts:
                    cls._persist_failed_attempt(record_id=record.id, now=now, conn=lock_conn)
                    return None

                if check_password_hash(record.code_hash, clean_code):
                    record.used_at = now
                    if commit:
                        db.session.commit()
                    return record
                else:
                    cls._persist_failed_attempt(record_id=record.id, now=now, conn=lock_conn)
                    return None

            return None
        finally:
            if lock_conn is not None:
                cls._release_verify_advisory_lock(
                    lock_conn=lock_conn,
                    verify_lock_key=verify_lock_key,
                    lock_acquired=lock_acquired,
                    lock_uncertain=lock_uncertain,
                )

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
        """
        return (
            cls.verify_code_and_get_record(
                email=email,
                code=code,
                purpose=purpose,
                school_id=school_id,
                exact_scope=exact_scope,
                commit=commit,
            )
            is not None
        )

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
            # Never perform an unscoped cross-school status lookup when school_id is None.
            effective_exact_scope = True if school_id is None else exact_scope
            scope_filter = cls._build_scope_filter(
                school_id=school_id,
                exact_scope=effective_exact_scope,
            )
            if scope_filter is not None:
                filters.append(scope_filter)
        except ValueError:
            return None

        record = (
            VerificationCode.query.filter(*filters)
            .order_by(VerificationCode.created_at.desc(), VerificationCode.id.desc())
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
