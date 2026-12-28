import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Union

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

logger = logging.getLogger(__name__)


class SchoolAccessCodeService:
    """
    Service layer orchestrating secure School Access Code lifecycle:
    1. Cryptographically secure code generation (CSPRNG, high entropy).
    2. Secure one-way SHA-256 storage with unique constraint and collision handling.
    3. Authenticated Super Admin attribution (issuer cannot be forged).
    4. Code status, expiration, revocation, and redemption tracking.
    5. Isolated listing for the issuing Super Admin.
    6. Row-level concurrency control during redemption.
    """

    CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 unambiguous chars
    CODE_PREFIX = "ACADEMIXHIVE"
    DEFAULT_PAGE_SIZE = 20
    MAX_PAGE_SIZE = 100
    MAX_REVOCATION_REASON_LENGTH = 1000

    @classmethod
    def _is_code_hash_collision(cls, exc: IntegrityError) -> bool:
        """
        Determines whether an IntegrityError was caused by a unique constraint
        collision on school_access_codes.code_hash across PostgreSQL and SQLite.
        """
        orig = getattr(exc, "orig", None)
        if orig is not None:
            # 1. PostgreSQL diagnostic constraint name if present
            diag = getattr(orig, "diag", None)
            constraint_name = getattr(diag, "constraint_name", None)
            if constraint_name:
                return constraint_name == "uq_school_access_codes_code_hash"

            # 2. PostgreSQL sqlstate / pgcode 23505 (unique_violation)
            pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
            if pgcode is not None:
                if str(pgcode) != "23505":
                    return False
                err_text = (str(exc) + " " + str(orig)).lower()
                return "uq_school_access_codes_code_hash" in err_text or "code_hash" in err_text

        # 3. SQLite and driver fallback error text parsing
        err_text = str(exc).lower()
        if orig is not None:
            err_text += " " + str(orig).lower()

        # Must explicitly indicate a uniqueness / duplicate failure
        is_unique_violation = (
            "unique constraint failed" in err_text
            or "unique constraint" in err_text
            or "duplicate key" in err_text
            or "23505" in err_text
        )
        if not is_unique_violation:
            return False

        # Must specifically target school_access_codes.code_hash or uq_school_access_codes_code_hash
        return (
            "uq_school_access_codes_code_hash" in err_text
            or "school_access_codes.code_hash" in err_text
            or (("table school_access_codes" in err_text or "into school_access_codes" in err_text) and "code_hash" in err_text)
        )

    @classmethod
    def _require_super_admin(cls, calling_user: Union[User, int]) -> User:
        """
        Resolves the calling user and strictly enforces universal SUPER_ADMIN authorization.
        Rejects non-super-admin users, inactive accounts, and invalid caller references.
        """
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(actor):
            raise PermissionError("Only platform administrators can manage school access codes.")
        return actor

    @classmethod
    def _hash_code(cls, raw_code: str) -> str:
        """Computes deterministic SHA-256 hex digest of the normalized access code."""
        normalized = raw_code.strip()
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    @classmethod
    def _generate_secure_code(cls) -> str:
        """
        Generates a cryptographically secure access code:
        e.g., ACADEMIXHIVE-XXXX-XXXX-XXXX-XXXX (16 chars of entropy from 32-char alphabet = 80 bits).
        """
        chunks = [
            "".join(secrets.choice(cls.CODE_ALPHABET) for _ in range(4))
            for _ in range(4)
        ]
        return f"{cls.CODE_PREFIX}-{'-'.join(chunks)}"

    @classmethod
    def _validate_id(cls, value: Any, name: str = "ID") -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _format_utc_iso(cls, dt: Optional[datetime]) -> Optional[str]:
        """Normalizes any datetime to UTC and formats as ISO-8601 string."""
        if not dt:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    # =========================================================================
    # Public Service Operations
    # =========================================================================

    @classmethod
    def generate_access_code(
        cls,
        calling_user: Union[User, int],
        max_uses: int = 1,
        expires_in_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Generates a new secure School Access Code:
        - Authenticates that caller is an active SUPER_ADMIN.
        - Persists caller as the authoritative issuer (issuer_id).
        - Generates CSPRNG code and hashes it using SHA-256.
        - Plaintext code is returned ONLY ONCE in the response and never persisted.
        - Single-use by default (max_uses=1).
        - Supports optional expiration time.
        """
        actor = cls._require_super_admin(calling_user)

        # Validate max_uses
        if max_uses is None:
            max_uses = 1
        elif isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses <= 0:
            raise ValueError("max_uses must be a positive integer.")

        # Resolve expiration
        resolved_expires_at: Optional[datetime] = None
        now = datetime.now(timezone.utc)

        if expires_in_days is not None and expires_at is not None:
            raise ValueError("Provide either 'expires_in_days' or 'expires_at', not both.")

        if expires_in_days is not None:
            if isinstance(expires_in_days, bool) or not isinstance(expires_in_days, int) or expires_in_days <= 0:
                raise ValueError("expires_in_days must be a positive integer.")
            resolved_expires_at = now + timedelta(days=expires_in_days)
        elif expires_at is not None:
            if not isinstance(expires_at, datetime):
                raise ValueError("expires_at must be a valid datetime.")
            if expires_at.tzinfo is None:
                # Existing policy: naive datetimes are assumed to be UTC
                normalized_dt = expires_at.replace(tzinfo=timezone.utc)
            else:
                # Normalize timezone-aware datetimes to UTC
                normalized_dt = expires_at.astimezone(timezone.utc)
            if normalized_dt <= now:
                raise ValueError("expires_at must be in the future.")
            resolved_expires_at = normalized_dt

        # Collision-safe generation loop
        max_attempts = 5
        for attempt in range(max_attempts):
            raw_code = cls._generate_secure_code()
            code_hash = cls._hash_code(raw_code)

            try:
                # Check existing in session/db
                existing = SchoolAccessCode.query.filter_by(code_hash=code_hash).first()
                if existing:
                    continue

                # Masked preview for administrative identification (fits within db.String(32))
                prefix_head_len = len(cls.CODE_PREFIX) + 6
                code_prefix = f"{raw_code[:prefix_head_len]}...{raw_code[-4:]}"

                access_code = SchoolAccessCode(
                    code_hash=code_hash,
                    code_prefix=code_prefix,
                    issuer_id=actor.id,
                    status=SchoolAccessCode.STATUS_ACTIVE,
                    max_uses=max_uses,
                    times_redeemed=0,
                    expires_at=resolved_expires_at,
                )
                db.session.add(access_code)
                db.session.commit()
                return {
                    "id": access_code.id,
                    "code": raw_code,  # RETURNED ONLY ONCE!
                    "code_prefix": access_code.code_prefix,
                    "issuer_id": access_code.issuer_id,
                    "status": access_code.status,
                    "max_uses": access_code.max_uses,
                    "times_redeemed": access_code.times_redeemed,
                    "expires_at": cls._format_utc_iso(access_code.expires_at),
                    "created_at": cls._format_utc_iso(access_code.created_at),
                    "security_notice": (
                        "Save this access code now. For security, it is stored as a cryptographic hash "
                        "and cannot be displayed again. If lost, revoke this code and generate a new one."
                    ),
                }
            except IntegrityError as exc:
                db.session.rollback()
                if cls._is_code_hash_collision(exc):
                    logger.warning(
                        "Access code hash collision on attempt %d/%d; retrying generation.",
                        attempt + 1,
                        max_attempts,
                    )
                    if attempt == max_attempts - 1:
                        raise RuntimeError("Unable to generate a unique access code. Please try again.") from exc
                    continue
                # Unrelated integrity error (e.g. invalid FK, check constraint) - do not retry
                logger.error("Non-collision IntegrityError during access code generation: %s", exc)
                raise
            except Exception as exc:
                db.session.rollback()
                logger.error("Unexpected error during access code generation: %s", exc)
                raise

        raise RuntimeError("Unable to generate a unique access code. Please try again.")

    @classmethod
    def list_access_codes(
        cls,
        calling_user: Union[User, int],
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """
        Lists access codes issued by the authenticated Super Admin:
        - Strictly isolated to caller's issued codes (issuer_id == actor.id).
        - Super Admin cannot see other Super Admins' codes.
        - Supports status filtering and bounded pagination.
        - Never returns plaintext codes or full hashes.
        """
        actor = cls._require_super_admin(calling_user)

        # Validate pagination
        if page is None:
            page = 1
        elif isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be an integer greater than or equal to 1.")

        if per_page is None:
            per_page = cls.DEFAULT_PAGE_SIZE
        elif isinstance(per_page, bool) or not isinstance(per_page, int) or per_page < 1 or per_page > cls.MAX_PAGE_SIZE:
            raise ValueError(f"per_page must be an integer between 1 and {cls.MAX_PAGE_SIZE}.")

        query = SchoolAccessCode.query.filter_by(issuer_id=actor.id)

        if status is not None:
            if isinstance(status, bool) or not isinstance(status, str):
                raise ValueError("status must be a string if provided.")
            cleaned_status = status.strip().upper()
            if not cleaned_status or cleaned_status not in SchoolAccessCode.VALID_STATUSES:
                valid_str = ", ".join(sorted(SchoolAccessCode.VALID_STATUSES))
                raise ValueError(f"Invalid status '{status}'. Must be one of: {valid_str}")
            query = query.filter_by(status=cleaned_status)

        total = query.count()
        pages = (total + per_page - 1) // per_page if total > 0 else 1

        items = (
            query.order_by(SchoolAccessCode.created_at.desc(), SchoolAccessCode.id.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )

        serialized_items = [
            {
                "id": code.id,
                "code_prefix": code.code_prefix,
                "issuer_id": code.issuer_id,
                "status": code.status,
                "max_uses": code.max_uses,
                "times_redeemed": code.times_redeemed,
                "expires_at": cls._format_utc_iso(code.expires_at),
                "created_at": cls._format_utc_iso(code.created_at),
                "revoked_at": cls._format_utc_iso(code.revoked_at),
                "last_redeemed_at": cls._format_utc_iso(code.last_redeemed_at),
                "is_expired": code.is_expired,
                "is_eligible": code.is_eligible,
                "redemptions_count": code.times_redeemed,
            }
            for code in items
        ]

        return {
            "items": serialized_items,
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": pages,
        }

    @classmethod
    def get_access_code(
        cls,
        calling_user: Union[User, int],
        code_id: int,
    ) -> Dict[str, Any]:
        """
        Retrieves detailed metadata and redemption history for a specific access code:
        - Only the issuing Super Admin can inspect their own code.
        - Cross-Super-Admin inspection is strictly denied with PermissionError.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(code_id, "access code ID")

        code = db.session.get(SchoolAccessCode, valid_id)
        if not code:
            raise ValueError(f"School access code with ID {valid_id} not found.")

        if code.issuer_id != actor.id:
            raise PermissionError("Access denied: You are not authorized to view this access code.")

        redemptions_data = [
            {
                "id": r.id,
                "school_id": r.school_id,
                "school_name": r.school.name if r.school else None,
                "applicant_email": r.redeemed_by_applicant_email,
                "redeemed_at": cls._format_utc_iso(r.redeemed_at),
            }
            for r in code.redemptions
        ]

        return {
            "id": code.id,
            "code_prefix": code.code_prefix,
            "issuer_id": code.issuer_id,
            "status": code.status,
            "max_uses": code.max_uses,
            "times_redeemed": code.times_redeemed,
            "expires_at": cls._format_utc_iso(code.expires_at),
            "created_at": cls._format_utc_iso(code.created_at),
            "revoked_at": cls._format_utc_iso(code.revoked_at),
            "revocation_reason": code.revocation_reason,
            "last_redeemed_at": cls._format_utc_iso(code.last_redeemed_at),
            "is_expired": code.is_expired,
            "is_eligible": code.is_eligible,
            "redemptions": redemptions_data,
        }

    @classmethod
    def revoke_access_code(
        cls,
        calling_user: Union[User, int],
        code_id: int,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Revokes an active access code:
        - Only the issuing Super Admin can revoke their code.
        - Cross-Super-Admin revocation is strictly denied with PermissionError.
        - Rule D: Revocation prevents future registrations but DOES NOT revoke, alter,
          or remove ownership of any already-registered schools.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(code_id, "access code ID")

        # Validate reason
        clean_reason: Optional[str] = None
        if reason is not None:
            if isinstance(reason, bool) or not isinstance(reason, str):
                raise ValueError("revocation reason must be a string if provided.")
            stripped_reason = reason.strip()
            if len(stripped_reason) > cls.MAX_REVOCATION_REASON_LENGTH:
                raise ValueError(
                    f"revocation reason cannot exceed {cls.MAX_REVOCATION_REASON_LENGTH} characters."
                )
            clean_reason = stripped_reason if stripped_reason else None

        try:
            code = (
                SchoolAccessCode.query.filter_by(id=valid_id)
                .with_for_update()
                .first()
            )
            if not code:
                raise ValueError(f"School access code with ID {valid_id} not found.")

            if code.issuer_id != actor.id:
                raise PermissionError("Access denied: You are not authorized to revoke this access code.")

            if code.status == SchoolAccessCode.STATUS_REVOKED:
                raise ValueError("Access code is already revoked.")

            now = datetime.now(timezone.utc)
            code.status = SchoolAccessCode.STATUS_REVOKED
            code.revoked_at = now
            code.revoked_by_id = actor.id
            code.revocation_reason = clean_reason

            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

        return {
            "id": code.id,
            "code_prefix": code.code_prefix,
            "status": code.status,
            "revoked_at": cls._format_utc_iso(code.revoked_at),
            "revocation_reason": code.revocation_reason,
            "message": "Access code revoked successfully. Any previously registered schools remain unaffected.",
        }
