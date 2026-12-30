import hashlib
import logging
import re
import secrets
import string
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

logger = logging.getLogger(__name__)


class ConflictError(ValueError):
    """Domain state conflict (maps to HTTP 409 Conflict at API routes)."""


class SchoolAccessCodeService:
    """
    Service layer orchestrating single-use School Access Code lifecycle:
    1. Cryptographically secure CSPRNG code generation and SHA-256 hashing.
    2. Single-use state machine: ACTIVE -> RESERVED -> REDEEMED (or REVOKED / EXPIRED).
    3. Authenticated SUPER_ADMIN issuer isolation.
    4. Public validation without revealing sensitive issuer internals or reserving the code.
    5. Row-level locking and revocation rules.
    """

    CODE_PREFIX = "ACADEMIXHIVE"
    NUMERIC_SUFFIX_LENGTH = 6
    ALPHA_SUFFIX_LENGTH = 4
    CODE_FORMAT_REGEX = re.compile(r"^ACADEMIXHIVE-[0-9]{6}[A-Z]{4}$")
    DEFAULT_PAGE_SIZE = 20
    MAX_PAGE_SIZE = 100
    MAX_BULK_GENERATION_COUNT = 100
    MAX_REVOCATION_REASON_LENGTH = 1000

    @classmethod
    def _is_code_collision(cls, exc: IntegrityError) -> bool:
        """
        Determines whether an IntegrityError was caused by a unique constraint
        collision on school_access_codes.code_hash or school_access_codes.code
        across PostgreSQL and SQLite.
        """
        orig = getattr(exc, "orig", None)
        if orig is not None:
            diag = getattr(orig, "diag", None)
            constraint_name = getattr(diag, "constraint_name", None)
            if constraint_name:
                return constraint_name in (
                    "uq_school_access_codes_code_hash",
                    "uq_school_access_codes_code",
                )

            pgcode = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
            if pgcode is not None:
                if str(pgcode) != "23505":
                    return False
                err_text = (str(exc) + " " + str(orig)).lower()
                return (
                    "uq_school_access_codes_code_hash" in err_text
                    or "uq_school_access_codes_code" in err_text
                    or "code_hash" in err_text
                    or "(code)=" in err_text
                )

        err_text = str(exc).lower()
        if orig is not None:
            err_text += " " + str(orig).lower()

        is_unique_violation = (
            "unique constraint failed" in err_text
            or "unique constraint" in err_text
            or "duplicate key" in err_text
            or "23505" in err_text
        )
        if not is_unique_violation:
            return False

        return (
            "uq_school_access_codes_code_hash" in err_text
            or "uq_school_access_codes_code" in err_text
            or "school_access_codes.code_hash" in err_text
            or "school_access_codes.code" in err_text
            or (
                ("table school_access_codes" in err_text or "into school_access_codes" in err_text)
                and ("code_hash" in err_text or "code" in err_text)
            )
        )

    @classmethod
    def _is_code_hash_collision(cls, exc: IntegrityError) -> bool:
        """Backward-compatible alias retained for collision classification."""
        return cls._is_code_collision(exc)

    @classmethod
    def _require_super_admin(cls, calling_user: Union[User, int]) -> User:
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(actor):
            raise PermissionError("Only platform administrators can manage school access codes.")
        return actor

    @classmethod
    def _canonicalize_code(cls, raw_code: Any) -> str:
        """
        Canonicalizes access-code input by stripping surrounding whitespace
        and normalizing case to uppercase while preserving internal hyphens.
        """
        if not raw_code or not isinstance(raw_code, str):
            raise ValueError("access_code is required.")
        canonical = raw_code.strip().upper()
        if not canonical:
            raise ValueError("access_code is required.")
        return canonical

    @classmethod
    def _hash_code(cls, raw_code: str) -> str:
        canonical = cls._canonicalize_code(raw_code)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def _generate_secure_code(cls) -> str:
        """
        Generates a cryptographically secure access code in exact format:
        ACADEMIXHIVE-<6 digits (leading zeros preserved)><4 uppercase A-Z letters>.
        Theoretical space: 10^6 * 26^4 = 456,976,000,000 combinations.
        """
        digits_part = f"{secrets.randbelow(10 ** cls.NUMERIC_SUFFIX_LENGTH):0{cls.NUMERIC_SUFFIX_LENGTH}d}"
        letters_part = "".join(
            secrets.choice(string.ascii_uppercase) for _ in range(cls.ALPHA_SUFFIX_LENGTH)
        )
        generated = f"{cls.CODE_PREFIX}-{digits_part}{letters_part}"
        if not cls.CODE_FORMAT_REGEX.fullmatch(generated):
            raise RuntimeError("Generated access code failed format validation.")
        return generated

    @classmethod
    def _validate_id(cls, value: Any, name: str = "ID") -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _format_utc_iso(cls, dt: Optional[datetime]) -> Optional[str]:
        if not dt:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    @classmethod
    def _is_expired(cls, code: SchoolAccessCode, now: Optional[datetime] = None) -> bool:
        if code.expires_at is None:
            return False
        ref_now = now or datetime.now(timezone.utc)
        expires_at = code.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = expires_at.astimezone(timezone.utc)
        return ref_now >= expires_at

    @classmethod
    def _effective_status(cls, code: SchoolAccessCode, now: Optional[datetime] = None) -> str:
        """
        Derives accurate lifecycle status without mutating persisted rows:
        - Expired ACTIVE codes report EXPIRED rather than misleadingly reporting ACTIVE.
        - Expired RESERVED codes keep RESERVED so unresolved applications and active
          reservations remain protected until review.
        """
        if code.status == SchoolAccessCode.STATUS_ACTIVE and cls._is_expired(code, now):
            return SchoolAccessCode.STATUS_EXPIRED
        return code.status

    @classmethod
    def _is_eligible(cls, code: SchoolAccessCode, now: Optional[datetime] = None) -> bool:
        if code.status != SchoolAccessCode.STATUS_ACTIVE:
            return False
        if code.revoked_at is not None:
            return False
        if cls._is_expired(code, now):
            return False
        return True

    @classmethod
    def _verify_code_available_and_issuer_active(
        cls,
        code: Optional[SchoolAccessCode],
        *,
        require_active: bool = True,
    ) -> User:
        """
        Shared validation checking existence, single-use eligibility, lifecycle state,
        and issuing Super Admin active privileges. Raises ConflictError for RESERVED/REDEEMED.
        """
        if not code:
            raise ValueError("Invalid access code.")

        if code.status == SchoolAccessCode.STATUS_REVOKED or code.revoked_at is not None:
            raise ValueError("Access code has been revoked.")

        if (
            code.status == SchoolAccessCode.STATUS_EXPIRED
            or cls._is_expired(code)
        ):
            raise ValueError("Access code has expired.")

        if code.status == SchoolAccessCode.STATUS_REDEEMED:
            raise ConflictError("Access code has already been redeemed.")

        if code.status == SchoolAccessCode.STATUS_RESERVED:
            raise ConflictError("Access code is already reserved for a pending application.")

        if require_active and code.status != SchoolAccessCode.STATUS_ACTIVE:
            raise ConflictError(f"Access code is not active (current status: {code.status}).")

        active_reservation = SchoolAccessCodeReservation.query.filter_by(
            access_code_id=code.id,
            status=SchoolAccessCodeReservation.STATUS_ACTIVE,
        ).first()
        if active_reservation:
            raise ConflictError("Access code is already reserved for a pending application.")

        existing_redemption = SchoolAccessCodeRedemption.query.filter_by(
            access_code_id=code.id,
        ).first()
        if existing_redemption:
            raise ConflictError("Access code has already been redeemed.")

        issuing_admin = db.session.get(User, code.issuer_id)
        if not issuing_admin or not issuing_admin.is_active:
            raise ValueError("Access code issuer account is invalid or inactive.")
        if not AuthorizationService.is_super_admin(issuing_admin):
            raise ValueError("Access code issuer no longer has administrator privileges.")

        return issuing_admin

    # =========================================================================
    # Public Service Operations
    # =========================================================================

    @classmethod
    def validate_public_access_code(cls, raw_code: Any) -> Dict[str, Any]:
        """
        Publicly validates whether an access code exists and is currently eligible
        (ACTIVE, unrevoked, unexpired, active SUPER_ADMIN issuer).
        - Read-only: NEVER reserves, mutates, or redeems the code.
        - Never exposes plaintext codes, issuer details, hashes, or underlying failure
          states (non-existent, revoked, expired, reserved, redeemed, inactive/demoted issuer).
        """
        canonical = cls._canonicalize_code(raw_code)
        code_hash = cls._hash_code(canonical)
        code = SchoolAccessCode.query.filter_by(code_hash=code_hash).first()

        try:
            cls._verify_code_available_and_issuer_active(code, require_active=True)
        except (ValueError, ConflictError):
            raise ValueError("Invalid or ineligible access code.")

        return {
            "valid": True,
            "status": cls._effective_status(code),
            "expires_at": cls._format_utc_iso(code.expires_at),
        }

    @classmethod
    def _resolve_expiration(
        cls,
        expires_in_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
        now: Optional[datetime] = None,
    ) -> Optional[datetime]:
        """Validates relative or absolute expiration and normalizes to UTC."""
        reference_now = now or datetime.now(timezone.utc)

        if expires_in_days is not None and expires_at is not None:
            raise ValueError("Provide either 'expires_in_days' or 'expires_at', not both.")

        if expires_in_days is not None:
            if (
                isinstance(expires_in_days, bool)
                or not isinstance(expires_in_days, int)
                or expires_in_days <= 0
            ):
                raise ValueError("expires_in_days must be a positive integer.")
            try:
                return reference_now + timedelta(days=expires_in_days)
            except OverflowError as exc:
                raise ValueError("expires_in_days is too large.") from exc

        if expires_at is not None:
            if not isinstance(expires_at, datetime):
                raise ValueError("expires_at must be a valid datetime.")
            if expires_at.tzinfo is None:
                normalized_dt = expires_at.replace(tzinfo=timezone.utc)
            else:
                normalized_dt = expires_at.astimezone(timezone.utc)
            if normalized_dt <= reference_now:
                raise ValueError("expires_at must be in the future.")
            return normalized_dt

        return None

    @classmethod
    def _serialize_generated_code(
        cls,
        access_code: SchoolAccessCode,
        raw_code: str,
    ) -> Dict[str, Any]:
        """Serializes a newly created single-use code with its stored plaintext value."""
        return {
            "id": access_code.id,
            "code": raw_code,
            "code_recoverable": True,
            "issuer_id": access_code.issuer_id,
            "status": access_code.status,
            "expires_at": cls._format_utc_iso(access_code.expires_at),
            "created_at": cls._format_utc_iso(access_code.created_at),
        }

    @classmethod
    def _persist_generated_codes(
        cls,
        actor: User,
        count: int,
        resolved_expires_at: Optional[datetime],
    ) -> List[Dict[str, Any]]:
        """
        Atomically creates `count` distinct single-use access codes.
        Pre-checks collide on targeted slots (replacing only colliding entries)
        and flushes + serializes responses before committing, with full rollback
        and bounded retry handling on concurrent database unique collisions.
        """
        max_attempts = 5
        for attempt in range(max_attempts):
            candidates: List[tuple[str, str]] = []
            seen_hashes = set()
            exhausted = False

            try:
                for _slot_round in range(max_attempts):
                    extra_draws = 0
                    while len(candidates) < count:
                        raw_code = cls._generate_secure_code()
                        code_hash = cls._hash_code(raw_code)
                        if code_hash in seen_hashes:
                            extra_draws += 1
                            if extra_draws >= max_attempts:
                                exhausted = True
                                break
                            continue
                        seen_hashes.add(code_hash)
                        candidates.append((raw_code, code_hash))

                    if exhausted:
                        break

                    if count == 1:
                        raw_single, hash_single = candidates[0]
                        existing = (
                            SchoolAccessCode.query.filter_by(code_hash=hash_single).first()
                            or SchoolAccessCode.query.filter_by(code=raw_single).first()
                        )
                        if not existing:
                            break
                        candidates = []
                    else:
                        candidate_hashes = [code_hash for _, code_hash in candidates]
                        candidate_codes = [raw_code for raw_code, _ in candidates]
                        conflicting_rows = (
                            db.session.query(
                                SchoolAccessCode.code_hash,
                                SchoolAccessCode.code,
                            )
                            .filter(
                                or_(
                                    SchoolAccessCode.code_hash.in_(candidate_hashes),
                                    SchoolAccessCode.code.in_(candidate_codes),
                                )
                            )
                            .all()
                        )
                        if not conflicting_rows:
                            break
                        colliding_hashes = {row[0] for row in conflicting_rows if row[0] is not None}
                        colliding_codes = {row[1] for row in conflicting_rows if row[1] is not None}
                        candidates = [
                            (raw_c, c_hash)
                            for raw_c, c_hash in candidates
                            if c_hash not in colliding_hashes and raw_c not in colliding_codes
                        ]

                if exhausted or len(candidates) < count:
                    if attempt == max_attempts - 1:
                        raise RuntimeError("Unable to generate a unique access code. Please try again.")
                    continue

                created_records: List[tuple[SchoolAccessCode, str]] = []
                for raw_code, code_hash in candidates:
                    access_code = SchoolAccessCode(
                        code=raw_code,
                        code_hash=code_hash,
                        issuer_id=actor.id,
                        status=SchoolAccessCode.STATUS_ACTIVE,
                        expires_at=resolved_expires_at,
                    )
                    db.session.add(access_code)
                    created_records.append((access_code, raw_code))

                db.session.flush()
                serialized_items = [
                    cls._serialize_generated_code(access_code, raw_code)
                    for access_code, raw_code in created_records
                ]
                db.session.commit()
                return serialized_items
            except IntegrityError as exc:
                db.session.rollback()
                if cls._is_code_collision(exc):
                    logger.warning(
                        "Access code uniqueness collision during %s (attempt=%d/%d, error_class=%s); retrying generation.",
                        "generate_access_codes",
                        attempt + 1,
                        max_attempts,
                        type(exc).__name__,
                    )
                    if attempt == max_attempts - 1:
                        raise RuntimeError("Unable to generate a unique access code. Please try again.") from exc
                    continue
                logger.error(
                    "Access code generation integrity failure (operation=%s, attempt=%d/%d, error_class=%s).",
                    "generate_access_codes",
                    attempt + 1,
                    max_attempts,
                    type(exc).__name__,
                )
                raise
            except Exception as exc:
                db.session.rollback()
                logger.error(
                    "Access code generation unexpected failure (operation=%s, attempt=%d/%d, error_class=%s).",
                    "generate_access_codes",
                    attempt + 1,
                    max_attempts,
                    type(exc).__name__,
                )
                raise

        raise RuntimeError("Unable to generate a unique access code. Please try again.")

    @classmethod
    def generate_access_code(
        cls,
        calling_user: Union[User, int],
        expires_in_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Generates a single-use School Access Code for the authenticated SUPER_ADMIN.
        Stores both the plaintext code (for issuer retrieval) and SHA-256 hash.
        """
        actor = cls._require_super_admin(calling_user)
        resolved_expires_at = cls._resolve_expiration(
            expires_in_days=expires_in_days,
            expires_at=expires_at,
        )
        items = cls._persist_generated_codes(
            actor=actor,
            count=1,
            resolved_expires_at=resolved_expires_at,
        )
        return {
            **items[0],
            "security_notice": (
                "Share this single-use access code securely with the authorized school applicant. "
                "You can view or copy this code anytime from your Super Admin access-code management dashboard."
            ),
        }

    @classmethod
    def generate_access_codes_bulk(
        cls,
        calling_user: Union[User, int],
        count: Any,
        expires_in_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Atomically generates multiple independent single-use School Access Codes
        for the authenticated SUPER_ADMIN in a single database transaction.
        """
        actor = cls._require_super_admin(calling_user)

        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 1
            or count > cls.MAX_BULK_GENERATION_COUNT
        ):
            raise ValueError(
                f"count must be an integer between 1 and {cls.MAX_BULK_GENERATION_COUNT}."
            )

        resolved_expires_at = cls._resolve_expiration(
            expires_in_days=expires_in_days,
            expires_at=expires_at,
        )
        issuer_id = actor.id
        items = cls._persist_generated_codes(
            actor=actor,
            count=count,
            resolved_expires_at=resolved_expires_at,
        )
        return {
            "count": len(items),
            "issuer_id": issuer_id,
            "expires_at": cls._format_utc_iso(resolved_expires_at),
            "items": items,
            "security_notice": (
                "Share each single-use access code securely with its intended school applicant. "
                "All generated codes remain retrievable from your Super Admin access-code management dashboard."
            ),
        }

    @classmethod
    def list_access_codes(
        cls,
        calling_user: Union[User, int],
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """
        Lists single-use access codes issued by the authenticated SUPER_ADMIN.
        - Complete plaintext codes (`code`) are returned for records belonging to the
          authenticated issuing SUPER_ADMIN across all lifecycle statuses.
        - Legacy hash-only records with NULL `code` return `code=None` and
          `code_recoverable=False`.
        - Cryptographic hashes (`code_hash`) and other issuers' codes are never exposed.
        """
        actor = cls._require_super_admin(calling_user)

        if page is None:
            page = 1
        elif isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("page must be an integer greater than or equal to 1.")

        if per_page is None:
            per_page = cls.DEFAULT_PAGE_SIZE
        elif (
            isinstance(per_page, bool)
            or not isinstance(per_page, int)
            or per_page < 1
            or per_page > cls.MAX_PAGE_SIZE
        ):
            raise ValueError(f"per_page must be an integer between 1 and {cls.MAX_PAGE_SIZE}.")

        now = datetime.now(timezone.utc)
        query = SchoolAccessCode.query.filter_by(issuer_id=actor.id)

        if status is not None:
            if isinstance(status, bool) or not isinstance(status, str):
                raise ValueError("status must be a string if provided.")
            cleaned_status = status.strip().upper()
            if not cleaned_status or cleaned_status not in SchoolAccessCode.VALID_STATUSES:
                valid_str = ", ".join(sorted(SchoolAccessCode.VALID_STATUSES))
                raise ValueError(f"Invalid status '{status}'. Must be one of: {valid_str}")

            if cleaned_status == SchoolAccessCode.STATUS_ACTIVE:
                query = query.filter(
                    SchoolAccessCode.status == SchoolAccessCode.STATUS_ACTIVE,
                    or_(
                        SchoolAccessCode.expires_at.is_(None),
                        SchoolAccessCode.expires_at > now,
                    ),
                )
            elif cleaned_status == SchoolAccessCode.STATUS_EXPIRED:
                query = query.filter(
                    or_(
                        SchoolAccessCode.status == SchoolAccessCode.STATUS_EXPIRED,
                        and_(
                            SchoolAccessCode.status == SchoolAccessCode.STATUS_ACTIVE,
                            SchoolAccessCode.expires_at.isnot(None),
                            SchoolAccessCode.expires_at <= now,
                        ),
                    )
                )
            else:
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
                "code": code.code,
                "code_recoverable": code.code is not None,
                "issuer_id": code.issuer_id,
                "status": cls._effective_status(code, now),
                "expires_at": cls._format_utc_iso(code.expires_at),
                "created_at": cls._format_utc_iso(code.created_at),
                "reserved_at": cls._format_utc_iso(code.reserved_at),
                "redeemed_at": cls._format_utc_iso(code.redeemed_at),
                "revoked_at": cls._format_utc_iso(code.revoked_at),
                "is_expired": cls._is_expired(code, now),
                "is_eligible": cls._is_eligible(code, now),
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
        Retrieves detailed lifecycle metadata, recoverable plaintext code (or
        `code=None` and `code_recoverable=False` for legacy hash-only records),
        reservation audit, and redemption record for an access code issued by the
        authenticated SUPER_ADMIN. Never exposes `code_hash` or other issuers' codes.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(code_id, "access code ID")
        now = datetime.now(timezone.utc)

        code = SchoolAccessCode.query.filter_by(
            id=valid_id,
            issuer_id=actor.id,
        ).first()
        if not code:
            raise ValueError(f"School access code with ID {valid_id} not found.")

        reservations_data = [
            {
                "id": r.id,
                "application_id": r.application_id,
                "applicant_email": r.applicant_email,
                "status": r.status,
                "reserved_at": cls._format_utc_iso(r.reserved_at),
                "released_at": cls._format_utc_iso(r.released_at),
                "converted_at": cls._format_utc_iso(r.converted_at),
            }
            for r in code.reservations
        ]
        active_reservation = next(
            (r for r in reservations_data if r["status"] == SchoolAccessCodeReservation.STATUS_ACTIVE),
            None,
        )

        redemption_data = None
        if code.redemption is not None:
            r = code.redemption
            redemption_data = {
                "id": r.id,
                "school_id": r.school_id,
                "school_name": r.school.name if r.school else None,
                "application_id": r.application_id,
                "applicant_email": r.redeemed_by_applicant_email,
                "redeemed_at": cls._format_utc_iso(r.redeemed_at),
            }

        return {
            "id": code.id,
            "code": code.code,
            "code_recoverable": code.code is not None,
            "issuer_id": code.issuer_id,
            "status": cls._effective_status(code, now),
            "expires_at": cls._format_utc_iso(code.expires_at),
            "created_at": cls._format_utc_iso(code.created_at),
            "reserved_at": cls._format_utc_iso(code.reserved_at),
            "redeemed_at": cls._format_utc_iso(code.redeemed_at),
            "revoked_at": cls._format_utc_iso(code.revoked_at),
            "revocation_reason": code.revocation_reason,
            "is_expired": cls._is_expired(code, now),
            "is_eligible": cls._is_eligible(code, now),
            "active_reservation": active_reservation,
            "reservations": reservations_data,
            "redemption": redemption_data,
        }

    @classmethod
    def revoke_access_code(
        cls,
        calling_user: Union[User, int],
        code_id: int,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Revokes an unexpired ACTIVE or RESERVED access code issued by the caller.
        - Queries strictly by (id, issuer_id) under row-level FOR UPDATE lock so callers
          cannot distinguish nonexistent IDs from codes issued by other Super Admins.
        - Already-revoked codes raise ValueError.
        - Already-redeemed codes raise ConflictError (cannot detach from provisioned School).
        - Expired codes (persisted EXPIRED or past expires_at) cannot be revoked (ConflictError).
        - Revoking a RESERVED code prevents future approval without detaching the pending application.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(code_id, "access code ID")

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
                SchoolAccessCode.query.filter_by(id=valid_id, issuer_id=actor.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not code:
                raise ValueError(f"School access code with ID {valid_id} not found.")

            if code.status == SchoolAccessCode.STATUS_REVOKED or code.revoked_at is not None:
                raise ValueError("Access code is already revoked.")

            if code.status == SchoolAccessCode.STATUS_REDEEMED or code.redemption is not None:
                raise ConflictError("Access code has already been redeemed and cannot be revoked.")

            now = datetime.now(timezone.utc)
            if code.status == SchoolAccessCode.STATUS_EXPIRED or cls._is_expired(code, now):
                raise ConflictError("Expired access codes cannot be revoked.")

            if code.status not in (
                SchoolAccessCode.STATUS_ACTIVE,
                SchoolAccessCode.STATUS_RESERVED,
            ):
                raise ConflictError(
                    f"Access code in status '{code.status}' cannot be revoked."
                )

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
            "status": code.status,
            "revoked_at": cls._format_utc_iso(code.revoked_at),
            "revocation_reason": code.revocation_reason,
            "message": "Access code revoked successfully.",
        }
