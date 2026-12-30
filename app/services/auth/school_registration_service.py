import hashlib
import html
import logging
import secrets
import string
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, Optional, Union

from flask import current_app, has_app_context
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.config import has_crlf_or_control_chars, is_valid_email_syntax
from app.extensions import db
from app.integrations.ses import EmailConfigurationError, EmailDeliveryError, send_email
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.school_access_code_service import (
    ConflictError,
    SchoolAccessCodeService,
)
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class SchoolRegistrationService:
    """
    Canonical service layer orchestrating the mandatory single-use access-code
    school registration and approval lifecycle:
    1. Public access-code validation (read-only, non-reserving).
    2. Principal email OTP dispatch and mandatory signed verification-token binding.
    3. Canonical school registration application submission (PENDING + atomic reservation).
    4. Issuer-isolated SUPER_ADMIN application listing and inspection.
    5. Atomic issuer-only approval: provisions School, Principal, UserRole, and permanent redemption.
    6. Atomic issuer-only rejection: releases reservation and restores ACTIVE/EXPIRED/REVOKED state.
    7. Issuer-only credential resend for unactivated Principal accounts.
    """

    ROLE_PRINCIPAL: str = "PRINCIPAL"
    DEFAULT_PAGE_SIZE: int = 20
    MAX_PAGE_SIZE: int = 100
    VERIFICATION_TOKEN_SALT: str = "academixhive-school-registration-email-verified"
    VERIFICATION_TOKEN_MAX_AGE_SECONDS: int = 1800  # 30 minutes

    PUBLIC_SERIALIZED_FIELDS: tuple = (
        "id",
        "school_name",
        "school_email",
        "school_phone",
        "school_address",
        "applicant_name",
        "applicant_email",
        "applicant_phone",
        "status",
        "principal_email_verified",
        "principal_email_verified_at",
        "access_code_id",
        "access_code_prefix",
        "created_at",
    )
    ADMIN_SERIALIZED_FIELDS: tuple = PUBLIC_SERIALIZED_FIELDS + (
        "access_code_status",
        "issuing_super_admin_id",
        "rejection_reason",
        "reviewed_by_user_id",
        "reviewed_at",
        "created_school_id",
        "created_school_name",
        "created_principal_id",
        "created_principal_name",
        "credential_email_sent",
        "credential_email_error",
        "credential_email_sent_at",
        "updated_at",
    )

    # =========================================================================
    # Internal Validation, Authorization & Token Helpers
    # =========================================================================

    @classmethod
    def _require_super_admin(cls, calling_user: Union[User, int]) -> User:
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(actor):
            raise PermissionError("Only platform administrators can perform this action.")
        return actor

    @classmethod
    def _normalize_email(cls, email: str, field_name: str = "Email") -> str:
        if email is None or not isinstance(email, str):
            raise ValueError(f"{field_name} is required.")
        if has_crlf_or_control_chars(email):
            raise ValueError(
                f"{field_name} must not contain newline, carriage return, or control characters."
            )
        normalized = email.strip().lower()
        if not normalized:
            raise ValueError(f"{field_name} is required.")
        if not is_valid_email_syntax(normalized):
            raise ValueError(f"Valid {field_name.lower()} is required.")
        return normalized

    @classmethod
    def _validate_required_string(
        cls,
        value: Any,
        field_name: str,
        max_length: int = 255,
        allow_newlines: bool = False,
    ) -> str:
        if value is None or not isinstance(value, str):
            raise ValueError(f"{field_name} is required.")
        check_val = value.replace("\r", "").replace("\n", "") if allow_newlines else value
        if has_crlf_or_control_chars(check_val):
            raise ValueError(f"{field_name} contains invalid control characters.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"{field_name} is required.")
        if len(cleaned) > max_length:
            raise ValueError(f"{field_name} must not exceed {max_length} characters.")
        return cleaned

    @classmethod
    def _validate_phone(cls, phone: Any, field_name: str = "Phone number") -> str:
        if phone is None or not isinstance(phone, str):
            raise ValueError(f"{field_name} is required.")
        if has_crlf_or_control_chars(phone):
            raise ValueError(f"{field_name} contains invalid control characters.")
        cleaned = phone.strip()
        if not cleaned:
            raise ValueError(f"{field_name} is required.")
        if len(cleaned) > 30:
            raise ValueError(f"{field_name} must not exceed 30 characters.")
        return cleaned

    @classmethod
    def _validate_verification_code(cls, code: Any) -> str:
        if not code or not isinstance(code, str) or not str(code).strip():
            raise ValueError("Verification code is required.")
        cleaned = str(code).strip()
        if not cleaned.isdigit() or len(cleaned) < 4 or len(cleaned) > 12:
            raise ValueError("Verification code must be between 4 and 12 digits.")
        return cleaned

    @classmethod
    def _validate_id(cls, entity_id: Any, field_name: str = "ID") -> int:
        if (
            entity_id is None
            or isinstance(entity_id, bool)
            or not isinstance(entity_id, int)
            or entity_id <= 0
        ):
            raise ValueError(f"Valid {field_name} is required.")
        return entity_id

    @classmethod
    def _generate_temporary_password(cls, length: int = 16) -> str:
        if length < 8:
            length = 16
        special_chars = "!@#$%^&*"
        guaranteed_chars = [
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.digits),
            secrets.choice(special_chars),
        ]
        alphabet = string.ascii_letters + string.digits + special_chars
        combined = guaranteed_chars + [
            secrets.choice(alphabet) for _ in range(length - len(guaranteed_chars))
        ]
        for i in range(len(combined) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            combined[i], combined[j] = combined[j], combined[i]
        return "".join(combined)

    @classmethod
    def _get_token_serializer(cls) -> URLSafeTimedSerializer:
        secret = None
        if has_app_context():
            secret = (
                current_app.config.get("JWT_SECRET_KEY")
                or current_app.config.get("SECRET_KEY")
            )
            if not secret and current_app.config.get("TESTING") is True:
                secret = "academixhive-isolated-testing-verification-key"
        if not secret:
            raise RuntimeError("Server signing secret is not configured.")
        return URLSafeTimedSerializer(secret_key=secret, salt=cls.VERIFICATION_TOKEN_SALT)

    @classmethod
    def _create_verification_token(
        cls,
        vc_id: int,
        applicant_email: str,
        access_code_id: int,
    ) -> str:
        serializer = cls._get_token_serializer()
        return serializer.dumps(
            {
                "purpose": "school_registration_email_verified",
                "vc_id": vc_id,
                "email": applicant_email,
                "access_code_id": access_code_id,
            }
        )

    @classmethod
    def _parse_verification_token(cls, token: str) -> Dict[str, Any]:
        if not token or not isinstance(token, str) or not token.strip():
            raise ValueError("Valid verification token is required.")
        serializer = cls._get_token_serializer()
        try:
            payload = serializer.loads(
                token.strip(),
                max_age=cls.VERIFICATION_TOKEN_MAX_AGE_SECONDS,
            )
        except SignatureExpired:
            raise ValueError("Email verification session has expired. Please verify your email again.")
        except BadSignature:
            raise ValueError("Invalid verification token.")

        vc_id = payload.get("vc_id") if isinstance(payload, dict) else None
        email = payload.get("email") if isinstance(payload, dict) else None
        access_code_id = payload.get("access_code_id") if isinstance(payload, dict) else None

        if (
            not isinstance(payload, dict)
            or payload.get("purpose") != "school_registration_email_verified"
            or isinstance(vc_id, bool)
            or not isinstance(vc_id, int)
            or vc_id <= 0
            or not isinstance(email, str)
            or not email.strip()
            or isinstance(access_code_id, bool)
            or not isinstance(access_code_id, int)
            or access_code_id <= 0
        ):
            raise ValueError("Invalid verification token payload.")
        return payload

    @classmethod
    def _format_utc_iso(cls, dt: Optional[datetime]) -> Optional[str]:
        if not dt:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    # =========================================================================
    # Stages 2, 3 & 4: Access Code Validation, Email Verification & Submission
    # =========================================================================

    @classmethod
    def _assert_public_access_code_eligible(
        cls,
        code_obj: Optional[SchoolAccessCode],
    ) -> None:
        """
        Validates that an access code is active, unrevoked, unexpired, and issued
        by an active SUPER_ADMIN without revealing internal lifecycle states or
        issuer details to public registration callers.
        """
        try:
            SchoolAccessCodeService._verify_code_available_and_issuer_active(
                code_obj, require_active=True
            )
        except (ValueError, ConflictError):
            raise ValueError("Invalid or ineligible access code.")

    @classmethod
    def send_applicant_verification_code(
        cls,
        applicant_email: str,
        access_code: str,
    ) -> bool:
        """
        Stage 3 Step A:
        Requires a valid ACTIVE single-use access code before sending a one-time
        verification code to the proposed Principal's email.
        Does NOT reserve or redeem the access code.
        """
        SchoolAccessCodeService.validate_public_access_code(access_code)
        normalized_email = cls._normalize_email(applicant_email, "Applicant email")

        expiry_minutes = VerificationService._resolve_expiration_minutes()
        expiry_unit = "minute" if expiry_minutes == 1 else "minutes"

        subject = "AcademixHive School Registration Verification Code"
        text_body = (
            "Hello,\n\n"
            "Your AcademixHive school registration verification code is: {code}\n\n"
            f"This code will expire in {expiry_minutes} {expiry_unit}.\n\n"
            "If you did not initiate this school registration request, please ignore this email.\n"
        )
        html_body = (
            "<h2>AcademixHive School Registration</h2>\n"
            "<p>Hello,</p>\n"
            "<p>Your AcademixHive school registration verification code is: <strong>{code}</strong></p>\n"
            f"<p>This code will expire in {expiry_minutes} {expiry_unit}.</p>\n"
            "<p>If you did not initiate this school registration request, please ignore this email.</p>\n"
        )

        VerificationService.send_verification_email(
            email=normalized_email,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            expires_in_minutes=expiry_minutes,
            exact_scope=True,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )

        return True

    @classmethod
    def verify_applicant_email(
        cls,
        applicant_email: str,
        access_code: str,
        verification_code: str,
    ) -> Dict[str, Any]:
        """
        Stage 3 Step B:
        Verifies the principal's email OTP and issues a signed, single-use
        verification token bound strictly to (verification_code_id, email, access_code_id).
        Does NOT create a School or User and does NOT reserve the access code.
        """
        normalized_email = cls._normalize_email(applicant_email, "Applicant email")
        clean_otp = cls._validate_verification_code(verification_code)

        if not access_code or not isinstance(access_code, str) or not access_code.strip():
            raise ValueError("access_code is required.")

        code_hash = SchoolAccessCodeService._hash_code(access_code)
        code_obj = SchoolAccessCode.query.filter_by(code_hash=code_hash).first()
        cls._assert_public_access_code_eligible(code_obj)

        vc_record = VerificationService.verify_code_and_get_record(
            email=normalized_email,
            code=clean_otp,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
            commit=True,
        )
        if vc_record is None:
            raise ValueError("Invalid or expired verification code.")

        token = cls._create_verification_token(
            vc_id=vc_record.id,
            applicant_email=normalized_email,
            access_code_id=code_obj.id,
        )

        return {
            "verified": True,
            "applicant_email": normalized_email,
            "access_code_prefix": code_obj.code_prefix,
            "verification_token": token,
            "expires_in_seconds": cls.VERIFICATION_TOKEN_MAX_AGE_SECONDS,
        }

    @classmethod
    def submit_application(cls, data: Dict[str, Any]) -> SchoolRegistrationApplication:
        """
        Stages 4 & 5 — Canonical School Registration Application Submission:
        - Requires a valid ACTIVE single-use access code (rejects missing/null/empty/whitespace
          and normalizes unavailable code errors at the public boundary).
        - Requires a signed `verification_token` from verify_applicant_email strictly
          bound to the submitted email and exact access code; rejects direct `verification_code`.
        - Atomically creates a PENDING SchoolRegistrationApplication + SchoolAccessCodeReservation
          and marks SchoolAccessCode as RESERVED under PostgreSQL FOR UPDATE row lock.
        - NEVER creates a School, Principal User, UserRole, or SchoolAccessCodeRedemption.
        """
        if not data or not isinstance(data, dict):
            raise ValueError("Request body must be a valid dictionary.")

        forbidden_keys = {
            "owner_id",
            "issuer_id",
            "super_admin_id",
            "access_code_id",
            "id",
            "status",
            "reviewed_by_user_id",
            "reviewed_at",
            "created_school_id",
            "created_principal_id",
            "verification_code_id",
            "principal_email_verified",
            "principal_email_verified_at",
            "email_verified",
        }
        forged = [k for k in data if k in forbidden_keys]
        if forged:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(forged))}")

        if "verification_code" in data:
            raise ValueError(
                "Direct 'verification_code' submission is not permitted. "
                "Verify your email first and submit 'verification_token'."
            )

        # 1. Validate required school & applicant details
        school_name = cls._validate_required_string(data.get("school_name"), "School name", 255)
        school_address = cls._validate_required_string(data.get("school_address"), "School address", 255)
        school_phone = cls._validate_phone(data.get("school_phone"), "School phone")
        norm_school_email = cls._normalize_email(data.get("school_email"), "School email")

        applicant_name = cls._validate_required_string(data.get("applicant_name"), "Applicant name", 255)
        applicant_phone = cls._validate_phone(data.get("applicant_phone"), "Applicant phone")
        norm_applicant_email = cls._normalize_email(data.get("applicant_email"), "Applicant email")

        raw_access_code = data.get("access_code")
        if not raw_access_code or not isinstance(raw_access_code, str) or not raw_access_code.strip():
            raise ValueError("access_code is required.")
        code_hash = SchoolAccessCodeService._hash_code(raw_access_code)

        raw_token = data.get("verification_token")
        if not raw_token or not isinstance(raw_token, str) or not str(raw_token).strip():
            raise ValueError("verification_token is required.")

        token_payload = cls._parse_verification_token(raw_token)
        if token_payload["email"] != norm_applicant_email:
            raise ValueError(
                "Submitted applicant email does not match the verified email address. Complete email verification again."
            )

        # 2. Pre-check email uniqueness before touching VerificationCode state
        existing_school = School.query.filter(
            func.lower(func.trim(School.email)) == norm_school_email
        ).first()
        if existing_school:
            raise ConflictError(f"A school with email '{norm_school_email}' is already registered.")

        existing_pending = SchoolRegistrationApplication.query.filter(
            func.lower(func.trim(SchoolRegistrationApplication.school_email)) == norm_school_email,
            SchoolRegistrationApplication.status == SchoolRegistrationApplication.STATUS_PENDING,
        ).first()
        if existing_pending:
            raise ConflictError(
                f"A pending registration application for school email '{norm_school_email}' already exists."
            )

        existing_user = User.query.filter(
            func.lower(func.trim(User.email)) == norm_applicant_email
        ).first()
        if existing_user:
            raise ConflictError(f"An account with email '{norm_applicant_email}' is already registered.")

        # 3. Pre-validate access code eligibility & token access-code binding
        code_preview = SchoolAccessCode.query.filter_by(code_hash=code_hash).first()
        cls._assert_public_access_code_eligible(code_preview)

        if token_payload["access_code_id"] != code_preview.id:
            raise ValueError(
                "Email verification is bound to a different access code. Please verify your email with this access code."
            )

        try:
            # 4. Lock and re-verify VerificationCode record & single-use replay guard
            vc_record = (
                VerificationCode.query.filter_by(id=token_payload["vc_id"])
                .populate_existing()
                .with_for_update()
                .first()
            )
            if (
                not vc_record
                or vc_record.used_at is None
                or vc_record.attempts >= vc_record.max_attempts
                or vc_record.purpose != VerificationPurpose.SCHOOL_REGISTRATION.value
                or vc_record.school_id is not None
                or vc_record.email != norm_applicant_email
            ):
                raise ValueError("Invalid or expired email verification record.")

            existing_app_for_vc = SchoolRegistrationApplication.query.filter_by(
                verification_code_id=vc_record.id
            ).first()
            if existing_app_for_vc:
                raise ConflictError(
                    "This email verification code has already been used for a registration application."
                )

            # 5. Acquire exclusive row lock on the access code under FOR UPDATE
            access_code = (
                SchoolAccessCode.query.filter_by(code_hash=code_hash)
                .populate_existing()
                .with_for_update()
                .first()
            )
            cls._assert_public_access_code_eligible(access_code)

            if token_payload["access_code_id"] != access_code.id:
                raise ValueError(
                    "Email verification is bound to a different access code. Please verify your email with this access code."
                )

            # Re-check uniqueness inside transaction
            if School.query.filter(func.lower(func.trim(School.email)) == norm_school_email).first():
                raise ConflictError(f"A school with email '{norm_school_email}' is already registered.")
            if SchoolRegistrationApplication.query.filter(
                func.lower(func.trim(SchoolRegistrationApplication.school_email)) == norm_school_email,
                SchoolRegistrationApplication.status == SchoolRegistrationApplication.STATUS_PENDING,
            ).first():
                raise ConflictError(
                    f"A pending registration application for school email '{norm_school_email}' already exists."
                )
            if User.query.filter(func.lower(func.trim(User.email)) == norm_applicant_email).first():
                raise ConflictError(f"An account with email '{norm_applicant_email}' is already registered.")

            now = datetime.now(timezone.utc)
            verified_at = vc_record.used_at or now
            if verified_at.tzinfo is None:
                verified_at = verified_at.replace(tzinfo=timezone.utc)

            # 6. Create PENDING application + Reservation + transition code to RESERVED atomically
            application = SchoolRegistrationApplication(
                school_name=school_name,
                school_email=norm_school_email,
                school_phone=school_phone,
                school_address=school_address,
                applicant_name=applicant_name,
                applicant_email=norm_applicant_email,
                applicant_phone=applicant_phone,
                access_code_id=access_code.id,
                verification_code_id=vc_record.id,
                principal_email_verified=True,
                principal_email_verified_at=verified_at,
                status=SchoolRegistrationApplication.STATUS_PENDING,
            )
            db.session.add(application)
            db.session.flush()

            reservation = SchoolAccessCodeReservation(
                access_code_id=access_code.id,
                application_id=application.id,
                applicant_email=norm_applicant_email,
                status=SchoolAccessCodeReservation.STATUS_ACTIVE,
                reserved_at=now,
            )
            db.session.add(reservation)

            access_code.status = SchoolAccessCode.STATUS_RESERVED
            access_code.reserved_at = now

            db.session.commit()
            return application

        except IntegrityError as e:
            db.session.rollback()
            err_msg = str(e.orig).lower() if hasattr(e, "orig") and e.orig else str(e).lower()
            if "uq_school_access_code_reservations_active_code" in err_msg or "school_access_code_reservations" in err_msg:
                raise ValueError("Invalid or ineligible access code.")
            if "uq_school_registration_applications_verification_code_id" in err_msg or "verification_code_id" in err_msg:
                raise ConflictError("This email verification code has already been used for a registration application.")
            if "uq_school_registration_applications_pending_email" in err_msg or (
                "pending" in err_msg and "school_email" in err_msg
            ):
                raise ConflictError(
                    f"A pending registration application for school email '{norm_school_email}' already exists."
                )
            if "uq_schools_email_ci" in err_msg or ("schools" in err_msg and "email" in err_msg):
                raise ConflictError(f"A school with email '{norm_school_email}' is already registered.")
            raise
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Stages 6, 7 & 8: Super Admin Review, Approval & Rejection (Issuer-Only)
    # =========================================================================

    @classmethod
    def list_applications(
        cls,
        calling_user: Union[User, int],
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """
        Lists school registration applications strictly issued via the calling
        SUPER_ADMIN's access codes.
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

        query = (
            SchoolRegistrationApplication.query.join(
                SchoolAccessCode,
                SchoolRegistrationApplication.access_code_id == SchoolAccessCode.id,
            )
            .filter(SchoolAccessCode.issuer_id == actor.id)
        )

        if status is not None:
            if not isinstance(status, str) or not status.strip():
                raise ValueError("status filter must be a non-empty string.")
            clean_status = status.strip().upper()
            if clean_status not in SchoolRegistrationApplication.VALID_STATUSES:
                raise ValueError(
                    f"Invalid status: '{status}'. Expected one of {sorted(SchoolRegistrationApplication.VALID_STATUSES)}."
                )
            query = query.filter(SchoolRegistrationApplication.status == clean_status)

        query = query.order_by(
            SchoolRegistrationApplication.created_at.desc(),
            SchoolRegistrationApplication.id.desc(),
        )

        total = query.count()
        total_pages = (total + per_page - 1) // per_page if total > 0 else 1
        items = query.limit(per_page).offset((page - 1) * per_page).all()

        return {
            "items": items,
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": total_pages,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total": total,
                "total_pages": total_pages,
            },
        }

    @classmethod
    def get_application(
        cls,
        calling_user: Union[User, int],
        application_id: int,
    ) -> SchoolRegistrationApplication:
        """
        Retrieves a single school registration application if and only if its
        linked access code was issued by the calling Super Admin.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        application = db.session.get(SchoolRegistrationApplication, valid_id)
        if not application:
            raise ValueError(f"School registration application with ID {valid_id} not found.")

        if not application.access_code or application.access_code.issuer_id != actor.id:
            raise PermissionError(
                "Access denied: You are not authorized to inspect this school registration application."
            )

        return application

    @classmethod
    def approve_application(
        cls,
        calling_user: Union[User, int],
        application_id: int,
    ) -> Dict[str, Any]:
        """
        Stage 7 — Issuer-Only Atomic School & Principal Provisioning:
        - Locks in canonical order: SchoolRegistrationApplication -> SchoolAccessCode -> SchoolAccessCodeReservation.
        - Rejects if caller != access_code.issuer_id (PermissionError).
        - Rejects if status != PENDING, reservation is missing/inactive/mismatched,
          or access code is not RESERVED, is REVOKED, or is EXPIRED.
        - Verifies issuing Super Admin remains active with SUPER_ADMIN role.
        - Verifies principal email remains verified against VerificationCode.
        - Creates School(owner_id=issuer_id, access_code_id=code.id), Principal User, UserRole,
          and SchoolAccessCodeRedemption; converts reservation; marks code REDEEMED and application APPROVED.
        - Commits all domain writes atomically before sending temporary credentials email.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        try:
            # Canonical lock 1: Application
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            # Canonical lock 2: Linked Access Code (authorizes access check first if present)
            if application.access_code_id is None:
                raise ValueError("Application is missing a required school access code association.")

            linked_code = (
                SchoolAccessCode.query.filter_by(id=application.access_code_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not linked_code:
                raise ValueError("Linked school access code not found.")

            if linked_code.issuer_id != actor.id:
                raise PermissionError(
                    "Access denied: Only the Super Admin who issued this access code can approve this application."
                )

            if application.status != SchoolRegistrationApplication.STATUS_PENDING:
                raise ConflictError(
                    f"Cannot approve application with status '{application.status}'. "
                    "Only PENDING applications can be approved."
                )

            # Canonical lock 3: Active Reservation
            reservation = (
                SchoolAccessCodeReservation.query.filter_by(application_id=application.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if (
                not reservation
                or reservation.access_code_id != linked_code.id
                or reservation.status != SchoolAccessCodeReservation.STATUS_ACTIVE
            ):
                raise ConflictError(
                    "Application does not hold an active reservation for its access code."
                )

            if linked_code.status == SchoolAccessCode.STATUS_REVOKED or linked_code.revoked_at is not None:
                raise ValueError("Cannot approve application: access code has been revoked.")

            if linked_code.status == SchoolAccessCode.STATUS_EXPIRED or linked_code.is_expired:
                raise ValueError("Cannot approve application: access code has expired.")

            if linked_code.status == SchoolAccessCode.STATUS_REDEEMED:
                raise ConflictError("Access code has already been redeemed.")

            if linked_code.status != SchoolAccessCode.STATUS_RESERVED:
                raise ConflictError(
                    f"Access code is not in RESERVED state (current status: {linked_code.status})."
                )

            # Ensure no prior permanent redemption or school exists for this access code
            if SchoolAccessCodeRedemption.query.filter_by(access_code_id=linked_code.id).first():
                raise ConflictError("Access code has already been redeemed.")
            if School.query.filter_by(access_code_id=linked_code.id).first():
                raise ConflictError("A school is already associated with this access code.")

            # Verify issuing Super Admin (caller) remains eligible
            code_issuer = db.session.get(User, linked_code.issuer_id)
            if not code_issuer or not code_issuer.is_active:
                raise ValueError("Access code issuer account is invalid or inactive.")
            if not AuthorizationService.is_super_admin(code_issuer):
                raise ValueError("Access code issuer no longer has administrator privileges.")

            # Verify principal email remains verified
            norm_school_email = application.school_email.strip().lower()
            norm_applicant_email = application.applicant_email.strip().lower()

            vc_record = (
                db.session.get(VerificationCode, application.verification_code_id)
                if application.verification_code_id
                else None
            )
            if (
                not application.principal_email_verified
                or not vc_record
                or vc_record.used_at is None
                or vc_record.attempts >= vc_record.max_attempts
                or vc_record.purpose != VerificationPurpose.SCHOOL_REGISTRATION.value
                or vc_record.email != norm_applicant_email
            ):
                raise ValueError(
                    "Principal email verification could not be confirmed for this application."
                )

            # Recheck uniqueness in School & User
            if School.query.filter(func.lower(func.trim(School.email)) == norm_school_email).first():
                raise ConflictError(f"A school with email '{norm_school_email}' already exists.")
            if User.query.filter(func.lower(func.trim(User.email)) == norm_applicant_email).first():
                raise ConflictError(f"A user with email '{norm_applicant_email}' already exists.")

            principal_role = Role.query.filter_by(name=cls.ROLE_PRINCIPAL).first()
            if not principal_role:
                raise ValueError(f"System role '{cls.ROLE_PRINCIPAL}' not found.")

            # Provision School, Principal User, and UserRole atomically
            temporary_password = cls._generate_temporary_password(length=16)
            password_hash = generate_password_hash(temporary_password)

            new_school = School(
                name=application.school_name,
                email=norm_school_email,
                phone=application.school_phone,
                address=application.school_address,
                owner_id=linked_code.issuer_id,
                access_code_id=linked_code.id,
            )
            db.session.add(new_school)
            db.session.flush()

            new_principal = User(
                school_id=new_school.id,
                full_name=application.applicant_name,
                email=norm_applicant_email,
                phone=application.applicant_phone,
                password_hash=password_hash,
                is_active=True,
                must_change_password=True,
            )
            db.session.add(new_principal)
            db.session.flush()

            user_role = UserRole(
                user_id=new_principal.id,
                role_id=principal_role.id,
                school_id=new_school.id,
            )
            db.session.add(user_role)

            now = datetime.now(timezone.utc)
            reservation.status = SchoolAccessCodeReservation.STATUS_CONVERTED
            reservation.converted_at = now

            linked_code.status = SchoolAccessCode.STATUS_REDEEMED
            linked_code.redeemed_at = now

            redemption = SchoolAccessCodeRedemption(
                access_code_id=linked_code.id,
                school_id=new_school.id,
                application_id=application.id,
                redeemed_by_applicant_email=norm_applicant_email,
                redeemed_at=now,
            )
            db.session.add(redemption)

            application.status = SchoolRegistrationApplication.STATUS_APPROVED
            application.reviewed_by_user_id = actor.id
            application.reviewed_at = now
            application.created_school_id = new_school.id
            application.created_principal_id = new_principal.id

            db.session.flush()

            app_snapshot = cls.serialize_application(application, is_admin=True)
            school_snapshot = SimpleNamespace(
                id=new_school.id,
                name=new_school.name,
                email=new_school.email,
                phone=new_school.phone,
                address=new_school.address,
                owner_id=new_school.owner_id,
                access_code_id=new_school.access_code_id,
            )
            principal_snapshot = SimpleNamespace(
                id=new_principal.id,
                full_name=new_principal.full_name,
                email=new_principal.email,
                phone=new_principal.phone,
                school_id=new_principal.school_id,
                is_active=new_principal.is_active,
            )

            applicant_name = application.applicant_name
            school_name = application.school_name
            recipient_email = norm_applicant_email
            app_id_num = application.id

            escaped_applicant_name = html.escape(applicant_name)
            escaped_school_name = html.escape(school_name)
            escaped_email = html.escape(recipient_email)
            escaped_password = html.escape(temporary_password)

            db.session.commit()
        except IntegrityError as e:
            db.session.rollback()
            err_msg = str(e.orig).lower() if hasattr(e, "orig") and e.orig else str(e).lower()
            if "uq_schools_email_ci" in err_msg or ("schools" in err_msg and "email" in err_msg):
                raise ConflictError(f"A school with email '{norm_school_email}' already exists.")
            if "users_email_key" in err_msg or ("users" in err_msg and "email" in err_msg):
                raise ConflictError(f"A user with email '{norm_applicant_email}' already exists.")
            if "school_access_code_redemptions" in err_msg or "uq_schools_access_code_id" in err_msg:
                raise ConflictError("Access code has already been redeemed.")
            raise
        except Exception:
            db.session.rollback()
            raise

        # Post-commit credential email delivery
        email_subject = "Welcome to AcademixHive - School Registration Approved"
        email_text = (
            f"Hello {applicant_name},\n\n"
            f"Congratulations! Your registration for {school_name} has been approved.\n\n"
            f"Your Principal account has been provisioned with the following login details:\n"
            f"Email: {recipient_email}\n"
            f"Temporary Password: {temporary_password}\n\n"
            f"You will be required to change your password upon your first login.\n\n"
            f"Best regards,\n"
            f"AcademixHive Administration Team\n"
        )
        email_html = (
            f"<h2>Welcome to AcademixHive</h2>\n"
            f"<p>Hello {escaped_applicant_name},</p>\n"
            f"<p>Congratulations! Your registration for <strong>{escaped_school_name}</strong> has been approved.</p>\n"
            f"<p>Your Principal account has been provisioned with the following login details:</p>\n"
            f"<ul>\n"
            f"  <li><strong>Email:</strong> {escaped_email}</li>\n"
            f"  <li><strong>Temporary Password:</strong> {escaped_password}</li>\n"
            f"</ul>\n"
            f"<p>You will be required to change your password upon your first login.</p>\n"
            f"<p>Best regards,<br>AcademixHive Administration Team</p>\n"
        )

        email_sent = False
        delivery_error_str = None
        public_email_error = None

        try:
            send_email(
                to_email=recipient_email,
                subject=email_subject,
                text_body=email_text,
                html_body=email_html,
            )
            email_sent = True
        except EmailConfigurationError as e:
            logger.error(
                "Credential email configuration error on approval (application_id=%s, user_id=%s, error_category=%s).",
                app_id_num,
                principal_snapshot.id,
                type(e).__name__,
            )
            delivery_error_str = "Email service configuration error."
            public_email_error = "Email delivery failed due to configuration error."
        except EmailDeliveryError as e:
            logger.warning(
                "Credential email delivery failed on approval (application_id=%s, user_id=%s, error_category=%s).",
                app_id_num,
                principal_snapshot.id,
                type(e).__name__,
            )
            delivery_error_str = "Email delivery failed at transport level."
            public_email_error = "Email delivery failed."
        except Exception as e:
            logger.exception(
                "Unexpected error sending credential email on approval (application_id=%s, user_id=%s, error_category=%s).",
                app_id_num,
                principal_snapshot.id,
                type(e).__name__,
            )
            delivery_error_str = "Unexpected error during credential email delivery."
            public_email_error = "Email delivery failed due to an unexpected error."

        metadata_persisted = False
        try:
            application.credential_email_sent = email_sent
            if email_sent:
                application.credential_email_sent_at = datetime.now(timezone.utc)
                application.credential_email_error = None
            else:
                application.credential_email_sent_at = None
                application.credential_email_error = delivery_error_str
            db.session.commit()
            metadata_persisted = True
        except Exception as meta_exc:
            try:
                db.session.rollback()
            except Exception:
                pass
            logger.error(
                "Failed to persist credential email delivery metadata on approval "
                "(application_id=%s, error_category=%s).",
                app_id_num,
                type(meta_exc).__name__,
            )

        return {
            "approval_committed": True,
            "email_sent": email_sent,
            "metadata_persisted": metadata_persisted,
            "email_error": public_email_error,
            "application": application if metadata_persisted else app_snapshot,
            "school": new_school if metadata_persisted else school_snapshot,
            "principal": new_principal if metadata_persisted else principal_snapshot,
        }

    @classmethod
    def reject_application(
        cls,
        calling_user: Union[User, int],
        application_id: int,
        rejection_reason: str,
    ) -> SchoolRegistrationApplication:
        """
        Stage 8 — Issuer-Only Rejection & Safe Reservation Release:
        - Locks in same canonical order: SchoolRegistrationApplication -> SchoolAccessCode -> SchoolAccessCodeReservation.
        - Rejects if caller != access_code.issuer_id (PermissionError).
        - Only PENDING applications can be rejected (ConflictError otherwise).
        - Releases ACTIVE reservation once; returns code to ACTIVE only if unrevoked and unexpired;
          transitions to EXPIRED if expired; preserves REVOKED if revoked.
        - Never creates a School, Principal User, or redemption.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")
        clean_reason = cls._validate_required_string(
            rejection_reason,
            "Rejection reason",
            5000,
            allow_newlines=True,
        )

        try:
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            linked_code = (
                SchoolAccessCode.query.filter_by(id=application.access_code_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not linked_code:
                raise ValueError("Linked school access code not found.")

            if linked_code.issuer_id != actor.id:
                raise PermissionError(
                    "Access denied: Only the Super Admin who issued this access code can reject this application."
                )

            if application.status != SchoolRegistrationApplication.STATUS_PENDING:
                raise ConflictError(
                    f"Cannot reject application with status '{application.status}'. "
                    "Only PENDING applications can be rejected."
                )

            reservation = (
                SchoolAccessCodeReservation.query.filter_by(application_id=application.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if (
                not reservation
                or reservation.access_code_id != linked_code.id
                or reservation.status != SchoolAccessCodeReservation.STATUS_ACTIVE
            ):
                raise ConflictError(
                    "Application does not hold an active reservation for its access code."
                )

            if linked_code.status == SchoolAccessCode.STATUS_RESERVED:
                if linked_code.revoked_at is not None:
                    raise ConflictError(
                        "Cannot reject application: reserved access code has inconsistent revocation metadata."
                    )
            elif linked_code.status == SchoolAccessCode.STATUS_REVOKED:
                if linked_code.revoked_at is None:
                    raise ConflictError(
                        "Cannot reject application: revoked access code is missing revocation timestamp."
                    )
            else:
                raise ConflictError(
                    f"Cannot reject application with access code status '{linked_code.status}'. "
                    "Access code must be RESERVED or REVOKED."
                )

            now = datetime.now(timezone.utc)
            reservation.status = SchoolAccessCodeReservation.STATUS_RELEASED
            reservation.released_at = now

            if linked_code.status == SchoolAccessCode.STATUS_REVOKED:
                linked_code.status = SchoolAccessCode.STATUS_REVOKED
                linked_code.reserved_at = None
            elif SchoolAccessCodeService._is_expired(linked_code, now):
                linked_code.status = SchoolAccessCode.STATUS_EXPIRED
                linked_code.reserved_at = None
            else:
                linked_code.status = SchoolAccessCode.STATUS_ACTIVE
                linked_code.reserved_at = None

            application.status = SchoolRegistrationApplication.STATUS_REJECTED
            application.rejection_reason = clean_reason
            application.reviewed_by_user_id = actor.id
            application.reviewed_at = now

            db.session.commit()
            return application
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def resend_credentials(
        cls,
        calling_user: Union[User, int],
        application_id: int,
    ) -> Dict[str, Any]:
        """
        Resends temporary credentials for an APPROVED application issued via caller's
        access code if Principal has not yet set a personal password.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        try:
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            if not application.access_code or application.access_code.issuer_id != actor.id:
                raise PermissionError(
                    "Access denied: Only the issuing Super Admin can resend credentials for this application."
                )

            if application.status != SchoolRegistrationApplication.STATUS_APPROVED:
                raise ValueError(
                    f"Cannot resend credentials for application with status '{application.status}'. "
                    "Only APPROVED applications have provisioned credentials."
                )

            if not application.created_principal_id:
                raise ValueError("Application is approved but has no linked Principal record.")

            principal = (
                User.query.filter_by(id=application.created_principal_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not principal:
                raise ValueError(
                    f"Linked Principal user with ID {application.created_principal_id} not found."
                )

            if not principal.must_change_password:
                raise ValueError(
                    "Cannot resend temporary credentials: Principal has already activated their account and set a personal password."
                )

            temporary_password = cls._generate_temporary_password(length=16)
            password_hash = generate_password_hash(temporary_password)

            principal.password_hash = password_hash
            principal.must_change_password = True
            db.session.add(principal)
            db.session.flush()

            app_snapshot = cls.serialize_application(application, is_admin=True)
            applicant_name = application.applicant_name
            school_name = application.school_name
            recipient_email = principal.email
            app_id_num = application.id

            escaped_applicant_name = html.escape(applicant_name)
            escaped_school_name = html.escape(school_name)
            escaped_email = html.escape(recipient_email)
            escaped_password = html.escape(temporary_password)

            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

        email_subject = "Your AcademixHive Principal Credentials (Resent)"
        email_text = (
            f"Hello {applicant_name},\n\n"
            f"A new temporary password has been generated for your Principal account at {school_name}.\n\n"
            f"Your Principal account login details are:\n"
            f"Email: {recipient_email}\n"
            f"Temporary Password: {temporary_password}\n\n"
            f"You will be required to change your password upon your first login.\n\n"
            f"Best regards,\n"
            f"AcademixHive Administration Team\n"
        )
        email_html = (
            f"<h2>AcademixHive Principal Credentials</h2>\n"
            f"<p>Hello {escaped_applicant_name},</p>\n"
            f"<p>A new temporary password has been generated for your Principal account at <strong>{escaped_school_name}</strong>.</p>\n"
            f"<ul>\n"
            f"  <li><strong>Email:</strong> {escaped_email}</li>\n"
            f"  <li><strong>Temporary Password:</strong> {escaped_password}</li>\n"
            f"</ul>\n"
            f"<p>You will be required to change your password upon your first login.</p>\n"
            f"<p>Best regards,<br>AcademixHive Administration Team</p>\n"
        )

        email_sent = False
        delivery_error_str = None
        public_email_error = None

        try:
            send_email(
                to_email=recipient_email,
                subject=email_subject,
                text_body=email_text,
                html_body=email_html,
            )
            email_sent = True
        except EmailConfigurationError as e:
            logger.error(
                "Credential resend email configuration error (application_id=%s, error_category=%s).",
                app_id_num,
                type(e).__name__,
            )
            delivery_error_str = "Email service configuration error."
            public_email_error = "Email delivery failed due to configuration error."
        except EmailDeliveryError as e:
            logger.warning(
                "Credential resend email delivery failed (application_id=%s, error_category=%s).",
                app_id_num,
                type(e).__name__,
            )
            delivery_error_str = "Email delivery failed at transport level."
            public_email_error = "Email delivery failed."
        except Exception as e:
            logger.exception(
                "Unexpected error resending credential email (application_id=%s, error_category=%s).",
                app_id_num,
                type(e).__name__,
            )
            delivery_error_str = "Unexpected error during credential email delivery."
            public_email_error = "Email delivery failed due to an unexpected error."

        metadata_persisted = False
        try:
            application.credential_email_sent = email_sent
            if email_sent:
                application.credential_email_sent_at = datetime.now(timezone.utc)
                application.credential_email_error = None
            else:
                application.credential_email_sent_at = None
                application.credential_email_error = delivery_error_str
            db.session.commit()
            metadata_persisted = True
        except Exception as meta_exc:
            try:
                db.session.rollback()
            except Exception:
                pass
            logger.error(
                "Failed to persist credential email delivery metadata on resend "
                "(application_id=%s, error_category=%s).",
                app_id_num,
                type(meta_exc).__name__,
            )

        return {
            "password_updated": True,
            "email_sent": email_sent,
            "metadata_persisted": metadata_persisted,
            "email_error": public_email_error,
            "application": application if metadata_persisted else app_snapshot,
        }

    # =========================================================================
    # Serialization Helper
    # =========================================================================

    @classmethod
    def serialize_application(
        cls,
        application: Union[SchoolRegistrationApplication, Dict[str, Any]],
        is_admin: bool = False,
    ) -> Dict[str, Any]:
        """
        Consistent serializer for SchoolRegistrationApplication model or dict snapshots.
        - Never exposes plaintext codes, code hashes, verification secrets, or passwords.
        - Always returns access_code_id and access_code_prefix consistently.
        """
        if isinstance(application, dict):
            allowed_fields = (
                cls.ADMIN_SERIALIZED_FIELDS if is_admin else cls.PUBLIC_SERIALIZED_FIELDS
            )
            data: Dict[str, Any] = {}
            for field in allowed_fields:
                val = application.get(field)
                if isinstance(val, datetime):
                    data[field] = cls._format_utc_iso(val)
                else:
                    data[field] = val
            return data

        access_code_obj = getattr(application, "access_code", None)
        access_code_prefix = getattr(access_code_obj, "code_prefix", None)
        access_code_status = getattr(access_code_obj, "status", None)
        issuing_super_admin_id = getattr(access_code_obj, "issuer_id", None)

        data: Dict[str, Any] = {
            "id": application.id,
            "school_name": application.school_name,
            "school_email": application.school_email,
            "school_phone": application.school_phone,
            "school_address": application.school_address,
            "applicant_name": application.applicant_name,
            "applicant_email": application.applicant_email,
            "applicant_phone": application.applicant_phone,
            "status": application.status,
            "principal_email_verified": bool(application.principal_email_verified),
            "principal_email_verified_at": cls._format_utc_iso(
                application.principal_email_verified_at
            ),
            "access_code_id": application.access_code_id,
            "access_code_prefix": access_code_prefix,
            "created_at": cls._format_utc_iso(application.created_at),
        }

        if is_admin:
            created_school_name = (
                application.created_school.name
                if getattr(application, "created_school", None)
                and getattr(application.created_school, "name", None)
                else (application.school_name if application.created_school_id else None)
            )
            created_principal_name = (
                application.created_principal.full_name
                if getattr(application, "created_principal", None)
                and getattr(application.created_principal, "full_name", None)
                else None
            )

            data.update({
                "access_code_status": access_code_status,
                "issuing_super_admin_id": issuing_super_admin_id,
                "rejection_reason": application.rejection_reason,
                "reviewed_by_user_id": application.reviewed_by_user_id,
                "reviewed_at": cls._format_utc_iso(application.reviewed_at),
                "created_school_id": application.created_school_id,
                "created_school_name": created_school_name,
                "created_principal_id": application.created_principal_id,
                "created_principal_name": created_principal_name,
                "credential_email_sent": application.credential_email_sent,
                "credential_email_error": application.credential_email_error,
                "credential_email_sent_at": cls._format_utc_iso(
                    application.credential_email_sent_at
                ),
                "updated_at": cls._format_utc_iso(application.updated_at),
            })

        return data
