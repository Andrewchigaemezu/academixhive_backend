import hashlib
import html
import logging
import re
import secrets
import string
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Union

import sqlalchemy as sa
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.integrations.ses import EmailDeliveryError, send_email
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationPurpose
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class SchoolRegistrationService:
    """
    Service layer orchestrating the end-to-end self-service school registration workflow:
    1. Pre-submission applicant email verification code generation and dispatch.
    2. Public school registration application submission with atomic verification consumption.
    3. Super Admin listing and inspection of registration applications with bounded pagination.
    4. Super Admin approval with atomic provisioning of School, Principal, and UserRole records.
    5. Super Admin rejection with mandatory rejection reason and silent notification policy.
    6. Super Admin resend of temporary credentials for unactivated Principal accounts.
    """

    EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    ROLE_PRINCIPAL: str = "PRINCIPAL"
    DEFAULT_PAGE_SIZE: int = 20
    MAX_PAGE_SIZE: int = 100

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
        "created_at",
    )
    ADMIN_SERIALIZED_FIELDS: tuple = PUBLIC_SERIALIZED_FIELDS + (
        "rejection_reason",
        "reviewed_by_user_id",
        "reviewed_at",
        "created_school_id",
        "created_principal_id",
        "credential_email_sent",
        "credential_email_error",
        "credential_email_sent_at",
        "access_code_id",
        "updated_at",
    )

    # =========================================================================
    # Internal Validation and Authorization Helpers
    # =========================================================================

    @classmethod
    def _require_super_admin(cls, calling_user: Union[User, int]) -> User:
        """
        Resolves the calling user and strictly enforces universal SUPER_ADMIN authorization.
        Rejects non-super-admin users, inactive accounts, and invalid caller references.
        """
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(actor):
            raise PermissionError("Only platform administrators can perform this action.")
        return actor

    @classmethod
    def _normalize_email(cls, email: str, field_name: str = "Email") -> str:
        """
        Validates and normalizes an email address according to functional unique index rules:
        lower(trim(email)). Enforces formatting and maximum length.
        """
        if not email or not isinstance(email, str) or not email.strip():
            raise ValueError(f"{field_name} is required.")
        normalized = email.strip().lower()
        if not cls.EMAIL_REGEX.match(normalized) or len(normalized) > 255:
            raise ValueError(f"Valid {field_name.lower()} is required.")
        return normalized

    @classmethod
    def _validate_required_string(
        cls, value: Any, field_name: str, max_length: int = 255
    ) -> str:
        """Validates that a field is a non-empty string within bounded character length."""
        if not value or not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} is required.")
        cleaned = value.strip()
        if len(cleaned) > max_length:
            raise ValueError(f"{field_name} must not exceed {max_length} characters.")
        return cleaned

    @classmethod
    def _validate_phone(cls, phone: Any, field_name: str = "Phone number") -> str:
        """Validates that a telephone number is a non-empty string up to 30 characters."""
        if not phone or not isinstance(phone, str) or not phone.strip():
            raise ValueError(f"{field_name} is required.")
        cleaned = phone.strip()
        if len(cleaned) > 30:
            raise ValueError(f"{field_name} must not exceed 30 characters.")
        return cleaned

    @classmethod
    def _validate_verification_code(cls, code: Any) -> str:
        """Validates that a verification code is a non-empty numeric string."""
        if not code or not isinstance(code, str) or not str(code).strip():
            raise ValueError("Verification code is required.")
        cleaned = str(code).strip()
        if not cleaned.isdigit() or len(cleaned) < 4 or len(cleaned) > 12:
            raise ValueError("Verification code must be between 4 and 12 digits.")
        return cleaned

    @classmethod
    def _validate_id(cls, entity_id: Any, field_name: str = "ID") -> int:
        """Validates that an identifier is a strictly positive integer."""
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
        """
        Generates a cryptographically secure temporary password using secrets (CSPRNG):
        - Guarantees at least one uppercase letter, one lowercase letter, one digit, and one special character.
        - Fills the remaining characters from the combined set and shuffles using CSPRNG.
        """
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
        # Fisher-Yates shuffle with CSPRNG
        for i in range(len(combined) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            combined[i], combined[j] = combined[j], combined[i]
        return "".join(combined)

    # =========================================================================
    # Public Service Interface
    # =========================================================================

    @classmethod
    def send_applicant_verification_code(cls, applicant_email: str) -> bool:
        """
        Sends an email verification code to a prospective school registration applicant:
        - Validates and normalizes the applicant email address.
        - Issues a verification code via VerificationService.send_verification_email.
        - Scoped to purpose SCHOOL_REGISTRATION, school_id=None, and exact_scope=True.
        - Passes templates containing {code} which VerificationService replaces with the generated CSPRNG code.
        - Does not create an application or user record.
        - Does not expose the verification code in return values or logs.
        - Propagates EmailDeliveryError if email transport fails.
        """
        normalized_email = cls._normalize_email(applicant_email, "Applicant email")

        subject = "AcademixHive School Registration Verification Code"
        text_body = (
            "Hello,\n\n"
            "Your AcademixHive school registration verification code is: {code}\n\n"
            "This code will expire in 15 minutes.\n\n"
            "If you did not initiate this school registration request, please ignore this email.\n"
        )
        html_body = (
            "<h2>AcademixHive School Registration</h2>\n"
            "<p>Hello,</p>\n"
            "<p>Your AcademixHive school registration verification code is: <strong>{code}</strong></p>\n"
            "<p>This code will expire in 15 minutes.</p>\n"
            "<p>If you did not initiate this school registration request, please ignore this email.</p>\n"
        )

        VerificationService.send_verification_email(
            email=normalized_email,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )

        return True

    @classmethod
    def register_school_with_access_code(
        cls,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Executes atomic self-service school registration using a valid Super Admin Access Code:
        1. Validates registration payload fields and access_code presence/types.
        2. Computes access code hash and acquires row-level lock on SchoolAccessCode (with_for_update()).
        3. Validates access code eligibility: active status, not revoked, not expired, usage limit not exhausted.
        4. Rechecks school email and applicant email uniqueness against active records.
        5. Atomically verifies applicant email verification code with commit=False BEFORE staging writes.
        6. Resolves code's issuing Super Admin (code.issuer_id) as the permanent School owner.
        7. Provisions School (with permanent owner_id=code.issuer_id and access_code_id=code.id),
           Principal User, and UserRole records in a single database transaction.
        8. Provisions SchoolRegistrationApplication record with status APPROVED.
        9. Consumes access code: increments times_redeemed, updates last_redeemed_at, sets status EXHAUSTED if limit met.
        10. Records redemption audit in SchoolAccessCodeRedemption.
        11. Commits all records atomically in one database transaction.
        12. Dispatches temporary credentials email post-commit.
        13. Returns structured dictionary containing provisioned entities and ownership metadata.
        """
        if not data or not isinstance(data, dict):
            raise ValueError("Request body must be a valid dictionary.")

        # Reject any attempted frontend ownership forgery
        forbidden_keys = {"owner_id", "issuer_id", "super_admin_id", "id", "status"}
        forged = [k for k in data if k in forbidden_keys]
        if forged:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(forged))}")

        # 1. Field validation and sanitization
        school_name = cls._validate_required_string(data.get("school_name"), "School name", 255)
        school_address = cls._validate_required_string(data.get("school_address"), "School address", 255)
        school_phone = cls._validate_phone(data.get("school_phone"), "School phone")
        norm_school_email = cls._normalize_email(data.get("school_email"), "School email")

        applicant_name = cls._validate_required_string(data.get("applicant_name"), "Applicant name", 255)
        applicant_phone = cls._validate_phone(data.get("applicant_phone"), "Applicant phone")
        norm_applicant_email = cls._normalize_email(data.get("applicant_email"), "Applicant email")
        clean_verification_code = cls._validate_verification_code(data.get("verification_code"))

        raw_access_code = data.get("access_code")
        if not raw_access_code or not isinstance(raw_access_code, str) or not raw_access_code.strip():
            raise ValueError("access_code is required.")
        clean_access_code = raw_access_code.strip()

        # 2. Check existing registered school email (case-insensitive)
        existing_school = School.query.filter(
            func.lower(func.trim(School.email)) == norm_school_email
        ).first()
        if existing_school:
            raise ValueError(f"A school with email '{norm_school_email}' is already registered.")

        # 3. Check applicant email uniqueness against global User accounts
        existing_user = User.query.filter(
            func.lower(func.trim(User.email)) == norm_applicant_email
        ).first()
        if existing_user:
            raise ValueError(f"An account with email '{norm_applicant_email}' is already registered.")

        # 4. Locate access code under row-level lock (FOR UPDATE)
        try:
            code_hash = hashlib.sha256(clean_access_code.encode("utf-8")).hexdigest()
            access_code = (
                SchoolAccessCode.query.filter_by(code_hash=code_hash)
                .with_for_update()
                .first()
            )
            if not access_code:
                raise ValueError("Invalid access code.")

            if access_code.status == SchoolAccessCode.STATUS_REVOKED or access_code.revoked_at is not None:
                raise ValueError("Access code has been revoked.")

            if access_code.is_expired:
                raise ValueError("Access code has expired.")

            if access_code.times_redeemed >= access_code.max_uses or access_code.status == SchoolAccessCode.STATUS_EXHAUSTED:
                raise ValueError("Access code usage limit has been exhausted.")

            if access_code.status != SchoolAccessCode.STATUS_ACTIVE:
                raise ValueError(f"Access code is not active (current status: {access_code.status}).")

            # 5. Resolve issuing Super Admin
            issuing_admin = db.session.get(User, access_code.issuer_id)
            if not issuing_admin or not issuing_admin.is_active:
                raise ValueError("Access code issuer account is invalid or inactive.")
            if not AuthorizationService.is_super_admin(issuing_admin):
                raise ValueError("Access code issuer no longer has administrator privileges.")

            # 6. Verify applicant email verification code BEFORE staging domain writes
            is_valid = VerificationService.verify_code(
                email=norm_applicant_email,
                code=clean_verification_code,
                purpose=VerificationPurpose.SCHOOL_REGISTRATION,
                school_id=None,
                exact_scope=True,
                commit=False,
            )
            if not is_valid:
                raise ValueError("Invalid or expired verification code.")

            # 7. Resolve PRINCIPAL role
            principal_role = Role.query.filter_by(name=cls.ROLE_PRINCIPAL).first()
            if not principal_role:
                raise ValueError(f"System role '{cls.ROLE_PRINCIPAL}' not found.")

            # 8. Generate temporary password and hash
            temporary_password = cls._generate_temporary_password(length=16)
            password_hash = generate_password_hash(temporary_password)

            # 9. Atomic provisioning transaction
            # Rule A: The code issuer permanently owns the resulting School
            new_school = School(
                name=school_name,
                email=norm_school_email,
                phone=school_phone,
                address=school_address,
                owner_id=access_code.issuer_id,  # PERMANENT OWNER
                access_code_id=access_code.id,
            )
            db.session.add(new_school)
            db.session.flush()

            new_principal = User(
                school_id=new_school.id,
                full_name=applicant_name,
                email=norm_applicant_email,
                phone=applicant_phone,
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
            application = SchoolRegistrationApplication(
                school_name=school_name,
                school_email=norm_school_email,
                school_phone=school_phone,
                school_address=school_address,
                applicant_name=applicant_name,
                applicant_email=norm_applicant_email,
                applicant_phone=applicant_phone,
                status=SchoolRegistrationApplication.STATUS_APPROVED,
                reviewed_by_user_id=access_code.issuer_id,
                reviewed_at=now,
                created_school_id=new_school.id,
                created_principal_id=new_principal.id,
                access_code_id=access_code.id,
            )
            db.session.add(application)
            db.session.flush()

            # Consume access code
            access_code.times_redeemed += 1
            access_code.last_redeemed_at = now
            if access_code.times_redeemed >= access_code.max_uses:
                access_code.status = SchoolAccessCode.STATUS_EXHAUSTED

            # Record redemption audit
            redemption = SchoolAccessCodeRedemption(
                access_code_id=access_code.id,
                school_id=new_school.id,
                application_id=application.id,
                redeemed_by_applicant_email=norm_applicant_email,
                redeemed_at=now,
            )
            db.session.add(redemption)
            db.session.flush()

            # Snapshot response data
            app_snapshot = cls.serialize_application(application, is_admin=False)
            school_snapshot = SimpleNamespace(
                id=new_school.id,
                name=new_school.name,
                email=new_school.email,
                phone=new_school.phone,
                address=new_school.address,
                owner_id=new_school.owner_id,
            )
            principal_snapshot = SimpleNamespace(
                id=new_principal.id,
                full_name=new_principal.full_name,
                email=new_principal.email,
                phone=new_principal.phone,
                school_id=new_principal.school_id,
                is_active=new_principal.is_active,
            )

            applicant_name_str = applicant_name
            school_name_str = school_name
            recipient_email_str = norm_applicant_email
            application_id_num = application.id

            escaped_applicant_name = html.escape(applicant_name_str)
            escaped_school_name = html.escape(school_name_str)
            escaped_email = html.escape(recipient_email_str)
            escaped_password = html.escape(temporary_password)

            db.session.commit()
        except IntegrityError as e:
            db.session.rollback()
            err_msg = str(e.orig).lower() if hasattr(e, "orig") and e.orig else str(e).lower()
            if "uq_schools_email_ci" in err_msg or ("schools" in err_msg and "email" in err_msg):
                raise ValueError(f"A school with email '{norm_school_email}' is already registered.")
            if "users_email_key" in err_msg or ("users" in err_msg and "email" in err_msg):
                raise ValueError(f"An account with email '{norm_applicant_email}' is already registered.")
            raise
        except Exception:
            db.session.rollback()
            raise

        # 10. Secondary phase: credentials email dispatch
        email_sent = False
        email_error = None
        try:
            subject = f"Welcome to AcademixHive — {school_name_str} Registration Approved"
            text_body = (
                f"Hello {applicant_name_str},\n\n"
                f"Your school registration for '{school_name_str}' has been completed successfully.\n\n"
                f"Principal Account Credentials:\n"
                f"Email: {recipient_email_str}\n"
                f"Temporary Password: {temporary_password}\n\n"
                f"You will be required to change your password upon your first login.\n\n"
                f"Best regards,\n"
                f"The AcademixHive Platform Administration Team\n"
            )
            html_body = (
                f"<h2>School Registration Completed</h2>\n"
                f"<p>Hello <strong>{escaped_applicant_name}</strong>,</p>\n"
                f"<p>Your registration for <strong>{escaped_school_name}</strong> has been completed successfully.</p>\n"
                f"<h3>Principal Account Credentials</h3>\n"
                f"<p><strong>Email:</strong> {escaped_email}</p>\n"
                f"<p><strong>Temporary Password:</strong> {escaped_password}</p>\n"
                f"<p><em>You will be required to change your password upon first login.</em></p>\n"
                f"<br>\n"
                f"<p>Best regards,<br>The AcademixHive Platform Administration Team</p>\n"
            )
            send_email(
                recipient=recipient_email_str,
                subject=subject,
                text_body=text_body,
                html_body=html_body,
            )
            email_sent = True
        except EmailDeliveryError as exc:
            email_error = str(exc)
            logger.warning("Failed to dispatch principal credentials email to %s: %s", recipient_email_str, exc)
        except Exception as exc:
            email_error = str(exc)
            logger.exception("Unexpected error dispatching credentials email to %s", recipient_email_str)

        try:
            persisted_app = db.session.get(SchoolRegistrationApplication, application_id_num)
            if persisted_app:
                persisted_app.credential_email_sent = email_sent
                persisted_app.credential_email_error = email_error
                persisted_app.credential_email_sent_at = datetime.now(timezone.utc) if email_sent else None
                db.session.commit()
        except Exception as meta_exc:
            db.session.rollback()
            logger.error("Failed to persist delivery metadata for application %s: %s", application_id_num, meta_exc)

        return {
            "registration_committed": True,
            "email_sent": email_sent,
            "email_error": email_error,
            "application": app_snapshot,
            "school": {
                "id": school_snapshot.id,
                "name": school_snapshot.name,
                "email": school_snapshot.email,
                "phone": school_snapshot.phone,
                "address": school_snapshot.address,
                "owner_id": school_snapshot.owner_id,
            },
            "principal": {
                "id": principal_snapshot.id,
                "full_name": principal_snapshot.full_name,
                "email": principal_snapshot.email,
                "phone": principal_snapshot.phone,
                "school_id": principal_snapshot.school_id,
                "is_active": principal_snapshot.is_active,
            },
            "ownership": {
                "owner_id": access_code.issuer_id,
                "issuing_super_admin_id": access_code.issuer_id,
            },
        }

    @classmethod
    def submit_application(cls, data: Dict[str, Any]) -> SchoolRegistrationApplication:
        """
        Validates and submits a new school registration application:
        - If access_code is provided, executes immediate registration with permanent Super Admin ownership.
        - Validates presence, types, and lengths of all required fields.
        - Normalizes both school_email and applicant_email with lower(trim(email)).
        - Checks that school_email does not already exist in School.
        - Checks that no active PENDING application exists for the same school_email.
        - Checks that applicant_email does not already belong to an existing User.
        - Calls VerificationService.verify_code with commit=False BEFORE staging any
          uncommitted domain writes, preventing session rollback side-effects.
        - Stages a new SchoolRegistrationApplication with status PENDING.
        - Commits application creation and verification code consumption atomically.
        - Safely handles unique-index race conditions on pending school email and registered school email.
        - Does not create School, User, or UserRole entities.
        """
        if not data or not isinstance(data, dict):
            raise ValueError("Request body must be a valid dictionary.")

        # If access code is supplied, register immediately with permanent ownership
        if "access_code" in data and data.get("access_code"):
            result = cls.register_school_with_access_code(data)
            app_id = result["application"]["id"]
            return db.session.get(SchoolRegistrationApplication, app_id)

        # 1. Field validation and sanitization
        school_name = cls._validate_required_string(data.get("school_name"), "School name", 255)
        school_address = cls._validate_required_string(data.get("school_address"), "School address", 255)
        school_phone = cls._validate_phone(data.get("school_phone"), "School phone")
        norm_school_email = cls._normalize_email(data.get("school_email"), "School email")

        applicant_name = cls._validate_required_string(data.get("applicant_name"), "Applicant name", 255)
        applicant_phone = cls._validate_phone(data.get("applicant_phone"), "Applicant phone")
        norm_applicant_email = cls._normalize_email(data.get("applicant_email"), "Applicant email")
        clean_code = cls._validate_verification_code(data.get("verification_code"))

        # 2. Check existing registered school email (case-insensitive)
        existing_school = School.query.filter(
            func.lower(func.trim(School.email)) == norm_school_email
        ).first()
        if existing_school:
            raise ValueError(f"A school with email '{norm_school_email}' is already registered.")

        # 3. Check existing pending application for the same school email
        existing_pending = SchoolRegistrationApplication.query.filter(
            func.lower(func.trim(SchoolRegistrationApplication.school_email)) == norm_school_email,
            SchoolRegistrationApplication.status == SchoolRegistrationApplication.STATUS_PENDING,
        ).first()
        if existing_pending:
            raise ValueError(
                f"A pending registration application for school email '{norm_school_email}' already exists."
            )

        # 4. Check applicant email uniqueness against global User accounts
        existing_user = User.query.filter(
            func.lower(func.trim(User.email)) == norm_applicant_email
        ).first()
        if existing_user:
            raise ValueError(
                f"An account with email '{norm_applicant_email}' is already registered."
            )

        # 5. Verify the applicant verification code BEFORE staging domain writes
        # If verify_code fails, it rolls back db.session to release candidate row locks.
        is_valid = VerificationService.verify_code(
            email=norm_applicant_email,
            code=clean_code,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
            commit=False,
        )
        if not is_valid:
            raise ValueError("Invalid or expired verification code.")

        # 6. Stage application entity in db.session
        application = SchoolRegistrationApplication(
            school_name=school_name,
            school_email=norm_school_email,
            school_phone=school_phone,
            school_address=school_address,
            applicant_name=applicant_name,
            applicant_email=norm_applicant_email,
            applicant_phone=applicant_phone,
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        db.session.add(application)

        # 7. Commit application and verification code consumption atomically
        try:
            db.session.commit()
            return application
        except IntegrityError as e:
            db.session.rollback()
            err_msg = str(e.orig).lower() if hasattr(e, "orig") and e.orig else str(e).lower()
            if "uq_school_registration_applications_pending_email" in err_msg or (
                "pending" in err_msg and "school_email" in err_msg
            ):
                raise ValueError(
                    f"A pending registration application for school email '{norm_school_email}' already exists."
                )
            if "uq_schools_email_ci" in err_msg or ("schools" in err_msg and "email" in err_msg):
                raise ValueError(
                    f"A school with email '{norm_school_email}' is already registered."
                )
            if "unique" in err_msg and "school_email" in err_msg:
                raise ValueError(
                    f"A pending registration application for school email '{norm_school_email}' already exists."
                )
            raise
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def list_applications(
        cls,
        calling_user: Union[User, int],
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20,
    ) -> Dict[str, Any]:
        """
        Lists school registration applications with bounded pagination and optional status filter:
        - Requires Super Admin authorization.
        - Validates status against VALID_STATUSES ('PENDING', 'APPROVED', 'REJECTED') if provided.
        - Validates pagination: page >= 1, 1 <= per_page <= 100.
        - Sorts by created_at desc, id desc deterministically.
        - Returns a structured dictionary containing items and pagination metadata.
        - Does not expose password hashes, verification codes, or temporary credentials.
        """
        cls._require_super_admin(calling_user)

        # Validate pagination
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

        query = SchoolRegistrationApplication.query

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
        Retrieves a single school registration application by ID:
        - Requires Super Admin authorization.
        - Validates the application ID parameter.
        - Raises ValueError if the application record is not found.
        - Returns the application model for the calling route to serialize safely.
        """
        cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        application = db.session.get(SchoolRegistrationApplication, valid_id)
        if not application:
            raise ValueError(f"School registration application with ID {valid_id} not found.")

        return application

    @classmethod
    def approve_application(
        cls,
        calling_user: Union[User, int],
        application_id: int,
    ) -> Dict[str, Any]:
        """
        Approves a PENDING school registration application atomically:
        - Requires Super Admin authorization.
        - Validates application ID and locks row with with_for_update().
        - Confirms application status is PENDING.
        - Rechecks school email and user email uniqueness against active database records.
        - Resolves existing PRINCIPAL system role.
        - Generates a cryptographically secure temporary password (CSPRNG).
        - Computes password hash via generate_password_hash; never logs or persists plaintext password.
        - Creates School, Principal User, and UserRole records in a single atomic database transaction.
        - Sets User.school_id and UserRole.school_id to the new School ID.
        - Sets Principal user.is_active=True and must_change_password=True.
        - Updates application state to APPROVED, with reviewer ID, review timestamp, created_school_id,
          and created_principal_id.
        - Commits all approval records in one final transaction. Rolls back fully on any database error.
        - Dispatches temporary credentials email to applicant ONLY after approval transaction commits.
        - HTML email interpolations for applicant name, school name, and email are strictly HTML-escaped.
        - Updates delivery metadata (credential_email_sent, credential_email_sent_at, credential_email_error)
          in a separate commit, ensuring email transport failure never rolls back the approved records.
        - Unambiguously separates approval commit, email dispatch, and metadata persistence outcomes.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        try:
            # 1. Lock application row for atomic evaluation
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            if application.status != SchoolRegistrationApplication.STATUS_PENDING:
                raise ValueError(
                    f"Cannot approve application with status '{application.status}'. "
                    "Only PENDING applications can be approved."
                )

            # 2. Recheck school email uniqueness in School
            norm_school_email = application.school_email.strip().lower()
            existing_school = School.query.filter(
                func.lower(func.trim(School.email)) == norm_school_email
            ).first()
            if existing_school:
                raise ValueError(f"A school with email '{norm_school_email}' already exists.")

            # 3. Recheck applicant email uniqueness in User
            norm_applicant_email = application.applicant_email.strip().lower()
            existing_user = User.query.filter(
                func.lower(func.trim(User.email)) == norm_applicant_email
            ).first()
            if existing_user:
                raise ValueError(f"A user with email '{norm_applicant_email}' already exists.")

            # 4. Resolve PRINCIPAL role
            principal_role = Role.query.filter_by(name=cls.ROLE_PRINCIPAL).first()
            if not principal_role:
                raise ValueError(f"System role '{cls.ROLE_PRINCIPAL}' not found.")

            # 5. Access code validation and locking if application is code-linked
            linked_code = None
            owner_id = actor.id
            if application.access_code_id is not None:
                linked_code = (
                    SchoolAccessCode.query.filter_by(id=application.access_code_id)
                    .with_for_update()
                    .first()
                )
                if not linked_code:
                    raise ValueError("Linked school access code not found.")
                if linked_code.status == SchoolAccessCode.STATUS_REVOKED or linked_code.revoked_at is not None:
                    raise ValueError("Access code has been revoked.")
                if linked_code.is_expired:
                    raise ValueError("Access code has expired.")
                if linked_code.times_redeemed >= linked_code.max_uses or linked_code.status == SchoolAccessCode.STATUS_EXHAUSTED:
                    raise ValueError("Access code usage limit has been exhausted.")
                if linked_code.status != SchoolAccessCode.STATUS_ACTIVE:
                    raise ValueError(f"Access code is not active (current status: {linked_code.status}).")

                code_issuer = db.session.get(User, linked_code.issuer_id)
                if not code_issuer or not code_issuer.is_active:
                    raise ValueError("Access code issuer account is invalid or inactive.")
                if not AuthorizationService.is_super_admin(code_issuer):
                    raise ValueError("Access code issuer no longer has administrator privileges.")
                owner_id = linked_code.issuer_id

            # 6. Generate temporary password and hash
            temporary_password = cls._generate_temporary_password(length=16)
            password_hash = generate_password_hash(temporary_password)

            # 7. Provision School, Principal, UserRole, and update Application
            new_school = School(
                name=application.school_name,
                email=norm_school_email,
                phone=application.school_phone,
                address=application.school_address,
                owner_id=owner_id,
                access_code_id=application.access_code_id,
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
            application.status = SchoolRegistrationApplication.STATUS_APPROVED
            application.reviewed_by_user_id = actor.id
            application.reviewed_at = now
            application.created_school_id = new_school.id
            application.created_principal_id = new_principal.id

            # 8. If code-linked, consume access code and record redemption audit if not already redeemed
            if linked_code:
                existing_redemption = SchoolAccessCodeRedemption.query.filter_by(
                    application_id=application.id
                ).first()
                if not existing_redemption:
                    linked_code.times_redeemed += 1
                    linked_code.last_redeemed_at = now
                    if linked_code.times_redeemed >= linked_code.max_uses:
                        linked_code.status = SchoolAccessCode.STATUS_EXHAUSTED

                    redemption = SchoolAccessCodeRedemption(
                        access_code_id=linked_code.id,
                        school_id=new_school.id,
                        application_id=application.id,
                        redeemed_by_applicant_email=norm_applicant_email,
                        redeemed_at=now,
                    )
                    db.session.add(redemption)

            db.session.flush()

            # Capture plain-Python response snapshots before primary commit
            app_snapshot = cls.serialize_application(application, is_admin=True)
            school_snapshot = SimpleNamespace(
                id=new_school.id,
                name=new_school.name,
                email=new_school.email,
                phone=new_school.phone,
                address=new_school.address,
            )
            principal_snapshot = SimpleNamespace(
                id=new_principal.id,
                full_name=new_principal.full_name,
                email=new_principal.email,
                phone=new_principal.phone,
                school_id=new_principal.school_id,
                is_active=new_principal.is_active,
            )

            # Capture plain values required for email and logging before primary commit
            applicant_name = application.applicant_name
            school_name = application.school_name
            recipient_email = norm_applicant_email
            application_id = application.id

            escaped_applicant_name = html.escape(applicant_name)
            escaped_school_name = html.escape(school_name)
            escaped_email = html.escape(recipient_email)
            escaped_password = html.escape(temporary_password)

            db.session.commit()
        except IntegrityError as e:
            db.session.rollback()
            err_msg = str(e.orig).lower() if hasattr(e, "orig") and e.orig else str(e).lower()
            if "uq_schools_email_ci" in err_msg or ("schools" in err_msg and "email" in err_msg):
                raise ValueError(f"A school with email '{norm_school_email}' already exists.")
            if "users_email_key" in err_msg or ("users" in err_msg and "email" in err_msg):
                raise ValueError(f"A user with email '{norm_applicant_email}' already exists.")
            raise
        except Exception:
            db.session.rollback()
            raise

        # 7. Post-commit credential email delivery using captured plain values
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
        except EmailDeliveryError as e:
            logger.warning("Credential email delivery failed for %s: %s", recipient_email, e)
            delivery_error_str = "Email delivery failed at transport level."
            public_email_error = "Email delivery failed."
        except Exception as e:
            logger.exception("Unexpected error sending credential email to %s", recipient_email)
            delivery_error_str = "Unexpected error during credential email delivery."
            public_email_error = "Email delivery failed due to an unexpected error."

        # 8. Record delivery metadata separately (isolated secondary commit)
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
                "Failed to persist credential email delivery metadata for application %s. Error: %s",
                application_id,
                meta_exc,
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
        Rejects a PENDING school registration application:
        - Requires Super Admin authorization.
        - Validates application ID and locks row with with_for_update().
        - Validates that rejection_reason is a non-empty string up to 5000 characters.
        - Verifies application status is PENDING.
        - Updates application with status REJECTED, rejection_reason, reviewed_by_user_id,
          and reviewed_at timestamp.
        - Commits the rejection transaction.
        - Sends NO rejection email (silent rejection policy).
        - Allows new independent applications with the same school email after rejection.
        - Returns the updated application model.
        """
        actor = cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")
        clean_reason = cls._validate_required_string(rejection_reason, "Rejection reason", 5000)

        try:
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            if application.status != SchoolRegistrationApplication.STATUS_PENDING:
                raise ValueError(
                    f"Cannot reject application with status '{application.status}'. "
                    "Only PENDING applications can be rejected."
                )

            now = datetime.now(timezone.utc)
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
        Resends temporary credentials for an APPROVED application:
        - Requires Super Admin authorization.
        - Locks application row with with_for_update().
        - Verifies status is APPROVED and has a valid linked Principal.
        - Locks Principal user row with with_for_update() to coordinate with concurrent actions.
        - If principal.must_change_password is False, rejects resend (Principal has already set a personal password).
        - Revalidates must_change_password is True under the row lock and persists new temporary password hash.
        - Commits password hash BEFORE attempting email transmission.
        - Dispatches credentials email to Principal email after commit with HTML escaping.
        - Records email delivery success or bounded failure in application credential delivery fields.
        - Email delivery failure does not roll back the updated password.
        - Unambiguously separates password update, email dispatch, and metadata persistence outcomes.
        - Never logs or exposes plaintext password.
        """
        cls._require_super_admin(calling_user)
        valid_id = cls._validate_id(application_id, "application ID")

        try:
            # 1. Lock application row
            application = (
                SchoolRegistrationApplication.query.filter_by(id=valid_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not application:
                raise ValueError(f"School registration application with ID {valid_id} not found.")

            if application.status != SchoolRegistrationApplication.STATUS_APPROVED:
                raise ValueError(
                    f"Cannot resend credentials for application with status '{application.status}'. "
                    "Only APPROVED applications have provisioned credentials."
                )

            if not application.created_principal_id:
                raise ValueError("Application is approved but has no linked Principal record.")

            # 2. Lock Principal User row and verify must_change_password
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

            # 3. Generate new temporary password and update hash
            temporary_password = cls._generate_temporary_password(length=16)
            password_hash = generate_password_hash(temporary_password)

            principal.password_hash = password_hash
            principal.must_change_password = True
            db.session.add(principal)
            db.session.flush()

            # Capture plain-Python response snapshot and email values before primary commit
            app_snapshot = cls.serialize_application(application, is_admin=True)
            applicant_name = application.applicant_name
            school_name = application.school_name
            recipient_email = principal.email
            application_id = application.id

            escaped_applicant_name = html.escape(applicant_name)
            escaped_school_name = html.escape(school_name)
            escaped_email = html.escape(recipient_email)
            escaped_password = html.escape(temporary_password)

            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

        # 4. Post-commit credential email delivery using captured plain values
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
        except EmailDeliveryError as e:
            logger.warning("Credential resend email delivery failed for %s: %s", recipient_email, e)
            delivery_error_str = "Email delivery failed at transport level."
            public_email_error = "Email delivery failed."
        except Exception as e:
            logger.exception("Unexpected error resending credential email to %s", recipient_email)
            delivery_error_str = "Unexpected error during credential email delivery."
            public_email_error = "Email delivery failed due to an unexpected error."

        # 5. Record delivery metadata separately (isolated secondary commit)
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
                "Failed to persist credential email delivery metadata for application %s on resend. Error: %s",
                application_id,
                meta_exc,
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
        Serializes a SchoolRegistrationApplication model or dictionary snapshot into a safe dictionary
        for API responses:
        - Public view (is_admin=False): strictly excludes administrative review fields,
          provisioned entity IDs, and credential delivery internal metadata.
        - Super Admin view (is_admin=True): includes review state and delivery status, while
          strictly excluding password hashes, verification codes, and internal diagnostic traces.
        """
        if isinstance(application, dict):
            allowed_fields = (
                cls.ADMIN_SERIALIZED_FIELDS if is_admin else cls.PUBLIC_SERIALIZED_FIELDS
            )
            data: Dict[str, Any] = {}
            for field in allowed_fields:
                val = application.get(field)
                if isinstance(val, datetime):
                    data[field] = val.isoformat()
                else:
                    data[field] = val
            return data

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
            "created_at": (
                application.created_at.isoformat() if application.created_at else None
            ),
        }

        if is_admin:
            created_school_name = (
                application.created_school.name
                if getattr(application, "created_school", None) and getattr(application.created_school, "name", None)
                else (application.school_name if application.created_school_id else None)
            )
            created_principal_name = (
                application.created_principal.full_name
                if getattr(application, "created_principal", None) and getattr(application.created_principal, "full_name", None)
                else None
            )

            data.update({
                "rejection_reason": application.rejection_reason,
                "reviewed_by_user_id": application.reviewed_by_user_id,
                "reviewed_at": (
                    application.reviewed_at.isoformat() if application.reviewed_at else None
                ),
                "created_school_id": application.created_school_id,
                "created_school_name": created_school_name,
                "created_principal_id": application.created_principal_id,
                "created_principal_name": created_principal_name,
                "credential_email_sent": application.credential_email_sent,
                "credential_email_error": application.credential_email_error,
                "credential_email_sent_at": (
                    application.credential_email_sent_at.isoformat()
                    if application.credential_email_sent_at
                    else None
                ),
                "updated_at": (
                    application.updated_at.isoformat() if application.updated_at else None
                ),
            })

        return data
