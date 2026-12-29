from typing import Any, Optional
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationPurpose
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.verification_service import VerificationService


class RegistrationService:
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    EMAIL_UNIQUE_CONSTRAINT: str = "users_email_key"

    @classmethod
    def _normalize_email(cls, email: Any) -> str:
        if not email or not isinstance(email, str):
            raise ValueError("Email is required.")

        normalized_email = email.strip().lower()
        if not normalized_email:
            raise ValueError("Email is required.")

        return normalized_email

    @classmethod
    def _normalize_optional_phone(cls, phone: Any) -> Optional[str]:
        if phone is None:
            return None
        if not isinstance(phone, str):
            raise ValueError("Phone number must be a string.")
        cleaned = phone.strip()
        if not cleaned:
            return None
        if len(cleaned) > 30:
            raise ValueError("Phone number must not exceed 30 characters.")
        return cleaned

    @classmethod
    def _is_email_unique_violation(cls, error: IntegrityError) -> bool:
        orig = getattr(error, "orig", None)
        if orig is None:
            return False

        diag = getattr(orig, "diag", None)
        sqlstate = (
            getattr(orig, "pgcode", None)
            or getattr(orig, "sqlstate", None)
            or (getattr(diag, "sqlstate", None) if diag is not None else None)
        )
        if sqlstate != cls.PG_UNIQUE_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        if constraint_name:
            return constraint_name == cls.EMAIL_UNIQUE_CONSTRAINT

        return cls.EMAIL_UNIQUE_CONSTRAINT in str(error)

    @classmethod
    def start_registration(
        cls,
        school_id: int,
        email: str,
    ) -> str:
        """
        Initiates user registration:
        - Validates that the school exists and is active under shared School lock
        - Normalizes the email address
        - Rejects an already registered account
        - Generates a REGISTRATION verification code tied to that school and email
        Returns the plaintext verification code.
        """
        normalized_email = cls._normalize_email(email)

        try:
            school = ScoreEntryControlLockService.lock_school_shared(school_id)
            if not school.is_active:
                raise ValueError("School is inactive. Registration is not allowed.")

            existing_user = User.query.filter(
                func.lower(User.email) == normalized_email
            ).first()
            if existing_user:
                raise ValueError(f"A user with email '{normalized_email}' already exists.")

            code, _ = VerificationService.generate_code(
                email=normalized_email,
                purpose=VerificationPurpose.REGISTRATION,
                school_id=school.id,
            )

            return code
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def complete_registration(
        cls,
        school_id: int,
        email: str,
        code: str,
        password: str,
        full_name: str,
        phone: Optional[str] = None,
    ) -> User:
        """
        Completes user registration:
        - Validates that the school exists and is active under shared School lock
        - Normalizes the email address and validates password, full_name, and optional phone
        - Rejects an already registered account
        - Verifies the REGISTRATION code for the same school and email (commit=False)
        - Hashes the supplied password using Werkzeug
        - Creates a new active User associated with the school
        - Assigns the TEACHER role to the user for the school via UserRole
        - Commits the account creation, role assignment, and verification-code usage in a single transaction
        - Translates global users_email_key unique constraint violations cleanly into ValueError
        Returns the created User instance.
        """
        normalized_email = cls._normalize_email(email)

        if not password or not isinstance(password, str):
            raise ValueError("Password is required.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters long.")

        if not full_name or not isinstance(full_name, str) or not full_name.strip():
            raise ValueError("Full name is required.")

        normalized_phone = cls._normalize_optional_phone(phone)

        teacher_role = Role.query.filter_by(name="TEACHER").first()
        if not teacher_role:
            raise ValueError("Role 'TEACHER' not found.")

        try:
            # Canonical root lock before VerificationCode / User writes
            school = ScoreEntryControlLockService.lock_school_shared(school_id)
            if not school.is_active:
                raise ValueError("School is inactive. Registration is not allowed.")

            existing_user = User.query.filter(
                func.lower(User.email) == normalized_email
            ).first()
            if existing_user:
                raise ValueError(f"A user with email '{normalized_email}' already exists.")

            # Verify the registration code without committing immediately to bundle with user creation
            is_valid = VerificationService.verify_code(
                email=normalized_email,
                code=code,
                purpose=VerificationPurpose.REGISTRATION,
                school_id=school.id,
                commit=False,
            )

            if not is_valid:
                raise ValueError("Invalid or expired verification code.")

            password_hash = generate_password_hash(password)

            user = User(
                school_id=school.id,
                full_name=full_name.strip(),
                email=normalized_email,
                phone=normalized_phone,
                password_hash=password_hash,
                is_active=True,
            )
            db.session.add(user)

            user_role = UserRole(
                user=user,
                role=teacher_role,
                school_id=school.id,
            )
            db.session.add(user_role)

            # Commit user creation, role assignment, and verification code consumption in one transaction
            db.session.commit()

            return user
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_email_unique_violation(exc):
                raise ValueError(f"A user with email '{normalized_email}' already exists.") from exc
            raise
        except Exception:
            db.session.rollback()
            raise
