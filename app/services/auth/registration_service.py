from typing import Optional
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationPurpose
from app.services.auth.verification_service import VerificationService


class RegistrationService:
    @classmethod
    def start_registration(
        cls,
        school_id: int,
        email: str,
    ) -> str:
        """
        Initiates user registration:
        - Validates that the school exists
        - Normalizes the email address
        - Rejects an already registered account
        - Generates a REGISTRATION verification code tied to that school and email
        Returns the plaintext verification code.
        """
        if not email or not isinstance(email, str):
            raise ValueError("Email is required.")

        normalized_email = email.strip().lower()
        if not normalized_email:
            raise ValueError("Email is required.")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        existing_user = User.query.filter_by(email=normalized_email).first()
        if existing_user:
            raise ValueError(f"A user with email '{normalized_email}' already exists.")

        code, _ = VerificationService.generate_code(
            email=normalized_email,
            purpose=VerificationPurpose.REGISTRATION,
            school_id=school.id,
        )

        return code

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
        - Validates that the school exists
        - Normalizes the email address
        - Rejects an already registered account
        - Verifies the REGISTRATION code for the same school and email
        - Hashes the supplied password using Werkzeug
        - Creates a new active User associated with the school
        - Assigns the TEACHER role to the user for the school via UserRole
        - Commits the account creation, role assignment, and verification-code usage in a single transaction
        Returns the created User instance.
        """
        if not email or not isinstance(email, str):
            raise ValueError("Email is required.")

        normalized_email = email.strip().lower()
        if not normalized_email:
            raise ValueError("Email is required.")

        if not password or not isinstance(password, str):
            raise ValueError("Password is required.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters long.")

        if not full_name or not isinstance(full_name, str) or not full_name.strip():
            raise ValueError("Full name is required.")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        existing_user = User.query.filter_by(email=normalized_email).first()
        if existing_user:
            raise ValueError(f"A user with email '{normalized_email}' already exists.")

        teacher_role = Role.query.filter_by(name="TEACHER").first()
        if not teacher_role:
            raise ValueError("Role 'TEACHER' not found.")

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
            phone=phone.strip() if phone else None,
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
