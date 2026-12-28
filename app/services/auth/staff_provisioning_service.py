import re
from typing import Dict, Optional, Set, Union
from sqlalchemy import func
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class StaffProvisioningService:
    """
    Central service for administrative staff account provisioning.
    Enforces tenant isolation, input validation, role matrix authorization,
    and atomic account creation.
    """

    PERMISSION_CREATE_USERS: str = "create_users"

    # Supported provisionable staff roles
    SUPPORTED_STAFF_ROLES: Set[str] = {"PRINCIPAL", "ICT_ADMIN", "TEACHER"}

    # Authoritative provisioning matrix
    PROVISIONING_MATRIX: Dict[str, Set[str]] = {
        "SUPER_ADMIN": {"PRINCIPAL", "ICT_ADMIN", "TEACHER"},
        "PRINCIPAL": {"ICT_ADMIN", "TEACHER"},
        "ICT_ADMIN": {"TEACHER"},
        "TEACHER": set(),
    }

    EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

    @classmethod
    def get_allowed_target_roles(
        cls,
        calling_user: Union[User, int],
    ) -> Set[str]:
        """
        Determines the set of roles the calling user is authorized to provision.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not user or not user.is_active:
            return set()

        if AuthorizationService.is_super_admin(user):
            return set(cls.PROVISIONING_MATRIX["SUPER_ADMIN"])

        user_roles = AuthorizationService.get_user_roles(user)
        allowed: Set[str] = set()
        for role_name in user_roles:
            allowed.update(cls.PROVISIONING_MATRIX.get(role_name, set()))

        return allowed

    @classmethod
    def validate_provisioning_authorization(
        cls,
        calling_user: User,
        target_role_name: str,
        target_school: School,
    ) -> None:
        """
        Validates that calling_user has administrative permissions and is authorized
        to provision the specified role in the target school.
        """
        is_super = AuthorizationService.is_super_admin(calling_user)

        if not is_super:
            # Verify calling_user belongs to target school
            if calling_user.school_id is None or calling_user.school_id != target_school.id:
                raise PermissionError("Cannot access or operate on another school.")

        # Verify create_users permission for school for all applicable callers
        if not AuthorizationService.has_permission_for_school(
            user=calling_user,
            permission_name=cls.PERMISSION_CREATE_USERS,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to create staff accounts.")

        allowed_roles = cls.get_allowed_target_roles(calling_user)
        if target_role_name not in allowed_roles:
            user_roles = ["SUPER_ADMIN"] if is_super else AuthorizationService.get_user_roles(calling_user)
            role_desc = ", ".join(user_roles) if user_roles else "No Role"
            raise PermissionError(
                f"Users with role '{role_desc}' are not authorized to provision '{target_role_name}' accounts."
            )

    @classmethod
    def provision_staff(
        cls,
        calling_user: Union[User, int],
        full_name: str,
        email: str,
        password: str,
        role_name: str,
        school_id: Optional[int] = None,
        phone: Optional[str] = None,
    ) -> User:
        """
        Atomically provisions a new staff member account:
        - Resolves calling user and target school
        - Enforces RBAC permissions and the provisioning matrix
        - Validates user input (name, email, password, phone, role)
        - Checks email uniqueness
        - Hashes password using Werkzeug
        - Creates User and UserRole in a single atomic transaction
        - Returns the created User instance
        """
        # 1. Resolve calling user
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)

        # 2. Validate role_name parameter
        if not role_name or not isinstance(role_name, str) or not role_name.strip():
            raise ValueError("Role is required.")

        normalized_role = role_name.strip().upper()
        if normalized_role not in cls.SUPPORTED_STAFF_ROLES:
            raise ValueError(
                f"Invalid role '{normalized_role}'. Allowed roles are: {', '.join(sorted(cls.SUPPORTED_STAFF_ROLES))}."
            )

        # 3. Resolve target school
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=actor,
            explicit_school_id=school_id,
        )

        # 4. Enforce authorization matrix & permissions
        cls.validate_provisioning_authorization(
            calling_user=actor,
            target_role_name=normalized_role,
            target_school=target_school,
        )

        # 5. Look up Role record
        role_record = Role.query.filter_by(name=normalized_role).first()
        if not role_record:
            raise ValueError(f"System role '{normalized_role}' not found.")

        # 6. Validate full name
        if not full_name or not isinstance(full_name, str) or not full_name.strip():
            raise ValueError("Full name is required.")
        clean_full_name = full_name.strip()
        if len(clean_full_name) > 255:
            raise ValueError("Full name must not exceed 255 characters.")

        # 7. Validate and normalize email
        if not email or not isinstance(email, str) or not email.strip():
            raise ValueError("Email is required.")
        normalized_email = email.strip().lower()
        if not cls.EMAIL_REGEX.match(normalized_email) or len(normalized_email) > 255:
            raise ValueError("Valid email address is required.")

        # 8. Check email uniqueness (case-insensitive)
        existing_user = User.query.filter(func.lower(User.email) == normalized_email).first()
        if existing_user:
            raise ValueError(f"A user with email '{normalized_email}' already exists.")

        # 9. Validate password
        if not password or not isinstance(password, str):
            raise ValueError("Password is required.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters long.")

        # 10. Validate phone
        clean_phone = None
        if phone is not None:
            if not isinstance(phone, str):
                raise ValueError("Phone number must be a string.")
            phone_str = phone.strip()
            if phone_str:
                if len(phone_str) > 30:
                    raise ValueError("Phone number must not exceed 30 characters.")
                clean_phone = phone_str

        # 11. Hash password
        password_hash = generate_password_hash(password)

        # 12. Atomically create User and UserRole
        try:
            new_user = User(
                school_id=target_school.id,
                full_name=clean_full_name,
                email=normalized_email,
                phone=clean_phone,
                password_hash=password_hash,
                is_active=True,
            )
            db.session.add(new_user)
            db.session.flush()

            user_role = UserRole(
                user_id=new_user.id,
                role_id=role_record.id,
                school_id=target_school.id,
            )
            db.session.add(user_role)
            db.session.commit()

            return new_user
        except Exception:
            db.session.rollback()
            raise

