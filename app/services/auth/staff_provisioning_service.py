import re
from typing import Dict, Optional, Set, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class StaffProvisioningService:
    """
    Central service for administrative staff account provisioning.
    Enforces tenant isolation, input validation, role matrix authorization,
    canonical row-level locking (School -> User -> UserRole), and atomic account creation.
    """

    PERMISSION_CREATE_USERS: str = "create_users"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    EMAIL_UNIQUE_CONSTRAINT: str = "users_email_key"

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
    def _enforce_school_access(cls, user: User, school: School) -> None:
        """
        Enforces platform SUPER_ADMIN strict school ownership and active-school
        restrictions for school-bound callers against an authoritative School instance.
        """
        if AuthorizationService.is_super_admin(user):
            if school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")
            return

        if user.school_id is None:
            raise PermissionError("User is not associated with any school.")
        if user.school_id != school.id:
            raise PermissionError("Cannot access or operate on another school.")
        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

    @classmethod
    def _lock_actor_and_roles(cls, actor_id: int) -> User:
        """
        Acquires exclusive row locks (FOR UPDATE) after the parent School lock:
        1. Acting administrator's User row (FOR UPDATE, populate_existing=True).
        2. Actor's existing UserRole rows in ascending UserRole.id order (FOR UPDATE).
        Blocking both UserRole updates/deletes and PostgreSQL FK FOR KEY SHARE inserts
        until the provisioning transaction completes.
        """
        locked_actor = (
            db.session.query(User)
            .filter(User.id == actor_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        refreshed_actor = TargetSchoolResolver.resolve_calling_user(locked_actor)

        (
            db.session.query(UserRole)
            .filter(UserRole.user_id == refreshed_actor.id)
            .order_by(UserRole.id.asc())
            .populate_existing()
            .with_for_update()
            .all()
        )

        return refreshed_actor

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
        Validates that calling_user has administrative permissions, valid school access,
        and is authorized to provision the specified role in the target school.
        """
        is_super = AuthorizationService.is_super_admin(calling_user)
        cls._enforce_school_access(user=calling_user, school=target_school)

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
        - Resolves calling user and validates inputs (name, email, password, phone, role)
        - Acquires canonical lock order: School (FOR SHARE) -> actor User (FOR UPDATE) ->
          actor UserRole (id ASC, FOR UPDATE)
        - Revalidates actor active status, target School access/ownership, create_users permission,
          and provisioning matrix against locked database state
        - Checks email uniqueness and translates users_email_key IntegrityError cleanly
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

        # 3. Look up Role record
        role_record = Role.query.filter_by(name=normalized_role).first()
        if not role_record:
            raise ValueError(f"System role '{normalized_role}' not found.")

        # 4. Validate full name
        if not full_name or not isinstance(full_name, str) or not full_name.strip():
            raise ValueError("Full name is required.")
        clean_full_name = full_name.strip()
        if len(clean_full_name) > 255:
            raise ValueError("Full name must not exceed 255 characters.")

        # 5. Validate and normalize email
        if not email or not isinstance(email, str) or not email.strip():
            raise ValueError("Email is required.")
        normalized_email = email.strip().lower()
        if not cls.EMAIL_REGEX.match(normalized_email) or len(normalized_email) > 255:
            raise ValueError("Valid email address is required.")

        # 6. Validate password
        if not password or not isinstance(password, str):
            raise ValueError("Password is required.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters long.")

        # 7. Validate phone
        clean_phone = None
        if phone is not None:
            if not isinstance(phone, str):
                raise ValueError("Phone number must be a string.")
            phone_str = phone.strip()
            if phone_str:
                if len(phone_str) > 30:
                    raise ValueError("Phone number must not exceed 30 characters.")
                clean_phone = phone_str

        # 8. Resolve candidate target school pre-lock (authoritative checks re-run under locks below)
        pre_school = TargetSchoolResolver.resolve_target_school(
            calling_user=actor,
            explicit_school_id=school_id,
        )

        # 9. Hash password
        password_hash = generate_password_hash(password)

        # 10. Canonical lock order: School (FOR SHARE) -> User(actor, FOR UPDATE) -> UserRole(actor, id ASC, FOR UPDATE)
        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(pre_school.id)
            locked_actor = cls._lock_actor_and_roles(actor.id)

            cls._enforce_school_access(user=locked_actor, school=locked_school)
            resolved_locked_school = TargetSchoolResolver.resolve_target_school(
                calling_user=locked_actor,
                explicit_school_id=school_id,
            )
            if resolved_locked_school.id != locked_school.id:
                raise PermissionError("Target school access changed concurrently; retry the operation.")

            cls.validate_provisioning_authorization(
                calling_user=locked_actor,
                target_role_name=normalized_role,
                target_school=locked_school,
            )

            existing_user = User.query.filter(func.lower(User.email) == normalized_email).first()
            if existing_user:
                raise ValueError(f"A user with email '{normalized_email}' already exists.")

            new_user = User(
                school_id=locked_school.id,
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
                school_id=locked_school.id,
            )
            db.session.add(user_role)
            db.session.commit()

            return new_user
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_email_unique_violation(exc):
                raise ValueError(f"A user with email '{normalized_email}' already exists.") from exc
            raise
        except Exception:
            db.session.rollback()
            raise
