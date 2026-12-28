import logging
from typing import Any, Dict, List, Optional, Set, Union
from sqlalchemy import or_

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

logger = logging.getLogger(__name__)

_UNSET = object()


class StaffManagementService:
    """
    Centralized service for staff lifecycle management, including profile updates
    (listing, retrieval, deactivation, and reactivation).

    Enforces strict tenant isolation, directional authorization matrices,
    row-level transaction safety, atomic teacher assignment closure,
    and appropriate staff lifecycle controls.
    """

    UNSET = _UNSET

    PERMISSION_VIEW_USERS: str = "view_users"
    PERMISSION_MANAGE_USERS: str = "manage_users"

    ROLE_SUPER_ADMIN: str = "SUPER_ADMIN"
    ROLE_PRINCIPAL: str = "PRINCIPAL"
    ROLE_ICT_ADMIN: str = "ICT_ADMIN"
    ROLE_TEACHER: str = "TEACHER"

    VALID_STAFF_ROLES: Set[str] = {"PRINCIPAL", "ICT_ADMIN", "TEACHER"}

    # Directional management authority matrix:
    # Caller Role -> Set of target roles the caller is authorized to manage
    MANAGEMENT_MATRIX: Dict[str, Set[str]] = {
        "SUPER_ADMIN": {"PRINCIPAL", "ICT_ADMIN", "TEACHER"},
        "PRINCIPAL": {"ICT_ADMIN", "TEACHER"},
        "ICT_ADMIN": {"TEACHER"},
        "TEACHER": set(),
    }

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def get_assigned_roles_for_user(cls, user: User) -> List[str]:
        """
        Retrieves all role names assigned to the user in their school scope,
        regardless of whether the user account is active or inactive.
        """
        if not user:
            return []

        query = (
            db.session.query(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .filter(UserRole.user_id == user.id)
        )
        if user.school_id is not None:
            query = query.filter(
                or_(
                    UserRole.school_id == user.school_id,
                    Role.name == cls.ROLE_SUPER_ADMIN,
                )
            )

        return [r[0] for r in query.distinct().order_by(Role.name.asc()).all()]

    @classmethod
    def _validate_directional_authority(
        cls,
        caller: User,
        target_user: User,
        action_name: str = "manage",
    ) -> School:
        """
        Validates directional RBAC authorization, tenant boundaries, and self-targeting:
        - Rejects self-management (e.g. self-deactivation or self-reactivation).
        - Rejects targeting platform administrators (SUPER_ADMIN).
        - Enforces tenant isolation via TargetSchoolResolver.
        - Enforces manage_users permission for school-bound callers.
        - Rejects non-SUPER_ADMIN callers targeting Principal accounts.
        - Enforces that caller holds superior authority over all of target user's assigned roles.
        """
        if caller.id == target_user.id:
            raise ValueError(f"Users cannot {action_name} their own account.")

        if target_user.school_id is None or AuthorizationService.is_super_admin(target_user):
            raise PermissionError("Platform administrators cannot be managed through staff lifecycle operations.")

        target_school = TargetSchoolResolver.resolve_resource_school(
            calling_user=caller,
            resource_school_id=target_user.school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=caller,
            permission_name=cls.PERMISSION_MANAGE_USERS,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to manage staff for this school.")

        is_super = AuthorizationService.is_super_admin(caller)

        target_roles = cls.get_assigned_roles_for_user(target_user)
        if not target_roles:
            raise ValueError("Target user has no assigned staff roles.")

        if cls.ROLE_PRINCIPAL in target_roles and not is_super:
            raise PermissionError(
                f"Principal accounts cannot be {action_name}d through standard staff lifecycle operations."
            )

        if is_super:
            permitted = set(cls.MANAGEMENT_MATRIX[cls.ROLE_SUPER_ADMIN])
            caller_desc = cls.ROLE_SUPER_ADMIN
        else:
            caller_roles = AuthorizationService.get_user_roles(caller)
            permitted = set()
            for r in caller_roles:
                permitted.update(cls.MANAGEMENT_MATRIX.get(r, set()))
            caller_desc = ", ".join(caller_roles) if caller_roles else "No Role"

        unauthorized_roles = set(target_roles) - permitted
        if unauthorized_roles:
            target_desc = ", ".join(target_roles)
            raise PermissionError(
                f"Users with role '{caller_desc}' are not authorized to {action_name} '{target_desc}' accounts."
            )

        return target_school

    @classmethod
    def list_staff(
        cls,
        calling_user: Union[User, int],
        explicit_school_id: Optional[int] = None,
        role: Optional[str] = None,
        is_active: Optional[bool] = True,
    ) -> List[User]:
        """
        Lists staff accounts visible to the caller:
        - Resolves calling user and target school via TargetSchoolResolver.
        - Enforces view_users or manage_users permission for school-bound callers.
        - Supports optional role filtering ('PRINCIPAL', 'ICT_ADMIN', 'TEACHER').
        - Defaults is_active to True (active accounts only) unless explicitly set to False or None.
        - Strictly prevents duplicates across the many-to-many UserRole relationship.
        - Returns deterministically ordered list by full_name ASC, id ASC.
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=caller,
            explicit_school_id=explicit_school_id,
        )

        has_view = AuthorizationService.has_permission_for_school(
            user=caller,
            permission_name=cls.PERMISSION_VIEW_USERS,
            school_id=target_school.id,
        )
        has_manage = AuthorizationService.has_permission_for_school(
            user=caller,
            permission_name=cls.PERMISSION_MANAGE_USERS,
            school_id=target_school.id,
        )
        if not (has_view or has_manage):
            raise PermissionError("User does not have permission to view staff accounts for this school.")

        normalized_role = None
        if role is not None:
            if not isinstance(role, str) or not role.strip():
                raise ValueError("Role parameter must be a non-empty string.")
            normalized_role = role.strip().upper()
            if normalized_role not in cls.VALID_STAFF_ROLES:
                raise ValueError(
                    f"Invalid role filter '{normalized_role}'. Allowed roles are: {', '.join(sorted(cls.VALID_STAFF_ROLES))}."
                )

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean or None.")

        query = (
            db.session.query(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                User.school_id == target_school.id,
                UserRole.school_id == target_school.id,
                Role.name.in_(cls.VALID_STAFF_ROLES),
            )
        )

        if normalized_role:
            query = query.filter(Role.name == normalized_role)

        if is_active is not None:
            query = query.filter(User.is_active.is_(is_active))

        return query.distinct().order_by(User.full_name.asc(), User.id.asc()).all()

    @classmethod
    def get_staff(
        cls,
        calling_user: Union[User, int],
        user_id: int,
    ) -> User:
        """
        Retrieves a single staff account visible to the caller:
        - Validates caller and target user_id.
        - Enforces tenant isolation and permission checks.
        - Prevents cross-school inspection by non-SUPER_ADMIN callers.
        - Prevents inspection of platform administrators (SUPER_ADMIN) by school staff.
        - Validates that target user holds an eligible staff role (VALID_STAFF_ROLES).
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(user_id, "user ID")

        target_user = db.session.get(User, user_id)
        if not target_user:
            raise ValueError(f"User with ID {user_id} not found.")

        if target_user.school_id is None or AuthorizationService.is_super_admin(target_user):
            if not AuthorizationService.is_super_admin(caller):
                raise PermissionError("Platform administrator accounts cannot be accessed.")
            raise ValueError(f"User with ID {user_id} not found.")

        target_school = TargetSchoolResolver.resolve_resource_school(
            calling_user=caller,
            resource_school_id=target_user.school_id,
        )

        has_view = AuthorizationService.has_permission_for_school(
            user=caller,
            permission_name=cls.PERMISSION_VIEW_USERS,
            school_id=target_school.id,
        )
        has_manage = AuthorizationService.has_permission_for_school(
            user=caller,
            permission_name=cls.PERMISSION_MANAGE_USERS,
            school_id=target_school.id,
        )
        if not (has_view or has_manage):
            raise PermissionError("User does not have permission to view staff accounts for this school.")

        target_roles = cls.get_assigned_roles_for_user(target_user)
        if not any(r in cls.VALID_STAFF_ROLES for r in target_roles):
            raise ValueError(f"User with ID {user_id} not found.")

        return target_user

    @classmethod
    def deactivate_staff(
        cls,
        calling_user: Union[User, int],
        user_id: int,
    ) -> User:
        """
        Deactivates an eligible staff account with consistent, deliberate idempotency:
        - Validates caller, target ID, tenant isolation, and directional authority.
          Idempotency cannot be used to bypass authorization or tenant isolation.
        - Acquires row-level lock (with_for_update()) on target User.
        - Sets user.is_active = False.
        - Deactivating an already inactive staff account succeeds idempotently without
          creating unnecessary changes or modifying historical records.
        - If the target holds the TEACHER role, atomically soft-closes all active
          SubjectTeacherAssignment and FormTeacherAssignment records (is_active = False).
          For an already inactive Teacher, safely sweeps and soft-closes any stale active
          assignments left behind, while preserving closed rows and historical data.
        - Commits atomically in a single database transaction, rolling back on error.
        - Returns the deactivated User.
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(user_id, "user ID")

        target_user = (
            db.session.query(User)
            .filter(User.id == user_id)
            .with_for_update()
            .first()
        )
        if not target_user:
            raise ValueError(f"User with ID {user_id} not found.")

        try:
            cls._validate_directional_authority(
                caller=caller,
                target_user=target_user,
                action_name="deactivate",
            )

            if target_user.is_active:
                target_user.is_active = False

            # If target user holds the TEACHER role, soft-close active assignments
            target_roles = cls.get_assigned_roles_for_user(target_user)
            if cls.ROLE_TEACHER in target_roles:
                SubjectTeacherService.deactivate_all_assignments_for_teacher(target_user.id)
                FormTeacherService.deactivate_all_assignments_for_teacher(target_user.id)

            db.session.commit()
            return target_user
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def reactivate_staff(
        cls,
        calling_user: Union[User, int],
        user_id: int,
    ) -> User:
        """
        Reactivates an eligible staff account with consistent, deliberate idempotency:
        - Validates caller, target ID, tenant isolation, and directional authority.
          Idempotency cannot be used to bypass authorization or tenant isolation.
        - Acquires row-level lock (with_for_update()) on target User.
        - Sets user.is_active = True only if currently inactive.
        - Reactivating an already active staff account succeeds idempotently without
          modifying assignment states or performing an unnecessary state update.
        - Historical assignments are NEVER automatically restored upon reactivation;
          restoring teaching duties requires deliberate, authorized reassignment to avoid collision.
        - Commits atomically in a single database transaction, rolling back on error.
        - Returns the reactivated User.
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(user_id, "user ID")

        target_user = (
            db.session.query(User)
            .filter(User.id == user_id)
            .with_for_update()
            .first()
        )
        if not target_user:
            raise ValueError(f"User with ID {user_id} not found.")

        try:
            cls._validate_directional_authority(
                caller=caller,
                target_user=target_user,
                action_name="reactivate",
            )

            if not target_user.is_active:
                target_user.is_active = True

            db.session.commit()
            return target_user
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def update_staff_profile(
        cls,
        calling_user: Union[User, int],
        target_user_id: int,
        full_name: Any = _UNSET,
        phone: Any = _UNSET,
        is_self_service: bool = False,
    ) -> User:
        """
        Updates permitted staff profile fields (full_name, phone) for either
        a self-service request or an authorized administrative request.

        - Enforces that at least one permitted field is supplied for update.
        - Validates input formats and length limits before database mutation.
        - Acquires an exclusive row-level lock (with_for_update()) on the target User.
        - For self-service: ensures caller operates strictly on their own active account.
        - For administrative updates: validates tenant isolation, manage_users permission,
          and directional RBAC authority, rejecting self-targeting through admin endpoints.
        - Commits atomically in a single transaction, rolling back on error.
        - Logs sanitized operational metadata without logging sensitive profile values.
        """
        # 1. Require at least one permitted field
        if full_name is _UNSET and phone is _UNSET:
            raise ValueError("At least one profile field (full_name or phone) must be provided for update.")

        # 2. Validate full_name if provided
        clean_full_name = None
        if full_name is not _UNSET:
            if not full_name or not isinstance(full_name, str) or not full_name.strip():
                raise ValueError("Full name is required.")
            clean_full_name = full_name.strip()
            if len(clean_full_name) > 255:
                raise ValueError("Full name must not exceed 255 characters.")

        # 3. Validate phone if provided
        clean_phone = None
        if phone is not _UNSET:
            if phone is not None:
                if not isinstance(phone, str):
                    raise ValueError("Phone number must be a string.")
                phone_str = phone.strip()
                if phone_str:
                    if len(phone_str) > 30:
                        raise ValueError("Phone number must not exceed 30 characters.")
                    clean_phone = phone_str
                else:
                    clean_phone = None
            else:
                clean_phone = None

        # 4. Resolve caller and validate target_user_id
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(target_user_id, "user ID")

        # 5. Acquire row lock and enforce authorization within transaction
        try:
            target_user = (
                db.session.query(User)
                .filter(User.id == target_user_id)
                .with_for_update()
                .first()
            )
            if not target_user:
                raise ValueError(f"User with ID {target_user_id} not found.")

            if is_self_service:
                if caller.id != target_user.id:
                    raise ValueError("Users cannot update other accounts through self-service profile updates.")
                if not target_user.is_active:
                    raise ValueError("User account is inactive.")
                if target_user.must_change_password:
                    raise PermissionError("Password change required before accessing this resource.")
            else:
                cls._validate_directional_authority(
                    caller=caller,
                    target_user=target_user,
                    action_name="update",
                )
                target_roles = cls.get_assigned_roles_for_user(target_user)
                if not any(r in cls.VALID_STAFF_ROLES for r in target_roles):
                    raise ValueError(f"User with ID {target_user_id} not found.")

            changed_fields = []
            if full_name is not _UNSET:
                if target_user.full_name != clean_full_name:
                    target_user.full_name = clean_full_name
                    changed_fields.append("full_name")

            if phone is not _UNSET:
                if target_user.phone != clean_phone:
                    target_user.phone = clean_phone
                    changed_fields.append("phone")

            db.session.commit()

            logger.info(
                "Staff profile updated successfully: caller_id=%s, target_user_id=%s, school_id=%s, changed_fields=%s, is_self_service=%s",
                caller.id,
                target_user.id,
                target_user.school_id,
                sorted(changed_fields),
                is_self_service,
            )
            return target_user
        except Exception:
            db.session.rollback()
            raise
