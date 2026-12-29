from typing import List, Optional, Union
from sqlalchemy import and_, or_

from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.user import User
from app.models.user_role import UserRole


class AuthorizationService:
    SUPER_ADMIN_ROLE: str = "SUPER_ADMIN"

    @classmethod
    def _is_positive_int(cls, value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    @classmethod
    def _extract_valid_user_id(cls, user: Union[User, int]) -> Optional[int]:
        if user is None or isinstance(user, bool):
            return None
        if isinstance(user, User):
            if not user.is_active:
                return None
            return user.id if cls._is_positive_int(user.id) else None
        return user if cls._is_positive_int(user) else None

    @classmethod
    def _universal_super_admin_filter(cls):
        """Returns the SQL condition for a genuine platform-scoped SUPER_ADMIN assignment."""
        return and_(
            Role.name == cls.SUPER_ADMIN_ROLE,
            UserRole.school_id.is_(None),
        )

    @classmethod
    def _authoritative_user_scope_filter(cls):
        """
        Matches role assignments valid for the user's authoritative scope in SQL:
        - Platform users (User.school_id IS NULL): genuine universal SUPER_ADMIN
          assignments only (Role.name == 'SUPER_ADMIN' AND UserRole.school_id IS NULL).
        - Tenant users (User.school_id IS NOT NULL): non-SUPER_ADMIN roles scoped
          to User.school_id (UserRole.school_id == User.school_id AND Role.name != 'SUPER_ADMIN')
          or a genuine universal SUPER_ADMIN assignment (Role.name == 'SUPER_ADMIN'
          AND UserRole.school_id IS NULL).
        """
        return or_(
            and_(
                User.school_id.is_(None),
                cls._universal_super_admin_filter(),
            ),
            and_(
                User.school_id.isnot(None),
                or_(
                    and_(
                        UserRole.school_id == User.school_id,
                        Role.name != cls.SUPER_ADMIN_ROLE,
                    ),
                    cls._universal_super_admin_filter(),
                ),
            ),
        )

    @classmethod
    def has_permission(
        cls,
        user: Union[User, int],
        permission_name: str,
    ) -> bool:
        """
        Determines whether any role assigned to the user within their authoritative platform
        or school scope grants the specified permission through RolePermission.

        :param user: User instance or user ID.
        :param permission_name: The unique string name of the permission (e.g. 'enter_scores').
        :return: True if the user has an active account and an authoritative scoped role
                 granting the permission, False otherwise.
        """
        if not permission_name or not isinstance(permission_name, str):
            return False

        clean_permission = permission_name.strip()
        if not clean_permission:
            return False

        user_id = cls._extract_valid_user_id(user)
        if user_id is None:
            return False

        query = (
            db.session.query(RolePermission.id)
            .join(UserRole, UserRole.role_id == RolePermission.role_id)
            .join(User, User.id == UserRole.user_id)
            .join(Role, Role.id == UserRole.role_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                Permission.name == clean_permission,
                cls._authoritative_user_scope_filter(),
            )
        )

        return query.first() is not None

    @classmethod
    def has_permission_for_school(
        cls,
        user: Union[User, int],
        permission_name: str,
        school_id: int,
    ) -> bool:
        """
        Verifies both that the user has the specified permission and that the applicable
        role assignment is scoped to the requested school. A UserRole with school_id = NULL
        is valid for school access only when its associated role is a universal SUPER_ADMIN
        (Role.name == 'SUPER_ADMIN' and UserRole.school_id IS NULL).

        :param user: User instance or user ID.
        :param permission_name: The unique string name of the permission.
        :param school_id: The ID of the school to verify scope against.
        :return: True if the user is authorized for the school, False otherwise.
        """
        if not permission_name or not isinstance(permission_name, str):
            return False

        if not cls._is_positive_int(school_id):
            return False

        clean_permission = permission_name.strip()
        if not clean_permission:
            return False

        user_id = cls._extract_valid_user_id(user)
        if user_id is None:
            return False

        query = (
            db.session.query(RolePermission.id)
            .join(UserRole, UserRole.role_id == RolePermission.role_id)
            .join(User, User.id == UserRole.user_id)
            .join(Role, Role.id == UserRole.role_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                Permission.name == clean_permission,
                or_(
                    and_(
                        UserRole.school_id == school_id,
                        Role.name != cls.SUPER_ADMIN_ROLE,
                    ),
                    cls._universal_super_admin_filter(),
                ),
            )
        )

        return query.first() is not None

    @classmethod
    def is_super_admin(cls, user: Union[User, int]) -> bool:
        """
        Determines whether the user has a genuine platform-scoped universal
        SUPER_ADMIN role assigned (Role.name == 'SUPER_ADMIN' and UserRole.school_id IS NULL).

        :param user: User instance or user ID.
        :return: True if the user is active and holds a platform-scoped SUPER_ADMIN role, False otherwise.
        """
        user_id = cls._extract_valid_user_id(user)
        if user_id is None:
            return False

        query = (
            db.session.query(UserRole.id)
            .join(User, User.id == UserRole.user_id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                cls._universal_super_admin_filter(),
            )
        )

        return query.first() is not None

    @classmethod
    def get_user_roles(
        cls,
        user: Union[User, int],
    ) -> List[str]:
        """
        Retrieves the active role names for the user in their authoritative tenant/platform scope.
        - Inactive or invalid users receive an empty list.
        - Platform administrators (school_id is NULL) receive platform-scoped roles (UserRole.school_id IS NULL).
        - Tenant users receive roles scoped to their school (UserRole.school_id == user.school_id)
          or universal SUPER_ADMIN (Role.name == 'SUPER_ADMIN' and UserRole.school_id IS NULL).
        - Roles from other schools (including school-scoped SUPER_ADMIN for another school) are excluded.
        - Returns a deduplicated, deterministically ordered list of role names.
        """
        user_id = cls._extract_valid_user_id(user)
        if user_id is None:
            return []

        query = (
            db.session.query(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .join(User, User.id == UserRole.user_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                cls._authoritative_user_scope_filter(),
            )
        )

        return [r[0] for r in query.distinct().order_by(Role.name.asc()).all()]

    @classmethod
    def get_user_permissions(
        cls,
        user: Union[User, int],
    ) -> List[str]:
        """
        Retrieves the effective permission names available to the user in their authoritative scope.
        - Inactive or invalid users receive an empty list.
        - Platform administrators (school_id is NULL): permissions granted by platform-scoped roles
          (UserRole.school_id IS NULL).
        - Tenant users: permissions granted by roles scoped to user.school_id or universal SUPER_ADMIN
          (Role.name == 'SUPER_ADMIN' and UserRole.school_id IS NULL).
        - Permissions from other schools' roles are excluded.
        - Returns a deduplicated, deterministically ordered list of unique permission names.
        """
        user_id = cls._extract_valid_user_id(user)
        if user_id is None:
            return []

        query = (
            db.session.query(Permission.name)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .join(UserRole, UserRole.role_id == Role.id)
            .join(User, User.id == UserRole.user_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                cls._authoritative_user_scope_filter(),
            )
        )

        return [p[0] for p in query.distinct().order_by(Permission.name.asc()).all()]

