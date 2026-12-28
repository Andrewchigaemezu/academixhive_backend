from typing import List, Union
from sqlalchemy import or_

from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.user import User
from app.models.user_role import UserRole


class AuthorizationService:
    SUPER_ADMIN_ROLE: str = "SUPER_ADMIN"

    @classmethod
    def has_permission(
        cls,
        user: Union[User, int],
        permission_name: str,
    ) -> bool:
        """
        Determines whether any role assigned to the user grants the specified permission
        through RolePermission, using the unique permission name rather than hardcoded IDs.

        :param user: User instance or user ID.
        :param permission_name: The unique string name of the permission (e.g. 'enter_scores').
        :return: True if the user has an active account and an assigned role granting the permission, False otherwise.
        """
        if not user or not permission_name or not isinstance(permission_name, str):
            return False

        clean_permission = permission_name.strip()
        if not clean_permission:
            return False

        user_id = user.id if isinstance(user, User) else user
        if not isinstance(user_id, int):
            return False

        if isinstance(user, User) and not user.is_active:
            return False

        query = (
            db.session.query(RolePermission.id)
            .join(UserRole, UserRole.role_id == RolePermission.role_id)
            .join(User, User.id == UserRole.user_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                Permission.name == clean_permission,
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
        is valid for school access only when its associated role is SUPER_ADMIN.

        :param user: User instance or user ID.
        :param permission_name: The unique string name of the permission.
        :param school_id: The ID of the school to verify scope against.
        :return: True if the user is authorized for the school, False otherwise.
        """
        if not user or not permission_name or not isinstance(permission_name, str):
            return False

        if school_id is None or not isinstance(school_id, int):
            return False

        clean_permission = permission_name.strip()
        if not clean_permission:
            return False

        user_id = user.id if isinstance(user, User) else user
        if not isinstance(user_id, int):
            return False

        if isinstance(user, User) and not user.is_active:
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
                    UserRole.school_id == school_id,
                    Role.name == cls.SUPER_ADMIN_ROLE,
                ),
            )
        )

        return query.first() is not None

    @classmethod
    def is_super_admin(cls, user: Union[User, int]) -> bool:
        """
        Determines whether the user has the universal SUPER_ADMIN role assigned.

        :param user: User instance or user ID.
        :return: True if the user is active and has an assigned SUPER_ADMIN role, False otherwise.
        """
        if not user:
            return False

        user_id = user.id if isinstance(user, User) else user
        if not isinstance(user_id, int):
            return False

        if isinstance(user, User) and not user.is_active:
            return False

        query = (
            db.session.query(UserRole.id)
            .join(User, User.id == UserRole.user_id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                User.id == user_id,
                User.is_active.is_(True),
                Role.name == cls.SUPER_ADMIN_ROLE,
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
        - Inactive users receive an empty list.
        - Platform administrators (school_id is NULL) receive platform-scoped roles (school_id IS NULL or SUPER_ADMIN).
        - Tenant users receive roles scoped to their school (UserRole.school_id == user.school_id) or universal SUPER_ADMIN.
        - Roles from other schools are excluded.
        - Returns a deduplicated, deterministically ordered list of role names.
        """
        if not user:
            return []

        user_obj = user if isinstance(user, User) else db.session.get(User, user)
        if not user_obj or not user_obj.is_active:
            return []

        if user_obj.school_id is None:
            scope_filter = or_(
                UserRole.school_id.is_(None),
                Role.name == cls.SUPER_ADMIN_ROLE,
            )
        else:
            scope_filter = or_(
                UserRole.school_id == user_obj.school_id,
                Role.name == cls.SUPER_ADMIN_ROLE,
            )

        query = (
            db.session.query(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .filter(
                UserRole.user_id == user_obj.id,
                scope_filter,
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
        - Inactive users receive an empty list.
        - Follows the identical school-scoping rules as has_permission_for_school():
          - Platform administrators (school_id is NULL): permissions granted by roles with school_id IS NULL or SUPER_ADMIN.
          - Tenant users: permissions granted by roles scoped to user.school_id or universal SUPER_ADMIN.
          - Permissions from other schools' roles are excluded.
        - Returns a deduplicated, deterministically ordered list of unique permission names.
        """
        if not user:
            return []

        user_obj = user if isinstance(user, User) else db.session.get(User, user)
        if not user_obj or not user_obj.is_active:
            return []

        if user_obj.school_id is None:
            scope_filter = or_(
                UserRole.school_id.is_(None),
                Role.name == cls.SUPER_ADMIN_ROLE,
            )
        else:
            scope_filter = or_(
                UserRole.school_id == user_obj.school_id,
                Role.name == cls.SUPER_ADMIN_ROLE,
            )

        query = (
            db.session.query(Permission.name)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .join(UserRole, UserRole.role_id == Role.id)
            .filter(
                UserRole.user_id == user_obj.id,
                scope_filter,
            )
        )

        return [p[0] for p in query.distinct().order_by(Permission.name.asc()).all()]

