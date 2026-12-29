from typing import Optional, Union

from app.extensions import db
from app.models.school import School
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService


class TargetSchoolResolver:
    """
    Shared target-school resolution service that cleanly decouples calling_user
    (the authenticated identity performing the action) from target_school
    (the educational institution being acted upon).
    """

    @classmethod
    def resolve_calling_user(cls, calling_user: Union[User, int]) -> User:
        if calling_user is None:
            raise ValueError("Calling user is required.")

        if isinstance(calling_user, User):
            user = calling_user
        else:
            if (
                isinstance(calling_user, bool)
                or not isinstance(calling_user, int)
                or calling_user <= 0
            ):
                raise ValueError("Valid calling user is required.")
            user = db.session.get(User, calling_user)
            if not user:
                raise ValueError("Calling user not found.")

        if not user.is_active:
            raise ValueError("User account is inactive.")

        return user

    @classmethod
    def resolve_target_school(
        cls,
        calling_user: Union[User, int],
        explicit_school_id: Optional[int] = None,
    ) -> School:
        """
        Resolves the authoritative target school for collection-level endpoints
        (e.g., student listing, student registration, class creation).

        - For SUPER_ADMIN:
          - Requires an explicit target school_id.
          - Verifies the school exists and is strictly owned by the caller (school.owner_id == user.id).
          - Unowned schools (owner_id = NULL) and schools owned by other Super Admins are rejected with PermissionError.
        - For School-bound users (PRINCIPAL, ICT_ADMIN, TEACHER, etc.):
          - Target school defaults to calling_user.school_id.
          - If an explicit school_id is supplied and does not match calling_user.school_id,
            rejects the request with PermissionError.
          - Verifies the school exists and is active.

        :param calling_user: User instance or user ID.
        :param explicit_school_id: Explicit school_id supplied in query params or request payload.
        :return: Authoritative School instance.
        """
        user = cls.resolve_calling_user(calling_user)
        is_super = AuthorizationService.is_super_admin(user)

        if is_super:
            if (
                explicit_school_id is None
                or isinstance(explicit_school_id, bool)
                or not isinstance(explicit_school_id, int)
                or explicit_school_id <= 0
            ):
                raise ValueError("Target school_id is required for platform administrators.")

            school = db.session.get(School, explicit_school_id)
            if not school:
                raise ValueError(f"School with ID {explicit_school_id} not found.")

            # Multi-Super-Admin ownership isolation:
            # Super Admin can only access schools they own.
            if school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")

            return school

        # School-bound users
        if user.school_id is None:
            raise PermissionError("User is not associated with any school.")

        if explicit_school_id is not None:
            if (
                isinstance(explicit_school_id, bool)
                or not isinstance(explicit_school_id, int)
                or explicit_school_id <= 0
            ):
                raise ValueError("Invalid school ID supplied.")
            if explicit_school_id != user.school_id:
                raise PermissionError("Cannot access or operate on another school.")

        school = db.session.get(School, user.school_id)
        if not school:
            raise ValueError(f"School with ID {user.school_id} not found.")

        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

        return school

    @classmethod
    def resolve_resource_school(
        cls,
        calling_user: Union[User, int],
        resource_school_id: int,
    ) -> School:
        """
        Resolves and verifies access to the target school for resource-specific operations
        where the target school is derived directly from the resource itself
        (e.g., /students/<student_id>, /classes/<class_id>).

        - Does not use or require an explicit request school_id.
        - SUPER_ADMIN is permitted only for schools strictly owned by the caller (unowned schools are rejected).
        - School-bound users must match resource_school_id == calling_user.school_id.

        :param calling_user: User instance or user ID.
        :param resource_school_id: School ID derived authoritatively from the domain resource.
        :return: Authoritative School instance.
        """
        user = cls.resolve_calling_user(calling_user)

        if (
            resource_school_id is None
            or isinstance(resource_school_id, bool)
            or not isinstance(resource_school_id, int)
            or resource_school_id <= 0
        ):
            raise ValueError("Valid resource school ID is required.")

        school = db.session.get(School, resource_school_id)
        if not school:
            raise ValueError(f"School with ID {resource_school_id} not found.")

        is_super = AuthorizationService.is_super_admin(user)
        if is_super:
            if school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")
            return school

        if user.school_id != resource_school_id:
            raise PermissionError("User does not have permission to access resources from another school.")

        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

        return school

