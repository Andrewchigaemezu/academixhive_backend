from typing import Union
from flask_jwt_extended import create_access_token
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService


class AuthService:
    MIN_PASSWORD_LENGTH: int = 6
    USER_ACCESS_TOKEN_TYPE: str = "user_access"

    @classmethod
    def authenticate_user(cls, email: str, password: str) -> User:
        """
        Authenticates a user with email and password:
        - Normalizes the email address
        - Finds the user record
        - Rejects missing users, inactive users, or invalid passwords
        - Raises a generic error without revealing account existence
        Returns the authenticated User instance.
        """
        generic_error = "Invalid email or password."

        if not email or not isinstance(email, str) or not password or not isinstance(password, str):
            raise ValueError(generic_error)

        normalized_email = email.strip().lower()
        if not normalized_email:
            raise ValueError(generic_error)

        user = User.query.filter_by(email=normalized_email).first()

        if not user or not user.is_active:
            raise ValueError(generic_error)

        if not check_password_hash(user.password_hash, password):
            raise ValueError(generic_error)

        if not AuthorizationService.is_super_admin(user) and user.school_id is not None:
            if user.school and not user.school.is_active:
                raise PermissionError("School has been deactivated. Contact platform administration.")

        return user

    @classmethod
    def create_access_token(cls, user: Union[User, int]) -> str:
        """
        Creates a JWT access token using Flask-JWT-Extended with
        the authenticated user's database ID as the token identity and
        an explicit token_type='user_access' purpose claim.
        Returns the encoded JWT access token string.
        """
        user_id = user.id if isinstance(user, User) else user
        return create_access_token(
            identity=str(user_id),
            additional_claims={"token_type": cls.USER_ACCESS_TOKEN_TYPE},
        )

    @classmethod
    def get_authenticated_user_context(cls, user: Union[User, int]) -> dict:
        """
        Builds the authoritative user context for authentication and session hydration.
        Returns account info, active school-scoped roles, and effective permissions.
        """
        if not user:
            raise ValueError("User is required.")

        user_obj = user if isinstance(user, User) else db.session.get(User, user)
        if not user_obj or not user_obj.is_active:
            raise ValueError("User not found or inactive.")

        roles = AuthorizationService.get_user_roles(user=user_obj)
        permissions = AuthorizationService.get_user_permissions(user=user_obj)

        school_data = None
        if user_obj.school:
            school_data = {
                "id": user_obj.school.id,
                "name": user_obj.school.name,
                "email": user_obj.school.email,
                "phone": user_obj.school.phone,
                "address": user_obj.school.address,
                "is_active": user_obj.school.is_active,
            }

        return {
            "id": user_obj.id,
            "full_name": user_obj.full_name,
            "email": user_obj.email,
            "phone": user_obj.phone,
            "school_id": user_obj.school_id,
            "school": school_data,
            "roles": roles,
            "permissions": permissions,
            "must_change_password": user_obj.must_change_password,
        }

    @classmethod
    def change_password(
        cls,
        user: Union[User, int],
        current_password: str,
        new_password: str,
    ) -> User:
        """
        Updates the password for an authenticated user:
        - Resolves and verifies that the user is active.
        - Validates that current_password and new_password are non-empty strings.
        - Enforces the minimum password length requirement.
        - Coordinates with concurrent credential operations by acquiring an exclusive
          row lock (FOR UPDATE) and populating existing session state from the database.
        - Verifies that current_password matches user's fresh database password_hash.
        - Rejects new_password if it matches the current password via hash verification.
        - Hashes new_password and updates password_hash.
        - Sets must_change_password = False in the same transaction.
        - Commits atomically, rolling back on failure.
        - Returns the updated User instance.
        """
        if not user:
            raise ValueError("User is required.")

        if not current_password or not isinstance(current_password, str):
            raise ValueError("Current password is required.")

        if not new_password or not isinstance(new_password, str):
            raise ValueError("New password is required.")

        if len(new_password) < cls.MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"Password must be at least {cls.MIN_PASSWORD_LENGTH} characters long."
            )

        user_id = user.id if isinstance(user, User) else user
        if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
            raise ValueError("User not found or inactive.")

        try:
            user_obj = (
                User.query.filter_by(id=user_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not user_obj or not user_obj.is_active:
                raise ValueError("User not found or inactive.")

            if not check_password_hash(user_obj.password_hash, current_password):
                raise ValueError("Invalid current password.")

            if check_password_hash(user_obj.password_hash, new_password):
                raise ValueError("New password cannot be the same as the current password.")

            new_password_hash = generate_password_hash(new_password)

            user_obj.password_hash = new_password_hash
            user_obj.must_change_password = False
            db.session.add(user_obj)
            db.session.commit()
            return user_obj
        except Exception:
            db.session.rollback()
            raise
