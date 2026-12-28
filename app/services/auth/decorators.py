from functools import wraps
from typing import Any, Callable
from flask import g, jsonify, request
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request
from flask_jwt_extended.exceptions import JWTExtendedException
from jwt.exceptions import PyJWTError

from app.extensions import db
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService

PASSWORD_CHANGE_EXEMPT_ENDPOINTS = {
    "auth.get_current_user",
    "auth.change_password",
}


def _check_password_change_restriction(user: User):
    if user.must_change_password and request.endpoint not in PASSWORD_CHANGE_EXEMPT_ENDPOINTS:
        return jsonify({
            "error": "Password change required before accessing this resource.",
            "code": "PASSWORD_CHANGE_REQUIRED",
        }), 403
    return None


def _check_school_active_restriction(user: User):
    if not AuthorizationService.is_super_admin(user) and user.school_id is not None:
        if not user.school or not user.school.is_active:
            return jsonify({
                "error": "School has been deactivated. Contact platform administration.",
                "code": "SCHOOL_DEACTIVATED",
            }), 403
    return None


def permission_required(permission_name: str) -> Callable:
    """
    Decorator that enforces JWT authentication and RBAC permission verification.

    - Verifies the request contains a valid JWT using Flask-JWT-Extended.
    - Retrieves the user ID from the token identity and loads the active User.
    - Rejects missing, deleted, or inactive users with 401 Unauthorized.
    - Enforces mandatory password change restriction before checking permissions.
    - Enforces active school status for tenant users.
    - Checks whether the user has the required permission via AuthorizationService.has_permission().
    - Rejects unauthorized users with 403 Forbidden.
    - Stores the authenticated user in Flask's request-scoped `g.current_user`.
    - Executes the decorated endpoint function.
    """
    def decorator(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                verify_jwt_in_request()
            except (JWTExtendedException, PyJWTError) as e:
                return jsonify({"error": str(e) or "Authentication required."}), 401

            identity = get_jwt_identity()
            if identity is None:
                return jsonify({"error": "Authentication required."}), 401

            try:
                user_id = int(identity)
            except (ValueError, TypeError):
                return jsonify({"error": "Invalid token identity."}), 401

            user = db.session.get(User, user_id)
            if not user or not user.is_active:
                return jsonify({"error": "Authentication required."}), 401

            restriction_response = _check_password_change_restriction(user)
            if restriction_response is not None:
                return restriction_response

            school_restriction_response = _check_school_active_restriction(user)
            if school_restriction_response is not None:
                return school_restriction_response

            if not AuthorizationService.has_permission(user=user, permission_name=permission_name):
                return jsonify({"error": f"Forbidden: '{permission_name}' permission required."}), 403

            g.current_user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def auth_required(fn: Callable) -> Callable:
    """
    Decorator that enforces JWT authentication and resolves active User into g.current_user
    without performing static permission checks, delegating authorization to the service layer.
    """
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            verify_jwt_in_request()
        except (JWTExtendedException, PyJWTError) as e:
            return jsonify({"error": str(e) or "Authentication required."}), 401

        identity = get_jwt_identity()
        if identity is None:
            return jsonify({"error": "Authentication required."}), 401

        try:
            user_id = int(identity)
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid token identity."}), 401

        user = db.session.get(User, user_id)
        if not user or not user.is_active:
            return jsonify({"error": "Authentication required."}), 401

        restriction_response = _check_password_change_restriction(user)
        if restriction_response is not None:
            return restriction_response

        school_restriction_response = _check_school_active_restriction(user)
        if school_restriction_response is not None:
            return school_restriction_response

        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper

