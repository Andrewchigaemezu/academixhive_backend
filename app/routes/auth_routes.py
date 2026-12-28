from flask import Blueprint, g, jsonify, request
from app.services.auth.auth_service import AuthService
from app.services.auth.password_reset_service import PasswordResetService
from app.services.auth.staff_management_service import StaffManagementService
from app.services.auth.decorators import auth_required
from app.integrations.ses import EmailDeliveryError

auth_bp = Blueprint("auth", __name__)


@auth_bp.post("/auth/login")
def login():
    """
    POST /auth/login
    Authenticates user with email and password, returning JWT access token and authoritative user context.
    """
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid email or password"}), 400

    email = data.get("email")
    password = data.get("password")

    if (
        not email
        or not isinstance(email, str)
        or not email.strip()
        or not password
        or not isinstance(password, str)
    ):
        return jsonify({"error": "Invalid email or password"}), 400

    try:
        user = AuthService.authenticate_user(email=email, password=password)
        access_token = AuthService.create_access_token(user=user)
        user_context = AuthService.get_authenticated_user_context(user=user)

        return jsonify({
            "access_token": access_token,
            "user": user_context,
        }), 200

    except PermissionError as e:
        return jsonify({"error": str(e), "code": "SCHOOL_DEACTIVATED"}), 403
    except ValueError:
        return jsonify({"error": "Invalid email or password"}), 401


@auth_bp.get("/auth/me")
@auth_required
def get_current_user():
    """
    GET /auth/me
    Returns the currently authenticated user's authoritative account, role, permission,
    and tenant context for frontend session hydration.
    """
    user_context = AuthService.get_authenticated_user_context(user=g.current_user)
    return jsonify({
        "user": user_context,
    }), 200


@auth_bp.patch("/auth/me")
@auth_required
def update_current_user():
    """
    PATCH /api/auth/me
    Updates personal profile fields (full_name, phone) for the currently authenticated user.
    """
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"full_name", "phone"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if not data:
        return jsonify({"error": "Request body must contain at least one field to update."}), 400

    full_name = (
        data["full_name"]
        if "full_name" in data
        else StaffManagementService.UNSET
    )

    phone = (
        data["phone"]
        if "phone" in data
        else StaffManagementService.UNSET
    )

    try:
        updated_user = StaffManagementService.update_staff_profile(
            calling_user=g.current_user,
            target_user_id=g.current_user.id,
            full_name=full_name,
            phone=phone,
            is_self_service=True,
        )
        user_context = AuthService.get_authenticated_user_context(user=updated_user)
        return jsonify({
            "user": user_context,
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        err_msg = str(e)
        if "not found" in err_msg.lower():
            return jsonify({"error": err_msg}), 404
        return jsonify({"error": err_msg}), 400


@auth_bp.post("/auth/forgot-password")
def forgot_password():
    """
    POST /api/auth/forgot-password
    Initiates password recovery. Discards plaintext code and returns generic success response.
    """
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"email"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    email = data.get("email")
    if not email or not isinstance(email, str) or not email.strip():
        return jsonify({"error": "Email is required."}), 400

    try:
        PasswordResetService.request_password_reset(email=email)
    except EmailDeliveryError:
        # Preserve account-enumeration protection: do not reveal delivery failure or account existence
        pass

    return jsonify({
        "message": "If an account is associated with this email, a recovery code has been sent."
    }), 200


@auth_bp.post("/auth/reset-password")
def reset_password():
    """
    POST /api/auth/reset-password
    Resets user password using a verified recovery code.
    """
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"email", "code", "new_password"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    email = data.get("email")
    code = data.get("code")
    new_password = data.get("new_password")

    if not email or not isinstance(email, str) or not email.strip():
        return jsonify({"error": "Email is required."}), 400

    if not code or not isinstance(code, str) or not str(code).strip():
        return jsonify({"error": "Verification code is required."}), 400

    if not new_password or not isinstance(new_password, str):
        return jsonify({"error": "New password is required."}), 400

    try:
        PasswordResetService.reset_password(
            email=email,
            code=code,
            new_password=new_password,
        )
        return jsonify({
            "message": "Password reset successfully."
        }), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@auth_bp.post("/auth/change-password")
@auth_required
def change_password():
    """
    POST /api/auth/change-password
    Changes the authenticated user's password and clears must_change_password.
    """
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"current_password", "new_password"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    current_password = data.get("current_password")
    new_password = data.get("new_password")

    if not current_password or not isinstance(current_password, str):
        return jsonify({"error": "Current password is required."}), 400

    if not new_password or not isinstance(new_password, str):
        return jsonify({"error": "New password is required."}), 400

    try:
        updated_user = AuthService.change_password(
            user=g.current_user,
            current_password=current_password,
            new_password=new_password,
        )
        user_context = AuthService.get_authenticated_user_context(user=updated_user)
        return jsonify({
            "message": "Password changed successfully.",
            "user": user_context,
        }), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

