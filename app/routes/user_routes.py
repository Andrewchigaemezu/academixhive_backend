from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.user import User
from app.services.auth.decorators import auth_required
from app.services.auth.staff_management_service import StaffManagementService
from app.services.auth.staff_provisioning_service import StaffProvisioningService

user_bp = Blueprint("user", __name__)


ROLE_PRIORITY = {
    "SUPER_ADMIN": 1,
    "PRINCIPAL": 2,
    "ICT_ADMIN": 3,
    "TEACHER": 4,
}


def serialize_user(user: User) -> dict:
    """
    Serializes user information for API responses.
    Excludes sensitive credentials, password hashes, and internal secrets.
    Derives the canonical assigned role name from user.user_roles:
    - For a platform-level user (school_id is None), includes SUPER_ADMIN only when
      UserRole.school_id is None.
    - For a school-bound user, includes only roles assigned to that user's own School,
      excluding SUPER_ADMIN.
    - Deduplicates roles.
    - Deterministically orders multiple roles by system authority hierarchy
      (SUPER_ADMIN > PRINCIPAL > ICT_ADMIN > TEACHER), picking the highest-priority
      role as the primary `role`.
    """
    role_name = None
    assigned_roles = []
    if user.user_roles:
        valid_roles = set()
        for ur in user.user_roles:
            if not ur.role:
                continue
            r_name = ur.role.name
            if user.school_id is None:
                if ur.school_id is None and r_name == "SUPER_ADMIN":
                    valid_roles.add(r_name)
            else:
                if ur.school_id == user.school_id and r_name != "SUPER_ADMIN":
                    valid_roles.add(r_name)

        assigned_roles = sorted(valid_roles, key=lambda r: (ROLE_PRIORITY.get(r, 99), r))
        role_name = assigned_roles[0] if assigned_roles else None

    school_data = None
    if user.school:
        school_data = {
            "id": user.school.id,
            "name": user.school.name,
            "email": user.school.email,
            "phone": user.school.phone,
            "address": user.school.address,
        }

    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "role": role_name,
        "roles": assigned_roles,
        "school_id": user.school_id,
        "school": school_data,
        "is_active": user.is_active,
    }


def _parse_int_query_param(param_name: str) -> Optional[int]:
    val = request.args.get(param_name)
    if val is None:
        return None
    val_str = val.strip()
    if not val_str:
        return None
    try:
        parsed = int(val_str)
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")


@user_bp.post("/users")
@auth_required
def provision_user():
    """
    POST /api/users
    Administrative staff account provisioning endpoint.
    Permitted roles:
      - SUPER_ADMIN: can create PRINCIPAL, ICT_ADMIN, TEACHER (explicit school_id required)
      - PRINCIPAL: can create ICT_ADMIN, TEACHER (in their own school)
      - ICT_ADMIN: can create TEACHER (in their own school)
    """
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "school_id",
        "role",
        "full_name",
        "email",
        "phone",
        "password",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    full_name = data.get("full_name")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role")
    phone = data.get("phone")
    school_id = data.get("school_id")

    try:
        user = StaffProvisioningService.provision_staff(
            calling_user=g.current_user,
            full_name=full_name,
            email=email,
            password=password,
            role_name=role,
            school_id=school_id,
            phone=phone,
        )
        return jsonify(serialize_user(user)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@user_bp.get("/users")
@auth_required
def list_users():
    """
    GET /api/users
    Lists staff accounts visible to the authenticated user.
    Supported query parameters:
      - school_id: Required for SUPER_ADMIN; optional for school-bound users (must match own school).
      - role: Optional staff role filter ('PRINCIPAL', 'ICT_ADMIN', 'TEACHER').
      - is_active: Optional boolean ('true', 'false', 'all'). Defaults to 'true' (active staff).
    """
    allowed_params = {"school_id", "role", "is_active"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    try:
        explicit_school_id = _parse_int_query_param("school_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    role_filter = request.args.get("role")
    if role_filter is not None:
        role_filter = role_filter.strip()
        if not role_filter:
            return jsonify({"error": "Role parameter cannot be empty."}), 400

    is_active_val = True  # Operational staff lists default to active accounts
    if "is_active" in request.args:
        raw_active = request.args.get("is_active", "").strip().lower()
        if raw_active == "true":
            is_active_val = True
        elif raw_active == "false":
            is_active_val = False
        elif raw_active == "all":
            is_active_val = None
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true', 'false', or 'all'."}), 400

    try:
        users = StaffManagementService.list_staff(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
            role=role_filter,
            is_active=is_active_val,
        )
        return jsonify([serialize_user(u) for u in users]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@user_bp.get("/users/<int:user_id>")
@auth_required
def get_user(user_id: int):
    """
    GET /api/users/<int:user_id>
    Retrieves a single staff account by ID visible to the caller.
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        user = StaffManagementService.get_staff(
            calling_user=g.current_user,
            user_id=user_id,
        )
        return jsonify(serialize_user(user)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        err_msg = str(e)
        if "not found" in err_msg.lower():
            return jsonify({"error": err_msg}), 404
        return jsonify({"error": err_msg}), 400


@user_bp.patch("/users/<int:user_id>")
@auth_required
def update_user(user_id: int):
    """
    PATCH /api/users/<int:user_id>
    Administrative staff profile update endpoint.
    Permits updating full_name and phone for eligible staff accounts.
    Enforces manage_users permission, school tenant isolation, and directional RBAC authority.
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
            target_user_id=user_id,
            full_name=full_name,
            phone=phone,
            is_self_service=False,
        )
        return jsonify(serialize_user(updated_user)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        err_msg = str(e)
        if "not found" in err_msg.lower():
            return jsonify({"error": err_msg}), 404
        return jsonify({"error": err_msg}), 400


@user_bp.post("/users/<int:user_id>/deactivate")
@auth_required
def deactivate_user(user_id: int):
    """
    POST /api/users/<int:user_id>/deactivate
    Deactivates an eligible staff account and closes active teacher assignments.
    """
    try:
        user = StaffManagementService.deactivate_staff(
            calling_user=g.current_user,
            user_id=user_id,
        )
        return jsonify(serialize_user(user)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        err_msg = str(e)
        if "not found" in err_msg.lower():
            return jsonify({"error": err_msg}), 404
        return jsonify({"error": err_msg}), 400


@user_bp.post("/users/<int:user_id>/reactivate")
@auth_required
def reactivate_user(user_id: int):
    """
    POST /api/users/<int:user_id>/reactivate
    Reactivates an eligible deactivated staff account without restoring assignments.
    """
    try:
        user = StaffManagementService.reactivate_staff(
            calling_user=g.current_user,
            user_id=user_id,
        )
        return jsonify(serialize_user(user)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        err_msg = str(e)
        if "not found" in err_msg.lower():
            return jsonify({"error": err_msg}), 404
        return jsonify({"error": err_msg}), 400
