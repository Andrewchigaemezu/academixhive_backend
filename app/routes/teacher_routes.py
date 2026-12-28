from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.user import User
from app.services.academic.teacher_service import TeacherService
from app.services.auth.decorators import auth_required
from app.services.auth.target_school_resolver import TargetSchoolResolver

teacher_bp = Blueprint("teacher", __name__)


def serialize_teacher(user: User) -> dict:
    """
    Serializes teacher identity information.
    Excludes sensitive credentials, internal tokens, and assignment details.
    """
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "school_id": user.school_id,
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


@teacher_bp.get("/teachers")
@auth_required
def list_teachers():
    """
    Lists real teacher records (User records with TEACHER role) for a school.
    Canonical path: GET /api/teachers
    Supported query parameters:
      - school_id: Required for SUPER_ADMIN; optional for school-bound users.
      - is_active: Optional boolean ('true' or 'false') filter.
    """
    allowed_params = {"school_id", "is_active"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    is_active_val = None
    if "is_active" in request.args:
        raw_active = request.args.get("is_active", "").strip().lower()
        if raw_active == "true":
            is_active_val = True
        elif raw_active == "false":
            is_active_val = False
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true' or 'false'."}), 400

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        teachers = TeacherService.list_teachers(
            calling_user=g.current_user,
            school_id=target_school.id,
            is_active=is_active_val,
        )
        return jsonify([serialize_teacher(t) for t in teachers]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@teacher_bp.get("/teachers/<int:teacher_id>")
@auth_required
def get_teacher(teacher_id: int):
    """
    Retrieves a single real teacher identity record by ID.
    Canonical path: GET /api/teachers/<int:teacher_id>
    Supported query parameters:
      - school_id: Required for SUPER_ADMIN; optional for school-bound users.
    """
    allowed_params = {"school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        teacher = TeacherService.get_teacher(
            calling_user=g.current_user,
            school_id=target_school.id,
            teacher_id=teacher_id,
        )
        if not teacher:
            return jsonify({"error": f"Teacher with ID {teacher_id} not found."}), 404

        return jsonify(serialize_teacher(teacher)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@teacher_bp.get("/academic/teachers/me/assignments")
@auth_required
def get_my_assignments():
    """
    Retrieves active form teacher and subject teacher assignments for the authenticated teacher.
    Canonical path: GET /api/academic/teachers/me/assignments

    Constraints:
    - Enforces JWT authentication (@auth_required).
    - Derives teacher identity exclusively from g.current_user.id.
    - Rejects query parameters and request bodies.
    - Enforces tenant isolation and TEACHER role verification in the service layer.
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        data = TeacherService.get_my_assignments(calling_user=g.current_user)
        return jsonify(data), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

