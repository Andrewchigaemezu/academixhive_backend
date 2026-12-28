from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.school_class import SchoolClass
from app.services.academic.class_service import SchoolClassService
from app.services.auth.decorators import auth_required
from app.services.auth.target_school_resolver import TargetSchoolResolver

academic_class_bp = Blueprint("academic_class", __name__)


def serialize_school_class(school_class: SchoolClass) -> dict:
    return {
        "id": school_class.id,
        "school_id": school_class.school_id,
        "academic_session_id": school_class.academic_session_id,
        "level": school_class.level,
        "arm": school_class.arm,
        "created_at": (
            school_class.created_at.isoformat()
            if hasattr(school_class.created_at, "isoformat")
            else str(school_class.created_at) if school_class.created_at else None
        ),
    }


def _parse_int_query_param(param_name: str) -> Optional[int]:
    val = request.args.get(param_name)
    if val is None:
        return None
    val_str = val.strip()
    if not val_str:
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")
    try:
        parsed = int(val_str)
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")


@academic_class_bp.post("/academic/classes")
@auth_required
def create_class():
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"academic_session_id", "level", "arm", "school_id"}
    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed))}"}), 400

    academic_session_id = data.get("academic_session_id")
    if academic_session_id is None:
        return jsonify({"error": "academic_session_id is required."}), 400
    if isinstance(academic_session_id, bool) or not isinstance(academic_session_id, int) or academic_session_id <= 0:
        return jsonify({"error": "Valid academic session ID is required."}), 400

    level = data.get("level")
    arm = data.get("arm")
    explicit_school_id = data.get("school_id")
    if explicit_school_id is not None:
        if isinstance(explicit_school_id, bool) or not isinstance(explicit_school_id, int) or explicit_school_id <= 0:
            return jsonify({"error": "Valid school ID is required."}), 400

    try:
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        school_class = SchoolClassService.create_class(
            calling_user=g.current_user,
            school_id=target_school.id,
            academic_session_id=academic_session_id,
            level=level,
            arm=arm,
        )
        return jsonify(serialize_school_class(school_class)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_class_bp.get("/academic/classes")
@auth_required
def list_classes():
    allowed_params = {"academic_session_id", "school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    if "academic_session_id" not in request.args:
        return jsonify({"error": "academic_session_id query parameter is required."}), 400

    try:
        academic_session_id = _parse_int_query_param("academic_session_id")
        if academic_session_id is None:
            return jsonify({"error": "academic_session_id query parameter is required."}), 400

        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        classes = SchoolClassService.list_classes(
            calling_user=g.current_user,
            school_id=target_school.id,
            academic_session_id=academic_session_id,
        )
        return jsonify([serialize_school_class(c) for c in classes]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_class_bp.get("/academic/classes/<int:school_class_id>")
@auth_required
def get_class(school_class_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    try:
        school_class = SchoolClassService.get_class(
            calling_user=g.current_user,
            school_class_id=school_class_id,
        )
        return jsonify(serialize_school_class(school_class)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_class_bp.patch("/academic/classes/<int:school_class_id>")
@auth_required
def update_class(school_class_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in data if k not in ("level", "arm")]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        school_class = SchoolClassService.update_class(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            **data,
        )
        return jsonify(serialize_school_class(school_class)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_class_bp.delete("/academic/classes/<int:school_class_id>")
@auth_required
def delete_class(school_class_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    try:
        SchoolClassService.delete_class(
            calling_user=g.current_user,
            school_class_id=school_class_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
