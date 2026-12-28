from flask import Blueprint, g, jsonify, request

from app.models.form_teacher_assignment import FormTeacherAssignment
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.auth import auth_required

form_teacher_bp = Blueprint("form_teacher", __name__)


def serialize_form_teacher_assignment(assignment: FormTeacherAssignment) -> dict:
    data = {
        "id": assignment.id,
        "teacher_id": assignment.teacher_id,
        "school_class_id": assignment.school_class_id,
        "academic_term_id": assignment.academic_term_id,
        "is_portfolio": assignment.is_portfolio,
        "is_active": assignment.is_active,
        "created_at": (
            assignment.created_at.isoformat()
            if hasattr(assignment.created_at, "isoformat")
            else str(assignment.created_at) if assignment.created_at else None
        ),
    }

    if hasattr(assignment, "school_class") and assignment.school_class:
        sc = assignment.school_class
        data["class"] = {
            "id": sc.id,
            "level": sc.level,
            "arm": sc.arm,
            "class_name": f"{sc.level} {sc.arm}".strip(),
        }
        data["class_name"] = f"{sc.level} {sc.arm}".strip()

    if hasattr(assignment, "academic_term") and assignment.academic_term:
        at = assignment.academic_term
        data["term"] = {
            "id": at.id,
            "name": at.name,
            "term_number": at.term_number,
        }
        data["term_name"] = at.name
        sess = getattr(at, "academic_session", None)
        if not sess and hasattr(assignment, "school_class") and assignment.school_class:
            sess = getattr(assignment.school_class, "academic_session", None)
        if sess:
            data["academic_session"] = {
                "id": sess.id,
                "name": sess.name,
            }
            data["academic_session_id"] = sess.id
            data["session_name"] = sess.name

    return data


@form_teacher_bp.get("/academic/form-teachers")
@auth_required
def list_form_teachers_by_teacher():
    """
    Lists FormTeacherAssignment records for a specific teacher.
    Canonical path: GET /api/academic/form-teachers?teacher_id=<teacher_id>
    Supported query parameters:
      - teacher_id: Required positive integer identifying the teacher.
      - is_active: Optional boolean ('true' or 'false') filter.
    """
    allowed_params = {"teacher_id", "is_active"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    if "teacher_id" not in request.args:
        return jsonify({"error": "teacher_id query parameter is required."}), 400

    raw_teacher_id = request.args.get("teacher_id", "").strip()
    try:
        teacher_id = int(raw_teacher_id)
        if teacher_id <= 0:
            raise ValueError()
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid value for teacher_id query parameter. Expected a positive integer."}), 400

    is_active = None
    if "is_active" in request.args:
        normalized = request.args.get("is_active", "").strip().lower()
        if normalized == "true":
            is_active = True
        elif normalized == "false":
            is_active = False
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true' or 'false'."}), 400

    try:
        assignments = FormTeacherService.list_form_teachers_by_teacher(
            calling_user=g.current_user,
            teacher_id=teacher_id,
            is_active=is_active,
        )
        return jsonify([serialize_form_teacher_assignment(a) for a in assignments]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@form_teacher_bp.post("/academic/form-teachers")
@auth_required
def assign_form_teacher():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in data if k not in ("teacher_id", "school_class_id", "academic_term_id", "is_portfolio")]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    teacher_id = data.get("teacher_id")
    school_class_id = data.get("school_class_id")
    academic_term_id = data.get("academic_term_id")
    is_portfolio = data.get("is_portfolio", False)
    if is_portfolio is None:
        return jsonify({"error": "is_portfolio cannot be null."}), 400

    try:
        assignment = FormTeacherService.assign_form_teacher(
            calling_user=g.current_user,
            teacher_id=teacher_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            is_portfolio=is_portfolio,
        )
        return jsonify(serialize_form_teacher_assignment(assignment)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@form_teacher_bp.get("/academic/classes/<int:school_class_id>/form-teachers/<int:academic_term_id>")
@auth_required
def list_form_teachers(school_class_id: int, academic_term_id: int):
    is_active_param = request.args.get("is_active")
    is_active = None

    if is_active_param is not None:
        normalized = is_active_param.strip().lower()
        if normalized == "true":
            is_active = True
        elif normalized == "false":
            is_active = False
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true' or 'false'."}), 400

    try:
        assignments = FormTeacherService.list_form_teachers(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            is_active=is_active,
        )
        return jsonify([serialize_form_teacher_assignment(a) for a in assignments]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@form_teacher_bp.get("/academic/form-teachers/<int:assignment_id>")
@auth_required
def get_form_teacher_assignment(assignment_id: int):
    try:
        assignment = FormTeacherService.get_form_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
        )
        return jsonify(serialize_form_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@form_teacher_bp.patch("/academic/form-teachers/<int:assignment_id>")
@auth_required
def update_form_teacher_assignment(assignment_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    if not data:
        return jsonify({"error": "Request body cannot be empty."}), 400

    disallowed_keys = [k for k in data if k not in ("is_portfolio", "is_active")]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    update_kwargs = {}

    if "is_portfolio" in data:
        val = data["is_portfolio"]
        if val is None or not isinstance(val, bool):
            return jsonify({"error": "is_portfolio must be a boolean."}), 400
        update_kwargs["is_portfolio"] = val

    if "is_active" in data:
        val = data["is_active"]
        if val is None or not isinstance(val, bool):
            return jsonify({"error": "is_active must be a boolean."}), 400
        update_kwargs["is_active"] = val

    try:
        assignment = FormTeacherService.update_form_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
            **update_kwargs,
        )
        return jsonify(serialize_form_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@form_teacher_bp.delete("/academic/form-teachers/<int:assignment_id>")
@auth_required
def remove_form_teacher_assignment(assignment_id: int):
    try:
        assignment = FormTeacherService.remove_form_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
        )
        return jsonify(serialize_form_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
