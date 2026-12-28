from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.decorators import auth_required

subject_teacher_bp = Blueprint("subject_teacher", __name__)


def serialize_subject_teacher_assignment(assignment: SubjectTeacherAssignment) -> dict:
    return {
        "id": assignment.id,
        "teacher_id": assignment.teacher_id,
        "subject_id": assignment.subject_id,
        "school_class_id": assignment.school_class_id,
        "academic_term_id": assignment.academic_term_id,
        "is_active": assignment.is_active,
        "created_at": (
            assignment.created_at.isoformat()
            if hasattr(assignment.created_at, "isoformat")
            else str(assignment.created_at)
            if assignment.created_at
            else None
        ),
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


@subject_teacher_bp.post("/academic/subject-teacher-assignments")
@subject_teacher_bp.post("/academic/subject-teachers")
@auth_required
def assign_subject_teacher():
    """
    Creates or reactivates a SubjectTeacherAssignment record.
    Canonical path: POST /api/academic/subject-teacher-assignments
    Alias path: POST /api/academic/subject-teachers
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"teacher_id", "subject_id", "school_class_id", "academic_term_id"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    required_fields = ["teacher_id", "subject_id", "school_class_id", "academic_term_id"]
    for field in required_fields:
        if field not in data or data[field] is None:
            return jsonify({"error": f"{field} is required."}), 400

    teacher_id = data.get("teacher_id")
    subject_id = data.get("subject_id")
    school_class_id = data.get("school_class_id")
    academic_term_id = data.get("academic_term_id")

    try:
        assignment = SubjectTeacherService.assign_subject_teacher(
            calling_user=g.current_user,
            teacher_id=teacher_id,
            subject_id=subject_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )
        return jsonify(serialize_subject_teacher_assignment(assignment)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@subject_teacher_bp.get("/academic/subject-teacher-assignments")
@subject_teacher_bp.get("/academic/subject-teachers")
@auth_required
def list_subject_teacher_assignments():
    """
    Lists SubjectTeacherAssignment records with optional query filters.
    Canonical path: GET /api/academic/subject-teacher-assignments
    Alias path: GET /api/academic/subject-teachers
    """
    allowed_params = {
        "school_class_id",
        "subject_id",
        "academic_term_id",
        "teacher_id",
        "is_active",
    }
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    filter_kwargs = {}

    try:
        school_class_id = _parse_int_query_param("school_class_id")
        if school_class_id is not None:
            filter_kwargs["school_class_id"] = school_class_id

        subject_id = _parse_int_query_param("subject_id")
        if subject_id is not None:
            filter_kwargs["subject_id"] = subject_id

        academic_term_id = _parse_int_query_param("academic_term_id")
        if academic_term_id is not None:
            filter_kwargs["academic_term_id"] = academic_term_id

        teacher_id = _parse_int_query_param("teacher_id")
        if teacher_id is not None:
            filter_kwargs["teacher_id"] = teacher_id
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    is_active_param = request.args.get("is_active")
    if is_active_param is not None:
        normalized = is_active_param.strip().lower()
        if normalized == "true":
            filter_kwargs["is_active"] = True
        elif normalized == "false":
            filter_kwargs["is_active"] = False
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true' or 'false'."}), 400

    try:
        assignments = SubjectTeacherService.list_subject_teacher_assignments(
            calling_user=g.current_user,
            **filter_kwargs,
        )
        return jsonify([serialize_subject_teacher_assignment(a) for a in assignments]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@subject_teacher_bp.get("/academic/subject-teacher-assignments/<int:assignment_id>")
@subject_teacher_bp.get("/academic/subject-teachers/<int:assignment_id>")
@auth_required
def get_subject_teacher_assignment(assignment_id: int):
    """
    Retrieves a single SubjectTeacherAssignment record by assignment ID.
    Canonical path: GET /api/academic/subject-teacher-assignments/<assignment_id>
    Alias path: GET /api/academic/subject-teachers/<assignment_id>
    """
    try:
        assignment = SubjectTeacherService.get_subject_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
        )
        return jsonify(serialize_subject_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@subject_teacher_bp.patch("/academic/subject-teacher-assignments/<int:assignment_id>")
@subject_teacher_bp.patch("/academic/subject-teachers/<int:assignment_id>")
@auth_required
def update_subject_teacher_assignment(assignment_id: int):
    """
    Updates the is_active status of a SubjectTeacherAssignment record.
    Canonical path: PATCH /api/academic/subject-teacher-assignments/<assignment_id>
    Alias path: PATCH /api/academic/subject-teachers/<assignment_id>
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    if not data:
        return jsonify({"error": "Request body cannot be empty."}), 400

    disallowed_keys = [k for k in data if k != "is_active"]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    if "is_active" not in data:
        return jsonify({"error": "is_active is required."}), 400

    val = data.get("is_active")
    if val is None or not isinstance(val, bool):
        return jsonify({"error": "is_active must be a boolean."}), 400

    try:
        assignment = SubjectTeacherService.update_subject_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
            is_active=val,
        )
        return jsonify(serialize_subject_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@subject_teacher_bp.post("/academic/subject-teacher-assignments/<int:assignment_id>/reassign")
@subject_teacher_bp.post("/academic/subject-teachers/<int:assignment_id>/reassign")
@auth_required
def reassign_subject_teacher(assignment_id: int):
    """
    Reassigns a SubjectTeacherAssignment to a new teacher while preserving history.
    Canonical path: POST /api/academic/subject-teacher-assignments/<assignment_id>/reassign
    Alias path: POST /api/academic/subject-teachers/<assignment_id>/reassign
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in data if k != "new_teacher_id"]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "new_teacher_id" not in data:
        return jsonify({"error": "new_teacher_id is required."}), 400

    new_teacher_id = data.get("new_teacher_id")
    if (
        new_teacher_id is None
        or isinstance(new_teacher_id, bool)
        or not isinstance(new_teacher_id, int)
        or new_teacher_id <= 0
    ):
        return jsonify({"error": "new_teacher_id must be a positive integer."}), 400

    try:
        assignment = SubjectTeacherService.reassign_subject_teacher(
            calling_user=g.current_user,
            assignment_id=assignment_id,
            new_teacher_id=new_teacher_id,
        )
        return jsonify(serialize_subject_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@subject_teacher_bp.delete("/academic/subject-teacher-assignments/<int:assignment_id>")
@subject_teacher_bp.delete("/academic/subject-teachers/<int:assignment_id>")
@auth_required
def remove_subject_teacher_assignment(assignment_id: int):
    """
    Deactivates a SubjectTeacherAssignment record (soft-delete).
    Canonical path: DELETE /api/academic/subject-teacher-assignments/<assignment_id>
    Alias path: DELETE /api/academic/subject-teachers/<assignment_id>
    """
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    try:
        assignment = SubjectTeacherService.remove_subject_teacher_assignment(
            calling_user=g.current_user,
            assignment_id=assignment_id,
        )
        return jsonify(serialize_subject_teacher_assignment(assignment)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
