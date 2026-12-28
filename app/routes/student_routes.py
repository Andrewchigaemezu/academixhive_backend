from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.student import Student
from app.services.academic.student_service import StudentService
from app.services.auth import TargetSchoolResolver, auth_required

student_bp = Blueprint("student", __name__)


def serialize_student(student: Student) -> dict:
    return {
        "id": student.id,
        "school_id": student.school_id,
        "registration_number": student.registration_number,
        "surname": student.surname,
        "first_name": student.first_name,
        "other_name": student.other_name,
        "gender": student.gender,
        "date_of_birth": (
            student.date_of_birth.isoformat()
            if hasattr(student.date_of_birth, "isoformat")
            else str(student.date_of_birth)
            if student.date_of_birth
            else None
        ),
        "passport_photo_key": student.passport_photo_key,
        "is_active": student.is_active,
        "created_at": (
            student.created_at.isoformat()
            if hasattr(student.created_at, "isoformat")
            else str(student.created_at)
            if student.created_at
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


@student_bp.post("/academic/students")
@auth_required
def create_student():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "school_id",
        "registration_number",
        "surname",
        "first_name",
        "other_name",
        "gender",
        "date_of_birth",
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
        "passport_photo_key",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    registration_number = data.get("registration_number")
    surname = data.get("surname")
    first_name = data.get("first_name")
    other_name = data.get("other_name")
    gender = data.get("gender")
    date_of_birth = data.get("date_of_birth")
    academic_session_id = data.get("academic_session_id")
    academic_term_id = data.get("academic_term_id")
    school_class_id = data.get("school_class_id")
    passport_photo_key = data.get("passport_photo_key")

    explicit_school_id = data.get("school_id")

    try:
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        student = StudentService.create_student(
            calling_user=g.current_user,
            school_id=target_school.id,
            registration_number=registration_number,
            surname=surname,
            first_name=first_name,
            other_name=other_name,
            gender=gender,
            date_of_birth=date_of_birth,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            passport_photo_key=passport_photo_key,
        )
        return jsonify(serialize_student(student)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.get("/academic/students")
@auth_required
def list_students():
    allowed_params = {
        "school_id",
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
        "is_active",
    }
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    filter_kwargs = {}

    try:
        academic_session_id = _parse_int_query_param("academic_session_id")
        if academic_session_id is not None:
            filter_kwargs["academic_session_id"] = academic_session_id

        academic_term_id = _parse_int_query_param("academic_term_id")
        if academic_term_id is not None:
            filter_kwargs["academic_term_id"] = academic_term_id

        school_class_id = _parse_int_query_param("school_class_id")
        if school_class_id is not None:
            filter_kwargs["school_class_id"] = school_class_id
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    is_active_param = request.args.get("is_active")
    if is_active_param is not None:
        normalized = is_active_param.strip().lower()
        if normalized == "true":
            filter_kwargs["is_active"] = True
        elif normalized == "false":
            filter_kwargs["is_active"] = False
        elif normalized == "all":
            filter_kwargs["is_active"] = "all"
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true', 'false', or 'all'."}), 400

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        students = StudentService.list_students(
            calling_user=g.current_user,
            school_id=target_school.id,
            **filter_kwargs,
        )
        return jsonify([serialize_student(s) for s in students]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.get("/academic/students/<int:student_id>")
@auth_required
def get_student(student_id: int):
    try:
        student = StudentService.get_student(
            calling_user=g.current_user,
            student_id=student_id,
        )
        return jsonify(serialize_student(student)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.patch("/academic/students/<int:student_id>")
@auth_required
def update_student(student_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "surname",
        "first_name",
        "other_name",
        "gender",
        "date_of_birth",
        "passport_photo_key",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        student = StudentService.update_student(
            calling_user=g.current_user,
            student_id=student_id,
            **data,
        )
        return jsonify(serialize_student(student)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.post("/academic/students/<int:student_id>/deactivate")
@auth_required
def deactivate_student(student_id: int):
    try:
        student = StudentService.deactivate_student(
            calling_user=g.current_user,
            student_id=student_id,
        )
        return jsonify(serialize_student(student)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.post("/academic/students/<int:student_id>/reactivate")
@auth_required
def reactivate_student(student_id: int):
    try:
        student = StudentService.reactivate_student(
            calling_user=g.current_user,
            student_id=student_id,
        )
        return jsonify(serialize_student(student)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.post("/academic/students/bulk-deactivate")
@auth_required
def bulk_deactivate_students():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"student_ids", "school_id"}
    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed))}"}), 400

    student_ids = data.get("student_ids")
    if student_ids is None or not isinstance(student_ids, list):
        return jsonify({"error": "student_ids is required and must be a list."}), 400

    school_id = data.get("school_id")
    if school_id is not None and (isinstance(school_id, bool) or not isinstance(school_id, int)):
        return jsonify({"error": "school_id must be an integer if provided."}), 400

    try:
        students = StudentService.bulk_deactivate_students(
            calling_user=g.current_user,
            student_ids=student_ids,
            school_id=school_id,
        )
        return jsonify([serialize_student(s) for s in students]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_bp.post("/academic/students/bulk-reactivate")
@auth_required
def bulk_reactivate_students():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"student_ids", "school_id"}
    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed))}"}), 400

    student_ids = data.get("student_ids")
    if student_ids is None or not isinstance(student_ids, list):
        return jsonify({"error": "student_ids is required and must be a list."}), 400

    school_id = data.get("school_id")
    if school_id is not None and (isinstance(school_id, bool) or not isinstance(school_id, int)):
        return jsonify({"error": "school_id must be an integer if provided."}), 400

    try:
        students = StudentService.bulk_reactivate_students(
            calling_user=g.current_user,
            student_ids=student_ids,
            school_id=school_id,
        )
        return jsonify([serialize_student(s) for s in students]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

