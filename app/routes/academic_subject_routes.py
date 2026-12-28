from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.subject import Subject
from app.services.academic.subject_service import SubjectService
from app.services.auth import TargetSchoolResolver, auth_required

academic_subject_bp = Blueprint("academic_subject", __name__)


def serialize_subject(subject: Subject) -> dict:
    return {
        "id": subject.id,
        "school_id": subject.school_id,
        "name": subject.name,
        "code": subject.code,
        "is_active": subject.is_active,
        "created_at": (
            subject.created_at.isoformat()
            if hasattr(subject.created_at, "isoformat")
            else str(subject.created_at) if subject.created_at else None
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


@academic_subject_bp.post("/academic/subjects")
@auth_required
def create_subject():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    name = data.get("name")
    code = data.get("code")
    explicit_school_id = data.get("school_id")
    if explicit_school_id is not None:
        if isinstance(explicit_school_id, bool) or not isinstance(explicit_school_id, int) or explicit_school_id <= 0:
            return jsonify({"error": "Valid school ID is required."}), 400

    try:
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        subject = SubjectService.create_subject(
            calling_user=g.current_user,
            school_id=target_school.id,
            name=name,
            code=code,
        )
        return jsonify(serialize_subject(subject)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_subject_bp.get("/academic/subjects")
@auth_required
def list_subjects():
    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        subjects = SubjectService.list_subjects(
            calling_user=g.current_user,
            school_id=target_school.id,
        )
        return jsonify([serialize_subject(s) for s in subjects]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_subject_bp.get("/academic/subjects/<int:subject_id>")
@auth_required
def get_subject(subject_id: int):
    try:
        subject = SubjectService.get_subject(
            calling_user=g.current_user,
            subject_id=subject_id,
        )
        return jsonify(serialize_subject(subject)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_subject_bp.patch("/academic/subjects/<int:subject_id>")
@auth_required
def update_subject(subject_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in data if k not in ("name", "code")]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        subject = SubjectService.update_subject(
            calling_user=g.current_user,
            subject_id=subject_id,
            **data,
        )
        return jsonify(serialize_subject(subject)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_subject_bp.delete("/academic/subjects/<int:subject_id>")
@auth_required
def delete_subject(subject_id: int):
    try:
        SubjectService.delete_subject(
            calling_user=g.current_user,
            subject_id=subject_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
