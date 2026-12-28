from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.academic_session import AcademicSession
from app.services.academic.session_service import AcademicSessionService
from app.services.auth import TargetSchoolResolver, auth_required

academic_session_bp = Blueprint("academic_session", __name__)


def serialize_academic_session(session: AcademicSession) -> dict:
    return {
        "id": session.id,
        "school_id": session.school_id,
        "name": session.name,
        "start_date": session.start_date.isoformat() if hasattr(session.start_date, "isoformat") else str(session.start_date) if session.start_date else None,
        "end_date": session.end_date.isoformat() if hasattr(session.end_date, "isoformat") else str(session.end_date) if session.end_date else None,
        "is_active": session.is_active,
        "created_at": session.created_at.isoformat() if hasattr(session.created_at, "isoformat") else str(session.created_at) if session.created_at else None,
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


@academic_session_bp.post("/academic/sessions")
@auth_required
def create_academic_session():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    name = data.get("name")
    start_date = data.get("start_date")
    end_date = data.get("end_date")
    explicit_school_id = data.get("school_id")
    if explicit_school_id is not None:
        if isinstance(explicit_school_id, bool) or not isinstance(explicit_school_id, int) or explicit_school_id <= 0:
            return jsonify({"error": "Valid school ID is required."}), 400

    try:
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        session = AcademicSessionService.create_session(
            calling_user=g.current_user,
            school_id=target_school.id,
            name=name,
            start_date=start_date,
            end_date=end_date,
        )
        return jsonify(serialize_academic_session(session)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.get("/academic/sessions")
@auth_required
def list_academic_sessions():
    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        sessions = AcademicSessionService.list_sessions(
            calling_user=g.current_user,
            school_id=target_school.id,
        )
        return jsonify([serialize_academic_session(s) for s in sessions]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.get("/academic/sessions/<int:session_id>")
@auth_required
def get_academic_session(session_id: int):
    try:
        session = AcademicSessionService.get_session(
            calling_user=g.current_user,
            session_id=session_id,
        )
        return jsonify(serialize_academic_session(session)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.patch("/academic/sessions/<int:session_id>")
@auth_required
def update_academic_session(session_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in ("calling_user", "session_id") if k in data]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        session = AcademicSessionService.update_session(
            calling_user=g.current_user,
            session_id=session_id,
            **data,
        )
        return jsonify(serialize_academic_session(session)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.post("/academic/sessions/<int:session_id>/activate")
@auth_required
def activate_academic_session(session_id: int):
    try:
        session = AcademicSessionService.activate_session(
            calling_user=g.current_user,
            session_id=session_id,
        )
        return jsonify(serialize_academic_session(session)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.post("/academic/sessions/<int:session_id>/deactivate")
@auth_required
def deactivate_academic_session(session_id: int):
    try:
        session = AcademicSessionService.deactivate_session(
            calling_user=g.current_user,
            session_id=session_id,
        )
        return jsonify(serialize_academic_session(session)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_session_bp.delete("/academic/sessions/<int:session_id>")
@auth_required
def delete_academic_session(session_id: int):
    try:
        AcademicSessionService.delete_session(
            calling_user=g.current_user,
            session_id=session_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
