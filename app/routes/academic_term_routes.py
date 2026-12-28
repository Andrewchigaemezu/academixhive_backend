from flask import Blueprint, g, jsonify, request

from app.models.academic_term import AcademicTerm
from app.services.academic.term_service import AcademicTermService
from app.services.auth import auth_required

academic_term_bp = Blueprint("academic_term", __name__)


def serialize_academic_term(term: AcademicTerm) -> dict:
    return {
        "id": term.id,
        "academic_session_id": term.academic_session_id,
        "name": term.name,
        "term_number": term.term_number,
        "start_date": term.start_date.isoformat() if hasattr(term.start_date, "isoformat") else str(term.start_date) if term.start_date else None,
        "end_date": term.end_date.isoformat() if hasattr(term.end_date, "isoformat") else str(term.end_date) if term.end_date else None,
        "is_active": term.is_active,
        "created_at": term.created_at.isoformat() if hasattr(term.created_at, "isoformat") else str(term.created_at) if term.created_at else None,
    }


@academic_term_bp.post("/academic/sessions/<int:academic_session_id>/terms")
@auth_required
def create_academic_term(academic_session_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    name = data.get("name")
    term_number = data.get("term_number")
    start_date = data.get("start_date")
    end_date = data.get("end_date")

    try:
        term = AcademicTermService.create_term(
            calling_user=g.current_user,
            academic_session_id=academic_session_id,
            name=name,
            term_number=term_number,
            start_date=start_date,
            end_date=end_date,
        )
        return jsonify(serialize_academic_term(term)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.get("/academic/sessions/<int:academic_session_id>/terms")
@auth_required
def list_academic_terms(academic_session_id: int):
    try:
        terms = AcademicTermService.list_terms(
            calling_user=g.current_user,
            academic_session_id=academic_session_id,
        )
        return jsonify([serialize_academic_term(t) for t in terms]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.get("/academic/terms/<int:term_id>")
@auth_required
def get_academic_term(term_id: int):
    try:
        term = AcademicTermService.get_term(
            calling_user=g.current_user,
            term_id=term_id,
        )
        return jsonify(serialize_academic_term(term)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.patch("/academic/terms/<int:term_id>")
@auth_required
def update_academic_term(term_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    disallowed_keys = [k for k in ("academic_session_id", "id", "is_active", "created_at", "calling_user", "term_id") if k in data]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        term = AcademicTermService.update_term(
            calling_user=g.current_user,
            term_id=term_id,
            **data,
        )
        return jsonify(serialize_academic_term(term)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.post("/academic/terms/<int:term_id>/activate")
@auth_required
def activate_academic_term(term_id: int):
    try:
        term = AcademicTermService.activate_term(
            calling_user=g.current_user,
            term_id=term_id,
        )
        return jsonify(serialize_academic_term(term)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.post("/academic/terms/<int:term_id>/deactivate")
@auth_required
def deactivate_academic_term(term_id: int):
    try:
        term = AcademicTermService.deactivate_term(
            calling_user=g.current_user,
            term_id=term_id,
        )
        return jsonify(serialize_academic_term(term)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@academic_term_bp.delete("/academic/terms/<int:term_id>")
@auth_required
def delete_academic_term(term_id: int):
    try:
        AcademicTermService.delete_term(
            calling_user=g.current_user,
            term_id=term_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
