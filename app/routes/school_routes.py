from flask import Blueprint, g, jsonify, request

from app.models.school import School
from app.services.academic.school_service import SchoolService
from app.services.auth import auth_required
from app.services.auth.school_access_code_service import ConflictError

school_bp = Blueprint("school", __name__)


def serialize_school(school: School) -> dict:
    return {
        "id": school.id,
        "name": school.name,
        "email": school.email,
        "phone": school.phone,
        "address": school.address,
        "is_active": school.is_active,
    }


@school_bp.get("/schools")
@auth_required
def list_schools():
    search = request.args.get("search")
    try:
        schools = SchoolService.list_schools(
            calling_user=g.current_user,
            search=search,
        )
        return jsonify([serialize_school(s) for s in schools]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_bp.get("/schools/<int:school_id>")
@auth_required
def get_school(school_id: int):
    try:
        school = SchoolService.get_school(
            calling_user=g.current_user,
            school_id=school_id,
        )
        return jsonify(serialize_school(school)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_bp.post("/schools/<int:school_id>/deactivate")
@auth_required
def deactivate_school(school_id: int):
    try:
        school = SchoolService.deactivate_school(
            calling_user=g.current_user,
            school_id=school_id,
        )
        return jsonify(serialize_school(school)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_bp.post("/schools/<int:school_id>/reactivate")
@auth_required
def reactivate_school(school_id: int):
    try:
        school = SchoolService.reactivate_school(
            calling_user=g.current_user,
            school_id=school_id,
        )
        return jsonify(serialize_school(school)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_bp.delete("/schools/<int:school_id>")
@auth_required
def delete_school(school_id: int):
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    confirmation_name = data.get("confirmation_name")
    if confirmation_name is None and "school_name" in data:
        confirmation_name = data.get("school_name")

    try:
        result = SchoolService.delete_school(
            calling_user=g.current_user,
            school_id=school_id,
            confirmation_name=confirmation_name,
        )
        return jsonify({
            "message": f"School '{result['school_name']}' and all associated records have been permanently deleted.",
            "deleted_school_id": result["school_id"],
            "deleted_school_name": result["school_name"],
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": "Failed to delete school due to an internal error."}), 500
