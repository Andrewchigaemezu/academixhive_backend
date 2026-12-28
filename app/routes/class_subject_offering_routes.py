from flask import Blueprint, g, jsonify, request

from app.models.class_subject_offering import ClassSubjectOffering
from app.services.academic.class_subject_offering_service import ClassSubjectOfferingService
from app.services.auth import auth_required

class_subject_offering_bp = Blueprint("class_subject_offering", __name__)


def serialize_class_subject_offering(offering: ClassSubjectOffering) -> dict:
    subject = offering.subject
    return {
        "id": offering.id,
        "school_class_id": offering.school_class_id,
        "subject_id": offering.subject_id,
        "academic_term_id": offering.academic_term_id,
        "display_order": offering.display_order,
        "is_active": offering.is_active,
        "subject_name": subject.name if subject else None,
        "subject_code": subject.code if subject else None,
        "created_at": (
            offering.created_at.isoformat()
            if hasattr(offering.created_at, "isoformat")
            else str(offering.created_at)
            if offering.created_at
            else None
        ),
    }


@class_subject_offering_bp.post("/academic/class-subject-offerings")
@auth_required
def create_class_subject_offering():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"school_class_id", "subject_id", "academic_term_id", "display_order"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    for field in ("school_class_id", "subject_id", "academic_term_id", "display_order"):
        if field not in data:
            return jsonify({"error": f"{field} is required."}), 400

    school_class_id = data["school_class_id"]
    subject_id = data["subject_id"]
    academic_term_id = data["academic_term_id"]
    display_order = data["display_order"]

    try:
        offering = ClassSubjectOfferingService.create_offering(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            subject_id=subject_id,
            academic_term_id=academic_term_id,
            display_order=display_order,
        )
        return jsonify(serialize_class_subject_offering(offering)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@class_subject_offering_bp.post("/academic/class-subject-offerings/sync")
@auth_required
def sync_class_subject_offerings():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"school_class_id", "academic_term_id", "subjects"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    for field in ("school_class_id", "academic_term_id", "subjects"):
        if field not in data:
            return jsonify({"error": f"{field} is required."}), 400

    school_class_id = data["school_class_id"]
    if school_class_id is None or isinstance(school_class_id, bool) or not isinstance(school_class_id, int) or school_class_id <= 0:
        return jsonify({"error": "school_class_id must be a positive integer."}), 400

    academic_term_id = data["academic_term_id"]
    if academic_term_id is None or isinstance(academic_term_id, bool) or not isinstance(academic_term_id, int) or academic_term_id <= 0:
        return jsonify({"error": "academic_term_id must be a positive integer."}), 400

    subjects = data["subjects"]
    if not isinstance(subjects, list) or len(subjects) == 0:
        return jsonify({"error": "subjects must be a non-empty list."}), 400

    for s_id in subjects:
        if s_id is None or isinstance(s_id, bool) or not isinstance(s_id, int) or s_id <= 0:
            return jsonify({"error": "Every subject ID must be a positive integer."}), 400

    try:
        offerings = ClassSubjectOfferingService.sync_offerings(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            subject_ids=subjects,
        )
        return jsonify({"offerings": [serialize_class_subject_offering(o) for o in offerings]}), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@class_subject_offering_bp.get("/academic/classes/<int:school_class_id>/subjects/<int:academic_term_id>")
@auth_required
def list_class_subject_offerings(school_class_id: int, academic_term_id: int):
    allowed_params = {"is_active"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    is_active = None
    if "is_active" in request.args:
        val = request.args.get("is_active", "").strip().lower()
        if val == "true":
            is_active = True
        elif val == "false":
            is_active = False
        else:
            return jsonify({"error": "Invalid value for is_active query parameter. Expected 'true' or 'false'."}), 400

    try:
        offerings = ClassSubjectOfferingService.list_offerings(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            is_active=is_active,
        )
        return jsonify([serialize_class_subject_offering(o) for o in offerings]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@class_subject_offering_bp.get("/academic/class-subject-offerings/<int:offering_id>")
@auth_required
def get_class_subject_offering(offering_id: int):
    try:
        offering = ClassSubjectOfferingService.get_offering(
            calling_user=g.current_user,
            offering_id=offering_id,
        )
        return jsonify(serialize_class_subject_offering(offering)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@class_subject_offering_bp.patch("/academic/class-subject-offerings/<int:offering_id>")
@auth_required
def update_class_subject_offering(offering_id: int):
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"display_order", "is_active"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    if not any(k in data for k in allowed_fields):
        return jsonify({"error": "At least one field (display_order or is_active) must be provided for update."}), 400

    update_kwargs = {}

    if "display_order" in data:
        val = data["display_order"]
        if val is None or isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            return jsonify({"error": "display_order must be a positive integer."}), 400
        update_kwargs["display_order"] = val

    if "is_active" in data:
        val = data["is_active"]
        if val is None or not isinstance(val, bool):
            return jsonify({"error": "is_active must be a boolean."}), 400
        update_kwargs["is_active"] = val

    try:
        offering = ClassSubjectOfferingService.update_offering(
            calling_user=g.current_user,
            offering_id=offering_id,
            **update_kwargs,
        )
        return jsonify(serialize_class_subject_offering(offering)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@class_subject_offering_bp.delete("/academic/class-subject-offerings/<int:offering_id>")
@auth_required
def remove_class_subject_offering(offering_id: int):
    try:
        offering = ClassSubjectOfferingService.remove_offering(
            calling_user=g.current_user,
            offering_id=offering_id,
        )
        return jsonify(serialize_class_subject_offering(offering)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
