from flask import Blueprint, g, jsonify, request

from app.services.academic.student_placement_service import StudentPlacementService
from app.services.auth import auth_required

student_placement_bp = Blueprint("student_placement", __name__)


@student_placement_bp.post("/academic/student-placements/bulk-transfer")
@auth_required
def bulk_transfer_students():
    # 1. Reject query parameters
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    # 2. Reject non-JSON requests
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json."}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    # 3. Reject unknown top-level fields
    allowed_top_fields = {"source", "destination", "student_ids", "confirm_score_deletion"}
    disallowed_top = [k for k in data if k not in allowed_top_fields]
    if disallowed_top:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_top))}"}), 400

    # 4. Validate presence of required top-level fields
    for required_field in ["source", "destination", "student_ids"]:
        if required_field not in data:
            return jsonify({"error": f"'{required_field}' is required."}), 400

    # 5. Validate source object
    source = data["source"]
    if source is None or not isinstance(source, dict):
        return jsonify({"error": "'source' must be a valid JSON object."}), 400

    allowed_context_fields = {"academic_session_id", "academic_term_id", "school_class_id"}
    disallowed_source = [k for k in source if k not in allowed_context_fields]
    if disallowed_source:
        return jsonify({"error": f"Fields not allowed in source: {', '.join(sorted(disallowed_source))}"}), 400

    for field in ["academic_session_id", "academic_term_id", "school_class_id"]:
        if field not in source:
            return jsonify({"error": f"source.{field} is required."}), 400
        val = source[field]
        if val is None:
            return jsonify({"error": f"source.{field} cannot be null."}), 400
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            return jsonify({"error": f"source.{field} must be a positive integer."}), 400

    # 6. Validate destination object
    destination = data["destination"]
    if destination is None or not isinstance(destination, dict):
        return jsonify({"error": "'destination' must be a valid JSON object."}), 400

    disallowed_dest = [k for k in destination if k not in allowed_context_fields]
    if disallowed_dest:
        return jsonify({"error": f"Fields not allowed in destination: {', '.join(sorted(disallowed_dest))}"}), 400

    for field in ["academic_session_id", "academic_term_id", "school_class_id"]:
        if field not in destination:
            return jsonify({"error": f"destination.{field} is required."}), 400
        val = destination[field]
        if val is None:
            return jsonify({"error": f"destination.{field} cannot be null."}), 400
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            return jsonify({"error": f"destination.{field} must be a positive integer."}), 400

    # 7. Validate student_ids list
    student_ids = data["student_ids"]
    if not isinstance(student_ids, list) or len(student_ids) == 0:
        return jsonify({"error": "'student_ids' must be a non-empty list of positive integers."}), 400

    seen_ids = set()
    for s_id in student_ids:
        if s_id is None:
            return jsonify({"error": "student ID in 'student_ids' cannot be null."}), 400
        if isinstance(s_id, bool) or not isinstance(s_id, int) or s_id <= 0:
            return jsonify({"error": "Each student ID in 'student_ids' must be a positive integer."}), 400
        if s_id in seen_ids:
            return jsonify({"error": f"Duplicate student ID {s_id} found in 'student_ids'."}), 400
        seen_ids.add(s_id)

    # 8. Validate optional confirm_score_deletion
    confirm_score_deletion = data.get("confirm_score_deletion")
    if confirm_score_deletion is not None and not isinstance(confirm_score_deletion, bool):
        return jsonify({"error": "'confirm_score_deletion' must be a boolean."}), 400

    # 9. Call service layer
    try:
        result = StudentPlacementService.bulk_transfer_students(
            calling_user=g.current_user,
            source_academic_session_id=source["academic_session_id"],
            source_academic_term_id=source["academic_term_id"],
            source_school_class_id=source["school_class_id"],
            destination_academic_session_id=destination["academic_session_id"],
            destination_academic_term_id=destination["academic_term_id"],
            destination_school_class_id=destination["school_class_id"],
            student_ids=student_ids,
            confirm_score_deletion=confirm_score_deletion,
        )
        return jsonify(result), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
