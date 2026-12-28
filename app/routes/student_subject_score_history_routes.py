from typing import Any, Optional
from flask import Blueprint, g, jsonify, request

from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.services.academic.student_subject_score_history_service import StudentSubjectScoreHistoryService
from app.services.auth.decorators import auth_required

student_subject_score_history_bp = Blueprint(
    "student_subject_score_history",
    __name__,
)


def _serialize_audit(audit: StudentSubjectScoreAudit) -> dict:
    actor = getattr(audit, "changed_by_user", None)
    actor_name = actor.full_name if (actor and getattr(actor, "full_name", None)) else "Unknown Staff"

    return {
        "id": audit.id,
        "school_id": audit.school_id,
        "student_subject_score_id": audit.student_subject_score_id,
        "student_id": audit.student_id,
        "class_subject_offering_id": audit.class_subject_offering_id,
        "action": audit.action,
        "old_ca_score": audit.old_ca_score,
        "old_test_score": audit.old_test_score,
        "old_exam_score": audit.old_exam_score,
        "new_ca_score": audit.new_ca_score,
        "new_test_score": audit.new_test_score,
        "new_exam_score": audit.new_exam_score,
        "changed_by": audit.changed_by,
        "changed_by_name": actor_name,
        "changed_at": (
            audit.changed_at.isoformat()
            if hasattr(audit.changed_at, "isoformat")
            else str(audit.changed_at)
            if audit.changed_at
            else None
        ),
        "source": audit.source,
    }


def _parse_score_id(score_id_raw: Any) -> int:
    if isinstance(score_id_raw, bool):
        raise ValueError("Valid score ID is required.")

    try:
        val = int(score_id_raw)
    except (ValueError, TypeError):
        raise ValueError("Valid score ID is required.")

    if val <= 0:
        raise ValueError("Valid score ID is required.")

    return val


def _parse_school_id() -> Optional[int]:
    val = request.args.get("school_id")

    if val is None:
        return None

    val_str = val.strip()

    if not val_str:
        raise ValueError(
            "Invalid value for school_id query parameter. "
            "Expected a positive integer."
        )

    if val_str.lower() in ("true", "false"):
        raise ValueError(
            "Invalid value for school_id query parameter. "
            "Expected a positive integer."
        )

    try:
        parsed = int(val_str)
    except (ValueError, TypeError):
        raise ValueError(
            "Invalid value for school_id query parameter. "
            "Expected a positive integer."
        )

    if parsed <= 0:
        raise ValueError(
            "Invalid value for school_id query parameter. "
            "Expected a positive integer."
        )

    return parsed


@student_subject_score_history_bp.get("/student-subject-score-history/<score_id>")
@auth_required
def get_student_subject_score_history(score_id):
    # Validate query parameters
    allowed_params = {"school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    # Validate path parameter score_id
    try:
        parsed_score_id = _parse_score_id(score_id)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    # Validate query parameter school_id
    try:
        school_id = _parse_school_id()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    # Call service to retrieve audit history
    try:
        history = StudentSubjectScoreHistoryService.get_score_history(
            calling_user=g.current_user,
            score_id=parsed_score_id,
            school_id=school_id,
        )

        if history:
            resp_school_id = history[0].school_id
        elif school_id is not None:
            resp_school_id = school_id
        else:
            resp_school_id = getattr(g.current_user, "school_id", None)

        response_payload = {
            "school_id": resp_school_id,
            "score_id": parsed_score_id,
            "history": [_serialize_audit(audit) for audit in history],
        }
        return jsonify(response_payload), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        return jsonify({"error": "An unexpected error occurred."}), 500
