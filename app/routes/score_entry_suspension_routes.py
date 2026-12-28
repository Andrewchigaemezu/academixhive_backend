from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.score_entry_suspension import ScoreEntrySuspension
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService
from app.services.auth.decorators import auth_required

score_entry_suspension_bp = Blueprint("score_entry_suspension", __name__)


# =============================================================================
# Serialization Helper
# =============================================================================


def serialize_score_entry_suspension(suspension: ScoreEntrySuspension) -> dict:
    return {
        "id": suspension.id,
        "school_id": suspension.school_id,
        "scope": suspension.scope,
        "school_class_id": suspension.school_class_id,
        "academic_term_id": suspension.academic_term_id,
        "is_active": suspension.is_active,
        "reason": suspension.reason,
        "suspended_by": suspension.suspended_by,
        "suspended_at": (
            suspension.suspended_at.isoformat()
            if hasattr(suspension.suspended_at, "isoformat")
            else str(suspension.suspended_at)
            if suspension.suspended_at
            else None
        ),
        "lifted_by": suspension.lifted_by,
        "lifted_at": (
            suspension.lifted_at.isoformat()
            if hasattr(suspension.lifted_at, "isoformat")
            else str(suspension.lifted_at)
            if suspension.lifted_at
            else None
        ),
        "created_at": (
            suspension.created_at.isoformat()
            if hasattr(suspension.created_at, "isoformat")
            else str(suspension.created_at)
            if suspension.created_at
            else None
        ),
        "updated_at": (
            suspension.updated_at.isoformat()
            if hasattr(suspension.updated_at, "isoformat")
            else str(suspension.updated_at)
            if suspension.updated_at
            else None
        ),
    }


def serialize_score_entry_suspension_summary(suspension: ScoreEntrySuspension) -> dict:
    return {
        "scope": suspension.scope,
        "school_class_id": suspension.school_class_id,
        "academic_term_id": suspension.academic_term_id,
        "is_active": suspension.is_active,
        "reason": suspension.reason,
        "suspended_at": (
            suspension.suspended_at.isoformat()
            if hasattr(suspension.suspended_at, "isoformat")
            else str(suspension.suspended_at)
            if suspension.suspended_at
            else None
        ),
    }


# =============================================================================
# Request Parsing Helpers
# =============================================================================


def _parse_pos_int_query_param(param_name: str) -> Optional[int]:
    val = request.args.get(param_name)
    if val is None:
        return None
    val_str = val.strip()
    if not val_str:
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )
    try:
        parsed = int(val_str)
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )


def _parse_bool_query_param(param_name: str) -> Optional[bool]:
    val = request.args.get(param_name)
    if val is None:
        return None
    cleaned = val.strip().lower()
    if cleaned in ("true", "1"):
        return True
    if cleaned in ("false", "0"):
        return False
    raise ValueError(
        f"Invalid value for {param_name} query parameter. Expected a boolean ('true' or 'false')."
    )


# =============================================================================
# Routes
# =============================================================================


@score_entry_suspension_bp.post("/academic/score-entry-suspensions/class-term")
@auth_required
def suspend_class_term():
    disallowed_params = [p for p in request.args if p != "school_id"]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"school_class_id", "academic_term_id", "reason"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    school_class_id = data.get("school_class_id")
    if school_class_id is None:
        return jsonify({"error": "school_class_id is required."}), 400
    if isinstance(school_class_id, bool) or not isinstance(school_class_id, int) or school_class_id <= 0:
        return jsonify({"error": "school_class_id must be a positive integer."}), 400

    academic_term_id = data.get("academic_term_id")
    if academic_term_id is None:
        return jsonify({"error": "academic_term_id is required."}), 400
    if isinstance(academic_term_id, bool) or not isinstance(academic_term_id, int) or academic_term_id <= 0:
        return jsonify({"error": "academic_term_id must be a positive integer."}), 400

    reason = data.get("reason")
    if reason is not None and not isinstance(reason, str):
        return jsonify({"error": "reason must be a string."}), 400

    try:
        explicit_school_id = _parse_pos_int_query_param("school_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        suspension = ScoreEntrySuspensionService.suspend_class_term(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            reason=reason,
            school_id=explicit_school_id,
        )
        return jsonify(serialize_score_entry_suspension(suspension)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@score_entry_suspension_bp.delete("/academic/score-entry-suspensions/class-term")
@auth_required
def lift_class_term():
    allowed_params = {"school_class_id", "academic_term_id", "school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    try:
        school_class_id = _parse_pos_int_query_param("school_class_id")
        if school_class_id is None:
            return jsonify({"error": "school_class_id query parameter is required."}), 400

        academic_term_id = _parse_pos_int_query_param("academic_term_id")
        if academic_term_id is None:
            return jsonify({"error": "academic_term_id query parameter is required."}), 400

        explicit_school_id = _parse_pos_int_query_param("school_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        suspension = ScoreEntrySuspensionService.lift_class_term(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=explicit_school_id,
        )
        return jsonify(serialize_score_entry_suspension(suspension)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@score_entry_suspension_bp.post("/academic/score-entry-suspensions/global")
@auth_required
def suspend_global():
    disallowed_params = [p for p in request.args if p != "school_id"]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    data = {}
    if request.data and request.data.strip():
        parsed = request.get_json(silent=True)
        if parsed is None or not isinstance(parsed, dict):
            return jsonify({"error": "Request body must be a valid JSON object."}), 400
        data = parsed

    allowed_fields = {"reason"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    reason = data.get("reason")
    if reason is not None and not isinstance(reason, str):
        return jsonify({"error": "reason must be a string."}), 400

    try:
        explicit_school_id = _parse_pos_int_query_param("school_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        suspension = ScoreEntrySuspensionService.suspend_global(
            calling_user=g.current_user,
            reason=reason,
            school_id=explicit_school_id,
        )
        return jsonify(serialize_score_entry_suspension(suspension)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@score_entry_suspension_bp.delete("/academic/score-entry-suspensions/global")
@auth_required
def lift_global():
    allowed_params = {"school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    try:
        explicit_school_id = _parse_pos_int_query_param("school_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        suspension = ScoreEntrySuspensionService.lift_global(
            calling_user=g.current_user,
            school_id=explicit_school_id,
        )
        return jsonify(serialize_score_entry_suspension(suspension)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@score_entry_suspension_bp.get("/academic/score-entry-suspensions/status")
@auth_required
def get_suspension_status():
    allowed_params = {"school_id", "school_class_id", "academic_term_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    try:
        explicit_school_id = _parse_pos_int_query_param("school_id")
        school_class_id = _parse_pos_int_query_param("school_class_id")
        academic_term_id = _parse_pos_int_query_param("academic_term_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    has_class = school_class_id is not None
    has_term = academic_term_id is not None
    if has_class != has_term:
        return (
            jsonify({"error": "Both school_class_id and academic_term_id must be supplied together."}),
            400,
        )

    try:
        status = ScoreEntrySuspensionService.get_suspension_status(
            calling_user=g.current_user,
            school_id=explicit_school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            include_auth_context=True,
        )
        serializer = (
            serialize_score_entry_suspension
            if status["can_manage"]
            else serialize_score_entry_suspension_summary
        )
        return jsonify({
            "is_suspended": status["is_suspended"],
            "scope": status["scope"],
            "active_suspension": (
                serializer(status["active_suspension"])
                if status["active_suspension"]
                else None
            ),
            "global_suspension": (
                serializer(status["global_suspension"])
                if status["global_suspension"]
                else None
            ),
            "class_term_suspension": (
                serializer(status["class_term_suspension"])
                if status["class_term_suspension"]
                else None
            ),
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@score_entry_suspension_bp.get("/academic/score-entry-suspensions")
@auth_required
def list_suspensions():
    allowed_params = {
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
        "school_id",
        "is_active",
        "scope",
    }
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    try:
        academic_session_id = _parse_pos_int_query_param("academic_session_id")
        academic_term_id = _parse_pos_int_query_param("academic_term_id")
        school_class_id = _parse_pos_int_query_param("school_class_id")
        explicit_school_id = _parse_pos_int_query_param("school_id")
        is_active = _parse_bool_query_param("is_active")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    scope = request.args.get("scope")
    if scope is not None:
        scope = scope.strip()
        if scope not in ScoreEntrySuspension.VALID_SCOPES:
            return (
                jsonify(
                    {
                        "error": f"Invalid scope query parameter: {scope}. Expected one of {sorted(ScoreEntrySuspension.VALID_SCOPES)}."
                    }
                ),
                400,
            )

    try:
        suspensions = ScoreEntrySuspensionService.list_suspensions(
            calling_user=g.current_user,
            school_id=explicit_school_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            is_active=is_active,
            scope=scope,
        )
        return jsonify([serialize_score_entry_suspension(s) for s in suspensions]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
