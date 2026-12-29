import logging
from typing import Any, Dict, List, Optional
from flask import Blueprint, g, jsonify, request

from app.models.scratch_card import ScratchCard
from app.services.auth import TargetSchoolResolver, auth_required
from app.services.result.scratch_card_service import ScratchCardService

logger = logging.getLogger(__name__)

scratch_card_bp = Blueprint("scratch_card", __name__)


# =============================================================================
# Request Validation Helpers
# =============================================================================


def _no_cache_json(payload: Any, status_code: int = 200):
    """
    Returns a JSON response with Cache-Control: no-store to prevent caching
    of responses containing sensitive plaintext PIN credentials.
    """
    response = jsonify(payload)
    response.status_code = status_code
    response.headers["Cache-Control"] = "no-store"
    return response


def _validate_no_query_params() -> None:
    if request.args:
        keys = sorted(set(request.args.keys()))
        raise ValueError(f"Invalid query parameters: {', '.join(keys)}")


def _get_json_dict() -> Dict[str, Any]:
    if not request.is_json:
        raise ValueError("Content-Type must be application/json.")
    try:
        data = request.get_json(silent=False)
    except Exception:
        raise ValueError("Request body must be a valid JSON object.")
    if data is None or not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")
    return data


def _parse_pos_int(val: Any, field_name: str) -> int:
    if val is None:
        raise ValueError(f"{field_name} is required and cannot be null.")
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError(f"{field_name} must be a positive integer.")
    return val


def _extract_optional_school_id(data: Dict[str, Any]) -> Optional[int]:
    """
    Extracts and validates school_id from request body.
    - If school_id key is omitted: returns None (caller school scoping applies).
    - If school_id key is present: must be a positive integer.
    - Explicit null, boolean, string, float, zero, or negative raises ValueError.
    """
    if "school_id" not in data:
        return None
    val = data["school_id"]
    if val is None or isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError("school_id must be a positive integer.")
    return val


def _parse_pos_int_query_param(val: Optional[str], param_name: str) -> int:
    if val is None:
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )
    cleaned = val.strip()
    if not cleaned or not (cleaned.isascii() and cleaned.isdigit()):
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )
    try:
        parsed = int(cleaned)
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )


def _validate_empty_body() -> None:
    """
    Validates that a request body is empty or contains an empty JSON object only.
    Accepts:
    - No body (empty raw data)
    - Whitespace-only raw data
    - Empty JSON object: {}
    Rejects with ValueError (HTTP 400):
    - Non-empty JSON object with fields
    - JSON array or non-dict JSON values
    - Malformed non-empty JSON
    - Non-JSON body containing content
    """
    raw_data = request.get_data()
    if not raw_data or not raw_data.strip():
        return

    if not request.is_json:
        raise ValueError("Content-Type must be application/json.")

    try:
        data = request.get_json(silent=False)
    except Exception:
        raise ValueError("Request body must be a valid JSON object.")

    if data is None or not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")

    if data:
        raise ValueError(f"Fields not allowed: {', '.join(sorted(data.keys()))}")


# =============================================================================
# Endpoints
# =============================================================================


@scratch_card_bp.post("/scratch-cards")
@auth_required
def generate_scratch_card():
    """
    Generate one scratch card for a student in an academic session & term.
    """
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "student_id",
            "academic_session_id",
            "academic_term_id",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        required_fields = ["student_id", "academic_session_id", "academic_term_id"]
        for field in required_fields:
            if field not in data:
                raise ValueError(f"{field} is required.")

        student_id = _parse_pos_int(data["student_id"], "student_id")
        academic_session_id = _parse_pos_int(
            data["academic_session_id"], "academic_session_id"
        )
        academic_term_id = _parse_pos_int(
            data["academic_term_id"], "academic_term_id"
        )
        explicit_school_id = _extract_optional_school_id(data)

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=g.current_user,
            school_id=target_school.id,
            student_id=student_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
        )

        return _no_cache_json({
            "card": ScratchCardService.serialize_card_metadata(card),
            "pin": pin,
        }, 201)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while generating scratch card.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/bulk")
@auth_required
def generate_scratch_cards_bulk():
    """
    Generate scratch cards in bulk for an explicit list of student IDs.
    """
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "student_ids",
            "academic_session_id",
            "academic_term_id",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        required_fields = ["academic_session_id", "academic_term_id", "student_ids"]
        for field in required_fields:
            if field not in data:
                raise ValueError(f"{field} is required.")

        academic_session_id = _parse_pos_int(
            data["academic_session_id"], "academic_session_id"
        )
        academic_term_id = _parse_pos_int(
            data["academic_term_id"], "academic_term_id"
        )
        explicit_school_id = _extract_optional_school_id(data)

        raw_student_ids = data["student_ids"]
        if raw_student_ids is None:
            raise ValueError("student_ids is required and cannot be null.")
        if isinstance(raw_student_ids, bool) or not isinstance(raw_student_ids, list):
            raise ValueError("student_ids must be a non-empty list of positive integers.")
        if len(raw_student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        validated_student_ids: List[int] = []
        for idx, s_id in enumerate(raw_student_ids):
            if (
                s_id is None
                or isinstance(s_id, bool)
                or not isinstance(s_id, int)
                or s_id <= 0
            ):
                raise ValueError(
                    f"student_ids[{idx}] must be a positive integer."
                )
            validated_student_ids.append(s_id)

        if len(validated_student_ids) != len(set(validated_student_ids)):
            raise ValueError("Duplicate student IDs are not allowed in a bulk generation request.")

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        results = ScratchCardService.generate_scratch_cards_bulk(
            calling_user=g.current_user,
            school_id=target_school.id,
            student_ids=validated_student_ids,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
        )

        items = [
            {
                "card": ScratchCardService.serialize_card_metadata(card),
                "pin": pin,
            }
            for card, pin in results
        ]

        return _no_cache_json({
            "count": len(items),
            "items": items,
        }, 201)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while generating scratch cards in bulk.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/roster")
@auth_required
def generate_scratch_cards_for_class_roster():
    """
    Generate scratch cards for all eligible students enrolled in a class roster.
    """
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "academic_session_id",
            "academic_term_id",
            "school_class_id",
            "level",
            "arm",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        required_fields = ["academic_session_id", "academic_term_id"]
        for field in required_fields:
            if field not in data:
                raise ValueError(f"{field} is required.")

        academic_session_id = _parse_pos_int(
            data["academic_session_id"], "academic_session_id"
        )
        academic_term_id = _parse_pos_int(
            data["academic_term_id"], "academic_term_id"
        )
        explicit_school_id = _extract_optional_school_id(data)

        has_class_id = "school_class_id" in data
        has_level = "level" in data
        has_arm = "arm" in data

        if has_class_id and (has_level or has_arm):
            raise ValueError("Provide either school_class_id OR both level and arm, not both.")

        if not has_class_id and not has_level and not has_arm:
            raise ValueError(
                "Either school_class_id or both level and arm must be provided to identify the class roster."
            )

        school_class_id: Optional[int] = None
        level: Optional[str] = None
        arm: Optional[str] = None

        if has_class_id:
            school_class_id = _parse_pos_int(data["school_class_id"], "school_class_id")
        else:
            if not (has_level and has_arm):
                raise ValueError(
                    "Both level and arm must be provided together to identify the class roster."
                )
            raw_level = data["level"]
            raw_arm = data["arm"]
            if (
                raw_level is None
                or isinstance(raw_level, bool)
                or not isinstance(raw_level, str)
                or not raw_level.strip()
            ):
                raise ValueError("level must be a non-empty string.")
            if (
                raw_arm is None
                or isinstance(raw_arm, bool)
                or not isinstance(raw_arm, str)
                or not raw_arm.strip()
            ):
                raise ValueError("arm must be a non-empty string.")
            level = raw_level.strip()
            arm = raw_arm.strip()

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        results = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=g.current_user,
            school_id=target_school.id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            level=level,
            arm=arm,
        )

        items = [
            {
                "card": ScratchCardService.serialize_card_metadata(card),
                "pin": pin,
            }
            for card, pin in results
        ]

        return _no_cache_json({
            "count": len(items),
            "items": items,
        }, 201)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while generating scratch cards for class roster.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/school")
@auth_required
def generate_scratch_cards_for_school():
    """
    Generate reusable scratch cards for all eligible students across an entire school
    for the selected academic session and term (owning platform SUPER_ADMIN only).
    Skips students who already hold an ACTIVE card in the exact selected school/session/term.
    """
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "academic_session_id",
            "academic_term_id",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        required_fields = ["academic_session_id", "academic_term_id"]
        for field in required_fields:
            if field not in data:
                raise ValueError(f"{field} is required.")

        academic_session_id = _parse_pos_int(
            data["academic_session_id"], "academic_session_id"
        )
        academic_term_id = _parse_pos_int(
            data["academic_term_id"], "academic_term_id"
        )
        explicit_school_id = _extract_optional_school_id(data)

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        result = ScratchCardService.generate_scratch_cards_for_school(
            calling_user=g.current_user,
            school_id=target_school.id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
        )

        items = [
            {
                "card": ScratchCardService.serialize_card_metadata(card),
                "pin": pin,
            }
            for card, pin in result["items"]
        ]

        status_code = 201 if result["generated_count"] > 0 else 200
        return _no_cache_json({
            "school_id": result["school_id"],
            "academic_session_id": result["academic_session_id"],
            "academic_term_id": result["academic_term_id"],
            "generated_count": result["generated_count"],
            "skipped_existing_count": result["skipped_existing_count"],
            "skipped_existing": result["skipped_existing"],
            "skipped_ineligible_count": result["skipped_ineligible_count"],
            "skipped_ineligible": result["skipped_ineligible"],
            "items": items,
        }, status_code)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while generating scratch cards for school.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.get("/scratch-cards")
@auth_required
def list_scratch_cards():
    """
    List scratch cards with optional filters (including original school_class_id)
    and bounded pagination (owning platform SUPER_ADMIN only).
    """
    allowed_params = {
        "school_id",
        "student_id",
        "school_class_id",
        "academic_session_id",
        "academic_term_id",
        "status",
        "page",
        "per_page",
    }
    disallowed = [p for p in request.args if p not in allowed_params]
    if disallowed:
        return jsonify(
            {"error": f"Invalid query parameters: {', '.join(sorted(set(disallowed)))}"}
        ), 400

    repeated = [p for p in allowed_params if len(request.args.getlist(p)) > 1]
    if repeated:
        return jsonify(
            {"error": f"Repeated query parameters are not allowed: {', '.join(sorted(repeated))}"}
        ), 400

    try:
        school_id: Optional[int] = None
        if "school_id" in request.args:
            school_id = _parse_pos_int_query_param(
                request.args["school_id"], "school_id"
            )

        student_id: Optional[int] = None
        if "student_id" in request.args:
            student_id = _parse_pos_int_query_param(
                request.args["student_id"], "student_id"
            )

        school_class_id: Optional[int] = None
        if "school_class_id" in request.args:
            school_class_id = _parse_pos_int_query_param(
                request.args["school_class_id"], "school_class_id"
            )

        academic_session_id: Optional[int] = None
        if "academic_session_id" in request.args:
            academic_session_id = _parse_pos_int_query_param(
                request.args["academic_session_id"], "academic_session_id"
            )

        academic_term_id: Optional[int] = None
        if "academic_term_id" in request.args:
            academic_term_id = _parse_pos_int_query_param(
                request.args["academic_term_id"], "academic_term_id"
            )

        page: int = 1
        if "page" in request.args:
            page = _parse_pos_int_query_param(request.args["page"], "page")

        per_page: int = 50
        if "per_page" in request.args:
            per_page = _parse_pos_int_query_param(
                request.args["per_page"], "per_page"
            )
            if per_page > 100:
                per_page = 100

        status: Optional[str] = None
        if "status" in request.args:
            raw_status = request.args["status"].strip().upper()
            if raw_status not in ScratchCard.VALID_STATUSES:
                return jsonify({
                    "error": (
                        f"Invalid status: '{request.args['status']}'. "
                        f"Expected one of {sorted(ScratchCard.VALID_STATUSES)}."
                    )
                }), 400
            status = raw_status

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=school_id,
        )

        cards = ScratchCardService.list_scratch_cards(
            calling_user=g.current_user,
            school_id=target_school.id,
            student_id=student_id,
            school_class_id=school_class_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            status=status,
            page=page,
            per_page=per_page,
        )

        return jsonify([
            ScratchCardService.serialize_card_metadata(card) for card in cards
        ]), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while listing scratch cards.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.get("/scratch-cards/<int:card_id>")
@auth_required
def get_scratch_card(card_id: int):
    """
    Retrieve safe metadata for a single scratch card by ID.
    """
    try:
        _validate_no_query_params()
        card_id = _parse_pos_int(card_id, "card_id")

        card = ScratchCardService.get_scratch_card(
            calling_user=g.current_user,
            card_id=card_id,
        )
        return jsonify(ScratchCardService.serialize_card_metadata(card)), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while retrieving scratch card detail.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/<int:card_id>/replace")
@auth_required
def replace_scratch_card(card_id: int):
    """
    Replace an existing scratch card, generating a fresh active card with new PIN.
    """
    try:
        _validate_no_query_params()
        card_id = _parse_pos_int(card_id, "card_id")

        _validate_empty_body()

        new_card, pin = ScratchCardService.replace_scratch_card(
            calling_user=g.current_user,
            card_id=card_id,
        )

        return _no_cache_json({
            "card": ScratchCardService.serialize_card_metadata(new_card),
            "pin": pin,
        }, 201)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while replacing scratch card.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/<int:card_id>/revoke")
@auth_required
def revoke_scratch_card(card_id: int):
    """
    Revoke an active scratch card.
    """
    try:
        _validate_no_query_params()
        card_id = _parse_pos_int(card_id, "card_id")

        _validate_empty_body()

        revoked_card = ScratchCardService.revoke_scratch_card(
            calling_user=g.current_user,
            card_id=card_id,
        )

        return jsonify(ScratchCardService.serialize_card_metadata(revoked_card)), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while revoking scratch card.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@scratch_card_bp.post("/scratch-cards/reprint")
@auth_required
def reprint_scratch_cards():
    """
    Retrieve existing ACTIVE scratch-card credentials and metadata for authorized printing/reprinting.
    Supports two explicit modes:
    - Explicit card_ids mode: rejects pagination (page, per_page); validates any supplied
      academic_session_id, academic_term_id, or school_class_id against each card's stored scope.
    - Criteria mode (card_ids omitted): requires both academic_session_id and academic_term_id;
      supports optional school_class_id, page, and per_page with deterministic ordering.
    """
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "card_ids",
            "academic_session_id",
            "academic_term_id",
            "school_class_id",
            "page",
            "per_page",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        explicit_school_id = _extract_optional_school_id(data)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        card_ids: Optional[List[int]] = None
        if "card_ids" in data:
            raw_card_ids = data["card_ids"]
            if (
                raw_card_ids is None
                or isinstance(raw_card_ids, bool)
                or not isinstance(raw_card_ids, list)
            ):
                raise ValueError("card_ids must be a non-empty list of positive integers.")
            if len(raw_card_ids) == 0:
                raise ValueError("card_ids must be a non-empty list of positive integers.")
            if len(raw_card_ids) > ScratchCardService.MAX_REPRINT_BATCH_SIZE:
                raise ValueError(
                    f"card_ids batch size cannot exceed {ScratchCardService.MAX_REPRINT_BATCH_SIZE} items."
                )

            validated_ids: List[int] = []
            for idx, cid in enumerate(raw_card_ids):
                if cid is None or isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
                    raise ValueError(f"card_ids[{idx}] must be a positive integer.")
                validated_ids.append(cid)

            if len(validated_ids) != len(set(validated_ids)):
                raise ValueError("Duplicate card IDs are not allowed in a reprint request.")
            card_ids = validated_ids

        academic_session_id: Optional[int] = None
        if "academic_session_id" in data:
            academic_session_id = _parse_pos_int(
                data["academic_session_id"], "academic_session_id"
            )

        academic_term_id: Optional[int] = None
        if "academic_term_id" in data:
            academic_term_id = _parse_pos_int(
                data["academic_term_id"], "academic_term_id"
            )

        school_class_id: Optional[int] = None
        if "school_class_id" in data:
            school_class_id = _parse_pos_int(
                data["school_class_id"], "school_class_id"
            )

        page: Optional[int] = None
        if "page" in data:
            page = _parse_pos_int(data["page"], "page")

        per_page: Optional[int] = None
        if "per_page" in data:
            per_page = _parse_pos_int(data["per_page"], "per_page")
            if per_page > ScratchCardService.MAX_REPRINT_BATCH_SIZE:
                raise ValueError(
                    f"per_page cannot exceed {ScratchCardService.MAX_REPRINT_BATCH_SIZE}."
                )

        if card_ids is not None and (page is not None or per_page is not None):
            raise ValueError(
                "Pagination parameters (page, per_page) are not allowed when explicit card_ids are provided."
            )

        if card_ids is None and academic_session_id is None and academic_term_id is None:
            raise ValueError(
                "Either card_ids or both academic_session_id and academic_term_id must be provided."
            )

        if card_ids is None:
            if academic_session_id is None:
                raise ValueError("academic_session_id is required for criteria-based reprint.")
            if academic_term_id is None:
                raise ValueError("academic_term_id is required for criteria-based reprint.")

        items = ScratchCardService.reprint_scratch_cards(
            calling_user=g.current_user,
            school_id=target_school.id,
            card_ids=card_ids,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            page=page,
            per_page=per_page,
        )

        return _no_cache_json({
            "count": len(items),
            "items": items,
        }, 200)

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while reprinting scratch cards.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500
