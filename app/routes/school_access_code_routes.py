import json
import logging
from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.services.auth.decorators import auth_required
from app.services.auth.school_access_code_service import (
    ConflictError,
    SchoolAccessCodeService,
)

logger = logging.getLogger(__name__)

school_access_code_bp = Blueprint("school_access_code", __name__)


# =============================================================================
# Request Validation Helpers
# =============================================================================


def _validate_no_query_params() -> None:
    if request.args:
        keys = sorted(set(request.args.keys()))
        raise ValueError(f"Invalid query parameters: {', '.join(keys)}")


def _parse_optional_json_object(allowed_fields: set) -> dict:
    raw_data = request.get_data(cache=True)
    if not raw_data or not raw_data.strip():
        return {}

    if not request.is_json:
        raise ValueError("Content-Type must be application/json.")

    class _DuplicateJsonFieldError(ValueError):
        pass

    def _detect_duplicate_pairs(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise _DuplicateJsonFieldError(f"Duplicate field: '{k}'")
            d[k] = v
        return d

    try:
        decoded = raw_data.decode("utf-8")
        data = json.loads(decoded, object_pairs_hook=_detect_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Request body must be a valid JSON object.")

    if not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")

    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        disallowed_keys = sorted(str(k) for k in disallowed)
        raise ValueError(f"Fields not allowed: {', '.join(disallowed_keys)}")

    return data


def _validate_optional_empty_json_body() -> None:
    _parse_optional_json_object(set())


def _parse_pos_int_query_param(val: Optional[str], param_name: str) -> int:
    if val is None:
        raise ValueError(f"{param_name} query parameter is required.")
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


def _no_store_json(payload: dict, status_code: int):
    response = jsonify(payload)
    response.status_code = status_code
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


# =============================================================================
# Super Admin Single-Use Access Code Endpoints
# =============================================================================


@school_access_code_bp.post("/admin/school-access-codes")
@auth_required
def generate_access_code():
    """
    POST /api/admin/school-access-codes
    Generates a cryptographically secure single-use School Access Code.
    Request Contract:
    - Accepts optional JSON object.
    - Allowed field: 'expires_in_days' (optional positive integer).
    - Query parameters are not allowed.
    """
    try:
        _validate_no_query_params()
        data = _parse_optional_json_object({"expires_in_days"})
        expires_in_days = data.get("expires_in_days")

        result = SchoolAccessCodeService.generate_access_code(
            calling_user=g.current_user,
            expires_in_days=expires_in_days,
        )
        return _no_store_json(result, 201)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        logger.error(
            "Access code generation failed (operation=%s, error_class=%s).",
            "generate_access_code",
            type(e).__name__,
        )
        return jsonify({"error": "Unable to generate a unique access code. Please try again."}), 500


@school_access_code_bp.post("/admin/school-access-codes/bulk")
@auth_required
def generate_access_codes_bulk():
    """
    POST /api/admin/school-access-codes/bulk
    Atomically generates multiple independent single-use School Access Codes.
    Request Contract:
    - Requires JSON object with 'count' (integer between 1 and 100).
    - Optional field: 'expires_in_days' (positive integer or null).
    - Query parameters are not allowed.
    """
    try:
        _validate_no_query_params()
        data = _parse_optional_json_object({"count", "expires_in_days"})
        if "count" not in data:
            raise ValueError("count is required.")

        count = data["count"]
        expires_in_days = data.get("expires_in_days")

        result = SchoolAccessCodeService.generate_access_codes_bulk(
            calling_user=g.current_user,
            count=count,
            expires_in_days=expires_in_days,
        )
        return _no_store_json(result, 201)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        logger.error(
            "Bulk access code generation failed (operation=%s, error_class=%s).",
            "generate_access_codes_bulk",
            type(e).__name__,
        )
        return jsonify({"error": "Unable to generate unique access codes. Please try again."}), 500


@school_access_code_bp.get("/admin/school-access-codes")
@auth_required
def list_access_codes():
    """
    GET /api/admin/school-access-codes
    Lists single-use access codes issued by the authenticated Super Admin.
    """
    allowed_params = {"status", "page", "per_page"}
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
        _validate_optional_empty_json_body()

        page = 1
        if "page" in request.args:
            page = _parse_pos_int_query_param(request.args["page"], "page")

        per_page = 20
        if "per_page" in request.args:
            per_page = _parse_pos_int_query_param(request.args["per_page"], "per_page")
            if per_page > 100:
                raise ValueError("per_page must be an integer between 1 and 100.")

        status: Optional[str] = request.args.get("status")

        result = SchoolAccessCodeService.list_access_codes(
            calling_user=g.current_user,
            status=status,
            page=page,
            per_page=per_page,
        )
        return _no_store_json(result, 200)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_access_code_bp.get("/admin/school-access-codes/<int:code_id>")
@auth_required
def get_access_code(code_id: int):
    """
    GET /api/admin/school-access-codes/<int:code_id>
    Retrieves lifecycle metadata, reservations, and redemption record for caller's code.
    """
    try:
        _validate_no_query_params()
        _validate_optional_empty_json_body()
        result = SchoolAccessCodeService.get_access_code(
            calling_user=g.current_user,
            code_id=code_id,
        )
        return _no_store_json(result, 200)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_access_code_bp.post("/admin/school-access-codes/<int:code_id>/revoke")
@auth_required
def revoke_access_code(code_id: int):
    """
    POST /api/admin/school-access-codes/<int:code_id>/revoke
    Revokes an ACTIVE or RESERVED access code issued by the authenticated Super Admin.
    """
    try:
        _validate_no_query_params()
        data = _parse_optional_json_object({"reason", "revocation_reason"})

        if "reason" in data and "revocation_reason" in data:
            raise ValueError("Provide either 'reason' or 'revocation_reason', not both.")

        if "reason" in data:
            reason = data["reason"]
        elif "revocation_reason" in data:
            reason = data["revocation_reason"]
        else:
            reason = None

        result = SchoolAccessCodeService.revoke_access_code(
            calling_user=g.current_user,
            code_id=code_id,
            reason=reason,
        )
        return _no_store_json(result, 200)
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
