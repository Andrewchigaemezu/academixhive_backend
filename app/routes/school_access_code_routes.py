import json
import logging
from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.services.auth.decorators import auth_required
from app.services.auth.school_access_code_service import SchoolAccessCodeService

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
    """
    Parses and strictly validates an optional JSON object request body.
    - If body is genuinely absent or whitespace-only, returns {}.
    - If non-empty but malformed JSON, raises ValueError("Request body must be a valid JSON object.").
    - If non-empty valid JSON but not an object (dict), raises ValueError("Request body must be a valid JSON object.").
    - If body contains duplicate keys at the top or nested level, raises ValueError.
    - If body contains fields not in allowed_fields, raises ValueError("Fields not allowed: ...").
    """
    raw_data = request.get_data(cache=True)
    if not raw_data or not raw_data.strip():
        return {}

    if not request.is_json:
        raise ValueError("Content-Type must be application/json.")

    def _detect_duplicate_pairs(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"Duplicate field: '{k}'")
            d[k] = v
        return d

    try:
        decoded = raw_data.decode("utf-8")
        data = json.loads(decoded, object_pairs_hook=_detect_duplicate_pairs)
    except ValueError as e:
        if str(e).startswith("Duplicate field:"):
            raise
        raise ValueError("Request body must be a valid JSON object.")
    except Exception:
        raise ValueError("Request body must be a valid JSON object.")

    if not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")

    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        disallowed_keys = sorted(str(k) for k in disallowed)
        raise ValueError(f"Fields not allowed: {', '.join(disallowed_keys)}")

    return data


def _validate_optional_empty_json_body() -> None:
    """
    Ensures that for endpoints not accepting a request body (e.g., GET routes),
    any supplied body must be empty. Rejects malformed JSON, non-object JSON,
    and non-empty JSON bodies.
    """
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


# =============================================================================
# Super Admin Access Code Endpoints
# =============================================================================


@school_access_code_bp.post("/admin/school-access-codes")
@auth_required
def generate_access_code():
    """
    POST /api/admin/school-access-codes
    Generates a cryptographically secure School Access Code.
    The caller is permanently recorded as the code's issuer.
    Plaintext code is displayed ONLY ONCE in the response; hashes are never exposed.

    Request Contract:
    - Accepts an optional JSON object. Absent or empty bodies use defaults:
      max_uses=1, expires_in_days=None (no expiration).
    - Allowed fields: 'max_uses' (positive integer), 'expires_in_days' (positive integer).
    - Absolute expiration ('expires_at') is not supported via the public API route.
    - Query parameters are not allowed.
    """
    try:
        _validate_no_query_params()
        data = _parse_optional_json_object({"max_uses", "expires_in_days"})

        if "max_uses" in data:
            max_uses = data["max_uses"]
            if max_uses is None:
                raise ValueError("max_uses must be a positive integer.")
        else:
            max_uses = 1
        expires_in_days = data.get("expires_in_days")

        result = SchoolAccessCodeService.generate_access_code(
            calling_user=g.current_user,
            max_uses=max_uses,
            expires_in_days=expires_in_days,
        )
        return jsonify(result), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        logger.error("Access code generation exhausted collision retries: %s", e)
        return jsonify({"error": "Unable to generate a unique access code. Please try again."}), 500


@school_access_code_bp.get("/admin/school-access-codes")
@auth_required
def list_access_codes():
    """
    GET /api/admin/school-access-codes
    Lists access codes issued by the authenticated Super Admin with bounded pagination and status filter.
    Never exposes plaintext codes, stored hashes, or codes issued by other Super Admins.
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
        return jsonify(result), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_access_code_bp.get("/admin/school-access-codes/<int:code_id>")
@auth_required
def get_access_code(code_id: int):
    """
    GET /api/admin/school-access-codes/<int:code_id>
    Retrieves metadata and redemption audit history for a code issued by the caller.
    Never exposes plaintext codes, stored hashes, or codes issued by other Super Admins.
    """
    try:
        _validate_no_query_params()
        _validate_optional_empty_json_body()
        result = SchoolAccessCodeService.get_access_code(
            calling_user=g.current_user,
            code_id=code_id,
        )
        return jsonify(result), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_access_code_bp.post("/admin/school-access-codes/<int:code_id>/revoke")
@auth_required
def revoke_access_code(code_id: int):
    """
    POST /api/admin/school-access-codes/<int:code_id>/revoke
    Revokes an eligible access code issued by the authenticated Super Admin.

    Request Contract:
    - Accepts an optional JSON object. Absent or empty bodies revoke with reason=None.
    - Allowed fields: 'reason' or 'revocation_reason' (aliases).
    - If both 'reason' and 'revocation_reason' are supplied, the request is rejected with HTTP 400.
    - Non-string reasons are rejected with HTTP 400.
    - Maximum length: 1,000 characters. Blank or whitespace-only strings are stored as None.
    - Query parameters are not allowed.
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
        return jsonify(result), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
