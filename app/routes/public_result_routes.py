import io
import logging
import re
from typing import Any, Dict
from flask import Blueprint, jsonify, request, send_file

from app.models.school import School
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_pdf_service import ReportCardPdfService
from app.services.result.report_card_token_service import ReportCardTokenService

logger = logging.getLogger(__name__)

public_result_bp = Blueprint("public_result", __name__)

MAX_SEARCH_LENGTH: int = 100
MAX_PUBLIC_SCHOOLS_LIMIT: int = 200
GENERIC_DOWNLOAD_ERROR: str = (
    "Unable to retrieve report card for download. The result is unavailable or the request is invalid."
)


# =============================================================================
# Request Validation & Sanitization Helpers
# =============================================================================


def _escape_like(value: str) -> str:
    """
    Escapes SQL LIKE / ILIKE wildcard characters ('\\', '%', '_')
    for safe parameterized pattern matching.
    """
    return (
        value.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


def _validate_no_query_params() -> None:
    if request.args:
        keys = sorted(set(request.args.keys()))
        raise ValueError(f"Invalid query parameters: {', '.join(keys)}")


def _parse_pos_int_query_param(param_name: str) -> int:
    values = request.args.getlist(param_name)
    if not values:
        raise ValueError(f"{param_name} query parameter is required.")
    if len(values) > 1:
        raise ValueError(f"Repeated query parameters are not allowed: {param_name}")

    val = values[0]
    val_str = val.strip()
    if not val_str or not (val_str.isascii() and val_str.isdigit()):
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


def _sanitize_filename_component(val: Any) -> str:
    """
    Sanitizes a string component for safe use in HTTP Content-Disposition filenames:
    - Retains only ASCII alphanumeric characters, hyphens, and underscores.
    - Replaces whitespace and any unsafe/control/separator characters with underscores.
    - Collapses consecutive underscores and trims leading/trailing underscores and dots.
    """
    if not val or not isinstance(val, str):
        return ""
    cleaned = re.sub(r"[^A-Za-z0-9\-_]+", "_", val.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("._-")
    return cleaned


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


def _parse_non_empty_str(val: Any, field_name: str) -> str:
    if val is None or isinstance(val, bool) or not isinstance(val, str):
        raise ValueError(f"{field_name} is required.")
    cleaned = val.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be empty.")
    return cleaned


def _parse_pin(pin: Any) -> str:
    if pin is None or isinstance(pin, bool) or not isinstance(pin, str):
        raise ValueError("pin is required.")
    cleaned = pin.strip()
    if not re.fullmatch(rf"[0-9]{{{PublicResultService.PIN_LENGTH}}}", cleaned):
        raise ValueError(
            f"pin must be exactly {PublicResultService.PIN_LENGTH} numeric digits."
        )
    return cleaned


# =============================================================================
# Endpoints
# =============================================================================


@public_result_bp.get("/public/schools")
def list_public_schools():
    """
    Public discovery of registered schools.
    Returns safe public fields (id, name) for school selection.
    Supports optional case-insensitive search by school name with wildcard escaping.
    """
    allowed_params = {"search"}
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
        query = School.query.filter(School.is_active.is_(True))
        search = request.args.get("search")
        if search is not None:
            if len(search) > MAX_SEARCH_LENGTH:
                raise ValueError(
                    f"Search query must not exceed {MAX_SEARCH_LENGTH} characters."
                )
            cleaned_search = search.strip()
            if cleaned_search:
                escaped_search = _escape_like(cleaned_search)
                query = query.filter(
                    School.name.ilike(f"%{escaped_search}%", escape="\\")
                )

        schools = (
            query.order_by(School.name.asc(), School.id.asc())
            .limit(MAX_PUBLIC_SCHOOLS_LIMIT)
            .all()
        )

        return jsonify([
            {
                "id": school.id,
                "name": school.name,
            }
            for school in schools
        ]), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error occurred while listing public schools.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@public_result_bp.get("/public/schools/<int:school_id>/terms")
def list_public_school_terms(school_id: int):
    """
    Public discovery of academic terms with published results for a school.
    Returns safe public fields (id, name, session_name, term_number).
    Strictly unauthenticated. Disallows query parameters.
    """
    try:
        _validate_no_query_params()
        school_id = _parse_pos_int(school_id, "school_id")

        terms = PublicResultService.list_published_terms(school_id=school_id)
        return jsonify(terms), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception(
            "Unexpected error occurred while listing public terms for school_id=%s.",
            school_id,
        )
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@public_result_bp.get("/public/schools/<int:school_id>/classes")
def list_public_school_classes(school_id: int):
    """
    Public discovery of classes with published results for a school and academic term.
    Requires exact query parameter: academic_term_id=<int>.
    Returns safe public fields (id, level, arm).
    Strictly unauthenticated.
    """
    allowed_params = {"academic_term_id"}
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
        school_id = _parse_pos_int(school_id, "school_id")

        academic_term_id = _parse_pos_int_query_param("academic_term_id")

        classes = PublicResultService.list_published_classes(
            school_id=school_id,
            academic_term_id=academic_term_id,
        )
        return jsonify(classes), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception(
            "Unexpected error occurred while listing public classes for school_id=%s.",
            school_id,
        )
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@public_result_bp.post("/public/results/redeem")
def redeem_result():
    """
    Public scratch card verification and result retrieval.
    Atomically verifies a reusable, context-locked scratch card and updates usage statistics
    while keeping the card ACTIVE, issuing a short-lived download token alongside the
    student report card payload.
    """
    # 1. Route-level request and format validation
    try:
        _validate_no_query_params()
        data = _get_json_dict()

        allowed_fields = {
            "school_id",
            "academic_term_id",
            "school_class_id",
            "registration_number",
            "pin",
        }
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            raise ValueError(f"Fields not allowed: {', '.join(sorted(disallowed))}")

        required_fields = (
            "school_id",
            "academic_term_id",
            "school_class_id",
            "registration_number",
            "pin",
        )
        for field in required_fields:
            if field not in data:
                raise ValueError(f"{field} is required.")

        school_id = _parse_pos_int(data["school_id"], "school_id")
        academic_term_id = _parse_pos_int(data["academic_term_id"], "academic_term_id")
        school_class_id = _parse_pos_int(data["school_class_id"], "school_class_id")
        registration_number = _parse_non_empty_str(
            data["registration_number"], "registration_number"
        )
        pin = _parse_pin(data["pin"])

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error during public redemption request parsing.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500

    # 2. Service-level redemption execution (enforces anti-enumeration privacy)
    try:
        redemption = PublicResultService.redeem_scratch_card(
            school_id=school_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            registration_number=registration_number,
            pin=pin,
        )
    except (ValueError, PermissionError):
        # Prevent user enumeration / status leakage by returning the generic redemption error
        return jsonify({"error": PublicResultService.GENERIC_REDEMPTION_ERROR}), 400
    except Exception:
        logger.exception(
            "Unexpected error during scratch card redemption execution for school_id=%s, term_id=%s, class_id=%s.",
            school_id,
            academic_term_id,
            school_class_id,
        )
        return jsonify({"error": "An unexpected error occurred while processing result redemption."}), 500

    # 3. Deterministic token issuance from trusted database context
    try:
        token_context = redemption["token_context"]
        download_token = ReportCardTokenService.create_download_token(
            school_id=token_context["school_id"],
            student_id=token_context["student_id"],
            school_class_id=token_context["school_class_id"],
            academic_session_id=token_context["academic_session_id"],
            academic_term_id=token_context["academic_term_id"],
            student_term_result_id=token_context["student_term_result_id"],
            scratch_card_id=token_context["scratch_card_id"],
        )
    except Exception:
        logger.exception(
            "Critical post-commit failure during download token creation for school_id=%s, term_id=%s, class_id=%s.",
            school_id,
            academic_term_id,
            school_class_id,
        )
        return jsonify({"error": "An unexpected error occurred while processing result redemption."}), 500

    response = jsonify({
        "report_card": redemption["report_card"],
        "download_token": download_token,
        "download_url": "/api/public/results/report-cards/download",
    })
    response.status_code = 200
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@public_result_bp.get("/public/results/report-cards/download")
def download_report_card_pdf():
    """
    Public student report card PDF download endpoint.
    Authenticates via a short-lived, cryptographically signed Bearer download token,
    verifies result eligibility against current database state, generates an in-memory
    A4 report card PDF, and returns the binary file as an attachment.
    """
    # 1. Reject query parameters with a generic message
    if request.args:
        return jsonify({"error": "Query parameters are not permitted for this endpoint."}), 400

    # 2. Extract Authorization Bearer token
    auth_header = request.headers.get("Authorization")
    if not auth_header or not isinstance(auth_header, str) or not auth_header.strip():
        return jsonify({"error": "Authorization header is required."}), 401

    parts = auth_header.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return jsonify({"error": "Authorization header must use the Bearer scheme."}), 401

    raw_token = parts[1].strip()

    # 3. Verify download token cryptographic signature and purpose
    try:
        token_claims = ReportCardTokenService.verify_download_token(raw_token)
    except ValueError:
        return jsonify({"error": "Invalid or expired download token."}), 401
    except Exception:
        logger.exception("Unexpected error during download token verification.")
        return jsonify({"error": "An unexpected error occurred while processing the download request."}), 500

    if token_claims.get("token_type") != ReportCardTokenService.TOKEN_TYPE:
        return jsonify({"error": "Invalid or expired download token."}), 401

    # 4. Authoritative download lookup & current state validation
    try:
        report_card_payload = PublicResultService.get_report_card_for_download(
            school_id=token_claims["school_id"],
            student_id=token_claims["student_id"],
            school_class_id=token_claims["school_class_id"],
            academic_session_id=token_claims["academic_session_id"],
            academic_term_id=token_claims["academic_term_id"],
            student_term_result_id=token_claims["student_term_result_id"],
            scratch_card_id=token_claims["scratch_card_id"],
        )
    except (ValueError, PermissionError):
        # Prevent user enumeration / internal status disclosure by returning the download-specific generic error
        return jsonify({"error": GENERIC_DOWNLOAD_ERROR}), 400
    except Exception:
        logger.exception(
            "Unexpected error during report card download lookup for school_id=%s, term_id=%s, student_id=%s.",
            token_claims["school_id"],
            token_claims["academic_term_id"],
            token_claims["student_id"],
        )
        return jsonify({"error": "An unexpected error occurred while processing report card download."}), 500

    # 5. Compile and validate in-memory PDF document
    try:
        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(report_card_payload)
        if not isinstance(pdf_bytes, (bytes, bytearray)) or len(pdf_bytes) == 0:
            logger.error(
                "PDF generation produced empty or invalid output for school_id=%s, term_id=%s, student_id=%s.",
                token_claims["school_id"],
                token_claims["academic_term_id"],
                token_claims["student_id"],
            )
            return jsonify({"error": "An unexpected error occurred while generating the report card PDF."}), 500
    except (ValueError, TypeError):
        logger.exception(
            "Invalid report card payload structure encountered during PDF generation for school_id=%s, term_id=%s, student_id=%s.",
            token_claims["school_id"],
            token_claims["academic_term_id"],
            token_claims["student_id"],
        )
        return jsonify({"error": "An unexpected error occurred while generating the report card PDF."}), 500
    except Exception:
        logger.exception(
            "Unexpected error during report card PDF compilation for school_id=%s, term_id=%s, student_id=%s.",
            token_claims["school_id"],
            token_claims["academic_term_id"],
            token_claims["student_id"],
        )
        return jsonify({"error": "An unexpected error occurred while generating the report card PDF."}), 500

    # 6. Construct safe Content-Disposition filename from trusted report metadata
    student_section = (
        report_card_payload.get("student")
        if isinstance(report_card_payload, dict)
        else None
    )
    reg_no = (
        student_section.get("registration_number")
        if isinstance(student_section, dict)
        else None
    )
    reg_part = _sanitize_filename_component(reg_no)

    term_section = (
        report_card_payload.get("academic_term")
        if isinstance(report_card_payload, dict)
        else None
    )
    term_name = (
        term_section.get("name")
        if isinstance(term_section, dict)
        else None
    )
    term_part = _sanitize_filename_component(term_name)

    if reg_part and term_part:
        filename = f"report_card_{reg_part}_{term_part}.pdf"
    elif reg_part:
        filename = f"report_card_{reg_part}.pdf"
    else:
        filename = "report_card.pdf"

    # 7. Deliver binary PDF attachment with strict caching & security headers
    response = send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response
