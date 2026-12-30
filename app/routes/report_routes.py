import io
import logging
import re
from typing import Optional, Set
from flask import Blueprint, g, jsonify, request, send_file

from app.services.auth.decorators import auth_required
from app.services.result.broadsheet_service import BroadsheetService
from app.services.result.master_sheet_service import MasterSheetService
from app.services.result.report_export_service import ReportExportService
from app.services.result.scratch_card_service import IncompleteScratchCardCoverageError

logger = logging.getLogger(__name__)

report_bp = Blueprint("reports", __name__)

MIME_XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
MIME_CSV = "text/csv; charset=utf-8"


# =============================================================================
# Request Validation Helpers
# =============================================================================


def _validate_no_body() -> None:
    if request.get_data(cache=True).strip():
        raise ValueError("Request body not allowed.")


def _validate_allowed_args(allowed: Set[str]) -> None:
    disallowed = sorted([k for k in request.args if k not in allowed])
    if disallowed:
        raise ValueError(f"Invalid query parameters: {', '.join(disallowed)}")


def _validate_no_repeated_args() -> None:
    for param in request.args:
        if len(request.args.getlist(param)) > 1:
            raise ValueError(f"Repeated query parameters are not allowed: {param}")


def _parse_pos_int_param(name: str, required: bool = True) -> Optional[int]:
    val = request.args.get(name)
    if val is None or not val.strip():
        if required:
            raise ValueError(f"{name} query parameter is required.")
        return None

    cleaned = val.strip()
    if not (cleaned.isascii() and cleaned.isdigit()):
        raise ValueError(f"Invalid value for {name} query parameter. Expected a positive integer.")

    parsed = int(cleaned)
    if parsed <= 0:
        raise ValueError(f"Invalid value for {name} query parameter. Expected a positive integer.")
    return parsed


def _parse_format_param(default: str = "xlsx") -> str:
    raw = request.args.get("format")
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned not in ("xlsx", "csv"):
        raise ValueError("Invalid value for format query parameter. Expected 'xlsx' or 'csv'.")
    return cleaned


def _parse_detail_level_param(default: str = "summary") -> str:
    raw = request.args.get("detail_level")
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned not in ("summary", "full"):
        raise ValueError("Invalid value for detail_level query parameter. Expected 'summary' or 'full'.")
    return cleaned


def _sanitize_filename_component(val: Optional[str], fallback: str) -> str:
    if not val:
        return fallback
    cleaned = re.sub(r"[^\w\-]+", "_", val.strip()).strip("_")
    return cleaned or fallback


def _permission_error_response(error: PermissionError):
    if isinstance(error, IncompleteScratchCardCoverageError):
        return jsonify(error.to_error_payload()), 403
    return jsonify({"error": str(error)}), 403


@report_bp.after_request
def _apply_no_cache_headers(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# =============================================================================
# Routes
# =============================================================================


@report_bp.get("/master-sheet")
@auth_required
def get_master_sheet():
    """
    Read-only endpoint for retrieving authoritative Master Sheet results.
    Accessible to SUPER_ADMIN (with explicit school_id), PRINCIPAL, and ICT_ADMIN.
    Requires school_class_id and academic_term_id query parameters.
    Optional query parameters: school_id, academic_session_id.
    """
    try:
        _validate_no_body()
        _validate_allowed_args({"school_class_id", "academic_term_id", "school_id", "academic_session_id"})
        _validate_no_repeated_args()

        school_class_id = _parse_pos_int_param("school_class_id", required=True)
        academic_term_id = _parse_pos_int_param("academic_term_id", required=True)
        school_id = _parse_pos_int_param("school_id", required=False)
        academic_session_id = _parse_pos_int_param("academic_session_id", required=False)

        data = MasterSheetService.get_master_sheet_data(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
        )
        return jsonify(data), 200

    except PermissionError as e:
        return _permission_error_response(e)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error while generating Master Sheet report.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@report_bp.get("/master-sheet/export")
@auth_required
def export_master_sheet():
    """
    Dedicated download endpoint for exporting authoritative Master Sheet results to XLSX or CSV.
    Accessible to SUPER_ADMIN (with explicit school_id), PRINCIPAL, and ICT_ADMIN.
    Requires school_class_id and academic_term_id query parameters.
    Optional query parameters: school_id, academic_session_id, format ('xlsx' or 'csv', default 'xlsx').
    """
    try:
        _validate_no_body()
        _validate_allowed_args({"school_class_id", "academic_term_id", "school_id", "academic_session_id", "format"})
        _validate_no_repeated_args()

        school_class_id = _parse_pos_int_param("school_class_id", required=True)
        academic_term_id = _parse_pos_int_param("academic_term_id", required=True)
        school_id = _parse_pos_int_param("school_id", required=False)
        academic_session_id = _parse_pos_int_param("academic_session_id", required=False)
        export_format = _parse_format_param(default="xlsx")

        data = MasterSheetService.get_master_sheet_data(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
        )

        if export_format == "xlsx":
            file_bytes = ReportExportService.generate_master_sheet_xlsx(data)
            mimetype = MIME_XLSX
        else:
            file_bytes = ReportExportService.generate_master_sheet_csv(data)
            mimetype = MIME_CSV

        cls_meta = data.get("school_class", {})
        cls_label = f"{cls_meta.get('level', '')}_{cls_meta.get('arm', '')}".strip("_")
        class_part = _sanitize_filename_component(cls_label, f"class_{school_class_id}")

        term_meta = data.get("academic_term", {})
        term_part = _sanitize_filename_component(term_meta.get("name"), f"term_{academic_term_id}")

        session_meta = data.get("academic_session", {})
        session_part = _sanitize_filename_component(session_meta.get("name"), "session")

        filename = f"mastersheet_{class_part}_{term_part}_{session_part}.{export_format}"

        response = send_file(
            io.BytesIO(file_bytes),
            mimetype=mimetype,
            as_attachment=True,
            download_name=filename,
        )
        return response

    except PermissionError as e:
        return _permission_error_response(e)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error while exporting Master Sheet report.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@report_bp.get("/broadsheet")
@auth_required
def get_broadsheet():
    """
    Read-only endpoint for retrieving tabular Broadsheet results.
    Accessible to SUPER_ADMIN (with explicit school_id), PRINCIPAL, and ICT_ADMIN.
    Requires school_class_id and academic_term_id query parameters.
    Optional query parameters: school_id, academic_session_id, detail_level ('summary' or 'full', default 'summary').
    """
    try:
        _validate_no_body()
        _validate_allowed_args({"school_class_id", "academic_term_id", "school_id", "academic_session_id", "detail_level"})
        _validate_no_repeated_args()

        school_class_id = _parse_pos_int_param("school_class_id", required=True)
        academic_term_id = _parse_pos_int_param("academic_term_id", required=True)
        school_id = _parse_pos_int_param("school_id", required=False)
        academic_session_id = _parse_pos_int_param("academic_session_id", required=False)
        detail_level = _parse_detail_level_param(default="summary")

        data = BroadsheetService.get_broadsheet_data(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
            detail_level=detail_level,
        )
        return jsonify(data), 200

    except PermissionError as e:
        return _permission_error_response(e)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error while generating Broadsheet report.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500


@report_bp.get("/broadsheet/export")
@auth_required
def export_broadsheet():
    """
    Dedicated download endpoint for exporting tabular Broadsheet results to XLSX or CSV.
    Accessible to SUPER_ADMIN (with explicit school_id), PRINCIPAL, and ICT_ADMIN.
    Requires school_class_id and academic_term_id query parameters.
    Optional query parameters: school_id, academic_session_id, detail_level ('summary' or 'full', default 'summary'),
    and format ('xlsx' or 'csv', default 'xlsx').
    """
    try:
        _validate_no_body()
        _validate_allowed_args({"school_class_id", "academic_term_id", "school_id", "academic_session_id", "detail_level", "format"})
        _validate_no_repeated_args()

        school_class_id = _parse_pos_int_param("school_class_id", required=True)
        academic_term_id = _parse_pos_int_param("academic_term_id", required=True)
        school_id = _parse_pos_int_param("school_id", required=False)
        academic_session_id = _parse_pos_int_param("academic_session_id", required=False)
        detail_level = _parse_detail_level_param(default="summary")
        export_format = _parse_format_param(default="xlsx")

        data = BroadsheetService.get_broadsheet_data(
            calling_user=g.current_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
            detail_level=detail_level,
        )

        if export_format == "xlsx":
            file_bytes = ReportExportService.generate_broadsheet_xlsx(data)
            mimetype = MIME_XLSX
        else:
            file_bytes = ReportExportService.generate_broadsheet_csv(data)
            mimetype = MIME_CSV

        cls_meta = data.get("school_class", {})
        cls_label = f"{cls_meta.get('level', '')}_{cls_meta.get('arm', '')}".strip("_")
        class_part = _sanitize_filename_component(cls_label, f"class_{school_class_id}")

        term_meta = data.get("academic_term", {})
        term_part = _sanitize_filename_component(term_meta.get("name"), f"term_{academic_term_id}")

        session_meta = data.get("academic_session", {})
        session_part = _sanitize_filename_component(session_meta.get("name"), "session")

        filename = f"broadsheet_{detail_level}_{class_part}_{term_part}_{session_part}.{export_format}"

        response = send_file(
            io.BytesIO(file_bytes),
            mimetype=mimetype,
            as_attachment=True,
            download_name=filename,
        )
        return response

    except PermissionError as e:
        return _permission_error_response(e)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("Unexpected error while exporting Broadsheet report.")
        return jsonify({"error": "An unexpected error occurred while processing the request."}), 500

