import json
import logging
from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.integrations.ses import EmailConfigurationError, EmailDeliveryError
from app.services.auth.decorators import auth_required
from app.services.auth.school_access_code_service import (
    ConflictError,
    SchoolAccessCodeService,
)
from app.services.auth.school_registration_service import SchoolRegistrationService

logger = logging.getLogger(__name__)

school_registration_bp = Blueprint("school_registration", __name__)


# =============================================================================
# Request Validation Helpers
# =============================================================================


def _validate_no_query_params() -> None:
    if request.args:
        keys = sorted(set(request.args.keys()))
        raise ValueError(f"Invalid query parameters: {', '.join(keys)}")


def _validate_optional_empty_json_body() -> None:
    raw_data = request.get_data(cache=True)
    if not raw_data or not raw_data.strip():
        return

    try:
        data = json.loads(raw_data.decode("utf-8"))
    except Exception:
        raise ValueError("Request body must be a valid JSON object.")

    if not isinstance(data, dict):
        raise ValueError("Request body must be a valid JSON object.")

    if data:
        disallowed_keys = sorted(str(k) for k in data.keys())
        raise ValueError(f"Fields not allowed: {', '.join(disallowed_keys)}")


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


def _handle_application_submission():
    """
    Canonical handler used by both /school-registrations/apply and
    /school-registrations/register. Always creates a PENDING application
    with an atomic access-code reservation and never provisions directly.
    """
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "school_name",
        "school_email",
        "school_phone",
        "school_address",
        "applicant_name",
        "applicant_email",
        "applicant_phone",
        "verification_token",
        "access_code",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        application = SchoolRegistrationService.submit_application(data)
        return jsonify(
            SchoolRegistrationService.serialize_application(application, is_admin=False)
        ), 201
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


# =============================================================================
# Public Registration Endpoints (Access-Code + Verified Email -> Pending App)
# =============================================================================


@school_registration_bp.post("/school-registrations/validate-access-code")
def validate_access_code():
    """
    POST /api/school-registrations/validate-access-code
    Stage 2: Publicly validates an access code without reserving or redeeming it.
    Never exposes issuer identity details, stored hashes, or plaintext codes.
    """
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"access_code"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        result = SchoolAccessCodeService.validate_public_access_code(data.get("access_code"))
        return jsonify(result), 200
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/school-registrations/send-verification-code")
def send_verification_code():
    """
    POST /api/school-registrations/send-verification-code
    Stage 3A: Sends a principal email verification OTP after validating access_code.
    """
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"applicant_email", "access_code"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "access_code" not in data:
        return jsonify({"error": "access_code is required."}), 400

    if "applicant_email" not in data:
        return jsonify({"error": "applicant_email is required."}), 400

    applicant_email = data.get("applicant_email")
    if not applicant_email or not isinstance(applicant_email, str) or not applicant_email.strip():
        return jsonify({"error": "applicant_email is required."}), 400

    try:
        SchoolRegistrationService.send_applicant_verification_code(
            applicant_email=applicant_email.strip(),
            access_code=data.get("access_code"),
        )
        return jsonify({
            "message": "Verification code sent successfully."
        }), 200
    except EmailConfigurationError:
        logger.error("Email service configuration error encountered.")
        return jsonify({
            "error": "Email service is currently unavailable. Please try again later."
        }), 500
    except EmailDeliveryError:
        logger.warning("Failed to dispatch verification code email to %s", applicant_email)
        return jsonify({
            "error": "Failed to deliver verification email. Please try again later."
        }), 502
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/school-registrations/verify-email")
def verify_applicant_email():
    """
    POST /api/school-registrations/verify-email
    Stage 3B: Verifies the principal email OTP and issues a bound verification token
    for submitting school details under the same email and access code.
    """
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"applicant_email", "access_code", "verification_code"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    try:
        result = SchoolRegistrationService.verify_applicant_email(
            applicant_email=data.get("applicant_email"),
            access_code=data.get("access_code"),
            verification_code=data.get("verification_code"),
        )
        return jsonify(result), 200
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/school-registrations/apply")
def submit_application():
    """
    POST /api/school-registrations/apply
    Canonical public endpoint to submit a school registration application.
    Requires valid access_code and verified principal email; reserves code atomically.
    """
    return _handle_application_submission()


@school_registration_bp.post("/school-registrations/register")
def register_school():
    """
    POST /api/school-registrations/register
    Redirects through the exact canonical application submission lifecycle
    (PENDING application + access-code reservation). Does not provision directly.
    """
    return _handle_application_submission()


# =============================================================================
# Super Admin Application Review Endpoints (Strictly Issuer-Scoped)
# =============================================================================


@school_registration_bp.get("/admin/school-registrations")
@auth_required
def list_applications():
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

        result = SchoolRegistrationService.list_applications(
            calling_user=g.current_user,
            status=status,
            page=page,
            per_page=per_page,
        )

        items = [
            SchoolRegistrationService.serialize_application(item, is_admin=True)
            for item in result["items"]
        ]

        return jsonify({
            "items": items,
            "page": result["page"],
            "per_page": result["per_page"],
            "total": result["total"],
            "pages": result["pages"],
            "pagination": result["pagination"],
        }), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.get("/admin/school-registrations/<int:application_id>")
@auth_required
def get_application(application_id: int):
    try:
        _validate_no_query_params()
        _validate_optional_empty_json_body()
        application = SchoolRegistrationService.get_application(
            calling_user=g.current_user,
            application_id=application_id,
        )
        return jsonify(
            SchoolRegistrationService.serialize_application(application, is_admin=True)
        ), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/approve")
@auth_required
def approve_application(application_id: int):
    try:
        _validate_no_query_params()
        _validate_optional_empty_json_body()

        result = SchoolRegistrationService.approve_application(
            calling_user=g.current_user,
            application_id=application_id,
        )

        serialized_app = SchoolRegistrationService.serialize_application(
            result["application"], is_admin=True
        )

        school = result["school"]
        principal = result["principal"]

        serialized_school = {
            "id": school.id,
            "name": school.name,
            "email": school.email,
            "phone": school.phone,
            "address": school.address,
            "owner_id": school.owner_id,
            "access_code_id": school.access_code_id,
        }

        serialized_principal = {
            "id": principal.id,
            "full_name": principal.full_name,
            "email": principal.email,
            "phone": principal.phone,
            "school_id": principal.school_id,
            "is_active": principal.is_active,
        }

        return jsonify({
            "approval_committed": result["approval_committed"],
            "email_sent": result["email_sent"],
            "metadata_persisted": result["metadata_persisted"],
            "email_error": result["email_error"],
            "application": serialized_app,
            "school": serialized_school,
            "principal": serialized_principal,
        }), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/reject")
@auth_required
def reject_application(application_id: int):
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"rejection_reason"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "rejection_reason" not in data:
        return jsonify({"error": "rejection_reason is required."}), 400

    rejection_reason = data.get("rejection_reason")

    try:
        application = SchoolRegistrationService.reject_application(
            calling_user=g.current_user,
            application_id=application_id,
            rejection_reason=rejection_reason,
        )
        return jsonify({
            "message": "Application rejected successfully.",
            "application": SchoolRegistrationService.serialize_application(
                application, is_admin=True
            ),
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/resend-credentials")
@auth_required
def resend_credentials(application_id: int):
    try:
        _validate_no_query_params()
        _validate_optional_empty_json_body()

        result = SchoolRegistrationService.resend_credentials(
            calling_user=g.current_user,
            application_id=application_id,
        )

        serialized_app = SchoolRegistrationService.serialize_application(
            result["application"], is_admin=True
        )

        return jsonify({
            "password_updated": result["password_updated"],
            "email_sent": result["email_sent"],
            "metadata_persisted": result["metadata_persisted"],
            "email_error": result["email_error"],
            "application": serialized_app,
        }), 200

    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ConflictError as e:
        return jsonify({"error": str(e)}), 409
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
