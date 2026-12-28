import json
import logging
from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.integrations.ses import EmailConfigurationError, EmailDeliveryError
from app.services.auth.decorators import auth_required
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


# =============================================================================
# Public Endpoints
# =============================================================================


@school_registration_bp.post("/school-registrations/send-verification-code")
def send_verification_code():
    """
    POST /api/school-registrations/send-verification-code
    Public endpoint to request an email verification code for school registration.
    """
    try:
        _validate_no_query_params()
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"applicant_email"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "applicant_email" not in data:
        return jsonify({"error": "applicant_email is required."}), 400

    applicant_email = data.get("applicant_email")
    if not applicant_email or not isinstance(applicant_email, str) or not applicant_email.strip():
        return jsonify({"error": "applicant_email is required."}), 400

    try:
        SchoolRegistrationService.send_applicant_verification_code(
            applicant_email=applicant_email.strip()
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/school-registrations/apply")
def submit_application():
    """
    POST /api/school-registrations/apply
    Public endpoint to submit a school registration application.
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
        "verification_code",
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/school-registrations/register")
def register_school():
    """
    POST /api/school-registrations/register
    Public endpoint to register a school directly using a valid Super Admin Access Code.
    Atomically provisions School, Principal, and permanent Super Admin ownership.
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
        "verification_code",
        "access_code",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    raw_code = data.get("access_code")
    if not raw_code or not isinstance(raw_code, str) or not raw_code.strip():
        return jsonify({"error": "access_code is required."}), 400

    try:
        result = SchoolRegistrationService.register_school_with_access_code(data)
        public_school = {
            "id": result["school"]["id"],
            "name": result["school"]["name"],
            "email": result["school"]["email"],
            "phone": result["school"]["phone"],
            "address": result["school"]["address"],
        }
        public_principal = {
            "id": result["principal"]["id"],
            "full_name": result["principal"]["full_name"],
            "email": result["principal"]["email"],
            "phone": result["principal"]["phone"],
            "school_id": result["principal"]["school_id"],
            "is_active": result["principal"]["is_active"],
        }
        public_response = {
            "registration_committed": result["registration_committed"],
            "email_sent": result["email_sent"],
            "application": result["application"],
            "school": public_school,
            "principal": public_principal,
        }
        if result.get("email_error"):
            public_response["email_error"] = result["email_error"]

        return jsonify(public_response), 201
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


# =============================================================================
# Super Admin Endpoints
# =============================================================================


@school_registration_bp.get("/admin/school-registrations")
@auth_required
def list_applications():
    """
    GET /api/admin/school-registrations
    Lists registration applications with optional status filter and bounded pagination.
    Super Admin authorization enforced by service layer.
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.get("/admin/school-registrations/<int:application_id>")
@auth_required
def get_application(application_id: int):
    """
    GET /api/admin/school-registrations/<int:application_id>
    Retrieves full administrative detail of a single registration application.
    """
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/approve")
@auth_required
def approve_application(application_id: int):
    """
    POST /api/admin/school-registrations/<int:application_id>/approve
    Approves a pending registration application, provisioning School and Principal.
    """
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/reject")
@auth_required
def reject_application(application_id: int):
    """
    POST /api/admin/school-registrations/<int:application_id>/reject
    Rejects a pending registration application with a mandatory rejection reason.
    Applies silent rejection policy (no email dispatch).
    """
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@school_registration_bp.post("/admin/school-registrations/<int:application_id>/resend-credentials")
@auth_required
def resend_credentials(application_id: int):
    """
    POST /api/admin/school-registrations/<int:application_id>/resend-credentials
    Resends temporary credentials for an approved application if password change is still pending.
    """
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
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
