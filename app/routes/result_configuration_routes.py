from typing import List, Optional
from flask import Blueprint, g, jsonify, request

from app.models.result_grading_band import ResultGradingBand
from app.models.school import School
from app.models.school_result_configuration import SchoolResultConfiguration
from app.services.auth import TargetSchoolResolver, auth_required
from app.services.result.result_configuration_service import ResultConfigurationService

result_configuration_bp = Blueprint("result_configuration", __name__)


def serialize_result_grading_band(band: ResultGradingBand) -> dict:
    return {
        "id": band.id,
        "school_id": band.school_id,
        "grade": band.grade,
        "min_score": band.min_score,
        "max_score": band.max_score,
        "remark": band.remark,
        "display_order": band.display_order,
        "created_at": (
            band.created_at.isoformat()
            if hasattr(band.created_at, "isoformat")
            else str(band.created_at)
            if band.created_at
            else None
        ),
        "updated_at": (
            band.updated_at.isoformat()
            if hasattr(band.updated_at, "isoformat")
            else str(band.updated_at)
            if band.updated_at
            else None
        ),
    }


def serialize_result_configuration(
    config: Optional[SchoolResultConfiguration],
    bands: Optional[List[ResultGradingBand]] = None,
    school_id: Optional[int] = None,
) -> dict:
    target_school_id = config.school_id if config is not None else school_id
    if bands is None:
        bands = (
            ResultGradingBand.query.filter_by(school_id=target_school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
            if target_school_id is not None
            else []
        )
    serialized_bands = [serialize_result_grading_band(b) for b in bands]
    is_configured = config is not None and len(serialized_bands) > 0

    return {
        "is_configured": is_configured,
        "id": config.id if config is not None else None,
        "school_id": target_school_id,
        "ca_weight": config.ca_weight if config is not None else SchoolResultConfiguration.DEFAULT_CA_WEIGHT,
        "exam_weight": config.exam_weight if config is not None else SchoolResultConfiguration.DEFAULT_EXAM_WEIGHT,
        "total_weight": config.total_weight if config is not None else SchoolResultConfiguration.TOTAL_WEIGHT,
        "weight_source": "school" if config is not None else "system_default",
        "is_using_default_weights": config is None,
        "created_at": (
            config.created_at.isoformat()
            if config is not None and hasattr(config.created_at, "isoformat")
            else str(config.created_at)
            if config is not None and config.created_at
            else None
        ),
        "updated_at": (
            config.updated_at.isoformat()
            if config is not None and hasattr(config.updated_at, "isoformat")
            else str(config.updated_at)
            if config is not None and config.updated_at
            else None
        ),
        "grading_bands": serialized_bands,
    }


def _parse_int_query_param(param_name: str) -> Optional[int]:
    val = request.args.get(param_name)
    if val is None:
        return None
    val_str = val.strip()
    if not val_str:
        return None
    try:
        parsed = int(val_str)
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")


def _resolve_target_school() -> School:
    disallowed_params = [p for p in request.args if p != "school_id"]
    if disallowed_params:
        raise ValueError(f"Invalid query parameters: {', '.join(sorted(disallowed_params))}")
    explicit_school_id = _parse_int_query_param("school_id")
    return TargetSchoolResolver.resolve_target_school(
        calling_user=g.current_user,
        explicit_school_id=explicit_school_id,
    )


@result_configuration_bp.get("/academic/result-configuration")
@auth_required
def get_result_configuration():
    try:
        target_school = _resolve_target_school()
        config, bands = ResultConfigurationService.get_result_configuration(
            calling_user=g.current_user,
            school_id=target_school.id,
        )
        return jsonify(serialize_result_configuration(config, bands, school_id=target_school.id)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.post("/academic/result-configuration")
@auth_required
def create_result_configuration():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"bands", "ca_weight", "exam_weight"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    bands = None
    if "bands" in data:
        if not isinstance(data.get("bands"), list) or len(data.get("bands")) == 0:
            return jsonify({"error": "bands must be a non-empty list when provided."}), 400
        bands = data["bands"]

    weight_kwargs = {}
    if "ca_weight" in data:
        weight_kwargs["ca_weight"] = data["ca_weight"]
    if "exam_weight" in data:
        weight_kwargs["exam_weight"] = data["exam_weight"]

    try:
        target_school = _resolve_target_school()
        config, created_bands = ResultConfigurationService.create_initial_configuration(
            calling_user=g.current_user,
            school_id=target_school.id,
            bands=bands,
            **weight_kwargs,
        )
        return jsonify(serialize_result_configuration(config, created_bands, school_id=target_school.id)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.patch("/academic/result-configuration")
@auth_required
def update_result_configuration_weights():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"ca_weight", "exam_weight"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    weight_kwargs = {}
    if "ca_weight" in data:
        weight_kwargs["ca_weight"] = data["ca_weight"]
    if "exam_weight" in data:
        weight_kwargs["exam_weight"] = data["exam_weight"]

    if not weight_kwargs:
        return jsonify({
            "error": "At least one of ca_weight or exam_weight must be provided."
        }), 400

    try:
        target_school = _resolve_target_school()
        config, bands = ResultConfigurationService.update_assessment_weights(
            calling_user=g.current_user,
            school_id=target_school.id,
            **weight_kwargs,
        )
        return jsonify(serialize_result_configuration(config, bands, school_id=target_school.id)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.post("/academic/result-configuration/sync")
@auth_required
def sync_result_configuration():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"bands", "ca_weight", "exam_weight"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "bands" not in data or not isinstance(data.get("bands"), list) or len(data.get("bands")) == 0:
        return jsonify({"error": "bands is required and must be a non-empty list."}), 400

    weight_kwargs = {}
    if "ca_weight" in data:
        weight_kwargs["ca_weight"] = data["ca_weight"]
    if "exam_weight" in data:
        weight_kwargs["exam_weight"] = data["exam_weight"]

    try:
        target_school = _resolve_target_school()
        config, synced_bands = ResultConfigurationService.sync_result_configuration(
            calling_user=g.current_user,
            school_id=target_school.id,
            bands=data["bands"],
            **weight_kwargs,
        )
        return jsonify(serialize_result_configuration(config, synced_bands, school_id=target_school.id)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.get("/academic/result-grading-bands")
@auth_required
def list_grading_bands():
    try:
        target_school = _resolve_target_school()
        bands = ResultConfigurationService.list_grading_bands(
            calling_user=g.current_user,
            school_id=target_school.id,
        )
        return jsonify([serialize_result_grading_band(b) for b in bands]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.post("/academic/result-grading-bands")
@auth_required
def create_grading_band():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"grade", "min_score", "max_score", "remark", "display_order"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    for req in ("grade", "min_score", "max_score", "remark", "display_order"):
        if req not in data:
            return jsonify({"error": f"{req} is required."}), 400

    try:
        target_school = _resolve_target_school()
        band = ResultConfigurationService.create_grading_band(
            calling_user=g.current_user,
            school_id=target_school.id,
            grade=data["grade"],
            min_score=data["min_score"],
            max_score=data["max_score"],
            remark=data["remark"],
            display_order=data["display_order"],
        )
        return jsonify(serialize_result_grading_band(band)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.patch("/academic/result-grading-bands/<int:band_id>")
@auth_required
def update_grading_band(band_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"grade", "min_score", "max_score", "remark", "display_order"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    if not any(k in data for k in allowed_fields):
        return jsonify({"error": "At least one field must be provided for update."}), 400

    try:
        band = ResultConfigurationService.update_grading_band(
            calling_user=g.current_user,
            band_id=band_id,
            **{k: data[k] for k in allowed_fields if k in data},
        )
        return jsonify(serialize_result_grading_band(band)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_configuration_bp.delete("/academic/result-grading-bands/<int:band_id>")
@auth_required
def remove_grading_band(band_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    try:
        ResultConfigurationService.remove_grading_band(
            calling_user=g.current_user,
            band_id=band_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

