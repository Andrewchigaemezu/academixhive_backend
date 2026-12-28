from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.psychomotor_skill import PsychomotorSkill
from app.services.auth import TargetSchoolResolver, auth_required
from app.services.result.psychomotor_skill_service import PsychomotorSkillService

psychomotor_skill_bp = Blueprint("psychomotor_skill", __name__)


def serialize_psychomotor_skill(skill: PsychomotorSkill) -> dict:
    return {
        "id": skill.id,
        "school_id": skill.school_id,
        "name": skill.name,
        "is_active": skill.is_active,
        "created_at": (
            skill.created_at.isoformat()
            if hasattr(skill.created_at, "isoformat")
            else str(skill.created_at)
            if skill.created_at
            else None
        ),
        "updated_at": (
            skill.updated_at.isoformat()
            if hasattr(skill.updated_at, "isoformat")
            else str(skill.updated_at)
            if skill.updated_at
            else None
        ),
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


@psychomotor_skill_bp.get("/academic/psychomotor-skills")
@auth_required
def list_psychomotor_skills():
    allowed_params = {"school_id", "is_active"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    is_active_val = None
    if "is_active" in request.args:
        raw_active = request.args.get("is_active", "").strip().lower()
        if raw_active == "true":
            is_active_val = True
        elif raw_active == "false":
            is_active_val = False
        else:
            return jsonify({"error": "is_active must be 'true' or 'false'."}), 400

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        skills = PsychomotorSkillService.list_psychomotor_skills(
            calling_user=g.current_user,
            school_id=target_school.id,
            is_active=is_active_val,
        )
        return jsonify([serialize_psychomotor_skill(s) for s in skills]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@psychomotor_skill_bp.post("/academic/psychomotor-skills")
@auth_required
def create_psychomotor_skill():
    disallowed_params = [p for p in request.args if p != "school_id"]
    if disallowed_params:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"name", "is_active"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "name" not in data:
        return jsonify({"error": "name is required."}), 400

    name = data["name"]
    is_active = data.get("is_active", True)

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )
        skill = PsychomotorSkillService.create_psychomotor_skill(
            calling_user=g.current_user,
            school_id=target_school.id,
            name=name,
            is_active=is_active,
        )
        return jsonify(serialize_psychomotor_skill(skill)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@psychomotor_skill_bp.patch("/academic/psychomotor-skills/<int:skill_id>")
@auth_required
def update_psychomotor_skill(skill_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"name", "is_active"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}), 400

    if not any(k in data for k in allowed_fields):
        return jsonify({"error": "At least one field must be provided for update."}), 400

    update_kwargs = {}
    if "name" in data:
        update_kwargs["name"] = data["name"]
    if "is_active" in data:
        update_kwargs["is_active"] = data["is_active"]

    try:
        skill = PsychomotorSkillService.update_psychomotor_skill(
            calling_user=g.current_user,
            skill_id=skill_id,
            **update_kwargs,
        )
        return jsonify(serialize_psychomotor_skill(skill)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@psychomotor_skill_bp.delete("/academic/psychomotor-skills/<int:skill_id>")
@auth_required
def delete_psychomotor_skill(skill_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    try:
        PsychomotorSkillService.delete_psychomotor_skill(
            calling_user=g.current_user,
            skill_id=skill_id,
        )
        return "", 204
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
