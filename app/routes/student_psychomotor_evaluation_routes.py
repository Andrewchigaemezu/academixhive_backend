from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.student import Student
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.services.auth import TargetSchoolResolver, auth_required
from app.services.result.student_psychomotor_evaluation_service import (
    StudentPsychomotorEvaluationService,
)

student_psychomotor_evaluation_bp = Blueprint(
    "student_psychomotor_evaluation",
    __name__,
)


def serialize_evaluation_sheet_student(student: Student) -> dict:
    return {
        "id": student.id,
        "registration_number": student.registration_number,
        "first_name": student.first_name,
        "other_name": student.other_name,
        "surname": student.surname,
        "is_active": student.is_active,
    }


def serialize_student_psychomotor_evaluation(evaluation: StudentPsychomotorEvaluation) -> dict:
    return {
        "id": evaluation.id,
        "school_id": evaluation.school_id,
        "student_id": evaluation.student_id,
        "academic_term_id": evaluation.academic_term_id,
        "school_class_id": evaluation.school_class_id,
        "psychomotor_skill_id": evaluation.psychomotor_skill_id,
        "rating": evaluation.rating,
        "entered_by": evaluation.entered_by,
        "updated_by": evaluation.updated_by,
        "created_at": evaluation.created_at.isoformat() if evaluation.created_at else None,
        "updated_at": evaluation.updated_at.isoformat() if evaluation.updated_at else None,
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


@student_psychomotor_evaluation_bp.get("/student-psychomotor-evaluations/evaluation-sheet")
@auth_required
def get_evaluation_sheet():
    allowed_params = {"school_class_id", "academic_term_id", "school_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    if "school_class_id" not in request.args:
        return jsonify({"error": "school_class_id is required."}), 400
    if "academic_term_id" not in request.args:
        return jsonify({"error": "academic_term_id is required."}), 400

    try:
        school_class_id = _parse_int_query_param("school_class_id")
        if school_class_id is None:
            return jsonify({"error": "school_class_id is required."}), 400

        academic_term_id = _parse_int_query_param("academic_term_id")
        if academic_term_id is None:
            return jsonify({"error": "academic_term_id is required."}), 400

        explicit_school_id = _parse_int_query_param("school_id")

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        sheet_data = StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
            calling_user=g.current_user,
            school_id=target_school.id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        response_payload = {
            "school_id": sheet_data["school"].id,
            "school_class_id": sheet_data["school_class"].id,
            "class_level": sheet_data["school_class"].level,
            "class_arm": sheet_data["school_class"].arm,
            "academic_term_id": sheet_data["academic_term"].id,
            "term_name": sheet_data["academic_term"].name,
            "skills": [
                {
                    "id": skill.id,
                    "name": skill.name,
                    "is_active": skill.is_active,
                }
                for skill in sheet_data["skills"]
            ],
            "students": [
                {
                    "student": serialize_evaluation_sheet_student(item["student"]),
                    "evaluations": [
                        {
                            "psychomotor_skill_id": e["psychomotor_skill_id"],
                            "skill_name": e["skill_name"],
                            "rating": e["rating"],
                            "evaluation": (
                                serialize_student_psychomotor_evaluation(e["evaluation"])
                                if e["evaluation"] is not None
                                else None
                            ),
                        }
                        for e in item["evaluations"]
                    ],
                }
                for item in sheet_data["students"]
            ],
        }
        return jsonify(response_payload), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_psychomotor_evaluation_bp.post("/student-psychomotor-evaluations/bulk")
@auth_required
def bulk_save_psychomotor_evaluations():
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"school_id", "school_class_id", "academic_term_id", "evaluations"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "school_class_id" not in data:
        return jsonify({"error": "school_class_id is required."}), 400
    if data["school_class_id"] is None:
        return jsonify({"error": "school_class_id cannot be null."}), 400

    if "academic_term_id" not in data:
        return jsonify({"error": "academic_term_id is required."}), 400
    if data["academic_term_id"] is None:
        return jsonify({"error": "academic_term_id cannot be null."}), 400

    if "evaluations" not in data or not isinstance(data["evaluations"], list) or len(data["evaluations"]) == 0:
        return jsonify({"error": "evaluations must be a non-empty list."}), 400

    explicit_school_id = data.get("school_id")

    try:
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=g.current_user,
            explicit_school_id=explicit_school_id,
        )

        saved_evaluations = StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
            calling_user=g.current_user,
            school_id=target_school.id,
            school_class_id=data["school_class_id"],
            academic_term_id=data["academic_term_id"],
            evaluations=data["evaluations"],
        )
        return jsonify({
            "school_id": target_school.id,
            "school_class_id": data["school_class_id"],
            "academic_term_id": data["academic_term_id"],
            "evaluations": [
                serialize_student_psychomotor_evaluation(e) for e in saved_evaluations
            ],
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
