from typing import Optional
from flask import Blueprint, g, jsonify, request

from app.models.student import Student
from app.models.student_subject_score import StudentSubjectScore
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.auth.decorators import auth_required

student_subject_score_bp = Blueprint("student_subject_score", __name__)


def serialize_score_sheet_student(student: Student) -> dict:
    return {
        "id": student.id,
        "registration_number": student.registration_number,
        "first_name": student.first_name,
        "other_name": student.other_name,
        "surname": student.surname,
        "is_active": student.is_active,
    }


def serialize_student_subject_score(score: StudentSubjectScore) -> dict:
    return {
        "id": score.id,
        "student_id": score.student_id,
        "class_subject_offering_id": score.class_subject_offering_id,
        "ca_score": score.ca_score,
        "test_score": score.test_score,
        "exam_score": score.exam_score,
        "total": score.total,
        "entered_by": score.entered_by,
        "updated_by": score.updated_by,
        "created_at": (
            score.created_at.isoformat()
            if hasattr(score.created_at, "isoformat")
            else str(score.created_at)
            if score.created_at
            else None
        ),
        "updated_at": (
            score.updated_at.isoformat()
            if hasattr(score.updated_at, "isoformat")
            else str(score.updated_at)
            if score.updated_at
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
        raise ValueError(
            f"Invalid value for {param_name} query parameter. Expected a positive integer."
        )


@student_subject_score_bp.post("/student-subject-scores")
@auth_required
def create_student_subject_score():
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "student_id",
        "class_subject_offering_id",
        "ca_score",
        "test_score",
        "exam_score",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    for field in (
        "student_id",
        "class_subject_offering_id",
        "ca_score",
        "test_score",
        "exam_score",
    ):
        if field not in data:
            return jsonify({"error": f"{field} is required."}), 400

    if data["ca_score"] is None:
        return jsonify({"error": "ca_score is required and cannot be null."}), 400
    if data["test_score"] is None:
        return jsonify({"error": "test_score is required and cannot be null."}), 400
    if data["exam_score"] is None:
        return jsonify({"error": "exam_score is required and cannot be null."}), 400

    try:
        score = StudentSubjectScoreService.create_score(
            calling_user=g.current_user,
            student_id=data["student_id"],
            class_subject_offering_id=data["class_subject_offering_id"],
            ca_score=data["ca_score"],
            test_score=data["test_score"],
            exam_score=data["exam_score"],
        )
        return jsonify(serialize_student_subject_score(score)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_subject_score_bp.post("/student-subject-scores/bulk")
@auth_required
def bulk_save_student_subject_scores():
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"class_subject_offering_id", "scores"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    if "class_subject_offering_id" not in data:
        return jsonify({"error": "class_subject_offering_id is required."}), 400
    if data["class_subject_offering_id"] is None:
        return jsonify({"error": "class_subject_offering_id cannot be null."}), 400

    if "scores" not in data or not isinstance(data["scores"], list) or len(data["scores"]) == 0:
        return jsonify({"error": "scores must be a non-empty list."}), 400

    try:
        saved_scores = StudentSubjectScoreService.bulk_save_scores(
            calling_user=g.current_user,
            class_subject_offering_id=data["class_subject_offering_id"],
            scores=data["scores"],
        )
        return jsonify({
            "class_subject_offering_id": data["class_subject_offering_id"],
            "scores": [serialize_student_subject_score(s) for s in saved_scores],
        }), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_subject_score_bp.patch("/student-subject-scores/<int:score_id>")
@auth_required
def update_student_subject_score(score_id: int):
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"ca_score", "test_score", "exam_score"}
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return (
            jsonify({"error": f"Fields not allowed to change: {', '.join(sorted(disallowed_keys))}"}),
            400,
        )

    if "ca_score" not in data and "test_score" not in data and "exam_score" not in data:
        return (
            jsonify(
                {
                    "error": (
                        "At least one field (ca_score, test_score, or exam_score) must be provided for update."
                    )
                }
            ),
            400,
        )

    if "ca_score" in data and data["ca_score"] is None:
        return jsonify({"error": "ca_score cannot be null."}), 400
    if "test_score" in data and data["test_score"] is None:
        return jsonify({"error": "test_score cannot be null."}), 400
    if "exam_score" in data and data["exam_score"] is None:
        return jsonify({"error": "exam_score cannot be null."}), 400

    update_kwargs = {}
    if "ca_score" in data:
        update_kwargs["ca_score"] = data["ca_score"]
    if "test_score" in data:
        update_kwargs["test_score"] = data["test_score"]
    if "exam_score" in data:
        update_kwargs["exam_score"] = data["exam_score"]

    try:
        score = StudentSubjectScoreService.update_score(
            calling_user=g.current_user,
            score_id=score_id,
            **update_kwargs,
        )
        return jsonify(serialize_student_subject_score(score)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_subject_score_bp.get("/student-subject-scores/score-sheet")
@auth_required
def get_score_sheet():
    allowed_params = {"class_subject_offering_id"}
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    if "class_subject_offering_id" not in request.args:
        return jsonify({"error": "class_subject_offering_id is required."}), 400

    try:
        class_subject_offering_id = _parse_int_query_param("class_subject_offering_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    if class_subject_offering_id is None:
        return jsonify({"error": "class_subject_offering_id is required."}), 400

    try:
        sheet_data = StudentSubjectScoreService.get_score_sheet(
            calling_user=g.current_user,
            class_subject_offering_id=class_subject_offering_id,
        )
        response_payload = {
            "class_subject_offering_id": sheet_data["class_subject_offering_id"],
            "students": [
                {
                    "student": serialize_score_sheet_student(item["student"]),
                    "score": (
                        serialize_student_subject_score(item["score"])
                        if item["score"] is not None
                        else None
                    ),
                }
                for item in sheet_data["students"]
            ],
        }
        return jsonify(response_payload), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_subject_score_bp.get("/student-subject-scores/<int:score_id>")
@auth_required
def get_student_subject_score(score_id: int):
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    try:
        score = StudentSubjectScoreService.get_score(
            calling_user=g.current_user,
            score_id=score_id,
        )
        return jsonify(serialize_student_subject_score(score)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@student_subject_score_bp.get("/student-subject-scores")
@auth_required
def list_student_subject_scores():
    allowed_params = {
        "school_id",
        "student_id",
        "class_subject_offering_id",
        "school_class_id",
        "academic_term_id",
    }
    disallowed_params = [p for p in request.args if p not in allowed_params]
    if disallowed_params:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed_params))}"}),
            400,
        )

    try:
        explicit_school_id = _parse_int_query_param("school_id")
        student_id = _parse_int_query_param("student_id")
        class_subject_offering_id = _parse_int_query_param("class_subject_offering_id")
        school_class_id = _parse_int_query_param("school_class_id")
        academic_term_id = _parse_int_query_param("academic_term_id")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        scores = StudentSubjectScoreService.list_scores(
            calling_user=g.current_user,
            school_id=explicit_school_id,
            student_id=student_id,
            class_subject_offering_id=class_subject_offering_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )
        return jsonify([serialize_student_subject_score(s) for s in scores]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
