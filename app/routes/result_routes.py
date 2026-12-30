from decimal import Decimal, ROUND_HALF_UP
from typing import Any, List, Optional
from flask import Blueprint, g, jsonify, request

from app.models.result_computation_run import ResultComputationRun
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_term_result import StudentTermResult
from app.services.auth.decorators import auth_required
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import IncompleteScratchCardCoverageError

result_bp = Blueprint("result", __name__)


# =============================================================================
# Serialization Helpers
# =============================================================================


def serialize_result_computation_run(run: ResultComputationRun) -> dict:
    computed_by_name = (
        run.computed_by_user.full_name
        if getattr(run, "computed_by_user", None) and getattr(run.computed_by_user, "full_name", None)
        else "Unknown Staff"
    )
    published_by_name = (
        run.published_by_user.full_name
        if getattr(run, "published_by_user", None) and getattr(run.published_by_user, "full_name", None)
        else ("Unknown Staff" if run.published_by else None)
    )
    unlocked_by_name = (
        run.unlocked_by_user.full_name
        if getattr(run, "unlocked_by_user", None) and getattr(run.unlocked_by_user, "full_name", None)
        else ("Unknown Staff" if run.unlocked_by else None)
    )

    return {
        "id": run.id,
        "school_id": run.school_id,
        "academic_session_id": run.academic_session_id,
        "academic_term_id": run.academic_term_id,
        "school_class_id": run.school_class_id,
        "computation_version": run.computation_version,
        "status": run.status,
        "is_active": run.is_active,
        "divisor": run.divisor,
        "student_count": run.student_count,
        "computed_by": run.computed_by,
        "computed_by_name": computed_by_name,
        "created_at": (
            run.created_at.isoformat()
            if hasattr(run.created_at, "isoformat")
            else str(run.created_at)
            if run.created_at
            else None
        ),
        "published_at": (
            run.published_at.isoformat()
            if hasattr(run.published_at, "isoformat")
            else str(run.published_at)
            if run.published_at
            else None
        ),
        "published_by": run.published_by,
        "published_by_name": published_by_name,
        "unlocked_at": (
            run.unlocked_at.isoformat()
            if hasattr(run.unlocked_at, "isoformat")
            else str(run.unlocked_at)
            if run.unlocked_at
            else None
        ),
        "unlocked_by": run.unlocked_by,
        "unlocked_by_name": unlocked_by_name,
        "unlock_reason": run.unlock_reason,
    }


def serialize_term_result_access_block(term_result: StudentTermResult) -> dict:
    return {
        "id": term_result.id,
        "computation_run_id": term_result.computation_run_id,
        "student_id": term_result.student_id,
        "is_access_blocked": term_result.is_access_blocked,
    }


def serialize_access_block_students(term_results: List[StudentTermResult]) -> dict:
    """
    Serializes minimal student identity and access-block state for administrative
    access-blocking without exposing run metadata or any computed scores,
    averages, positions, grades, or subject performance records.
    """
    students_payload = []
    for tr in term_results:
        student = getattr(tr, "student", None)
        surname = student.surname if student is not None else None
        first_name = student.first_name if student is not None else None
        raw_other_name = student.other_name if student is not None else None
        other_name = (
            raw_other_name.strip() or None
            if isinstance(raw_other_name, str)
            else None
        )
        full_name_parts = [
            p.strip()
            for p in (surname, first_name, other_name)
            if isinstance(p, str) and p.strip()
        ]
        combined_name = " ".join(full_name_parts) if full_name_parts else None

        students_payload.append({
            "student_term_result_id": tr.id,
            "student_id": tr.student_id,
            "name": combined_name,
            "registration_number": (
                student.registration_number if student is not None else None
            ),
            "is_access_blocked": tr.is_access_blocked,
        })

    return {
        "students": students_payload,
    }


def serialize_run_results(run: ResultComputationRun, results_data: List[Any]) -> dict:
    """
    Serializes a ResultComputationRun along with its nested student term results
    and subject results, computing subject-level class statistics.
    """
    # 1. Subject-level statistics across all students in the run
    subject_map: dict[int, List[StudentSubjectResult]] = {}
    for _tr, subj_list in results_data:
        for sr in subj_list:
            subject_map.setdefault(sr.class_subject_offering_id, []).append(sr)

    subject_stats: dict[int, dict] = {}
    for offering_id, srs in subject_map.items():
        scores = [s.total_score for s in srs]
        highest = max(scores) if scores else 0
        lowest = min(scores) if scores else 0
        if scores:
            avg = float(
                (Decimal(sum(scores)) / Decimal(len(scores))).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
            )
        else:
            avg = 0.0
        subject_stats[offering_id] = {
            "highest": highest,
            "lowest": lowest,
            "average": avg,
        }

    # 2. Build serialized results list
    serialized_results = []
    for tr, subj_list in results_data:
        subjects_offered = len(subj_list)

        serialized_subjects = []
        for s in subj_list:
            stats = subject_stats.get(
                s.class_subject_offering_id,
                {
                    "highest": s.total_score,
                    "lowest": s.total_score,
                    "average": float(s.total_score),
                },
            )
            subject = getattr(s, "subject", None)

            serialized_subjects.append({
                "id": s.id,
                "class_subject_offering_id": s.class_subject_offering_id,
                "subject_id": s.subject_id,
                "subject_name": subject.name if subject is not None else None,
                "subject_code": subject.code if subject is not None else None,
                "raw_score_id": s.raw_score_id,
                "ca_score": s.ca_score,
                "exam_score": s.exam_score,
                "total_score": s.total_score,
                "is_score_missing": s.is_score_missing,
                "grade": s.grade,
                "remark": s.remark,
                "grading_band_id": s.grading_band_id,
                "ca_weight": s.ca_weight,
                "exam_weight": s.exam_weight,
                "class_average": stats["average"],
                "class_highest": stats["highest"],
                "class_lowest": stats["lowest"],
            })

        total_students = tr.class_size if tr.class_size is not None else len(results_data)
        student = getattr(tr, "student", None)
        surname = student.surname if student is not None else None
        first_name = student.first_name if student is not None else None
        raw_other_name = student.other_name if student is not None else None
        other_name = (
            raw_other_name.strip() or None
            if isinstance(raw_other_name, str)
            else None
        )
        full_name_parts = [
            p.strip()
            for p in (surname, first_name, other_name)
            if isinstance(p, str) and p.strip()
        ]
        full_name = " ".join(full_name_parts) if full_name_parts else None

        serialized_results.append({
            "id": tr.id,
            "student_id": tr.student_id,
            "registration_number": (
                student.registration_number if student is not None else None
            ),
            "surname": surname,
            "first_name": first_name,
            "other_name": other_name,
            "full_name": full_name,
            "total_score": float(tr.total_score) if tr.total_score is not None else 0.0,
            "final_average": float(tr.average_score) if tr.average_score is not None else 0.0,
            "position": tr.position,
            "total_students": total_students,
            "subjects_offered": subjects_offered,
            "is_access_blocked": tr.is_access_blocked,
            "created_at": (
                tr.created_at.isoformat()
                if hasattr(tr.created_at, "isoformat")
                else str(tr.created_at)
                if tr.created_at
                else None
            ),
            "subjects": serialized_subjects,
        })

    return {
        "run": serialize_result_computation_run(run),
        "results": serialized_results,
    }


# =============================================================================
# Request Validation Helpers
# =============================================================================


def _parse_pos_int_query_param(val: str, param_name: str) -> int:
    if val is None or not val.strip():
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")
    try:
        parsed = int(val.strip())
        if parsed <= 0:
            raise ValueError()
        return parsed
    except (ValueError, TypeError):
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a positive integer.")


def _parse_bool_query_param(val: str, param_name: str) -> bool:
    if val is None:
        raise ValueError(f"Invalid value for {param_name} query parameter. Expected a boolean (true/false).")
    v = val.strip().lower()
    if v in ("true", "1"):
        return True
    elif v in ("false", "0"):
        return False
    raise ValueError(f"Invalid value for {param_name} query parameter. Expected a boolean (true/false).")


# =============================================================================
# Routes
# =============================================================================


@result_bp.post("/results/compute")
@auth_required
def compute_results():
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json."}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {
        "school_id",
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
    }
    disallowed_keys = [k for k in data if k not in allowed_fields]
    if disallowed_keys:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed_keys))}"}), 400

    required_fields = [
        "school_id",
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
    ]
    for field in required_fields:
        if field not in data:
            return jsonify({"error": f"{field} is required."}), 400
        val = data[field]
        if val is None:
            return jsonify({"error": f"{field} is required and cannot be null."}), 400
        if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
            return jsonify({"error": f"{field} must be a positive integer."}), 400

    try:
        run = ResultComputationService.compute_results(
            calling_user=g.current_user,
            school_id=data["school_id"],
            academic_session_id=data["academic_session_id"],
            academic_term_id=data["academic_term_id"],
            school_class_id=data["school_class_id"],
        )
        return jsonify(serialize_result_computation_run(run)), 201
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.get("/results/runs")
@auth_required
def list_runs():
    allowed_params = {
        "school_id",
        "academic_session_id",
        "academic_term_id",
        "school_class_id",
        "status",
        "is_active",
    }
    disallowed = [p for p in request.args if p not in allowed_params]
    if disallowed:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(disallowed))}"}), 400

    school_id: Optional[int] = None
    if "school_id" in request.args:
        try:
            school_id = _parse_pos_int_query_param(request.args["school_id"], "school_id")
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    academic_session_id: Optional[int] = None
    if "academic_session_id" in request.args:
        try:
            academic_session_id = _parse_pos_int_query_param(
                request.args["academic_session_id"], "academic_session_id"
            )
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    academic_term_id: Optional[int] = None
    if "academic_term_id" in request.args:
        try:
            academic_term_id = _parse_pos_int_query_param(request.args["academic_term_id"], "academic_term_id")
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    school_class_id: Optional[int] = None
    if "school_class_id" in request.args:
        try:
            school_class_id = _parse_pos_int_query_param(request.args["school_class_id"], "school_class_id")
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    status: Optional[str] = None
    if "status" in request.args:
        val = request.args["status"].strip().upper()
        valid_statuses = {
            ResultComputationRun.STATUS_COMPUTED,
            ResultComputationRun.STATUS_PUBLISHED,
            ResultComputationRun.STATUS_UNLOCKED,
            ResultComputationRun.STATUS_SUPERSEDED,
        }
        if val not in valid_statuses:
            return (
                jsonify(
                    {
                        "error": (
                            f"Invalid status '{val}'. Expected one of: "
                            f"{', '.join(sorted(valid_statuses))}."
                        )
                    }
                ),
                400,
            )
        status = val

    is_active: Optional[bool] = None
    if "is_active" in request.args:
        try:
            is_active = _parse_bool_query_param(request.args["is_active"], "is_active")
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    try:
        runs = ResultComputationService.list_runs(
            calling_user=g.current_user,
            school_id=school_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
            status=status,
            is_active=is_active,
        )
        return jsonify([serialize_result_computation_run(run) for run in runs]), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.get("/results/runs/<int:run_id>")
@auth_required
def get_run(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        run = ResultComputationService.get_run(
            calling_user=g.current_user,
            run_id=run_id,
        )
        return jsonify(serialize_result_computation_run(run)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.get("/results/runs/<int:run_id>/students")
@auth_required
def get_run_results(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        run, results_data = ResultComputationService.get_protected_run_results(
            calling_user=g.current_user,
            run_id=run_id,
        )
        return jsonify(serialize_run_results(run, results_data)), 200
    except IncompleteScratchCardCoverageError as e:
        return jsonify(e.to_error_payload()), 403
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.get("/results/runs/<int:run_id>/access-block-students")
@auth_required
def get_access_block_students(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        _run, term_results = ResultComputationService.get_access_block_students(
            calling_user=g.current_user,
            run_id=run_id,
        )
        return jsonify(serialize_access_block_students(term_results)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.post("/results/runs/<int:run_id>/unlock")
@auth_required
def unlock_run(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    unlock_reason = None
    raw_data = request.get_data(cache=True).strip()
    if raw_data:
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json."}), 400
        data = request.get_json(silent=True)
        if data is None or not isinstance(data, dict):
            return jsonify({"error": "Request body must be a valid JSON object."}), 400

        allowed_fields = {"unlock_reason"}
        disallowed = [k for k in data if k not in allowed_fields]
        if disallowed:
            return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed))}"}), 400

        if "unlock_reason" in data:
            val = data["unlock_reason"]
            if val is not None and not isinstance(val, str):
                return jsonify({"error": "unlock_reason must be a string."}), 400
            unlock_reason = val

    try:
        run = ResultComputationService.unlock_run(
            calling_user=g.current_user,
            run_id=run_id,
            unlock_reason=unlock_reason,
        )
        return jsonify(serialize_result_computation_run(run)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.post("/results/runs/<int:run_id>/publish")
@auth_required
def publish_run(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        run = ResultComputationService.publish_run(
            calling_user=g.current_user,
            run_id=run_id,
        )
        return jsonify(serialize_result_computation_run(run)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.post("/results/runs/<int:run_id>/unpublish")
@auth_required
def unpublish_run(run_id: int):
    if request.args:
        return jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}), 400

    if request.get_data(cache=True).strip():
        return jsonify({"error": "Request body not allowed."}), 400

    try:
        run = ResultComputationService.unpublish_run(
            calling_user=g.current_user,
            run_id=run_id,
        )
        return jsonify(serialize_result_computation_run(run)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@result_bp.patch("/results/term-results/<int:term_result_id>/access-block")
@auth_required
def set_term_result_access_block(term_result_id: int):
    if request.args:
        return (
            jsonify({"error": f"Invalid query parameters: {', '.join(sorted(request.args.keys()))}"}),
            400,
        )

    raw_data = request.get_data(cache=True).strip()
    if not raw_data:
        return jsonify({"error": "Request body is required."}), 400

    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json."}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    allowed_fields = {"is_access_blocked"}
    disallowed = [k for k in data if k not in allowed_fields]
    if disallowed:
        return jsonify({"error": f"Fields not allowed: {', '.join(sorted(disallowed))}"}), 400

    if "is_access_blocked" not in data:
        return jsonify({"error": "is_access_blocked is required."}), 400

    val = data["is_access_blocked"]
    if val is None or not isinstance(val, bool):
        return jsonify({"error": "is_access_blocked must be a boolean."}), 400

    try:
        term_result = ResultComputationService.set_term_result_access_block(
            calling_user=g.current_user,
            term_result_id=term_result_id,
            is_access_blocked=val,
        )
        return jsonify(serialize_term_result_access_block(term_result)), 200
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
