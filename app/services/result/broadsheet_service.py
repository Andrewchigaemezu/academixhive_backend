import logging
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Union

from app.models.user import User
from app.services.result.master_sheet_service import MasterSheetService

logger = logging.getLogger(__name__)


class BroadsheetService:
    """
    Read-only service for assembling tabular Broadsheet matrices for Nigerian primary
    and secondary schools.

    Transforms authoritative Master Sheet results into student-row by subject-column matrices
    supporting configurable detail levels ('summary' or 'full'), strictly preserving authoritative
    score totals and uncalculated null positions.
    """

    DETAIL_SUMMARY: str = "summary"
    DETAIL_FULL: str = "full"
    VALID_DETAIL_LEVELS = {DETAIL_SUMMARY, DETAIL_FULL}

    @classmethod
    def validate_detail_level(cls, detail_level: Optional[str]) -> str:
        if detail_level is None:
            return cls.DETAIL_SUMMARY
        if not isinstance(detail_level, str):
            raise ValueError(f"Invalid detail_level: must be one of {sorted(cls.VALID_DETAIL_LEVELS)}.")
        normalized = detail_level.strip().lower()
        if normalized not in cls.VALID_DETAIL_LEVELS:
            raise ValueError(
                f"Invalid detail_level '{detail_level}'. Expected one of {sorted(cls.VALID_DETAIL_LEVELS)}."
            )
        return normalized

    @classmethod
    def get_broadsheet_data(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        school_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
        detail_level: Optional[str] = "summary",
    ) -> Dict[str, Any]:
        """
        Retrieves and transforms Master Sheet pipeline data into a tabular Broadsheet matrix:
        1. Validates requested detail_level ('summary' or 'full').
        2. Reuses MasterSheetService's shared pipeline enforcing `view_broadsheets` + `view_results`,
           school ownership/tenant isolation, computation-run integrity, and complete
           Scratch Card coverage before exposing any results.
        3. Formats columns with stable subject identifiers and display_order.
        4. Transposes student results into rows with stable subject-keyed score maps
           and column-ordered score lists.
        5. Preserves authoritative student totals, divisors, final averages, and null positions.
        6. Explicitly represents missing scores without converting them to numeric zeros.
        7. Generates summary statistics (student count, subject count, class average)
           without inventing unconfigured pass/fail thresholds.
        """
        valid_detail = cls.validate_detail_level(detail_level)

        master_data = MasterSheetService._assemble_report_data(
            calling_user=calling_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
            required_permission=MasterSheetService.PERMISSION_VIEW_BROADSHEETS,
        )

        columns = [
            {
                "subject_id": s["subject_id"],
                "class_subject_offering_id": s["class_subject_offering_id"],
                "name": s["name"],
                "code": s["code"],
                "display_order": s["display_order"],
                "stats": s["stats"],
            }
            for s in master_data["subjects"]
        ]

        rows = []
        for st in master_data["students"]:
            scores_by_subject: Dict[str, Dict[str, Any]] = {}
            ordered_scores: List[Dict[str, Any]] = []

            for sr in st["subject_results"]:
                subj_key = str(sr["subject_id"])
                is_missing = sr["is_score_missing"]

                if valid_detail == cls.DETAIL_SUMMARY:
                    entry = {
                        "subject_id": sr["subject_id"],
                        "class_subject_offering_id": sr["class_subject_offering_id"],
                        "total_score": None if is_missing else sr["total_score"],
                        "grade": None if is_missing else sr["grade"],
                        "is_score_missing": is_missing,
                    }
                else:  # DETAIL_FULL
                    entry = {
                        "subject_id": sr["subject_id"],
                        "class_subject_offering_id": sr["class_subject_offering_id"],
                        "ca_score": None if is_missing else sr["ca_score"],
                        "exam_score": None if is_missing else sr["exam_score"],
                        "total_score": None if is_missing else sr["total_score"],
                        "ca_weight": sr.get("ca_weight"),
                        "exam_weight": sr.get("exam_weight"),
                        "grade": None if is_missing else sr["grade"],
                        "remark": None if is_missing else sr["remark"],
                        "is_score_missing": is_missing,
                    }

                scores_by_subject[subj_key] = entry
                ordered_scores.append(entry)

            rows.append({
                "student_id": st["student_id"],
                "registration_number": st["registration_number"],
                "full_name": st["full_name"],
                "surname": st["surname"],
                "first_name": st["first_name"],
                "other_name": st["other_name"],
                "gender": st["gender"],
                "total_score": st["total_score"],
                "divisor": st["divisor"],
                "final_average": st["final_average"],
                "position": st["position"],
                "class_size": st["class_size"],
                "is_access_blocked": st["is_access_blocked"],
                "scores": scores_by_subject,
                "subject_scores": ordered_scores,
            })

        student_averages = [
            r["final_average"] for r in rows if r["final_average"] is not None
        ]
        if student_averages:
            class_avg = float(
                (Decimal(str(sum(student_averages))) / Decimal(len(student_averages))).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
            )
        else:
            class_avg = None

        summary = {
            "student_count": len(rows),
            "subject_count": len(columns),
            "class_average": class_avg,
        }

        return {
            "school": master_data["school"],
            "academic_session": master_data["academic_session"],
            "academic_term": master_data["academic_term"],
            "school_class": master_data["school_class"],
            "run": master_data["run"],
            "detail_level": valid_detail,
            "columns": columns,
            "rows": rows,
            "summary": summary,
        }
