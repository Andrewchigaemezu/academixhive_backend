import logging
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.result_configuration_service import ResultConfigurationService
from app.services.result.scratch_card_service import ScratchCardService

logger = logging.getLogger(__name__)


class MasterSheetService:
    """
    Read-only service for assembling Master Sheet data payloads for Nigerian primary
    and secondary schools.

    Enforces strict tenant isolation, multi-tier RBAC (SUPER_ADMIN with explicit school context,
    PRINCIPAL, and ICT_ADMIN), class-term-session consistency, row-level concurrency protection
    against lifecycle transitions, and authoritative data preservation without fabricated defaults.
    """

    PERMISSION_VIEW_MASTER_SHEETS: str = "view_master_sheets"
    PERMISSION_VIEW_BROADSHEETS: str = "view_broadsheets"
    PERMISSION_VIEW_RESULTS: str = "view_results"
    ADMIN_ROLES: Set[str] = {"PRINCIPAL", "ICT_ADMIN"}

    @classmethod
    def _validate_positive_int(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _is_valid_numeric_score(cls, value: Any) -> bool:
        """
        Validates that a score value is a valid numeric type (int, float, or Decimal)
        and not a boolean or None.
        """
        return value is not None and not isinstance(value, bool) and isinstance(value, (int, float, Decimal))

    @classmethod
    def _format_score(cls, value: Any) -> Optional[Union[int, float]]:
        """
        Formats a numeric score for JSON payloads: preserves None for missing,
        formats integers as int, and floating/decimal values cleanly.
        """
        if value is None:
            return None
        if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
            num = float(value)
            return int(num) if num.is_integer() else round(num, 2)
        return value

    @classmethod
    def _authorize_caller_and_school(
        cls,
        calling_user: Union[User, int],
        explicit_school_id: Optional[int] = None,
        required_permission: Optional[str] = None,
    ) -> Tuple[User, School]:
        """
        Resolves caller identity and target school, enforcing tenant boundaries and RBAC permissions:
        - SUPER_ADMIN requires an explicit school_id belonging to their owned schools and the
          required report/result permissions.
        - School-bound users (PRINCIPAL, ICT_ADMIN) operate within their assigned school only;
          if explicit_school_id is passed, it must match calling_user.school_id.
        - Only SUPER_ADMIN, PRINCIPAL, and ICT_ADMIN are authorized to view administrative reports.
        - Enforces `required_permission` (`view_master_sheets` for Master Sheet or
          `view_broadsheets` for Broadsheet) as well as `view_results`.
        """
        perm_to_check = required_permission or cls.PERMISSION_VIEW_MASTER_SHEETS
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=explicit_school_id,
        )

        is_super = AuthorizationService.is_super_admin(user)
        if not is_super:
            user_roles = {
                role_name
                for (role_name,) in (
                    db.session.query(Role.name)
                    .join(UserRole, UserRole.role_id == Role.id)
                    .filter(
                        UserRole.user_id == user.id,
                        UserRole.school_id == target_school.id,
                    )
                    .all()
                )
            }
            if not (user_roles & cls.ADMIN_ROLES):
                raise PermissionError("User does not have an authorized role to view reports.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=perm_to_check,
            school_id=target_school.id,
        ):
            if perm_to_check == cls.PERMISSION_VIEW_BROADSHEETS:
                raise PermissionError(
                    "User does not have permission to view broadsheets for this school."
                )
            raise PermissionError(
                "User does not have permission to view master sheets for this school."
            )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_VIEW_RESULTS,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to view results for this school.")

        return user, target_school

    @classmethod
    def _validate_academic_scope(
        cls,
        target_school: School,
        school_class_id: int,
        academic_term_id: int,
        academic_session_id: Optional[int] = None,
    ) -> Tuple[SchoolClass, AcademicTerm, AcademicSession]:
        """
        Validates that:
        1. school_class belongs to target_school.
        2. academic_term belongs to target_school.
        3. academic_term belongs to school_class's academic session.
        4. If academic_session_id is provided, it matches the class and term session.
        """
        cls._validate_positive_int(school_class_id, "school_class_id")
        cls._validate_positive_int(academic_term_id, "academic_term_id")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")
        if school_class.school_id != target_school.id:
            raise ValueError("School class does not belong to the authorized school.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        term_session = db.session.get(AcademicSession, term.academic_session_id)
        if not term_session or term_session.school_id != target_school.id:
            raise ValueError("Academic term does not belong to the authorized school.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("School class and academic term belong to different academic sessions.")

        if academic_session_id is not None:
            cls._validate_positive_int(academic_session_id, "academic_session_id")
            if academic_session_id != school_class.academic_session_id:
                raise ValueError("Academic session does not match the class or term.")

        return school_class, term, term_session

    @classmethod
    def _locate_active_computation_run(
        cls,
        target_school_id: int,
        school_class_id: int,
        academic_term_id: int,
        academic_session_id: int,
    ) -> ResultComputationRun:
        """
        Locates the active computation run for the exact scope.
        Acquires a row-level shared lock (SELECT ... FOR SHARE) via populate_existing().with_for_update(read=True)
        to coordinate concurrency against run unlock or lifecycle modifications without blocking readers.
        Allows only active runs with status COMPUTED or PUBLISHED.
        Rejects missing runs and runs in UNLOCKED, inactive, or superseded states.
        """
        active_run = (
            db.session.query(ResultComputationRun)
            .filter(
                ResultComputationRun.school_id == target_school_id,
                ResultComputationRun.school_class_id == school_class_id,
                ResultComputationRun.academic_term_id == academic_term_id,
                ResultComputationRun.academic_session_id == academic_session_id,
                ResultComputationRun.is_active.is_(True),
            )
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )

        if active_run is None:
            # Check for any past run to provide precise diagnostic error scoped to exact academic session
            past_run = (
                db.session.query(ResultComputationRun)
                .filter(
                    ResultComputationRun.school_id == target_school_id,
                    ResultComputationRun.school_class_id == school_class_id,
                    ResultComputationRun.academic_term_id == academic_term_id,
                    ResultComputationRun.academic_session_id == academic_session_id,
                )
                .order_by(ResultComputationRun.computation_version.desc())
                .first()
            )
            if past_run is not None:
                if not past_run.is_active or past_run.status == ResultComputationRun.STATUS_SUPERSEDED:
                    raise ValueError(
                        "No active computation run found: Previous computation run is inactive or superseded."
                    )
            raise ValueError("No active computation run found for the specified class and term.")

        if active_run.status == ResultComputationRun.STATUS_UNLOCKED:
            raise ValueError(
                "Computation run is currently unlocked. Only COMPUTED or PUBLISHED runs can be reported."
            )

        if active_run.status not in (
            ResultComputationRun.STATUS_COMPUTED,
            ResultComputationRun.STATUS_PUBLISHED,
        ):
            raise ValueError(
                f"Computation run has invalid status '{active_run.status}'. "
                f"Only COMPUTED or PUBLISHED runs can be reported."
            )

        return active_run

    @classmethod
    def _validate_run_student_placement_integrity(
        cls,
        run: ResultComputationRun,
        target_school_id: int,
        school_class_id: int,
        term_id: int,
        session_id: int,
    ) -> None:
        """
        Delegates to the shared ResultComputationService.validate_run_integrity()
        validator so MasterSheet, Broadsheet, and protected result retrieval enforce
        the exact same run-metadata, academic-hierarchy, and placement integrity rules.
        """
        ResultComputationService.validate_run_integrity(
            run=run,
            expected_school_id=target_school_id,
            expected_school_class_id=school_class_id,
            expected_term_id=term_id,
            expected_session_id=session_id,
        )

    @classmethod
    def get_master_sheet_data(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        school_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Assembles authoritative Master Sheet data after enforcing `view_master_sheets`,
        `view_results`, computation-run integrity, and complete Scratch Card coverage.
        """
        return cls._assemble_report_data(
            calling_user=calling_user,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            school_id=school_id,
            academic_session_id=academic_session_id,
            required_permission=cls.PERMISSION_VIEW_MASTER_SHEETS,
        )

    @classmethod
    def _assemble_report_data(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        school_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
        required_permission: str = PERMISSION_VIEW_MASTER_SHEETS,
    ) -> Dict[str, Any]:
        """
        Shared read-only pipeline for Master Sheet and Broadsheet assembly:
        1. Resolves calling user, target school, and required RBAC permission.
        2. Validates class, term, and session scoping and tenant ownership.
        3. Acquires canonical School shared lock before locking active ResultComputationRun (FOR SHARE).
        4. Revalidates caller/school/permission under locked School state.
        5. Reuses ResultComputationService.get_run_results() for full, unfiltered run rows.
        6. Runs all existing run-completeness, offering, weight, and score integrity checks
           against the complete original run BEFORE checking Scratch Card coverage.
        7. Verifies complete Scratch Card coverage for every StudentTermResult in the run.
        8. Computes class highest, lowest, and average per subject and assembles final payload.
        """
        try:
            user, target_school = cls._authorize_caller_and_school(
                calling_user=calling_user,
                explicit_school_id=school_id,
                required_permission=required_permission,
            )

            school_class, term, session = cls._validate_academic_scope(
                target_school=target_school,
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
                academic_session_id=academic_session_id,
            )

            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            fresh_user = db.session.get(User, user.id, populate_existing=True)
            user, target_school = cls._authorize_caller_and_school(
                calling_user=fresh_user,
                explicit_school_id=locked_school.id if AuthorizationService.is_super_admin(fresh_user) else school_id,
                required_permission=required_permission,
            )

            active_run = cls._locate_active_computation_run(
                target_school_id=target_school.id,
                school_class_id=school_class.id,
                academic_term_id=term.id,
                academic_session_id=session.id,
            )

            # 4. Authoritative complete run rows via internal ResultComputationService helper
            run, results_data = ResultComputationService.get_run_results(
                calling_user=user,
                run_id=active_run.id,
            )

            # 5. Result completeness and consistency validation against run metadata
            if len(results_data) != run.student_count:
                raise ValueError(
                    f"Inconsistent computation data: Run ID {run.id} specifies student_count={run.student_count}, "
                    f"but found {len(results_data)} student term result records."
                )

            # 6. Identify subject offerings belonging strictly to this computation run
            run_offering_ids = {
                sr.class_subject_offering_id
                for _tr, subj_list in results_data
                for sr in subj_list
            }

            if run.student_count > 0:
                if len(run_offering_ids) != run.divisor:
                    raise ValueError(
                        f"Inconsistent computation data: Run ID {run.id} has divisor={run.divisor}, "
                        f"but found {len(run_offering_ids)} distinct subject offerings in computed results."
                    )

            ordered_offerings: List[ClassSubjectOffering] = []
            if run_offering_ids:
                offerings = (
                    db.session.query(ClassSubjectOffering)
                    .join(Subject, Subject.id == ClassSubjectOffering.subject_id)
                    .filter(ClassSubjectOffering.id.in_(run_offering_ids))
                    .all()
                )

                offering_map: Dict[int, ClassSubjectOffering] = {}
                for off in offerings:
                    # Validate every offering against intended School, Class, and Academic Term
                    if (
                        off.school_class_id != school_class.id
                        or off.academic_term_id != term.id
                        or not off.subject
                        or off.subject.school_id != target_school.id
                    ):
                        raise ValueError(
                            f"Computation run contains subject offering with ID {off.id} "
                            f"outside the intended class, term, or school scope."
                        )
                    offering_map[off.id] = off

                if len(offering_map) != len(run_offering_ids):
                    missing_ids = run_offering_ids - set(offering_map.keys())
                    raise ValueError(
                        f"Computation run contains subject offerings not found in database: "
                        f"{sorted(missing_ids)}."
                    )

                ordered_offerings = sorted(
                    offering_map.values(),
                    key=lambda o: (o.display_order, o.id),
                )

            # 7. Validate completeness for every student: exactly one StudentSubjectResult per offering
            for tr, subj_list in results_data:
                if tr.divisor != run.divisor:
                    raise ValueError(
                        f"Inconsistent computation data: Student ID {tr.student_id} term result has divisor={tr.divisor}, "
                        f"expected run divisor={run.divisor}."
                    )

                student_offering_ids = {sr.class_subject_offering_id for sr in subj_list}
                if len(subj_list) != len(student_offering_ids):
                    raise ValueError(
                        f"Inconsistent computation data: Duplicate subject result rows found for Student ID {tr.student_id}."
                    )

                if len(subj_list) != len(ordered_offerings) or student_offering_ids != run_offering_ids:
                    raise ValueError(
                        f"Inconsistent computation data: Student ID {tr.student_id} has {len(subj_list)} "
                        f"subject result records, expected {len(ordered_offerings)}."
                    )

                for sr in subj_list:
                    if (
                        not cls._is_valid_numeric_score(sr.ca_weight)
                        or not cls._is_valid_numeric_score(sr.exam_weight)
                        or sr.ca_weight < 1
                        or sr.ca_weight > 99
                        or sr.exam_weight < 1
                        or sr.exam_weight > 99
                        or (sr.ca_weight + sr.exam_weight) != 100
                    ):
                        raise ValueError(
                            f"Inconsistent computation data: Subject result for Student ID {tr.student_id}, "
                            f"Offering ID {sr.class_subject_offering_id} has invalid assessment weights "
                            f"(CA weight={sr.ca_weight}, Exam weight={sr.exam_weight})."
                        )
                    if not sr.is_score_missing:
                        if (
                            not cls._is_valid_numeric_score(sr.total_score)
                            or sr.total_score < 0
                            or sr.total_score > 100
                            or not cls._is_valid_numeric_score(sr.ca_score)
                            or sr.ca_score < 0
                            or sr.ca_score > sr.ca_weight
                            or not cls._is_valid_numeric_score(sr.exam_score)
                            or sr.exam_score < 0
                            or sr.exam_score > sr.exam_weight
                            or sr.total_score != (sr.ca_score + sr.exam_score)
                        ):
                            raise ValueError(
                                f"Inconsistent computation data: Non-missing subject result for Student ID {tr.student_id}, "
                                f"Offering ID {sr.class_subject_offering_id} has invalid score values "
                                f"(CA={sr.ca_score}/{sr.ca_weight}, Exam={sr.exam_score}/{sr.exam_weight}, Total={sr.total_score})."
                            )

            distinct_weight_pairs = {
                (sr.ca_weight, sr.exam_weight)
                for _tr, subj_list in results_data
                for sr in subj_list
            }
            if len(distinct_weight_pairs) > 1:
                sorted_pairs = sorted(distinct_weight_pairs)
                raise ValueError(
                    f"Inconsistent computation data: Run ID {run.id} contains multiple CA/Exam "
                    f"assessment weight pairs: {sorted_pairs}."
                )

            if len(distinct_weight_pairs) == 1:
                run_ca_weight, run_exam_weight = next(iter(distinct_weight_pairs))
            else:
                run_ca_weight, run_exam_weight = ResultConfigurationService.get_effective_weights(
                    target_school.id
                )

            # Verify relational Student / Enrollment / Placement integrity for every
            # StudentTermResult in the run BEFORE checking Scratch Card coverage.
            cls._validate_run_student_placement_integrity(
                run=run,
                target_school_id=target_school.id,
                school_class_id=school_class.id,
                term_id=term.id,
                session_id=session.id,
            )

            # Verify complete Scratch Card coverage only AFTER all run integrity and
            # offering validations have passed against the full original run dataset.
            ScratchCardService.ensure_run_scratch_card_coverage(run)

            # Subject-level statistics derived only from non-missing scores
            subject_scores_map: Dict[int, List[Union[int, float, Decimal]]] = {}
            for _tr, subj_list in results_data:
                for sr in subj_list:
                    if not sr.is_score_missing:
                        subject_scores_map.setdefault(sr.class_subject_offering_id, []).append(
                            sr.total_score
                        )

            subjects_meta = []
            for off in ordered_offerings:
                scores = subject_scores_map.get(off.id, [])
                if scores:
                    highest = cls._format_score(max(scores))
                    lowest = cls._format_score(min(scores))
                    avg = float(
                        (Decimal(str(sum(scores))) / Decimal(len(scores))).quantize(
                            Decimal("0.01"), rounding=ROUND_HALF_UP
                        )
                    )
                else:
                    highest = None
                    lowest = None
                    avg = None

                subjects_meta.append({
                    "subject_id": off.subject_id,
                    "class_subject_offering_id": off.id,
                    "name": off.subject.name if off.subject else "",
                    "code": off.subject.code if off.subject else None,
                    "display_order": off.display_order,
                    "stats": {
                        "highest": highest,
                        "lowest": lowest,
                        "average": avg,
                    },
                })

            # Assemble student records
            students_payload = []
            for tr, subj_list in results_data:
                student = tr.student
                full_name_parts = [
                    p.strip()
                    for p in [student.surname, student.first_name, student.other_name]
                    if p and p.strip()
                ]
                full_name = " ".join(full_name_parts)

                sr_by_offering = {sr.class_subject_offering_id: sr for sr in subj_list}

                student_subjects = []
                for off in ordered_offerings:
                    sr = sr_by_offering.get(off.id)
                    if sr is None or sr.is_score_missing:
                        student_subjects.append({
                            "subject_id": off.subject_id,
                            "class_subject_offering_id": off.id,
                            "subject_name": off.subject.name if off.subject else "",
                            "subject_code": off.subject.code if off.subject else None,
                            "ca_score": None,
                            "exam_score": None,
                            "total_score": None,
                            "ca_weight": sr.ca_weight if sr is not None else run_ca_weight,
                            "exam_weight": sr.exam_weight if sr is not None else run_exam_weight,
                            "grade": None,
                            "remark": None,
                            "is_score_missing": True,
                        })
                    else:
                        student_subjects.append({
                            "subject_id": off.subject_id,
                            "class_subject_offering_id": off.id,
                            "subject_name": off.subject.name if off.subject else "",
                            "subject_code": off.subject.code if off.subject else None,
                            "ca_score": cls._format_score(sr.ca_score),
                            "exam_score": cls._format_score(sr.exam_score),
                            "total_score": cls._format_score(sr.total_score),
                            "ca_weight": sr.ca_weight,
                            "exam_weight": sr.exam_weight,
                            "grade": sr.grade,
                            "remark": sr.remark,
                            "is_score_missing": False,
                        })

                # Preserve missing values: null when unavailable, genuine zero as 0.0
                student_total = float(tr.total_score) if tr.total_score is not None else None
                student_average = float(tr.average_score) if tr.average_score is not None else None

                students_payload.append({
                    "student_id": student.id,
                    "term_result_id": tr.id,
                    "registration_number": student.registration_number,
                    "full_name": full_name,
                    "surname": student.surname,
                    "first_name": student.first_name,
                    "other_name": student.other_name,
                    "gender": student.gender,
                    "total_score": student_total,
                    "divisor": tr.divisor,
                    "final_average": student_average,
                    "position": tr.position,
                    "class_size": tr.class_size,
                    "is_access_blocked": tr.is_access_blocked,
                    "subject_results": student_subjects,
                })

            return {
                "school": {
                    "id": target_school.id,
                    "name": target_school.name,
                    "email": target_school.email,
                    "phone": target_school.phone,
                    "address": target_school.address,
                },
                "academic_session": {
                    "id": session.id,
                    "name": session.name,
                },
                "academic_term": {
                    "id": term.id,
                    "name": term.name,
                    "term_number": term.term_number,
                },
                "school_class": {
                    "id": school_class.id,
                    "level": school_class.level,
                    "arm": school_class.arm,
                },
                "run": {
                    "id": run.id,
                    "computation_version": run.computation_version,
                    "status": run.status,
                    "is_active": run.is_active,
                    "divisor": run.divisor,
                    "student_count": run.student_count,
                    "ca_weight": run_ca_weight,
                    "exam_weight": run_exam_weight,
                    "computed_by": run.computed_by,
                    "created_at": (
                        run.created_at.isoformat()
                        if hasattr(run.created_at, "isoformat")
                        else str(run.created_at)
                    ),
                    "published_at": (
                        run.published_at.isoformat()
                        if run.published_at and hasattr(run.published_at, "isoformat")
                        else str(run.published_at)
                        if run.published_at
                        else None
                    ),
                },
                "subjects": subjects_meta,
                "students": students_payload,
            }
        except (ValueError, PermissionError):
            # A read-only query service does not own caller transactions; do not rollback caller work
            raise
        except Exception as e:
            logger.exception("Unexpected error while assembling master sheet data.")
            # Do not expose raw database or internal exception messages to clients
            raise RuntimeError("Failed to assemble master sheet data due to an internal error.") from e
