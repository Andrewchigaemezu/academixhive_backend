from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, List, Optional, Set, Tuple, Union
from sqlalchemy import and_, case, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased, joinedload

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.result.result_configuration_service import ResultConfigurationService
from app.services.result.scratch_card_service import ScratchCardService


class ResultComputationService:
    PERMISSION_COMPUTE: str = "manage_result_computation"
    PERMISSION_UNLOCK: str = "manage_result_computation"
    PERMISSION_PUBLISH: str = "publish_results"
    PERMISSION_UNPUBLISH: str = "unpublish_results"
    PERMISSION_VIEW: str = "view_results"
    PERMISSION_BLOCK_ACCESS: str = "block_result_access"
    PERMISSION_NAME: str = PERMISSION_COMPUTE
    CONCURRENCY_CONSTRAINT_NAMES = {
        "uq_result_computation_run_class_term_version",
        "uq_active_result_computation_run_class_term",
    }
    PG_UNIQUE_VIOLATION_CODE = "23505"

    # =========================================================================
    # Error Inspection Helpers
    # =========================================================================

    @classmethod
    def _is_computation_concurrency_integrity_error(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a concurrent
        computation collision on the class and term unique constraints/indexes.

        Requires:
        1. PostgreSQL SQLSTATE 23505 (unique_violation)
        2. Violated constraint/index name matching:
           - uq_result_computation_run_class_term_version
           - uq_active_result_computation_run_class_term
        """
        orig = getattr(error, "orig", None)
        if orig is None:
            return False

        diag = getattr(orig, "diag", None)
        sqlstate = (
            getattr(orig, "pgcode", None)
            or getattr(orig, "sqlstate", None)
            or (getattr(diag, "sqlstate", None) if diag is not None else None)
        )
        if sqlstate != cls.PG_UNIQUE_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        return constraint_name in cls.CONCURRENCY_CONSTRAINT_NAMES

    # =========================================================================
    # Authorization & Scope Resolution
    # =========================================================================

    @classmethod
    def _lock_school_class(cls, school_class_id: int) -> SchoolClass:
        """
        Loads the SchoolClass by ID and acquires an exclusive row-level lock (FOR UPDATE)
        to serialize concurrent computation and score mutation operations.
        Refreshes any existing SchoolClass ORM instance in the session identity map.
        """
        school_class = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")
        return school_class

    @classmethod
    def _validate_positive_int(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _require_authorization(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> Tuple[User, School]:
        """
        Validates calling user and target school:
        - Resolves calling user using TargetSchoolResolver
        - SUPER_ADMIN may compute for any school, but must explicitly provide school_id
        - School-scoped PRINCIPAL/ICT_ADMIN may compute only for their own school
        - Enforces manage_result_computation permission for the target school
        """
        cls._validate_positive_int(school_id, "school_id")
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to compute results for this school.")

        return user, target_school

    @classmethod
    def _authorize_collection(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int],
        permission_name: str,
    ) -> Tuple[User, School]:
        """
        Validates calling user and resolves target school for collection queries (e.g. list_runs):
        - SUPER_ADMIN must explicitly provide school_id
        - School-scoped users default to their own school; explicit school_id must match their school
        - Enforces permission_name for the target school
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=permission_name,
            school_id=target_school.id,
        ):
            raise PermissionError(f"User does not have '{permission_name}' permission for this school.")

        return user, target_school

    @classmethod
    def _authorize_resource(
        cls,
        calling_user: Union[User, int],
        resource_school_id: int,
        permission_name: str,
    ) -> Tuple[User, School]:
        """
        Validates calling user and resolves target school for resource-specific operations (e.g. get_run, unlock, publish):
        - School is derived authoritatively from the resource (run.school_id)
        - School-scoped users cannot access another school's resources
        - Enforces permission_name for the target school
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_resource_school(
            calling_user=user,
            resource_school_id=resource_school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=permission_name,
            school_id=target_school.id,
        ):
            raise PermissionError(f"User does not have '{permission_name}' permission for this school.")

        return user, target_school

    # =========================================================================
    # Core Computation Operation
    # =========================================================================

    @classmethod
    def compute_results(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
        academic_term_id: int,
        school_class_id: int,
    ) -> ResultComputationRun:
        """
        Executes an atomic term result computation for a specific school class and academic term:
        1. Authorizes caller and validates school scope (SUPER_ADMIN or authorized school admin).
        2. Validates domain entities (session, term, class) and verifies internal consistency.
        3. Derives curriculum divisor from active ClassSubjectOffering records.
        4. Gathers current class roster via StudentEnrollment + StudentTermPlacement (is_current=True).
        5. In one atomic database transaction with row-level locking:
           - Acquires row lock via with_for_update() on existing active ResultComputationRun (if one exists)
           - Enforces computation run lifecycle:
             - Rejects if active run has status COMPUTED (already computed and locked)
             - Rejects if active run has status PUBLISHED (must unpublish and unlock first)
             - Allows recomputation if active run has status UNLOCKED (marks old run SUPERSEDED)
             - Rejects if active run has status SUPERSEDED (inconsistent state)
             - Creates initial run if no active run exists
           - Derives next computation version from historical runs scoped to school, class, term
           - Pre-fetches raw scores for roster and active offerings
           - Validates school result configuration and pre-fetches grading bands for target school
           - Marks previous active run SUPERSEDED and is_active=False (if recomputing)
           - Creates new ResultComputationRun (status=COMPUTED, is_active=True)
           - Evaluates every placed student across all active offerings:
             - Snapshots raw score or applies 0 for missing subjects (is_score_missing=True)
             - Snapshots school grading band (grade, remark) or None if score falls in a gap
             - Snapshots effective assessment weights (configurable CA/Exam, default 40/60)
             - Creates StudentSubjectResult
           - Calculates student total_score and average_score (quantized to 2 decimal places)
           - Sets position = None initially (ranking rules unfinalized)
           - Creates StudentTermResult
        6. Commits once on success; on recognized concurrency IntegrityError rolls back
           and raises a retry ValueError; on any other IntegrityError rolls back and re-raises;
           on other exceptions rolls back and raises a domain ValueError.
        """
        try:
            # 1. Authorize calling user and resolve target school
            user, target_school = cls._require_authorization(calling_user, school_id)

            # 2. Validate IDs and entity existence/relationships
            cls._validate_positive_int(academic_session_id, "academic_session_id")
            cls._validate_positive_int(academic_term_id, "academic_term_id")
            cls._validate_positive_int(school_class_id, "school_class_id")

            session = db.session.get(AcademicSession, academic_session_id)
            if not session:
                raise ValueError(f"Academic session with ID {academic_session_id} not found.")
            if session.school_id != target_school.id:
                raise ValueError("Academic session does not belong to the target school.")

            term = db.session.get(AcademicTerm, academic_term_id)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            if term.academic_session_id != session.id:
                raise ValueError("Academic term does not belong to the supplied academic session.")

            # Acquire canonical School (SHARE) -> SchoolClass (UPDATE) lock order
            ScoreEntryControlLockService.lock_school_shared(target_school.id)
            school_class = cls._lock_school_class(school_class_id)
            if school_class.school_id != target_school.id:
                raise ValueError("School class does not belong to the target school.")
            if school_class.academic_session_id != session.id:
                raise ValueError("School class does not belong to the supplied academic session.")

            # 3. Derive curriculum / divisor from active ClassSubjectOffering records
            active_offerings_query = (
                db.session.query(ClassSubjectOffering, Subject)
                .join(Subject, Subject.id == ClassSubjectOffering.subject_id)
                .filter(
                    ClassSubjectOffering.school_class_id == school_class.id,
                    ClassSubjectOffering.academic_term_id == term.id,
                    ClassSubjectOffering.is_active.is_(True),
                )
                .order_by(
                    ClassSubjectOffering.display_order.asc(),
                    ClassSubjectOffering.id.asc(),
                )
                .all()
            )

            divisor = len(active_offerings_query)
            if divisor == 0:
                raise ValueError("Cannot compute results: School class has no active subject offerings for this academic term.")

            for offering, subject in active_offerings_query:
                if subject.school_id != target_school.id:
                    raise ValueError(
                        f"Subject '{subject.name}' (ID {subject.id}) in class subject offering "
                        f"does not belong to the target school."
                    )

            # 4. Retrieve current class roster (Student + Enrollment + Placement)
            roster_rows = (
                db.session.query(Student, StudentEnrollment, StudentTermPlacement)
                .join(StudentEnrollment, StudentEnrollment.student_id == Student.id)
                .join(
                    StudentTermPlacement,
                    StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
                )
                .filter(
                    Student.school_id == target_school.id,
                    Student.is_active.is_(True),
                    StudentEnrollment.academic_session_id == session.id,
                    StudentTermPlacement.academic_term_id == term.id,
                    StudentTermPlacement.school_class_id == school_class.id,
                    StudentTermPlacement.is_current.is_(True),
                )
                .order_by(
                    func.lower(Student.surname).asc(),
                    func.lower(Student.first_name).asc(),
                    Student.id.asc(),
                )
                .all()
            )

            seen_student_ids = set()
            roster = []
            for student, enrollment, placement in roster_rows:
                if student.id in seen_student_ids:
                    continue
                seen_student_ids.add(student.id)

                if student.school_id != target_school.id:
                    raise ValueError(f"Student ID {student.id} does not belong to the target school.")
                if enrollment.academic_session_id != session.id:
                    raise ValueError(f"Student enrollment ID {enrollment.id} does not match the academic session.")
                if placement.academic_term_id != term.id or placement.school_class_id != school_class.id:
                    raise ValueError(f"Student placement ID {placement.id} does not match the academic term and class.")

                roster.append((student, enrollment, placement))

            student_count = len(roster)
            if student_count == 0:
                raise ValueError("Cannot compute results: No students are currently placed in this school class for this academic term.")

            # 5. Check existing active computation run with row-level locking
            active_run = (
                db.session.query(ResultComputationRun)
                .filter(
                    ResultComputationRun.school_id == target_school.id,
                    ResultComputationRun.school_class_id == school_class.id,
                    ResultComputationRun.academic_term_id == term.id,
                    ResultComputationRun.is_active.is_(True),
                )
                .populate_existing()
                .with_for_update()
                .first()
            )

            if active_run is not None:
                if active_run.status == ResultComputationRun.STATUS_COMPUTED:
                    raise ValueError(
                        "Results have already been computed for this class and term and are currently locked. "
                        "An administrator must unlock the computation before re-computing."
                    )
                elif active_run.status == ResultComputationRun.STATUS_PUBLISHED:
                    raise ValueError(
                        "Results for this class and term have already been published. "
                        "They must be unpublished and unlocked before re-computing."
                    )
                elif active_run.status == ResultComputationRun.STATUS_UNLOCKED:
                    # Allowed to recompute: will supersede within the transaction
                    pass
                elif active_run.status == ResultComputationRun.STATUS_SUPERSEDED:
                    raise ValueError("Inconsistent state: Active computation run cannot have SUPERSEDED status.")
                else:
                    raise ValueError(f"Invalid status '{active_run.status}' on active computation run.")

            # Capture access-block status for each student from the immediately preceding active run
            # so it is preserved when this run is superseded during recomputation.
            predecessor_block_map: dict[int, bool] = {}
            if active_run is not None:
                predecessor_results = (
                    db.session.query(StudentTermResult.student_id, StudentTermResult.is_access_blocked)
                    .join(ResultComputationRun, ResultComputationRun.id == StudentTermResult.computation_run_id)
                    .filter(
                        StudentTermResult.computation_run_id == active_run.id,
                        ResultComputationRun.school_id == target_school.id,
                        ResultComputationRun.academic_session_id == session.id,
                        ResultComputationRun.academic_term_id == term.id,
                        ResultComputationRun.school_class_id == school_class.id,
                    )
                    .all()
                )
                for s_id, is_blocked in predecessor_results:
                    predecessor_block_map[s_id] = is_blocked

            # 6. Determine next computation version while holding lock
            max_version = (
                db.session.query(func.max(ResultComputationRun.computation_version))
                .filter(
                    ResultComputationRun.school_id == target_school.id,
                    ResultComputationRun.school_class_id == school_class.id,
                    ResultComputationRun.academic_term_id == term.id,
                )
                .scalar()
            )
            computation_version = 1 if max_version is None else max_version + 1

            # 7. Pre-fetch raw scores for all roster students and active offerings
            offering_ids = [offering.id for offering, _ in active_offerings_query]
            student_ids = [student.id for student, _, _ in roster]

            raw_scores = (
                db.session.query(StudentSubjectScore)
                .filter(
                    StudentSubjectScore.class_subject_offering_id.in_(offering_ids),
                    StudentSubjectScore.student_id.in_(student_ids),
                )
                .populate_existing()
                .all()
            )

            scores_by_key = {}
            for score in raw_scores:
                if score.student_id not in seen_student_ids:
                    raise ValueError(f"Raw score ID {score.id} references student ID {score.student_id} not in class roster.")
                if score.class_subject_offering_id not in offering_ids:
                    raise ValueError(f"Raw score ID {score.id} references offering ID {score.class_subject_offering_id} not in active offerings.")
                scores_by_key[(score.student_id, score.class_subject_offering_id)] = score

            # 8. Resolve effective CA/Exam weights (default 40/60 when school configuration does not exist)
            # and pre-fetch grading bands for the target school
            eff_ca_weight, eff_exam_weight = ResultConfigurationService.get_effective_weights(
                target_school.id
            )

            grading_bands = (
                db.session.query(ResultGradingBand)
                .filter(ResultGradingBand.school_id == target_school.id)
                .order_by(
                    ResultGradingBand.display_order.asc(),
                    ResultGradingBand.id.asc(),
                )
                .populate_existing()
                .all()
            )
            if not grading_bands:
                raise ValueError(
                    "Cannot compute results: No grading bands have been configured for this school."
                )

            for band in grading_bands:
                if band.school_id != target_school.id:
                    raise ValueError(
                        f"Grading band ID {band.id} does not belong to the target school."
                    )

            ResultConfigurationService._validate_bands_configuration(
                [
                    {
                        "id": band.id,
                        "grade": band.grade,
                        "min_score": band.min_score,
                        "max_score": band.max_score,
                        "remark": band.remark,
                        "display_order": band.display_order,
                    }
                    for band in grading_bands
                ],
                allow_ids=True,
            )

            # Supersede old active run if one exists
            if active_run is not None:
                active_run.status = ResultComputationRun.STATUS_SUPERSEDED
                active_run.is_active = False
                db.session.flush()

            # Create new ResultComputationRun
            new_run = ResultComputationRun(
                school_id=target_school.id,
                academic_session_id=session.id,
                academic_term_id=term.id,
                school_class_id=school_class.id,
                computation_version=computation_version,
                status=ResultComputationRun.STATUS_COMPUTED,
                is_active=True,
                divisor=divisor,
                student_count=student_count,
                computed_by=user.id,
            )
            db.session.add(new_run)
            db.session.flush()

            # Snapshot the complete, validated grading scale atomically for this run
            snapshot_bands = [
                ResultComputationRunGradingBand(
                    computation_run_id=new_run.id,
                    source_grading_band_id=band.id,
                    grade=band.grade,
                    min_score=band.min_score,
                    max_score=band.max_score,
                    remark=band.remark,
                    display_order=band.display_order,
                )
                for band in grading_bands
            ]
            if not snapshot_bands:
                raise ValueError(
                    "Cannot compute results: No grading scale snapshot records could be created."
                )
            db.session.add_all(snapshot_bands)
            db.session.flush()

            # Process every placed student
            for student, enrollment, placement in roster:
                student_subject_results_data = []
                total_score_sum = 0

                for offering, subject in active_offerings_query:
                    raw_score = scores_by_key.get((student.id, offering.id))

                    if raw_score is not None:
                        ca = raw_score.ca_score
                        exam = raw_score.exam_score
                        if (
                            ca is None
                            or isinstance(ca, bool)
                            or not isinstance(ca, int)
                            or ca < 0
                            or ca > eff_ca_weight
                        ):
                            raise ValueError(
                                f"Raw CA score ({ca}) for student ID {student.id} exceeds configured maximum ({eff_ca_weight})."
                            )
                        if (
                            exam is None
                            or isinstance(exam, bool)
                            or not isinstance(exam, int)
                            or exam < 0
                            or exam > eff_exam_weight
                        ):
                            raise ValueError(
                                f"Raw Exam score ({exam}) for student ID {student.id} exceeds configured maximum ({eff_exam_weight})."
                            )
                        subj_total = ca + exam
                        if subj_total > 100:
                            raise ValueError(
                                f"Combined CA and Exam score ({subj_total}) exceeds 100."
                            )
                        is_missing = False
                        raw_score_ref_id = raw_score.id

                        # Lookup matching grading band
                        matched_band = None
                        for band in grading_bands:
                            if band.min_score <= subj_total <= band.max_score:
                                matched_band = band
                                break

                        if matched_band is not None:
                            grade_val = matched_band.grade
                            remark_val = matched_band.remark
                            grading_band_ref_id = matched_band.id
                        else:
                            grade_val = None
                            remark_val = None
                            grading_band_ref_id = None
                    else:
                        ca = 0
                        exam = 0
                        subj_total = 0
                        is_missing = True
                        raw_score_ref_id = None
                        grade_val = None
                        remark_val = None
                        grading_band_ref_id = None

                    total_score_sum += subj_total

                    student_subject_results_data.append({
                        "student_id": student.id,
                        "class_subject_offering_id": offering.id,
                        "subject_id": subject.id,
                        "raw_score_id": raw_score_ref_id,
                        "ca_score": ca,
                        "exam_score": exam,
                        "total_score": subj_total,
                        "is_score_missing": is_missing,
                        "grade": grade_val,
                        "remark": remark_val,
                        "grading_band_id": grading_band_ref_id,
                        "ca_weight": eff_ca_weight,
                        "exam_weight": eff_exam_weight,
                    })

                # Explicit Decimal rounding to 2 decimal places
                avg_score = (Decimal(total_score_sum) / Decimal(divisor)).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )

                is_access_blocked = predecessor_block_map.get(student.id, False)

                term_result = StudentTermResult(
                    computation_run_id=new_run.id,
                    student_id=student.id,
                    student_enrollment_id=enrollment.id,
                    student_term_placement_id=placement.id,
                    total_score=total_score_sum,
                    divisor=divisor,
                    average_score=avg_score,
                    position=None,
                    class_size=student_count,
                    is_access_blocked=is_access_blocked,
                )
                db.session.add(term_result)
                db.session.flush()

                for subj_data in student_subject_results_data:
                    subj_result = StudentSubjectResult(
                        student_term_result_id=term_result.id,
                        computation_run_id=new_run.id,
                        student_id=subj_data["student_id"],
                        class_subject_offering_id=subj_data["class_subject_offering_id"],
                        subject_id=subj_data["subject_id"],
                        raw_score_id=subj_data["raw_score_id"],
                        ca_score=subj_data["ca_score"],
                        exam_score=subj_data["exam_score"],
                        total_score=subj_data["total_score"],
                        is_score_missing=subj_data["is_score_missing"],
                        grade=subj_data["grade"],
                        remark=subj_data["remark"],
                        grading_band_id=subj_data["grading_band_id"],
                        ca_weight=subj_data["ca_weight"],
                        exam_weight=subj_data["exam_weight"],
                    )
                    db.session.add(subj_result)

            db.session.commit()
            return new_run
        except IntegrityError as e:
            db.session.rollback()
            if cls._is_computation_concurrency_integrity_error(e):
                raise ValueError(
                    "A concurrent computation was completed or is in progress for this class and term. Please retry."
                ) from e
            raise
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to compute results: {str(e)}") from e

    @classmethod
    def compute_class_term_results(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
        academic_term_id: int,
        school_class_id: int,
    ) -> ResultComputationRun:
        """
        Alias for compute_results.
        """
        return cls.compute_results(
            calling_user=calling_user,
            school_id=school_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
            school_class_id=school_class_id,
        )

    # =========================================================================
    # Run Lifecycle & Inspection Operations
    # =========================================================================

    @classmethod
    def get_run(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> ResultComputationRun:
        """
        Retrieves a single ResultComputationRun by ID:
        - Validates run_id as positive integer
        - Loads run or raises ValueError if not found
        - Enforces view_results permission for the run's school
        - Works for all statuses (COMPUTED, PUBLISHED, UNLOCKED, SUPERSEDED)
        """
        cls._validate_positive_int(run_id, "run_id")
        run = (
            db.session.query(ResultComputationRun)
            .options(
                joinedload(ResultComputationRun.computed_by_user),
                joinedload(ResultComputationRun.published_by_user),
                joinedload(ResultComputationRun.unlocked_by_user),
            )
            .filter(ResultComputationRun.id == run_id)
            .first()
        )
        if not run:
            raise ValueError(f"Result computation run with ID {run_id} not found.")

        cls._authorize_resource(calling_user, run.school_id, cls.PERMISSION_VIEW)
        return run

    @classmethod
    def list_runs(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        status: Optional[str] = None,
        is_active: Optional[bool] = None,
    ) -> List[ResultComputationRun]:
        """
        Lists ResultComputationRun records for a school with optional filters:
        - Authorizes caller with view_results permission for the target school
        - SUPER_ADMIN must explicitly provide school_id
        - School-scoped users default to their own school; explicit school_id must match
        - Validates numeric filters as positive integers
        - Validates status in {COMPUTED, PUBLISHED, UNLOCKED, SUPERSEDED}
        - Validates is_active as boolean
        - Returns runs ordered by created_at descending, then id descending
        """
        user, target_school = cls._authorize_collection(
            calling_user=calling_user,
            school_id=school_id,
            permission_name=cls.PERMISSION_VIEW,
        )

        query = (
            db.session.query(ResultComputationRun)
            .options(
                joinedload(ResultComputationRun.computed_by_user),
                joinedload(ResultComputationRun.published_by_user),
                joinedload(ResultComputationRun.unlocked_by_user),
            )
            .filter(ResultComputationRun.school_id == target_school.id)
        )

        if academic_session_id is not None:
            cls._validate_positive_int(academic_session_id, "academic_session_id")
            query = query.filter(ResultComputationRun.academic_session_id == academic_session_id)

        if academic_term_id is not None:
            cls._validate_positive_int(academic_term_id, "academic_term_id")
            query = query.filter(ResultComputationRun.academic_term_id == academic_term_id)

        if school_class_id is not None:
            cls._validate_positive_int(school_class_id, "school_class_id")
            query = query.filter(ResultComputationRun.school_class_id == school_class_id)

        if status is not None:
            if not isinstance(status, str) or status not in ResultComputationRun.VALID_STATUSES:
                raise ValueError(
                    f"Invalid status: '{status}'. Expected one of {sorted(ResultComputationRun.VALID_STATUSES)}."
                )
            query = query.filter(ResultComputationRun.status == status)

        if is_active is not None:
            if not isinstance(is_active, bool):
                raise ValueError("is_active must be a boolean.")
            query = query.filter(ResultComputationRun.is_active.is_(is_active))

        return query.order_by(
            ResultComputationRun.created_at.desc(),
            ResultComputationRun.id.desc(),
        ).all()

    @classmethod
    def unlock_run(
        cls,
        calling_user: Union[User, int],
        run_id: int,
        unlock_reason: Optional[str] = None,
    ) -> ResultComputationRun:
        """
        Unlocks an active COMPUTED ResultComputationRun to permit score adjustments:
        - Validates run_id as positive integer
        - Validates unlock_reason (optional string or None)
        - Loads ResultComputationRun without FOR UPDATE to determine school and class
        - Authorizes caller against run.school_id using _authorize_resource()
        - Acquires canonical lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
        - Verifies that the locked SchoolClass belongs to the same school as the computation run before the run is mutated
        - Validates is_active and status on the locked, current run
        - Sets status = UNLOCKED, unlocked_at = now, unlocked_by = user.id, unlock_reason
        - Commits once on success; rolls back on failure
        - Returns updated run
        """
        try:
            cls._validate_positive_int(run_id, "run_id")
            if unlock_reason is not None and not isinstance(unlock_reason, str):
                raise ValueError("unlock_reason must be a string.")

            cleaned_reason = unlock_reason.strip() if unlock_reason and isinstance(unlock_reason, str) else None

            # 1. Load run WITHOUT FOR UPDATE
            initial_run = db.session.get(ResultComputationRun, run_id)
            if not initial_run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 2. Authorize caller against run.school_id
            user, _ = cls._authorize_resource(
                calling_user=calling_user,
                resource_school_id=initial_run.school_id,
                permission_name=cls.PERMISSION_UNLOCK,
            )

            # 3. Acquire School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
            ScoreEntryControlLockService.lock_school_shared(initial_run.school_id)
            school_class = cls._lock_school_class(initial_run.school_class_id)

            # 4. Re-load the ResultComputationRun using FOR UPDATE by run_id
            run = (
                db.session.query(ResultComputationRun)
                .filter(ResultComputationRun.id == run_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 5. Verify school class belongs to the same school as the locked run
            if school_class.school_id != run.school_id:
                raise ValueError("Result computation run and school class belong to different schools.")

            # 6. Validate is_active/status using the locked, current run
            if not run.is_active:
                raise ValueError("Cannot unlock: Computation run is not active.")

            if run.status == ResultComputationRun.STATUS_PUBLISHED:
                raise ValueError(
                    "Cannot unlock results: Results are currently published. "
                    "They must be unpublished before they can be unlocked."
                )
            elif run.status == ResultComputationRun.STATUS_UNLOCKED:
                raise ValueError("Computation run is already unlocked.")
            elif run.status == ResultComputationRun.STATUS_SUPERSEDED:
                raise ValueError("Cannot unlock: Superseded computation runs cannot be unlocked.")
            elif run.status != ResultComputationRun.STATUS_COMPUTED:
                raise ValueError(f"Cannot unlock computation run with status '{run.status}'.")

            run.status = ResultComputationRun.STATUS_UNLOCKED
            run.unlocked_at = datetime.now(timezone.utc)
            run.unlocked_by = user.id
            run.unlock_reason = cleaned_reason

            db.session.commit()
            return run
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to unlock computation run: {str(e)}") from e

    @classmethod
    def publish_run(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> ResultComputationRun:
        """
        Publishes an active COMPUTED ResultComputationRun:
        - Validates run_id as positive integer
        - Loads ResultComputationRun without FOR UPDATE to determine school and class
        - Authorizes caller with publish_results permission for the run's school
        - Acquires canonical lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
        - Verifies that the locked SchoolClass belongs to the same school as the computation run before the run is mutated
        - Re-checks current lifecycle state on the locked run
        - Sets status = PUBLISHED, published_at = now, published_by = user.id
        - Commits once on success; rolls back on failure
        - Returns updated run
        """
        try:
            cls._validate_positive_int(run_id, "run_id")

            # 1. Load run WITHOUT FOR UPDATE
            initial_run = db.session.get(ResultComputationRun, run_id)
            if not initial_run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 2. Authorize caller against run.school_id
            user, _ = cls._authorize_resource(
                calling_user=calling_user,
                resource_school_id=initial_run.school_id,
                permission_name=cls.PERMISSION_PUBLISH,
            )

            # 3. Acquire School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
            ScoreEntryControlLockService.lock_school_shared(initial_run.school_id)
            school_class = cls._lock_school_class(initial_run.school_class_id)

            # 4. Re-load run FOR UPDATE
            run = (
                db.session.query(ResultComputationRun)
                .filter(ResultComputationRun.id == run_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 5. Verify school class belongs to the same school as the locked run
            if school_class.school_id != run.school_id:
                raise ValueError("Result computation run and school class belong to different schools.")

            # 6. Re-check current lifecycle state
            if not run.is_active:
                raise ValueError("Cannot publish: Computation run is not active.")

            if run.status == ResultComputationRun.STATUS_PUBLISHED:
                raise ValueError("Computation run is already published.")
            elif run.status == ResultComputationRun.STATUS_UNLOCKED:
                raise ValueError(
                    "Cannot publish unlocked results: Results must be computed again before publishing."
                )
            elif run.status == ResultComputationRun.STATUS_SUPERSEDED:
                raise ValueError("Cannot publish: Superseded computation runs cannot be published.")
            elif run.status != ResultComputationRun.STATUS_COMPUTED:
                raise ValueError(f"Cannot publish computation run with status '{run.status}'.")

            # 7. Verify at least one persisted historical grading-scale snapshot exists for this run
            has_snapshot = (
                db.session.query(ResultComputationRunGradingBand.id)
                .filter(ResultComputationRunGradingBand.computation_run_id == run.id)
                .first()
                is not None
            )
            if not has_snapshot:
                raise ValueError(
                    f"Cannot publish computation run {run.id}: its historical grading scale snapshot is missing."
                )

            run.status = ResultComputationRun.STATUS_PUBLISHED
            run.published_at = datetime.now(timezone.utc)
            run.published_by = user.id

            db.session.commit()
            return run
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to publish computation run: {str(e)}") from e

    @classmethod
    def unpublish_run(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> ResultComputationRun:
        """
        Unpublishes an active PUBLISHED ResultComputationRun back to COMPUTED:
        - Validates run_id as positive integer
        - Loads ResultComputationRun without FOR UPDATE to determine school and class
        - Authorizes caller with unpublish_results permission for the run's school
        - Acquires canonical lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
        - Verifies that the locked SchoolClass belongs to the same school as the computation run before the run is mutated
        - Re-checks current lifecycle state on the locked run
        - Sets status = COMPUTED (does NOT clear published_at or published_by audit data)
        - Note: Score entry remains locked (status is COMPUTED); administrator must separately unlock
        - Commits once on success; rolls back on failure
        - Returns updated run
        """
        try:
            cls._validate_positive_int(run_id, "run_id")

            # 1. Load run WITHOUT FOR UPDATE
            initial_run = db.session.get(ResultComputationRun, run_id)
            if not initial_run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 2. Authorize caller against run.school_id
            user, _ = cls._authorize_resource(
                calling_user=calling_user,
                resource_school_id=initial_run.school_id,
                permission_name=cls.PERMISSION_UNPUBLISH,
            )

            # 3. Acquire School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> ResultComputationRun (FOR UPDATE)
            ScoreEntryControlLockService.lock_school_shared(initial_run.school_id)
            school_class = cls._lock_school_class(initial_run.school_class_id)

            # 4. Re-load run FOR UPDATE
            run = (
                db.session.query(ResultComputationRun)
                .filter(ResultComputationRun.id == run_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not run:
                raise ValueError(f"Result computation run with ID {run_id} not found.")

            # 5. Verify school class belongs to the same school as the locked run
            if school_class.school_id != run.school_id:
                raise ValueError("Result computation run and school class belong to different schools.")

            # 6. Re-check current lifecycle state
            if not run.is_active:
                raise ValueError("Cannot unpublish: Computation run is not active.")

            if run.status == ResultComputationRun.STATUS_COMPUTED:
                raise ValueError("Computation run is already unpublished.")
            elif run.status == ResultComputationRun.STATUS_UNLOCKED:
                raise ValueError("Cannot unpublish: Computation run is not published.")
            elif run.status == ResultComputationRun.STATUS_SUPERSEDED:
                raise ValueError("Cannot unpublish: Superseded computation runs cannot be unpublished.")
            elif run.status != ResultComputationRun.STATUS_PUBLISHED:
                raise ValueError(f"Cannot unpublish computation run with status '{run.status}'.")

            run.status = ResultComputationRun.STATUS_COMPUTED
            # Preserves published_at and published_by as audit info per specification

            db.session.commit()
            return run
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to unpublish computation run: {str(e)}") from e

    @classmethod
    def _resolve_caller_result_scope(
        cls,
        user: User,
        run: ResultComputationRun,
    ) -> Optional[Set[int]]:
        """
        Determines the result-viewing scope for an authorized caller:
        - SUPER_ADMIN: Unrestricted full-class result scope across any status.
        - PRINCIPAL / ICT_ADMIN: Unrestricted full-class result scope across any status in their school.
        - TEACHER:
          - Enforces that the computation run is active (is_active is True).
          - Enforces that the computation run is published (status == STATUS_PUBLISHED).
          - Checks for an active FormTeacherAssignment for (user.id, run.school_class_id, run.academic_term_id).
            If present: returns None (unrestricted full-class result scope).
          - Otherwise, queries all active SubjectTeacherAssignment records for (user.id, run.school_class_id, run.academic_term_id).
            If present: returns the set of assigned subject IDs.
            If none: raises PermissionError("User is not assigned to this class as a form teacher or subject teacher.").
        - Any other role: raises PermissionError("User does not have permission to view results.").
        """
        is_super = AuthorizationService.is_super_admin(user)
        if is_super:
            return None

        user_roles = {
            role_name
            for (role_name,) in (
                db.session.query(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .filter(
                    UserRole.user_id == user.id,
                    UserRole.school_id == run.school_id,
                )
                .all()
            )
        }

        # Administrative roles take precedence over TEACHER
        if user_roles & {"SUPER_ADMIN", "PRINCIPAL", "ICT_ADMIN"}:
            return None

        if "TEACHER" in user_roles:
            if not run.is_active or run.status == ResultComputationRun.STATUS_SUPERSEDED:
                raise PermissionError("Cannot access results: Computation run is no longer active.")

            if run.status != ResultComputationRun.STATUS_PUBLISHED:
                raise PermissionError("Results for this computation run have not been published.")

            is_form_teacher = (
                db.session.query(FormTeacherAssignment.id)
                .filter(
                    FormTeacherAssignment.teacher_id == user.id,
                    FormTeacherAssignment.school_class_id == run.school_class_id,
                    FormTeacherAssignment.academic_term_id == run.academic_term_id,
                    FormTeacherAssignment.is_active.is_(True),
                )
                .first()
                is not None
            )

            if is_form_teacher:
                return None

            assigned_subject_ids = {
                row[0]
                for row in (
                    db.session.query(SubjectTeacherAssignment.subject_id)
                    .filter(
                        SubjectTeacherAssignment.teacher_id == user.id,
                        SubjectTeacherAssignment.school_class_id == run.school_class_id,
                        SubjectTeacherAssignment.academic_term_id == run.academic_term_id,
                        SubjectTeacherAssignment.is_active.is_(True),
                    )
                    .all()
                )
            }

            if not assigned_subject_ids:
                raise PermissionError(
                    "User is not assigned to this class as a form teacher or subject teacher."
                )

            return assigned_subject_ids

        raise PermissionError("User does not have permission to view results.")

    @classmethod
    def get_run_results(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> Tuple[ResultComputationRun, List[Tuple[StudentTermResult, List[StudentSubjectResult]]]]:
        """
        Retrieves computed StudentTermResult and StudentSubjectResult records for a run:
        - Validates run_id as positive integer
        - Loads run or raises ValueError if not found
        - Enforces view_results permission for the run's school
        - SUPER_ADMIN, PRINCIPAL, and ICT_ADMIN may access results across all run statuses
        - TEACHER may access only active PUBLISHED runs
        - Form Teachers may view the full class result for their assigned class and term
        - Subject Teachers may view only subjects assigned to them for the class and term
        - Teachers without a matching Form Teacher or Subject Teacher assignment are denied
        - Orders students by surname ascending, first_name ascending, student id ascending
        - Orders subject results by ClassSubjectOffering.display_order ascending, offering id ascending
        - Returns (run, [(term_result, [subj_result, ...]), ...]) without importing route serializers
        """
        cls._validate_positive_int(run_id, "run_id")
        run = (
            db.session.query(ResultComputationRun)
            .options(
                joinedload(ResultComputationRun.computed_by_user),
                joinedload(ResultComputationRun.published_by_user),
                joinedload(ResultComputationRun.unlocked_by_user),
            )
            .filter(ResultComputationRun.id == run_id)
            .first()
        )
        if not run:
            raise ValueError(f"Result computation run with ID {run_id} not found.")

        user, _ = cls._authorize_resource(calling_user, run.school_id, cls.PERMISSION_VIEW)
        assigned_subject_ids = cls._resolve_caller_result_scope(user, run)

        term_results = (
            db.session.query(StudentTermResult)
            .join(Student, Student.id == StudentTermResult.student_id)
            .options(joinedload(StudentTermResult.student))
            .filter(StudentTermResult.computation_run_id == run.id)
            .order_by(
                func.lower(Student.surname).asc(),
                func.lower(Student.first_name).asc(),
                Student.id.asc(),
            )
            .all()
        )

        subj_results = (
            db.session.query(StudentSubjectResult)
            .join(
                ClassSubjectOffering,
                ClassSubjectOffering.id == StudentSubjectResult.class_subject_offering_id,
            )
            .options(joinedload(StudentSubjectResult.subject))
            .filter(StudentSubjectResult.computation_run_id == run.id)
            .order_by(
                ClassSubjectOffering.display_order.asc(),
                ClassSubjectOffering.id.asc(),
            )
            .all()
        )

        subj_by_term_result: dict[int, list[StudentSubjectResult]] = {}
        for sr in subj_results:
            if assigned_subject_ids is not None and sr.subject_id not in assigned_subject_ids:
                continue
            subj_by_term_result.setdefault(sr.student_term_result_id, []).append(sr)

        results_data = [
            (tr, subj_by_term_result.get(tr.id, []))
            for tr in term_results
        ]

        return run, results_data

    @classmethod
    def validate_run_integrity(
        cls,
        run: ResultComputationRun,
        expected_school_id: Optional[int] = None,
        expected_school_class_id: Optional[int] = None,
        expected_term_id: Optional[int] = None,
        expected_session_id: Optional[int] = None,
    ) -> int:
        """
        Shared set-based integrity validator for ResultComputationRun and its complete
        stored StudentTermResult population:
        1. Verifies run metadata matches the expected school/class/term/session scope.
        2. Verifies the referenced AcademicSession, SchoolClass, and AcademicTerm rows
           exist and consistently belong to the run's school and session.
        3. Verifies via a single primary-key OUTER JOIN aggregate query that:
           - Total stored StudentTermResult rows equal run.student_count.
           - Every StudentTermResult references a Student in run.school_id,
             a matching StudentEnrollment in run.academic_session_id (same school & student),
             and a matching StudentTermPlacement in run.school_class_id & run.academic_term_id
             (same enrollment, school, and session).
        Raises ValueError without disclosing student identities on any inconsistency.
        """
        if run is None or not isinstance(run, ResultComputationRun):
            raise ValueError("Valid ResultComputationRun is required for integrity validation.")

        cls._validate_positive_int(run.id, "computation run ID")
        cls._validate_positive_int(run.school_id, "school ID")
        cls._validate_positive_int(run.school_class_id, "school class ID")
        cls._validate_positive_int(run.academic_term_id, "academic term ID")
        cls._validate_positive_int(run.academic_session_id, "academic session ID")

        if (
            run.student_count is None
            or isinstance(run.student_count, bool)
            or not isinstance(run.student_count, int)
            or run.student_count < 0
        ):
            raise ValueError(
                f"Inconsistent computation data: Run ID {run.id} has invalid student_count."
            )

        target_school_id = expected_school_id if expected_school_id is not None else run.school_id
        target_class_id = (
            expected_school_class_id if expected_school_class_id is not None else run.school_class_id
        )
        target_term_id = expected_term_id if expected_term_id is not None else run.academic_term_id
        target_session_id = (
            expected_session_id if expected_session_id is not None else run.academic_session_id
        )

        if (
            run.school_id != target_school_id
            or run.school_class_id != target_class_id
            or run.academic_session_id != target_session_id
            or run.academic_term_id != target_term_id
        ):
            raise ValueError(
                f"Inconsistent computation data: Run ID {run.id} metadata does not match "
                f"the authorized school, academic session, academic term, or school class."
            )

        run_scope_ok = (
            db.session.query(SchoolClass.id)
            .join(AcademicSession, AcademicSession.id == target_session_id)
            .join(AcademicTerm, AcademicTerm.id == target_term_id)
            .filter(
                SchoolClass.id == target_class_id,
                AcademicSession.school_id == target_school_id,
                SchoolClass.school_id == target_school_id,
                SchoolClass.academic_session_id == target_session_id,
                AcademicTerm.academic_session_id == target_session_id,
            )
            .first()
        )
        if run_scope_ok is None:
            raise ValueError(
                f"Inconsistent computation data: Run ID {run.id} academic hierarchy "
                f"does not match the run school, session, term, or class."
            )

        enrollment_session = aliased(AcademicSession)

        valid_record_predicate = and_(
            Student.id.isnot(None),
            Student.school_id == target_school_id,
            StudentEnrollment.id.isnot(None),
            StudentEnrollment.student_id == StudentTermResult.student_id,
            StudentEnrollment.academic_session_id == target_session_id,
            enrollment_session.id.isnot(None),
            enrollment_session.school_id == target_school_id,
            StudentTermPlacement.id.isnot(None),
            StudentTermPlacement.student_enrollment_id == StudentTermResult.student_enrollment_id,
            StudentTermPlacement.school_class_id == target_class_id,
            StudentTermPlacement.academic_term_id == target_term_id,
            SchoolClass.id.isnot(None),
            SchoolClass.school_id == target_school_id,
            SchoolClass.academic_session_id == target_session_id,
            AcademicTerm.id.isnot(None),
            AcademicTerm.academic_session_id == target_session_id,
        )

        total_rows, valid_rows = (
            db.session.query(
                func.count(StudentTermResult.id),
                func.coalesce(func.sum(case((valid_record_predicate, 1), else_=0)), 0),
            )
            .outerjoin(Student, Student.id == StudentTermResult.student_id)
            .outerjoin(
                StudentEnrollment,
                StudentEnrollment.id == StudentTermResult.student_enrollment_id,
            )
            .outerjoin(
                enrollment_session,
                enrollment_session.id == StudentEnrollment.academic_session_id,
            )
            .outerjoin(
                StudentTermPlacement,
                StudentTermPlacement.id == StudentTermResult.student_term_placement_id,
            )
            .outerjoin(
                SchoolClass,
                SchoolClass.id == StudentTermPlacement.school_class_id,
            )
            .outerjoin(
                AcademicTerm,
                AcademicTerm.id == StudentTermPlacement.academic_term_id,
            )
            .filter(StudentTermResult.computation_run_id == run.id)
            .one()
        )

        total_count = int(total_rows or 0)
        if total_count != run.student_count:
            raise ValueError(
                f"Inconsistent computation data: Run ID {run.id} specifies student_count={run.student_count}, "
                f"but found {total_count} student term result records."
            )

        invalid_count = total_count - int(valid_rows or 0)
        if invalid_count > 0:
            raise ValueError(
                f"Inconsistent computation data: Run ID {run.id} contains {invalid_count} "
                f"student term result record(s) with inconsistent student, enrollment, or placement scope."
            )

        return total_count

    @classmethod
    def get_protected_run_results(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> Tuple[ResultComputationRun, List[Tuple[StudentTermResult, List[StudentSubjectResult]]]]:
        """
        User-facing computed result retrieval for GET /api/results/runs/<run_id>/students.
        Follows the enforced sequence:
        1. Resolve and authorize caller (via get_run_results()).
        2. Enforce run-access and teacher-scope restrictions (via get_run_results()).
        3. Validate run metadata, academic hierarchy, and complete stored StudentTermResult
           population integrity across all students in the run.
        4. Enforce complete ACTIVE Scratch Card coverage across every StudentTermResult
           in the run (including all students even when filtered for Subject Teachers).
        5. Return (run, results_data).
        """
        run, results_data = cls.get_run_results(
            calling_user=calling_user,
            run_id=run_id,
        )
        cls.validate_run_integrity(run=run)
        ScratchCardService.ensure_run_scratch_card_coverage(run)
        return run, results_data

    @classmethod
    def get_access_block_students(
        cls,
        calling_user: Union[User, int],
        run_id: int,
    ) -> Tuple[ResultComputationRun, List[StudentTermResult]]:
        """
        Restricted student identity and public-access-block lookup for the
        ResultAccessBlockingTab workflow.
        - Functions even when Scratch Cards have not yet been generated.
        - Enforces administrative access (platform SUPER_ADMIN owner or school
          PRINCIPAL/ICT_ADMIN), tenant/school isolation, `view_results`, and
          `block_result_access` permissions.
        - Never loads or returns scores, totals, averages, positions, grades,
          or StudentSubjectResult records.
        """
        cls._validate_positive_int(run_id, "run_id")
        run = (
            db.session.query(ResultComputationRun)
            .options(
                joinedload(ResultComputationRun.computed_by_user),
                joinedload(ResultComputationRun.published_by_user),
                joinedload(ResultComputationRun.unlocked_by_user),
            )
            .filter(ResultComputationRun.id == run_id)
            .first()
        )
        if not run:
            raise ValueError(f"Result computation run with ID {run_id} not found.")

        user, _ = cls._authorize_resource(calling_user, run.school_id, cls.PERMISSION_BLOCK_ACCESS)
        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_VIEW,
            school_id=run.school_id,
        ):
            raise PermissionError(
                f"User does not have '{cls.PERMISSION_VIEW}' permission for this school."
            )

        if not AuthorizationService.is_super_admin(user):
            admin_roles = {
                role_name
                for (role_name,) in (
                    db.session.query(Role.name)
                    .join(UserRole, UserRole.role_id == Role.id)
                    .filter(
                        UserRole.user_id == user.id,
                        UserRole.school_id == run.school_id,
                    )
                    .all()
                )
            }
            if not (admin_roles & {"PRINCIPAL", "ICT_ADMIN"}):
                raise PermissionError(
                    "User does not have an authorized role to manage result access blocking."
                )

        term_results = (
            db.session.query(StudentTermResult)
            .join(Student, Student.id == StudentTermResult.student_id)
            .options(joinedload(StudentTermResult.student))
            .filter(StudentTermResult.computation_run_id == run.id)
            .order_by(
                func.lower(Student.surname).asc(),
                func.lower(Student.first_name).asc(),
                Student.id.asc(),
            )
            .all()
        )
        return run, term_results

    @classmethod
    def check_score_mutation_lock(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> Tuple[SchoolClass, Optional[ResultComputationRun]]:
        """
        Validates whether score mutations (create, update, bulk save) are permitted
        for the given school, class, and term context:
        1. Validates input IDs as positive integers.
        2. Acquires canonical school-to-class lock hierarchy:
           - ScoreEntryControlLockService.lock_school_shared(school_id) (FOR SHARE on School)
           - cls._lock_school_class(school_class_id) (FOR UPDATE on SchoolClass)
        3. Verifies that the locked SchoolClass belongs to school_id.
        4. Validates academic term and session consistency with the locked class.
        5. Queries the applicable active ResultComputationRun under row-level lock (FOR UPDATE)
           and revalidates its current state under the transaction.
        6. Rejects score mutations when the active run is COMPUTED or PUBLISHED with an actionable
           ValueError explaining that an authorized unlock is required.
        7. Returns the locked SchoolClass and active ResultComputationRun (if one exists);
           caller holds both School (FOR SHARE) and SchoolClass/Run locks until commit/rollback.
        """
        cls._validate_positive_int(school_id, "school_id")
        cls._validate_positive_int(school_class_id, "school_class_id")
        cls._validate_positive_int(academic_term_id, "academic_term_id")

        # 1. Acquire canonical School (FOR SHARE) -> SchoolClass (FOR UPDATE) lock hierarchy
        ScoreEntryControlLockService.lock_school_shared(school_id)
        school_class = cls._lock_school_class(school_class_id)
        if school_class.school_id != school_id:
            raise ValueError("School class does not belong to the target school.")

        # 2. Verify academic term and session consistency
        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")
        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session or session.school_id != school_id:
            raise ValueError("Academic term does not belong to the target school.")
        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("School class and academic term belong to different academic sessions.")

        # 3. Query active ResultComputationRun under row-level lock
        active_run = (
            db.session.query(ResultComputationRun)
            .filter(
                ResultComputationRun.school_id == school_id,
                ResultComputationRun.school_class_id == school_class.id,
                ResultComputationRun.academic_term_id == term.id,
                ResultComputationRun.is_active.is_(True),
            )
            .populate_existing()
            .with_for_update()
            .first()
        )

        # 4. Reject if COMPUTED or PUBLISHED
        if active_run is not None and active_run.status in (
            ResultComputationRun.STATUS_COMPUTED,
            ResultComputationRun.STATUS_PUBLISHED,
        ):
            status_desc = (
                "published"
                if active_run.status == ResultComputationRun.STATUS_PUBLISHED
                else "computed"
            )
            raise ValueError(
                f"Cannot enter or modify scores: Results for this class and term have already been "
                f"{status_desc} and are locked. An administrator must unlock the computation before "
                f"scores can be modified."
            )

        return school_class, active_run

    @classmethod
    def is_score_entry_locked(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> bool:
        """
        Read-only status query: determines whether raw score entry is locked for a school, class, and term.
        Returns True when there is an active ResultComputationRun with status COMPUTED or PUBLISHED.
        Returns False when no active run exists, or the active run has status UNLOCKED.
        Performs a plain read without acquiring row-level locks. Do not use as a substitute
        for transactional enforcement (use check_score_mutation_lock instead).
        """
        active_run = (
            db.session.query(ResultComputationRun)
            .filter(
                ResultComputationRun.school_id == school_id,
                ResultComputationRun.school_class_id == school_class_id,
                ResultComputationRun.academic_term_id == academic_term_id,
                ResultComputationRun.is_active.is_(True),
            )
            .first()
        )
        if active_run is not None and active_run.status in (
            ResultComputationRun.STATUS_COMPUTED,
            ResultComputationRun.STATUS_PUBLISHED,
        ):
            return True
        return False

    # =========================================================================
    # Student Result Access Block Operations
    # =========================================================================

    @classmethod
    def set_term_result_access_block(
        cls,
        calling_user: Union[User, int],
        term_result_id: int,
        is_access_blocked: bool,
        school_id: Optional[int] = None,
    ) -> StudentTermResult:
        """
        Updates the access block status of a specific StudentTermResult:
        - Accepts only a real Python boolean for is_access_blocked (rejects integers 0/1, strings, None)
        - Validates term_result_id as positive integer
        - Resolves calling user via TargetSchoolResolver
        - Performs unlocked lookup of StudentTermResult to identify target school/class/run scope
        - Acquires canonical row lock hierarchy:
          School (FOR SHARE) -> SchoolClass (FOR SHARE) -> ResultComputationRun (FOR SHARE) -> StudentTermResult (FOR UPDATE)
        - Revalidates caller and locked School against live database state after acquiring School lock
        - Enforces block_result_access permission and school-isolation rules via _authorize_resource
        - If optional school_id is provided, validates that it matches the result's school
        - Updates StudentTermResult.is_access_blocked
        - Commits once on success; rolls back on failure
        - Returns the updated StudentTermResult
        """
        if is_access_blocked is None or not isinstance(is_access_blocked, bool):
            raise ValueError("is_access_blocked must be a boolean.")

        cls._validate_positive_int(term_result_id, "term_result_id")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if school_id is not None:
            cls._validate_positive_int(school_id, "school_id")

        try:
            # 1. Unlocked pre-lookup to determine school and academic hierarchy scope
            initial_term_result = db.session.get(StudentTermResult, term_result_id)
            if not initial_term_result:
                raise ValueError(f"Student term result with ID {term_result_id} not found.")

            pre_run = (
                db.session.get(ResultComputationRun, initial_term_result.computation_run_id)
                if initial_term_result.computation_run_id is not None
                else None
            )
            pre_student = (
                db.session.get(Student, initial_term_result.student_id)
                if pre_run is None and initial_term_result.student_id is not None
                else None
            )

            resource_school_id = (
                pre_run.school_id
                if pre_run is not None
                else (pre_student.school_id if pre_student is not None else None)
            )
            if resource_school_id is None:
                raise ValueError("Could not determine school scope for the specified student term result.")

            if school_id is not None and school_id != resource_school_id:
                raise PermissionError("User does not have permission to access resources from another school.")

            # Pre-lock authorization check
            cls._authorize_resource(
                calling_user=user,
                resource_school_id=resource_school_id,
                permission_name=cls.PERMISSION_BLOCK_ACCESS,
            )

            pre_run_id = pre_run.id if pre_run is not None else None
            pre_class_id = pre_run.school_class_id if pre_run is not None else None

            # 2. Acquire canonical School shared root lock first
            locked_school = ScoreEntryControlLockService.lock_school_shared(resource_school_id)

            # 3. Revalidate caller and locked School against live DB state (without locking User across SchoolClass)
            fresh_user = db.session.get(User, user.id, populate_existing=True)
            resolved_user = TargetSchoolResolver.resolve_calling_user(fresh_user)

            if school_id is not None and school_id != locked_school.id:
                raise PermissionError("User does not have permission to access resources from another school.")

            _, authorized_school = cls._authorize_resource(
                calling_user=resolved_user,
                resource_school_id=locked_school.id,
                permission_name=cls.PERMISSION_BLOCK_ACCESS,
            )
            if authorized_school.id != locked_school.id:
                raise PermissionError("Target school access changed concurrently; retry the operation.")

            # 4. Acquire canonical child locks: SchoolClass (FOR SHARE) -> ResultComputationRun (FOR SHARE)
            locked_class = None
            if pre_class_id is not None:
                locked_class = (
                    db.session.query(SchoolClass)
                    .filter(SchoolClass.id == pre_class_id)
                    .populate_existing()
                    .with_for_update(read=True)
                    .first()
                )
                if not locked_class or locked_class.school_id != locked_school.id:
                    raise ValueError(
                        "School class for student term result not found or belongs to another school."
                    )

            locked_run = None
            if pre_run_id is not None:
                locked_run = (
                    db.session.query(ResultComputationRun)
                    .filter(ResultComputationRun.id == pre_run_id)
                    .populate_existing()
                    .with_for_update(read=True)
                    .first()
                )
                if not locked_run or locked_run.school_id != locked_school.id:
                    raise ValueError(
                        "Result computation run for student term result not found or belongs to another school."
                    )
                if locked_class is not None and locked_run.school_class_id != locked_class.id:
                    raise ValueError("Result computation run and school class belong to different scopes.")

            # 5. Lock StudentTermResult (FOR UPDATE, populate_existing)
            term_result = (
                db.session.query(StudentTermResult)
                .filter(StudentTermResult.id == term_result_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not term_result:
                raise ValueError(f"Student term result with ID {term_result_id} not found.")

            if pre_run_id is not None:
                if term_result.computation_run_id != pre_run_id:
                    raise ValueError("Student term result scope changed concurrently; retry the operation.")
            else:
                fresh_student = (
                    db.session.get(Student, term_result.student_id, populate_existing=True)
                    if term_result.student_id is not None
                    else None
                )
                if not fresh_student or fresh_student.school_id != locked_school.id:
                    raise ValueError("Student term result scope changed concurrently; retry the operation.")

            term_result.is_access_blocked = is_access_blocked
            db.session.commit()
            return term_result
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to update result access block status: {str(e)}") from e
