import logging
import re
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Dict, List
from sqlalchemy import case, func

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.services.academic.class_service import SchoolClassService
from app.services.result.scratch_card_service import ScratchCardService

logger = logging.getLogger(__name__)


class PublicResultService:
    """
    Domain service managing public result verification and single-use
    scratch card redemption for students and parents.
    """

    PIN_LENGTH: int = 12
    GENERIC_REDEMPTION_ERROR: str = (
        "Invalid school, class, academic term, student registration number, or scratch card PIN."
    )
    BLOCKED_RESULT_ERROR: str = (
        "Result access is currently withheld for this student. "
        "Please contact the school administration."
    )
    UNPUBLISHED_RESULT_ERROR: str = (
        "Results for this academic term have not been published yet."
    )

    # =========================================================================
    # Validation Helpers
    # =========================================================================

    @classmethod
    def _validate_pos_int(cls, value: Any, field_name: str) -> int:
        if (
            value is None
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            raise ValueError(f"Valid {field_name} is required.")
        return value

    @classmethod
    def _validate_registration_number(cls, registration_number: Any) -> str:
        if (
            registration_number is None
            or isinstance(registration_number, bool)
            or not isinstance(registration_number, str)
        ):
            raise ValueError("Student registration number is required.")
        cleaned = registration_number.strip()
        if not cleaned:
            raise ValueError("Student registration number cannot be empty.")
        return cleaned

    @classmethod
    def _validate_pin(cls, pin: Any) -> str:
        if pin is None or isinstance(pin, bool) or not isinstance(pin, str):
            raise ValueError("Scratch card PIN is required.")
        if not re.fullmatch(r"[0-9]{12}", pin):
            raise ValueError(
                f"Scratch card PIN must be exactly {cls.PIN_LENGTH} numeric digits."
            )
        return pin

    # =========================================================================
    # Core Redemption Workflow
    # =========================================================================

    @classmethod
    def redeem_scratch_card(
        cls,
        school_id: int,
        academic_term_id: int,
        school_class_id: int,
        registration_number: str,
        pin: str,
    ) -> Dict[str, Any]:
        """
        Atomically redeems a single-use scratch card for a public student result check:
        1. Validates input types and formats (rejects booleans, ensures 12-digit numeric PIN).
        2. Derives HMAC-SHA256 fingerprint from the submitted PIN.
        3. Begins atomic transaction and loads ScratchCard with row-level locking (FOR UPDATE).
        4. Verifies card is ACTIVE and validates PIN against stored plaintext PIN (or legacy salted hash).
        5. Validates school, academic term, derived academic session, and school class relationships.
        6. Resolves student by school and registration number (case-insensitive; inactive students retain historical result access).
        7. Verifies card matches resolved school, student, session, and term.
        8. Resolves student's authoritative enrollment and current term placement, confirming class match.
        9. Resolves active published ResultComputationRun with row-level locking (FOR UPDATE).
        10. Resolves student's StudentTermResult with row-level locking (FOR UPDATE) and enforces is_access_blocked is False.
        11. Assembles public-safe report card data (benchmarks, subject results, psychomotor ratings).
        12. Transitions card to USED status via card.mark_used().
        13. Commits transaction once on success; rolls back cleanly on any failure.
        14. Returns a dictionary containing the public report_card payload and trusted token_context identifiers.
        """
        # 1. Input validation
        cls._validate_pos_int(school_id, "school ID")
        cls._validate_pos_int(academic_term_id, "academic term ID")
        cls._validate_pos_int(school_class_id, "school class ID")
        cleaned_reg_no = cls._validate_registration_number(registration_number)
        cleaned_pin = cls._validate_pin(pin)

        try:
            # 2. Derive PIN fingerprint for indexed lookup
            pin_fingerprint = ScratchCardService.generate_pin_fingerprint(cleaned_pin)

            # 3. Row-level lock on ScratchCard record
            card = (
                db.session.query(ScratchCard)
                .filter(ScratchCard.pin_fingerprint == pin_fingerprint)
                .with_for_update()
                .first()
            )

            if not card:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 4. Check lifecycle status and verify credential (plaintext or legacy hash)
            if card.status != ScratchCard.STATUS_ACTIVE:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            if not ScratchCardService.verify_pin(
                pin=cleaned_pin,
                pin_hash=card.pin_hash,
                stored_pin=card.pin,
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 5. Resolve school and verify card belongs to target school
            school = db.session.get(School, school_id)
            if not school or card.school_id != school.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 6. Resolve academic term, verify term belongs to school through session, and derive session
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term or card.academic_term_id != term.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            session = term.academic_session or db.session.get(
                AcademicSession, term.academic_session_id
            )
            if (
                not session
                or session.school_id != school.id
                or card.academic_session_id != session.id
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 7. Resolve school class and verify it belongs to school and session
            school_class = db.session.get(SchoolClass, school_class_id)
            if (
                not school_class
                or school_class.school_id != school.id
                or school_class.academic_session_id != session.id
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 8. Resolve student by school and registration number (case-insensitive)
            student = (
                db.session.query(Student)
                .filter(
                    Student.school_id == school.id,
                    func.lower(Student.registration_number) == cleaned_reg_no.lower(),
                )
                .first()
            )
            if not student or card.student_id != student.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 9. Resolve student's authoritative enrollment and current placement for the term
            placement_row = (
                db.session.query(StudentTermPlacement, StudentEnrollment)
                .join(
                    StudentEnrollment,
                    StudentEnrollment.id == StudentTermPlacement.student_enrollment_id,
                )
                .filter(
                    StudentEnrollment.student_id == student.id,
                    StudentEnrollment.academic_session_id == session.id,
                    StudentEnrollment.status == "active",
                    StudentTermPlacement.academic_term_id == term.id,
                    StudentTermPlacement.is_current.is_(True),
                )
                .first()
            )
            if not placement_row:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            placement, _ = placement_row
            if placement.school_class_id != school_class.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 10. Resolve active published computation run with row-level lock
            run = (
                db.session.query(ResultComputationRun)
                .filter(
                    ResultComputationRun.school_id == school.id,
                    ResultComputationRun.academic_session_id == session.id,
                    ResultComputationRun.academic_term_id == term.id,
                    ResultComputationRun.school_class_id == school_class.id,
                    ResultComputationRun.is_active.is_(True),
                )
                .with_for_update()
                .first()
            )
            if not run or run.status != ResultComputationRun.STATUS_PUBLISHED:
                raise ValueError(cls.UNPUBLISHED_RESULT_ERROR)

            # 11. Resolve student's term result with row-level lock and enforce access-block check
            term_result = (
                db.session.query(StudentTermResult)
                .filter(
                    StudentTermResult.computation_run_id == run.id,
                    StudentTermResult.student_id == student.id,
                )
                .with_for_update()
                .first()
            )
            if not term_result:
                raise ValueError(cls.UNPUBLISHED_RESULT_ERROR)

            if term_result.is_access_blocked:
                raise ValueError(cls.BLOCKED_RESULT_ERROR)

            # 12. Assemble public-safe report card data before mutating card state
            report_card_payload = cls._assemble_report_card_payload(
                school=school,
                session=session,
                term=term,
                school_class=school_class,
                student=student,
                run=run,
                term_result=term_result,
            )

            # 13. Transition card to USED
            card.mark_used()

            # 14. Commit transaction
            db.session.commit()

            return {
                "report_card": report_card_payload,
                "token_context": {
                    "school_id": school.id,
                    "student_id": student.id,
                    "academic_session_id": session.id,
                    "academic_term_id": term.id,
                    "student_term_result_id": term_result.id,
                    "scratch_card_id": card.id,
                },
            }

        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            logger.exception(
                "Unexpected error during public result redemption for school_id=%s, term_id=%s, class_id=%s.",
                school_id,
                academic_term_id,
                school_class_id,
            )
            raise RuntimeError(
                "An unexpected error occurred while processing result redemption."
            ) from e

    # =========================================================================
    # Report Card Download Lookup
    # =========================================================================

    @classmethod
    def get_report_card_for_download(
        cls,
        school_id: int,
        student_id: int,
        academic_session_id: int,
        academic_term_id: int,
        student_term_result_id: int,
        scratch_card_id: int,
    ) -> Dict[str, Any]:
        """
        Securely retrieves and reconstructs an authoritative report card payload
        for PDF generation using verified token identifiers:
        1. Validates all six identifiers as positive integers (rejecting booleans).
        2. Acquires row-level lock (FOR UPDATE) on ScratchCard and verifies STATUS_USED and token context match.
        3. Verifies School, AcademicTerm, and AcademicSession exist and belong to the school.
        4. Verifies student exists and belongs to the school (without requiring student.is_active, preserving historical result access for inactive students).
        5. Resolves computation run ID and acquires row-level lock (FOR UPDATE) on ResultComputationRun.
        6. Verifies ResultComputationRun is active, published, and consistent with school/session/term.
        7. Acquires row-level lock (FOR UPDATE) on StudentTermResult, verifying it belongs to student and run, and is not access-blocked.
        8. Verifies SchoolClass exists and matches the school and session.
        9. Reconstructs and returns the public report card payload via _assemble_report_card_payload().
        """
        cls._validate_pos_int(school_id, "school ID")
        cls._validate_pos_int(student_id, "student ID")
        cls._validate_pos_int(academic_session_id, "academic session ID")
        cls._validate_pos_int(academic_term_id, "academic term ID")
        cls._validate_pos_int(student_term_result_id, "student term result ID")
        cls._validate_pos_int(scratch_card_id, "scratch card ID")

        try:
            # 1. Row-level lock on ScratchCard record (Lock 1)
            card = (
                db.session.query(ScratchCard)
                .filter(ScratchCard.id == scratch_card_id)
                .with_for_update()
                .first()
            )
            if not card or card.status != ScratchCard.STATUS_USED:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            if (
                card.school_id != school_id
                or card.student_id != student_id
                or card.academic_session_id != academic_session_id
                or card.academic_term_id != academic_term_id
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 2. Verify School exists
            school = db.session.get(School, school_id)
            if not school:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 3. Verify AcademicTerm and AcademicSession exist and belong to school
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term or term.academic_session_id != academic_session_id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            session = term.academic_session or db.session.get(
                AcademicSession, academic_session_id
            )
            if not session or session.school_id != school.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 4. Verify Student exists and belongs to school
            student = db.session.get(Student, student_id)
            if not student or student.school_id != school.id:
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 5. Resolve computation run ID associated with the target term result
            run_id = (
                db.session.query(StudentTermResult.computation_run_id)
                .filter(
                    StudentTermResult.id == student_term_result_id,
                    StudentTermResult.student_id == student.id,
                )
                .scalar()
            )
            if not run_id:
                raise ValueError(cls.UNPUBLISHED_RESULT_ERROR)

            # 6. Row-level lock on ResultComputationRun record (Lock 2)
            run = (
                db.session.query(ResultComputationRun)
                .filter(ResultComputationRun.id == run_id)
                .with_for_update()
                .first()
            )
            if not run or not run.is_active or run.status != ResultComputationRun.STATUS_PUBLISHED:
                raise ValueError(cls.UNPUBLISHED_RESULT_ERROR)

            if (
                run.school_id != school.id
                or run.academic_session_id != session.id
                or run.academic_term_id != term.id
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 7. Row-level lock on StudentTermResult record (Lock 3)
            term_result = (
                db.session.query(StudentTermResult)
                .filter(StudentTermResult.id == student_term_result_id)
                .with_for_update()
                .first()
            )
            if not term_result or term_result.student_id != student.id or term_result.computation_run_id != run.id:
                raise ValueError(cls.UNPUBLISHED_RESULT_ERROR)

            if term_result.is_access_blocked:
                raise ValueError(cls.BLOCKED_RESULT_ERROR)

            # 8. Verify SchoolClass exists and belongs to school and session
            school_class = db.session.get(SchoolClass, run.school_class_id)
            if (
                not school_class
                or school_class.school_id != school.id
                or school_class.academic_session_id != session.id
            ):
                raise ValueError(cls.GENERIC_REDEMPTION_ERROR)

            # 9. Reconstruct public report card payload
            report_card_payload = cls._assemble_report_card_payload(
                school=school,
                session=session,
                term=term,
                school_class=school_class,
                student=student,
                run=run,
                term_result=term_result,
            )

            return report_card_payload

        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            logger.exception(
                "Unexpected error during report card download lookup for school_id=%s, term_id=%s, student_id=%s.",
                school_id,
                academic_term_id,
                student_id,
            )
            raise RuntimeError(
                "An unexpected error occurred while processing report card download lookup."
            ) from e

    # =========================================================================
    # Report Card Data Assembly
    # =========================================================================

    @classmethod
    def _assemble_report_card_payload(
        cls,
        school: School,
        session: AcademicSession,
        term: AcademicTerm,
        school_class: SchoolClass,
        student: Student,
        run: ResultComputationRun,
        term_result: StudentTermResult,
    ) -> Dict[str, Any]:
        """
        Assembles a public-safe report card payload from persisted entities:
        - School identity (name, address, email, phone)
        - Student profile (registration number, names)
        - Academic session, term, and class metadata
        - Overall term result summary (scores, average, position, class size, divisor)
        - Subject-by-subject score breakdown with class benchmarks (highest, lowest, average)
        - Psychomotor skill evaluations and rating labels
        - School grading scale
        - Result publication timestamp
        """
        # 1. Compute class-level benchmarks across all non-missing student subject results in this run
        all_run_subject_results = (
            db.session.query(StudentSubjectResult)
            .filter(StudentSubjectResult.computation_run_id == run.id)
            .all()
        )

        # Enforce a single persisted CA/Exam assessment weight split across the entire run
        distinct_weight_pairs = {
            (sr.ca_weight, sr.exam_weight)
            for sr in all_run_subject_results
        }
        if len(distinct_weight_pairs) > 1:
            sorted_pairs = sorted(
                distinct_weight_pairs,
                key=lambda pair: (
                    pair[0] is None,
                    pair[0] if pair[0] is not None else 0,
                    pair[1] is None,
                    pair[1] if pair[1] is not None else 0,
                ),
            )
            raise RuntimeError(
                f"Inconsistent CA/Exam assessment weights detected for computation run {run.id}: "
                f"{sorted_pairs}."
            )

        subject_scores_map: Dict[int, List[int]] = {}
        for sr in all_run_subject_results:
            if not sr.is_score_missing:
                subject_scores_map.setdefault(sr.class_subject_offering_id, []).append(
                    sr.total_score
                )

        subject_stats: Dict[int, Dict[str, Any]] = {}
        for offering_id, score_list in subject_scores_map.items():
            if score_list:
                highest = max(score_list)
                lowest = min(score_list)
                avg_dec = (
                    Decimal(sum(score_list)) / Decimal(len(score_list))
                ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                avg = float(avg_dec)
            else:
                highest = None
                lowest = None
                avg = None

            subject_stats[offering_id] = {
                "highest": highest,
                "lowest": lowest,
                "average": avg,
            }

        # 2. Retrieve student's subject results ordered by class offering display order
        student_subject_results = (
            db.session.query(StudentSubjectResult, Subject, ClassSubjectOffering)
            .join(
                ClassSubjectOffering,
                ClassSubjectOffering.id == StudentSubjectResult.class_subject_offering_id,
            )
            .join(Subject, Subject.id == StudentSubjectResult.subject_id)
            .filter(
                StudentSubjectResult.student_term_result_id == term_result.id,
                StudentSubjectResult.computation_run_id == run.id,
            )
            .order_by(
                ClassSubjectOffering.display_order.asc(),
                ClassSubjectOffering.id.asc(),
            )
            .all()
        )

        serialized_subjects = []
        for sr, subj, offering in student_subject_results:
            stats = subject_stats.get(
                offering.id,
                {
                    "highest": None,
                    "lowest": None,
                    "average": None,
                },
            )

            serialized_subjects.append({
                "subject_name": subj.name,
                "ca_score": sr.ca_score,
                "exam_score": sr.exam_score,
                "total_score": sr.total_score,
                "ca_weight": sr.ca_weight,
                "exam_weight": sr.exam_weight,
                "grade": sr.grade,
                "remark": sr.remark,
                "is_score_missing": sr.is_score_missing,
                "class_highest": stats["highest"],
                "class_lowest": stats["lowest"],
                "class_average": stats["average"],
            })

        # 3. Retrieve student's psychomotor skill evaluations for the term
        psychomotor_rows = (
            db.session.query(StudentPsychomotorEvaluation, PsychomotorSkill)
            .join(
                PsychomotorSkill,
                PsychomotorSkill.id == StudentPsychomotorEvaluation.psychomotor_skill_id,
            )
            .filter(
                StudentPsychomotorEvaluation.student_id == student.id,
                StudentPsychomotorEvaluation.academic_term_id == term.id,
                StudentPsychomotorEvaluation.school_id == school.id,
                PsychomotorSkill.school_id == school.id,
            )
            .order_by(
                func.lower(PsychomotorSkill.name).asc(),
                PsychomotorSkill.id.asc(),
            )
            .all()
        )

        serialized_psychomotor = [
            {
                "skill_name": skill.name,
                "rating": eval_rec.rating,
                "rating_label": StudentPsychomotorEvaluation.RATING_SCALE.get(
                    eval_rec.rating, ""
                ),
            }
            for eval_rec, skill in psychomotor_rows
        ]

        # 4. Retrieve historical computation-run grading scale snapshot
        snapshot_bands = (
            db.session.query(ResultComputationRunGradingBand)
            .filter(ResultComputationRunGradingBand.computation_run_id == run.id)
            .order_by(
                ResultComputationRunGradingBand.display_order.asc(),
                ResultComputationRunGradingBand.id.asc(),
            )
            .all()
        )
        if not snapshot_bands:
            raise RuntimeError(
                f"Data integrity failure: Result computation run {run.id} has no grading scale snapshot records."
            )

        serialized_grading_scale = [
            {
                "grade": band.grade,
                "min_score": band.min_score,
                "max_score": band.max_score,
                "remark": band.remark,
            }
            for band in snapshot_bands
        ]

        # 5. Build final public-safe report payload
        published_at_str = (
            run.published_at.isoformat()
            if hasattr(run.published_at, "isoformat")
            else str(run.published_at)
            if run.published_at
            else None
        )

        full_name_parts = [
            p.strip()
            for p in [student.surname, student.first_name, student.other_name]
            if p and p.strip()
        ]
        full_name = " ".join(full_name_parts)

        return {
            "school": {
                "name": school.name,
                "email": school.email,
                "phone": school.phone,
                "address": school.address,
            },
            "student": {
                "registration_number": student.registration_number,
                "full_name": full_name,
                "surname": student.surname,
                "first_name": student.first_name,
                "other_name": student.other_name,
            },
            "academic_session": {
                "name": session.name,
            },
            "academic_term": {
                "name": term.name,
                "term_number": term.term_number,
            },
            "school_class": {
                "name": f"{school_class.level} {school_class.arm}".strip(),
                "level": school_class.level,
                "arm": school_class.arm,
            },
            "summary": {
                "total_score": term_result.total_score,
                "divisor": term_result.divisor,
                "final_average": (
                    float(term_result.average_score)
                    if term_result.average_score is not None
                    else None
                ),
                "position": term_result.position,
                "class_size": term_result.class_size,
                "subjects_offered": term_result.divisor,
            },
            "subjects": serialized_subjects,
            "psychomotor_evaluations": serialized_psychomotor,
            "grading_scale": serialized_grading_scale,
            "metadata": {
                "published_at": published_at_str,
            },
        }

    # =========================================================================
    # Public Discovery Methods
    # =========================================================================

    @classmethod
    def list_published_terms(cls, school_id: int) -> List[Dict[str, Any]]:
        """
        Public discovery of academic terms with published results for a school.
        - Validates school_id as a positive integer.
        - Verifies the school exists.
        - Resolves terms through their parent academic sessions belonging to the school.
        - Filters only to terms with at least one active, published result computation run.
        - Returns safe public fields: id, name, session_name, term_number.
        - Orders deterministically: AcademicSession.start_date desc, AcademicSession.id desc,
          AcademicTerm.term_number asc, AcademicTerm.id asc.
        """
        cls._validate_pos_int(school_id, "school ID")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        published_run_exists = (
            db.session.query(ResultComputationRun.id)
            .filter(
                ResultComputationRun.school_id == school.id,
                ResultComputationRun.academic_session_id == AcademicSession.id,
                ResultComputationRun.academic_term_id == AcademicTerm.id,
                ResultComputationRun.is_active.is_(True),
                ResultComputationRun.status == ResultComputationRun.STATUS_PUBLISHED,
            )
            .exists()
        )

        rows = (
            db.session.query(
                AcademicTerm.id,
                AcademicTerm.name,
                AcademicSession.name.label("session_name"),
                AcademicTerm.term_number,
            )
            .join(AcademicSession, AcademicTerm.academic_session_id == AcademicSession.id)
            .filter(
                AcademicSession.school_id == school.id,
                published_run_exists,
            )
            .order_by(
                AcademicSession.start_date.desc(),
                AcademicSession.id.desc(),
                AcademicTerm.term_number.asc(),
                AcademicTerm.id.asc(),
            )
            .all()
        )

        return [
            {
                "id": r.id,
                "name": r.name,
                "session_name": r.session_name,
                "term_number": r.term_number,
            }
            for r in rows
        ]

    @classmethod
    def list_published_classes(
        cls, school_id: int, academic_term_id: int
    ) -> List[Dict[str, Any]]:
        """
        Public discovery of school classes with published results for a school and academic term.
        - Validates school_id and academic_term_id as positive integers.
        - Verifies the school exists.
        - Verifies the academic term exists.
        - Resolves the term's academic session and ensures it belongs to the requested school.
        - Returns only classes belonging to that school and session that have an active, published
          result computation run for that exact term and class.
        - Returns safe public fields: id, level, arm.
        - Orders deterministically: canonical level progression, lower(arm), id.
        """
        cls._validate_pos_int(school_id, "school ID")
        cls._validate_pos_int(academic_term_id, "academic term ID")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = term.academic_session or db.session.get(
            AcademicSession, term.academic_session_id
        )
        if not session or session.school_id != school.id:
            raise ValueError("Academic term does not belong to this school.")

        published_run_exists = (
            db.session.query(ResultComputationRun.id)
            .filter(
                ResultComputationRun.school_id == school.id,
                ResultComputationRun.academic_session_id == session.id,
                ResultComputationRun.academic_term_id == term.id,
                ResultComputationRun.school_class_id == SchoolClass.id,
                ResultComputationRun.is_active.is_(True),
                ResultComputationRun.status == ResultComputationRun.STATUS_PUBLISHED,
            )
            .exists()
        )

        level_order_case = case(
            {level: index for index, level in enumerate(SchoolClassService.ALLOWED_LEVELS)},
            value=SchoolClass.level,
            else_=len(SchoolClassService.ALLOWED_LEVELS),
        )

        classes = (
            db.session.query(SchoolClass)
            .filter(
                SchoolClass.school_id == school.id,
                SchoolClass.academic_session_id == session.id,
                published_run_exists,
            )
            .order_by(
                level_order_case,
                func.lower(SchoolClass.arm),
                SchoolClass.id,
            )
            .all()
        )

        return [
            {
                "id": c.id,
                "level": c.level,
                "arm": c.arm,
            }
            for c in classes
        ]
