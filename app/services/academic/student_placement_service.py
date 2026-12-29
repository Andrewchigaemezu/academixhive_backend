from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.result_computation_run import ResultComputationRun
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class StudentPlacementService:
    MOVE_PERMISSION: str = "move_students"

    @classmethod
    def _validate_positive_int(cls, value: Any, field_name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {field_name} is required.")
        return value

    @classmethod
    def _enforce_locked_school_access(cls, user: User, locked_school: School) -> None:
        """
        Reverifies authoritative School ownership/tenant isolation and active-school
        restrictions against the refreshed, locked School instance.
        """
        if AuthorizationService.is_super_admin(user):
            if locked_school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")
            return

        if user.school_id != locked_school.id:
            raise PermissionError("User does not have permission to access resources from another school.")
        if not locked_school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

    @classmethod
    def _revalidate_caller_in_transaction(
        cls,
        actor_id: int,
        locked_school: School,
    ) -> User:
        """
        Refreshes the calling User with populate_existing=True (without acquiring a User or
        UserRole row lock across AcademicSession/AcademicTerm/SchoolClass locks, avoiding
        (User, SchoolClass) AB-BA deadlocks with FormTeacherService and SubjectTeacherService)
        and revalidates active status, school ownership/membership, active-school status,
        and move_students permission against live database state.
        """
        fresh_actor = db.session.get(User, actor_id, populate_existing=True)
        resolved_actor = TargetSchoolResolver.resolve_calling_user(fresh_actor)

        cls._enforce_locked_school_access(user=resolved_actor, locked_school=locked_school)

        if not AuthorizationService.has_permission_for_school(
            user=resolved_actor,
            permission_name=cls.MOVE_PERMISSION,
            school_id=locked_school.id,
        ):
            raise PermissionError("User does not have permission to move students for this school.")

        return resolved_actor

    @classmethod
    def bulk_transfer_students(
        cls,
        calling_user: Union[User, int],
        source_academic_session_id: int,
        source_academic_term_id: int,
        source_school_class_id: int,
        destination_academic_session_id: int,
        destination_academic_term_id: int,
        destination_school_class_id: int,
        student_ids: List[int],
        confirm_score_deletion: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Performs an atomic bulk transfer of students between classes:
        - Source and destination school classes must belong to their respective supplied academic sessions.
        - Same Session + Same Term:
          - Validates that source and target classes differ.
          - Rejects if either source or destination class has an active ResultComputationRun.
          - Sets source StudentTermPlacement to is_current=False.
          - Creates new StudentTermPlacement with is_current=True.
          - Deletes raw StudentSubjectScores for the current term (requires confirm_score_deletion=True if scores exist).
        - Different Term or Different Session:
          - Rejects if destination class has an active ResultComputationRun.
          - Source term historical placement and scores remain untouched.
          - Reuses or creates a StudentEnrollment for the destination session.
          - Creates a new StudentTermPlacement with is_current=True.
          - Rejects if destination term already has a current placement for the student.
        - All operations are executed in a single atomic transaction with deterministic row locking.
        """
        # 1. Validate primitive inputs
        cls._validate_positive_int(source_academic_session_id, "source academic session ID")
        cls._validate_positive_int(source_academic_term_id, "source academic term ID")
        cls._validate_positive_int(source_school_class_id, "source school class ID")
        cls._validate_positive_int(destination_academic_session_id, "destination academic session ID")
        cls._validate_positive_int(destination_academic_term_id, "destination academic term ID")
        cls._validate_positive_int(destination_school_class_id, "destination school class ID")

        if not isinstance(student_ids, list) or len(student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        seen_ids = set()
        for s_id in student_ids:
            cls._validate_positive_int(s_id, "student ID in student_ids")
            if s_id in seen_ids:
                raise ValueError(f"Duplicate student ID {s_id} found in student_ids.")
            seen_ids.add(s_id)

        if confirm_score_deletion is not None and not isinstance(confirm_score_deletion, bool):
            raise ValueError("confirm_score_deletion must be a boolean.")

        try:
            # 2. Resolve caller and school context
            user = TargetSchoolResolver.resolve_calling_user(calling_user)

            source_class = db.session.get(SchoolClass, source_school_class_id)
            if not source_class:
                raise ValueError(f"Source school class with ID {source_school_class_id} not found.")

            target_school = TargetSchoolResolver.resolve_resource_school(
                calling_user=user,
                resource_school_id=source_class.school_id,
            )

            # Enforce move_students permission
            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.MOVE_PERMISSION,
                school_id=target_school.id,
            ):
                raise PermissionError("User does not have permission to move students for this school.")

            # 3. Validate source session and term
            source_session = db.session.get(AcademicSession, source_academic_session_id)
            if not source_session:
                raise ValueError(f"Source academic session with ID {source_academic_session_id} not found.")
            if source_session.school_id != target_school.id:
                raise ValueError("Source academic session does not belong to the authorized school.")

            source_term = db.session.get(AcademicTerm, source_academic_term_id)
            if not source_term:
                raise ValueError(f"Source academic term with ID {source_academic_term_id} not found.")
            if source_term.academic_session_id != source_session.id:
                raise ValueError("Source academic term does not belong to the source academic session.")
            if source_class.academic_session_id != source_session.id:
                raise ValueError("Source school class does not belong to the source academic session.")

            # 4. Validate destination session, term, and class
            dest_session = db.session.get(AcademicSession, destination_academic_session_id)
            if not dest_session:
                raise ValueError(f"Destination academic session with ID {destination_academic_session_id} not found.")
            if dest_session.school_id != target_school.id:
                raise ValueError("Destination academic session does not belong to the authorized school.")

            dest_term = db.session.get(AcademicTerm, destination_academic_term_id)
            if not dest_term:
                raise ValueError(f"Destination academic term with ID {destination_academic_term_id} not found.")
            if dest_term.academic_session_id != dest_session.id:
                raise ValueError("Destination academic term does not belong to the destination academic session.")

            dest_class = db.session.get(SchoolClass, destination_school_class_id)
            if not dest_class:
                raise ValueError(f"Destination school class with ID {destination_school_class_id} not found.")
            if dest_class.school_id != target_school.id:
                raise ValueError("Destination school class does not belong to the authorized school.")
            if dest_class.academic_session_id != dest_session.id:
                raise ValueError("Destination school class does not belong to the destination academic session.")

            is_same_term = (
                source_session.id == dest_session.id
                and source_term.id == dest_term.id
            )

            if is_same_term and source_class.id == dest_class.id:
                raise ValueError("Source and destination classes must be different for a same-term movement.")

            # 5. Canonical lock order:
            # School (FOR SHARE) -> AcademicSession (id ASC, FOR SHARE) ->
            # AcademicTerm (id ASC, FOR SHARE) -> SchoolClass (id ASC, FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )

            # Lock and refresh AcademicSession rows in ascending ID order
            locked_sessions_by_id: Dict[int, AcademicSession] = {}
            for sess_id in sorted({source_session.id, dest_session.id}):
                locked_sess = (
                    db.session.query(AcademicSession)
                    .filter(AcademicSession.id == sess_id)
                    .populate_existing()
                    .with_for_update(read=True)
                    .first()
                )
                if not locked_sess:
                    label = "Source" if sess_id == source_session.id else "Destination"
                    raise ValueError(f"{label} academic session with ID {sess_id} not found.")
                locked_sessions_by_id[sess_id] = locked_sess

            source_session = locked_sessions_by_id[source_session.id]
            dest_session = locked_sessions_by_id[dest_session.id]
            if source_session.school_id != locked_school.id:
                raise ValueError("Source academic session does not belong to the authorized school.")
            if dest_session.school_id != locked_school.id:
                raise ValueError("Destination academic session does not belong to the authorized school.")

            # Lock and refresh AcademicTerm rows in ascending ID order
            locked_terms_by_id: Dict[int, AcademicTerm] = {}
            for t_id in sorted({source_term.id, dest_term.id}):
                locked_term = (
                    db.session.query(AcademicTerm)
                    .filter(AcademicTerm.id == t_id)
                    .populate_existing()
                    .with_for_update(read=True)
                    .first()
                )
                if not locked_term:
                    label = "Source" if t_id == source_term.id else "Destination"
                    raise ValueError(f"{label} academic term with ID {t_id} not found.")
                locked_terms_by_id[t_id] = locked_term

            source_term = locked_terms_by_id[source_term.id]
            dest_term = locked_terms_by_id[dest_term.id]
            if source_term.academic_session_id != source_session.id:
                raise ValueError("Source academic term does not belong to the source academic session.")
            if dest_term.academic_session_id != dest_session.id:
                raise ValueError("Destination academic term does not belong to the destination academic session.")

            # Lock and refresh SchoolClass rows in ascending ID order
            affected_class_ids = sorted({source_class.id, dest_class.id})
            locked_classes_by_id: Dict[int, SchoolClass] = {}
            for c_id in affected_class_ids:
                locked_cls = (
                    db.session.query(SchoolClass)
                    .filter(SchoolClass.id == c_id)
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not locked_cls:
                    raise ValueError(f"School class with ID {c_id} not found.")
                locked_classes_by_id[c_id] = locked_cls

            source_class = locked_classes_by_id[source_class.id]
            dest_class = locked_classes_by_id[dest_class.id]

            if source_class.school_id != locked_school.id:
                raise ValueError("Source school class does not belong to the authorized school.")
            if dest_class.school_id != locked_school.id:
                raise ValueError("Destination school class does not belong to the authorized school.")
            if source_class.academic_session_id != source_session.id:
                raise ValueError("Source school class does not belong to the source academic session.")
            if dest_class.academic_session_id != dest_session.id:
                raise ValueError("Destination school class does not belong to the destination academic session.")

            is_same_term = (
                source_session.id == dest_session.id
                and source_term.id == dest_term.id
            )
            if is_same_term and source_class.id == dest_class.id:
                raise ValueError("Source and destination classes must be different for a same-term movement.")

            # 6. Check active ResultComputationRun
            if is_same_term:
                # Same-term movement: neither source nor destination class may have active computation
                for c_id in affected_class_ids:
                    active_run = (
                        db.session.query(ResultComputationRun)
                        .filter(
                            ResultComputationRun.school_id == locked_school.id,
                            ResultComputationRun.school_class_id == c_id,
                            ResultComputationRun.academic_term_id == source_term.id,
                            ResultComputationRun.is_active.is_(True),
                        )
                        .populate_existing()
                        .with_for_update()
                        .first()
                    )
                    if active_run is not None:
                        role = "Source" if c_id == source_class.id else "Destination"
                        raise ValueError(
                            f"Cannot move students: {role} school class has an active result computation run for this academic term."
                        )
            else:
                # Different term or session: destination class/term must not have active computation
                dest_active_run = (
                    db.session.query(ResultComputationRun)
                    .filter(
                        ResultComputationRun.school_id == locked_school.id,
                        ResultComputationRun.school_class_id == dest_class.id,
                        ResultComputationRun.academic_term_id == dest_term.id,
                        ResultComputationRun.is_active.is_(True),
                    )
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if dest_active_run is not None:
                    raise ValueError(
                        "Cannot transfer students: Destination school class has an active result computation run for this academic term."
                    )

            # 7. Lock student rows in deterministic order
            sorted_student_ids = sorted(student_ids)
            for s_id in sorted_student_ids:
                st = (
                    db.session.query(Student)
                    .filter(Student.id == s_id)
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not st:
                    raise ValueError(f"Student with ID {s_id} not found.")
                if st.school_id != locked_school.id:
                    raise ValueError(f"Student with ID {s_id} does not belong to the authorized school.")
                if not st.is_active:
                    raise ValueError(f"Cannot transfer inactive student with ID {s_id}.")

            # 8. Validate source placements and destination placement invariants
            student_source_data: Dict[int, Dict[str, Any]] = {}
            for s_id in sorted_student_ids:
                # Validate source enrollment
                source_enrollment = (
                    db.session.query(StudentEnrollment)
                    .filter(
                        StudentEnrollment.student_id == s_id,
                        StudentEnrollment.academic_session_id == source_session.id,
                    )
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not source_enrollment:
                    raise ValueError(
                        f"Student with ID {s_id} is not enrolled in the source academic session."
                    )

                # Validate source placement
                source_placement = (
                    db.session.query(StudentTermPlacement)
                    .filter(
                        StudentTermPlacement.student_enrollment_id == source_enrollment.id,
                        StudentTermPlacement.academic_term_id == source_term.id,
                        StudentTermPlacement.is_current.is_(True),
                    )
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not source_placement:
                    raise ValueError(
                        f"Student with ID {s_id} does not have a current placement in the source academic term."
                    )
                if source_placement.school_class_id != source_class.id:
                    raise ValueError(
                        f"Student with ID {s_id} is currently placed in class ID {source_placement.school_class_id}, not the specified source class."
                    )

                # Check destination conflicts for different term/session
                if not is_same_term:
                    dest_current_placement = (
                        db.session.query(StudentTermPlacement)
                        .join(StudentEnrollment, StudentEnrollment.id == StudentTermPlacement.student_enrollment_id)
                        .filter(
                            StudentEnrollment.student_id == s_id,
                            StudentTermPlacement.academic_term_id == dest_term.id,
                            StudentTermPlacement.is_current.is_(True),
                        )
                        .populate_existing()
                        .with_for_update()
                        .first()
                    )
                    if dest_current_placement is not None:
                        if dest_current_placement.school_class_id == dest_class.id:
                            raise ValueError(
                                f"Student with ID {s_id} is already placed in the destination school class for this academic term."
                            )
                        else:
                            raise ValueError(
                                f"Student with ID {s_id} already has a current placement in another class for the destination academic term."
                            )

                student_source_data[s_id] = {
                    "enrollment": source_enrollment,
                    "placement": source_placement,
                }

            # 8b. Protect immutable ScratchCard scope on same-term transfers
            if is_same_term:
                active_cards = (
                    db.session.query(ScratchCard.student_id, ScratchCard.school_class_id)
                    .filter(
                        ScratchCard.school_id == locked_school.id,
                        ScratchCard.student_id.in_(sorted_student_ids),
                        ScratchCard.academic_session_id == source_session.id,
                        ScratchCard.academic_term_id == source_term.id,
                        ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                    )
                    .all()
                )
                if active_cards:
                    blocked_ids = sorted({s_id for s_id, _ in active_cards})
                    ids_str = ", ".join(str(s_id) for s_id in blocked_ids)
                    raise ValueError(
                        f"Cannot move student(s) within the same term while active scratch cards exist "
                        f"for Student ID(s): {ids_str}. Revoke the active scratch card(s) first and "
                        f"issue replacements after the transfer."
                    )

            # 9. Raw score deletion for same-term movement
            # Scope strictly to ClassSubjectOfferings for (source_class.id, source_term.id)
            # and lock only StudentSubjectScore rows in ascending ID order, preserving canonical
            # School -> ... -> SchoolClass -> ResultComputationRun -> ... -> StudentSubjectScore order.
            if is_same_term:
                source_offering_ids = [
                    offering_id
                    for (offering_id,) in db.session.query(ClassSubjectOffering.id)
                    .filter(
                        ClassSubjectOffering.academic_term_id == source_term.id,
                        ClassSubjectOffering.school_class_id == source_class.id,
                    )
                    .all()
                ]
                scores_to_delete = (
                    db.session.query(StudentSubjectScore)
                    .filter(
                        StudentSubjectScore.student_id.in_(sorted_student_ids),
                        StudentSubjectScore.class_subject_offering_id.in_(source_offering_ids),
                    )
                    .order_by(StudentSubjectScore.id.asc())
                    .populate_existing()
                    .with_for_update()
                    .all()
                ) if source_offering_ids else []
                if scores_to_delete:
                    if confirm_score_deletion is not True:
                        raise ValueError(
                            "Existing current-term raw scores will be deleted for the selected student(s). "
                            "Explicit confirmation (confirm_score_deletion=True) is required."
                        )
                    for sc in scores_to_delete:
                        db.session.delete(sc)

            # 10. Perform placement mutations
            today = datetime.now(timezone.utc).date()
            affected_students: List[Dict[str, Any]] = []

            for s_id in student_ids:
                source_enrollment = student_source_data[s_id]["enrollment"]
                source_placement = student_source_data[s_id]["placement"]

                if is_same_term:
                    # Mark current placement is_current = False
                    source_placement.is_current = False
                    db.session.flush()

                    # Create new placement in destination class
                    new_placement = StudentTermPlacement(
                        student_enrollment_id=source_enrollment.id,
                        academic_term_id=source_term.id,
                        school_class_id=dest_class.id,
                        placement_date=today,
                        is_current=True,
                    )
                    db.session.add(new_placement)
                    db.session.flush()

                    affected_students.append({
                        "student_id": s_id,
                        "source_placement_id": source_placement.id,
                        "destination_placement_id": new_placement.id,
                        "destination_enrollment_id": source_enrollment.id,
                        "destination_academic_session_id": dest_session.id,
                        "destination_academic_term_id": dest_term.id,
                        "destination_school_class_id": dest_class.id,
                        "is_current": True,
                    })
                else:
                    # Different term or session
                    if dest_session.id != source_session.id:
                        dest_enrollment = (
                            db.session.query(StudentEnrollment)
                            .filter(
                                StudentEnrollment.student_id == s_id,
                                StudentEnrollment.academic_session_id == dest_session.id,
                            )
                            .populate_existing()
                            .with_for_update()
                            .first()
                        )
                        if not dest_enrollment:
                            dest_enrollment = StudentEnrollment(
                                student_id=s_id,
                                academic_session_id=dest_session.id,
                                enrollment_date=today,
                                status="active",
                            )
                            db.session.add(dest_enrollment)
                            db.session.flush()
                    else:
                        dest_enrollment = source_enrollment

                    new_placement = StudentTermPlacement(
                        student_enrollment_id=dest_enrollment.id,
                        academic_term_id=dest_term.id,
                        school_class_id=dest_class.id,
                        placement_date=today,
                        is_current=True,
                    )
                    db.session.add(new_placement)
                    db.session.flush()

                    affected_students.append({
                        "student_id": s_id,
                        "source_placement_id": source_placement.id,
                        "destination_placement_id": new_placement.id,
                        "destination_enrollment_id": dest_enrollment.id,
                        "destination_academic_session_id": dest_session.id,
                        "destination_academic_term_id": dest_term.id,
                        "destination_school_class_id": dest_class.id,
                        "is_current": True,
                    })

            # Commit atomic transaction
            db.session.commit()

            return {
                "source": {
                    "academic_session_id": source_session.id,
                    "academic_term_id": source_term.id,
                    "school_class_id": source_class.id,
                },
                "destination": {
                    "academic_session_id": dest_session.id,
                    "academic_term_id": dest_term.id,
                    "school_class_id": dest_class.id,
                },
                "students_processed": len(affected_students),
                "affected_students": affected_students,
            }

        except Exception:
            db.session.rollback()
            raise
