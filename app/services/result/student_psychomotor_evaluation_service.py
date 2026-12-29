from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class StudentPsychomotorEvaluationService:
    """
    Service responsible for managing student psychomotor evaluations:
    - Building and retrieving class evaluation sheets for bulk entry
    - Atomic bulk creation and updates of student psychomotor ratings
    - Strict Form Teacher authorization and academic placement enforcement
    """

    PERMISSION_ENTER: str = "enter_psychomotor_scores"
    ACTIVE_ENROLLMENT_STATUS: str = "active"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    UNIQUE_CONSTRAINT_NAME: str = "uq_student_term_psychomotor_skill"
    RATING_MIN: int = 1
    RATING_MAX: int = 4

    # -------------------------------------------------------------------------
    # Internal Validation Helpers
    # -------------------------------------------------------------------------

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _validate_rating(cls, rating: Any, context_str: str = "") -> int:
        if rating is None or isinstance(rating, bool) or not isinstance(rating, int):
            raise ValueError(
                f"rating must be an integer between {cls.RATING_MIN} and {cls.RATING_MAX}{context_str}."
            )
        if rating < cls.RATING_MIN or rating > cls.RATING_MAX:
            raise ValueError(
                f"rating must be between {cls.RATING_MIN} and {cls.RATING_MAX}{context_str}."
            )
        return rating

    @classmethod
    def _is_unique_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by PostgreSQL
        SQLSTATE 23505 on the specific unique constraint uq_student_term_psychomotor_skill.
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
        return constraint_name == cls.UNIQUE_CONSTRAINT_NAME

    @classmethod
    def _precheck_calling_user(cls, calling_user: Union[User, int]) -> int:
        """
        Validates caller identity pre-lock and returns actor user ID.
        Platform administrators are rejected immediately before acquiring academic locks.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if AuthorizationService.is_super_admin(user):
            raise PermissionError("Platform administrators are not permitted to evaluate psychomotor scores.")
        return user.id

    @classmethod
    def _validate_evaluator_and_assignment(
        cls,
        actor_id: int,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> Tuple[User, FormTeacherAssignment]:
        """
        Locks and revalidates the evaluator User (FOR SHARE), their UserRole rows
        (id ASC, FOR SHARE), their school membership, TEACHER role, enter_psychomotor_scores
        permission, and active FormTeacherAssignment (id ASC, FOR SHARE) against
        authoritative database state.
        """
        locked_user = (
            db.session.query(User)
            .filter(User.id == actor_id)
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )
        user = TargetSchoolResolver.resolve_calling_user(locked_user)

        # Lock all role assignments for the actor in deterministic order
        (
            db.session.query(UserRole)
            .filter(UserRole.user_id == user.id)
            .order_by(UserRole.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )

        # Platform administrators cannot act as evaluators
        if AuthorizationService.is_super_admin(user):
            raise PermissionError("Platform administrators are not permitted to evaluate psychomotor scores.")

        # Teacher must belong to the target school
        if user.school_id is None or user.school_id != school_id:
            raise PermissionError("Teacher does not belong to the target school.")

        # Caller must hold the TEACHER role for this school
        has_teacher_role = (
            db.session.query(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                UserRole.user_id == user.id,
                Role.name == "TEACHER",
                UserRole.school_id == school_id,
            )
            .first()
            is not None
        )
        if not has_teacher_role:
            raise PermissionError(
                "User must have the TEACHER role in the target school to evaluate psychomotor scores."
            )

        # Caller must possess enter_psychomotor_scores permission
        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_ENTER,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to enter psychomotor scores for this school.")

        # Lock and verify Form Teacher assignment deterministically with explicit cardinality
        assignments = (
            db.session.query(FormTeacherAssignment)
            .filter(
                FormTeacherAssignment.teacher_id == user.id,
                FormTeacherAssignment.school_class_id == school_class_id,
                FormTeacherAssignment.academic_term_id == academic_term_id,
            )
            .order_by(FormTeacherAssignment.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )
        if len(assignments) > 1:
            raise ValueError(
                "Conflicting form teacher assignments exist for this teacher, class, and academic term."
            )

        assignment = assignments[0] if assignments else None
        if not assignment or not assignment.is_active:
            raise PermissionError(
                "Teacher is not the active form teacher assigned to the specified class and academic term."
            )

        return user, assignment

    @classmethod
    def _validate_academic_context(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
        lock_class_exclusive: bool = False,
    ) -> Tuple[School, SchoolClass, AcademicTerm]:
        """
        Locks and validates academic hierarchy in canonical order:
        School (FOR SHARE) -> AcademicSession (FOR SHARE) ->
        AcademicTerm (FOR SHARE) -> SchoolClass (FOR UPDATE or FOR SHARE).
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        school = ScoreEntryControlLockService.lock_school_shared(school_id)
        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

        # Determine parent session ID without locking AcademicTerm prematurely
        term_session_row = (
            db.session.query(AcademicTerm.academic_session_id)
            .filter(AcademicTerm.id == academic_term_id)
            .first()
        )
        if not term_session_row:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = (
            db.session.query(AcademicSession)
            .filter(AcademicSession.id == term_session_row[0])
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )
        if not session:
            raise ValueError("Associated academic session not found.")

        term = (
            db.session.query(AcademicTerm)
            .filter(AcademicTerm.id == academic_term_id)
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")
        if term.academic_session_id != session.id:
            raise ValueError("Associated academic session not found.")
        if session.school_id != school.id:
            raise ValueError("Academic term does not belong to this school.")

        class_query = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .populate_existing()
        )
        school_class = (
            class_query.with_for_update().first()
            if lock_class_exclusive
            else class_query.with_for_update(read=True).first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")
        if school_class.school_id != school.id:
            raise ValueError("School class does not belong to this school.")
        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("School class and academic term must belong to the same academic session.")

        return school, school_class, term

    @classmethod
    def _resolve_active_enrollments_by_student(
        cls,
        enrollments: List[StudentEnrollment],
    ) -> Dict[int, StudentEnrollment]:
        """
        Maps active enrollments (status == ACTIVE_ENROLLMENT_STATUS) by student_id,
        raising ValueError if conflicting active enrollments exist for a student
        within the same academic session.
        """
        active_enrollment_by_student: Dict[int, StudentEnrollment] = {}
        for enrollment in enrollments:
            if enrollment.status == cls.ACTIVE_ENROLLMENT_STATUS:
                if enrollment.student_id in active_enrollment_by_student:
                    raise ValueError(
                        f"Student with ID {enrollment.student_id} has conflicting active enrollments for this academic session."
                    )
                active_enrollment_by_student[enrollment.student_id] = enrollment
        return active_enrollment_by_student

    @classmethod
    def _validate_and_preload_students(
        cls,
        student_ids: Set[int],
        school_id: int,
        school_class_id: int,
        term: AcademicTerm,
    ) -> Dict[int, Student]:
        """
        Locks and validates submitted students, active session enrollments, and current
        term placements in canonical ascending ID order (Student -> StudentEnrollment ->
        StudentTermPlacement, all FOR SHARE with populate_existing=True).
        """
        sorted_student_ids = sorted(student_ids)

        students = (
            db.session.query(Student)
            .filter(Student.id.in_(sorted_student_ids))
            .order_by(Student.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )
        students_by_id = {s.id: s for s in students}

        for s_id in sorted_student_ids:
            if s_id not in students_by_id:
                raise ValueError(f"Student with ID {s_id} not found.")
            student = students_by_id[s_id]
            if student.school_id != school_id:
                raise ValueError(f"Student with ID {s_id} does not belong to this school.")
            if not student.is_active:
                raise ValueError(f"Cannot evaluate psychomotor skills for inactive student with ID {s_id}.")

        enrollments = (
            db.session.query(StudentEnrollment)
            .filter(
                StudentEnrollment.student_id.in_(sorted_student_ids),
                StudentEnrollment.academic_session_id == term.academic_session_id,
            )
            .order_by(StudentEnrollment.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )
        active_enrollment_by_student = cls._resolve_active_enrollments_by_student(enrollments)

        for s_id in sorted_student_ids:
            if s_id not in active_enrollment_by_student:
                raise ValueError(
                    f"Student with ID {s_id} does not have an active enrollment for this academic session."
                )

        active_enrollment_ids = sorted(e.id for e in active_enrollment_by_student.values())
        placements = (
            db.session.query(StudentTermPlacement)
            .filter(
                StudentTermPlacement.student_enrollment_id.in_(active_enrollment_ids),
                StudentTermPlacement.academic_term_id == term.id,
                StudentTermPlacement.is_current.is_(True),
            )
            .order_by(StudentTermPlacement.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )

        enrollment_to_student = {e.id: e.student_id for e in active_enrollment_by_student.values()}
        placements_by_student: Dict[int, List[StudentTermPlacement]] = {}
        for placement in placements:
            s_id = enrollment_to_student[placement.student_enrollment_id]
            placements_by_student.setdefault(s_id, []).append(placement)

        for s_id in sorted_student_ids:
            student_placements = placements_by_student.get(s_id, [])
            if len(student_placements) == 0:
                raise ValueError(
                    f"Student with ID {s_id} does not have a current term placement for this academic term."
                )
            if len(student_placements) != 1:
                raise ValueError(
                    f"Student with ID {s_id} has conflicting current term placements for this academic term."
                )
            if student_placements[0].school_class_id != school_class_id:
                raise ValueError(
                    f"Student with ID {s_id}'s current class placement does not match the specified school class."
                )

        return students_by_id

    @classmethod
    def _validate_and_preload_skills(
        cls,
        skill_ids: Set[int],
        school_id: int,
    ) -> Dict[int, PsychomotorSkill]:
        """
        Validates that every submitted psychomotor skill:
        1. Exists in the database (locked FOR SHARE in ascending ID order).
        2. Belongs to the target school.
        3. Is active (rejects inactive skills for evaluation).
        Performs validation in a single bounded query.
        """
        sorted_skill_ids = sorted(skill_ids)
        skills = (
            db.session.query(PsychomotorSkill)
            .filter(PsychomotorSkill.id.in_(sorted_skill_ids))
            .order_by(PsychomotorSkill.id.asc())
            .populate_existing()
            .with_for_update(read=True)
            .all()
        )
        skills_by_id = {s.id: s for s in skills}

        for skill_id in sorted_skill_ids:
            if skill_id not in skills_by_id:
                raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")
            skill = skills_by_id[skill_id]
            if skill.school_id != school_id:
                raise ValueError(f"Psychomotor skill with ID {skill_id} does not belong to this school.")
            if not skill.is_active:
                raise ValueError(f"Psychomotor skill with ID {skill_id} is inactive.")

        return skills_by_id

    # -------------------------------------------------------------------------
    # Public Service Operations
    # -------------------------------------------------------------------------

    @classmethod
    def get_psychomotor_evaluation_sheet(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> Dict[str, Any]:
        """
        Retrieves the psychomotor evaluation sheet for a specific class and term:
        - Authenticates calling user via TargetSchoolResolver.
        - Enforces Form Teacher evaluation authorization:
          - Caller must have TEACHER role in the target school.
          - Caller must possess enter_psychomotor_scores permission.
          - Caller must have an active FormTeacherAssignment for the class and term.
          - Disallows SUPER_ADMIN, PRINCIPAL, and ICT_ADMIN.
        - Validates academic context:
          - School, school class, and academic term existence and school matching.
          - School class and academic term share the same academic session.
        - Preloads active psychomotor skills for the school (ordered by name asc, id asc).
          - Inactive skills are never exposed to the Form Teacher.
        - Preloads all students currently placed in the class and term (ordered by surname asc, first_name asc, id asc).
        - Preloads existing StudentPsychomotorEvaluation records for the students in this term.
        - Assembles evaluation sheet in memory with zero N+1 queries.
        """
        try:
            cls._validate_id(school_id, "school ID")
            cls._validate_id(school_class_id, "school class ID")
            cls._validate_id(academic_term_id, "academic term ID")
            actor_id = cls._precheck_calling_user(calling_user)

            # Lock academic hierarchy: School -> AcademicSession -> AcademicTerm -> SchoolClass (all FOR SHARE)
            school, school_class, term = cls._validate_academic_context(
                school_id=school_id,
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
                lock_class_exclusive=False,
            )

            # Transactional actor, role, permission, and FormTeacherAssignment revalidation
            user, assignment = cls._validate_evaluator_and_assignment(
                actor_id=actor_id,
                school_id=school.id,
                school_class_id=school_class.id,
                academic_term_id=term.id,
            )

            # 1. Identify candidate students currently placed in the class and term,
            # then lock and revalidate Student -> StudentEnrollment -> StudentTermPlacement in ascending ID order.
            candidate_student_rows = (
                db.session.query(Student.id)
                .join(StudentEnrollment, StudentEnrollment.student_id == Student.id)
                .join(
                    StudentTermPlacement,
                    StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
                )
                .filter(
                    Student.school_id == school.id,
                    Student.is_active.is_(True),
                    StudentEnrollment.academic_session_id == term.academic_session_id,
                    StudentEnrollment.status == cls.ACTIVE_ENROLLMENT_STATUS,
                    StudentTermPlacement.academic_term_id == term.id,
                    StudentTermPlacement.school_class_id == school_class.id,
                    StudentTermPlacement.is_current.is_(True),
                )
                .all()
            )
            sorted_candidate_ids = sorted({row[0] for row in candidate_student_rows})

            unique_students: List[Student] = []
            seen_student_ids: Set[int] = set()
            if sorted_candidate_ids:
                locked_students = (
                    db.session.query(Student)
                    .filter(Student.id.in_(sorted_candidate_ids))
                    .order_by(Student.id.asc())
                    .populate_existing()
                    .with_for_update(read=True)
                    .all()
                )
                active_students_by_id = {
                    s.id: s
                    for s in locked_students
                    if s.school_id == school.id and s.is_active
                }
                if active_students_by_id:
                    active_student_ids = sorted(active_students_by_id.keys())
                    locked_enrollments = (
                        db.session.query(StudentEnrollment)
                        .filter(
                            StudentEnrollment.student_id.in_(active_student_ids),
                            StudentEnrollment.academic_session_id == term.academic_session_id,
                        )
                        .order_by(StudentEnrollment.id.asc())
                        .populate_existing()
                        .with_for_update(read=True)
                        .all()
                    )
                    active_enrollment_by_student = cls._resolve_active_enrollments_by_student(
                        locked_enrollments
                    )
                    if active_enrollment_by_student:
                        enrollment_ids = sorted(e.id for e in active_enrollment_by_student.values())
                        enrollment_to_student = {
                            e.id: e.student_id for e in active_enrollment_by_student.values()
                        }
                        locked_placements = (
                            db.session.query(StudentTermPlacement)
                            .filter(
                                StudentTermPlacement.student_enrollment_id.in_(enrollment_ids),
                                StudentTermPlacement.academic_term_id == term.id,
                                StudentTermPlacement.is_current.is_(True),
                            )
                            .order_by(StudentTermPlacement.id.asc())
                            .populate_existing()
                            .with_for_update(read=True)
                            .all()
                        )
                        placements_by_student: Dict[int, List[StudentTermPlacement]] = {}
                        for pl in locked_placements:
                            s_id = enrollment_to_student[pl.student_enrollment_id]
                            placements_by_student.setdefault(s_id, []).append(pl)

                        valid_students = []
                        for s_id, pls in placements_by_student.items():
                            if len(pls) == 1 and pls[0].school_class_id == school_class.id:
                                valid_students.append(active_students_by_id[s_id])

                        valid_students.sort(
                            key=lambda s: ((s.surname or "").lower(), (s.first_name or "").lower(), s.id)
                        )
                        unique_students = valid_students
                        seen_student_ids = {s.id for s in valid_students}

            # 2. Lock psychomotor skills for the school in ascending ID order (do NOT expose inactive skills)
            all_skills = (
                db.session.query(PsychomotorSkill)
                .filter(PsychomotorSkill.school_id == school.id)
                .order_by(PsychomotorSkill.id.asc())
                .populate_existing()
                .with_for_update(read=True)
                .all()
            )
            active_skills = sorted(
                [sk for sk in all_skills if sk.is_active],
                key=lambda sk: ((sk.name or "").lower(), sk.id),
            )

            # 3. Lock and fetch existing evaluations for these placed students in ascending ID order
            existing_evaluations_map: Dict[Tuple[int, int], StudentPsychomotorEvaluation] = {}
            if seen_student_ids:
                evaluations = (
                    db.session.query(StudentPsychomotorEvaluation)
                    .filter(
                        StudentPsychomotorEvaluation.school_id == school.id,
                        StudentPsychomotorEvaluation.academic_term_id == term.id,
                        StudentPsychomotorEvaluation.student_id.in_(sorted(seen_student_ids)),
                    )
                    .order_by(StudentPsychomotorEvaluation.id.asc())
                    .populate_existing()
                    .with_for_update(read=True)
                    .all()
                )
                for eval_rec in evaluations:
                    existing_evaluations_map[(eval_rec.student_id, eval_rec.psychomotor_skill_id)] = eval_rec

            # 4. Assemble student evaluation rows in memory
            students_data = []
            for student in unique_students:
                eval_list = []
                for skill in active_skills:
                    eval_rec = existing_evaluations_map.get((student.id, skill.id))
                    eval_list.append({
                        "psychomotor_skill_id": skill.id,
                        "skill_name": skill.name,
                        "rating": eval_rec.rating if eval_rec else None,
                        "evaluation": eval_rec,
                    })
                students_data.append({
                    "student": student,
                    "evaluations": eval_list,
                })

            # Release shared locks cleanly after reading the sheet
            db.session.commit()

            return {
                "school": school,
                "school_class": school_class,
                "academic_term": term,
                "skills": active_skills,
                "students": students_data,
            }
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def bulk_save_psychomotor_evaluations(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
        evaluations: List[dict],
    ) -> List[StudentPsychomotorEvaluation]:
        """
        Performs an atomic bulk create-or-update of student psychomotor evaluations:
        - Authenticates calling user via TargetSchoolResolver.
        - Enforces strict Form Teacher evaluation authorization:
          - Teacher must have active TEACHER role in the target school.
          - Teacher must possess enter_psychomotor_scores permission.
          - Teacher must have an active FormTeacherAssignment for the specified class and term.
          - Disallows SUPER_ADMIN, PRINCIPAL, and ICT_ADMIN from acting as evaluators.
        - Validates academic context:
          - School exists.
          - School class belongs to school.
          - Academic term exists, session belongs to school.
          - Class and term belong to the same session.
        - Pre-validates payload structure:
          - Non-empty list of dicts.
          - Required fields: student_id, psychomotor_skill_id, rating.
          - Validates integer ranges (rating 1-4, IDs > 0).
          - Context fields (school_id, school_class_id, academic_term_id) if supplied must match sheet context.
          - Rejects duplicate (student_id, psychomotor_skill_id) pairs in the batch.
        - Preloads and validates all submitted students:
          - All students must exist in target school.
          - All students must have a current StudentTermPlacement for this academic term and session.
          - Current placement must match specified school_class_id.
        - Preloads and validates all submitted skills:
          - All skills must exist in target school.
          - All skills must be active.
        - Preloads existing evaluations for (student_id, term_id, skill_id) in a bounded query.
        - Upserts in a single atomic transaction:
          - Existing: updates rating, school_class_id, updated_by = user.id, updated_at = now (preserves entered_by).
          - New: creates record with rating, entered_by = user.id, updated_by = NULL.
        - Database unique constraint uq_student_term_psychomotor_skill enforces concurrency safety.
        - On any failure: entire transaction is rolled back; raises ValueError or PermissionError.
        - Commits once on success and returns saved records preserving submission order.
        """
        try:
            cls._validate_id(school_id, "school ID")
            cls._validate_id(school_class_id, "school class ID")
            cls._validate_id(academic_term_id, "academic term ID")
            actor_id = cls._precheck_calling_user(calling_user)

            # 1. Acquire canonical academic locks:
            # School (FOR SHARE) -> AcademicSession (FOR SHARE) ->
            # AcademicTerm (FOR SHARE) -> SchoolClass (FOR UPDATE)
            school, school_class, term = cls._validate_academic_context(
                school_id=school_id,
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
                lock_class_exclusive=True,
            )

            # 2. Transactional actor, role, permission, and FormTeacherAssignment revalidation
            user, assignment = cls._validate_evaluator_and_assignment(
                actor_id=actor_id,
                school_id=school.id,
                school_class_id=school_class.id,
                academic_term_id=term.id,
            )

            # 3. Validate evaluations payload structure
            if not isinstance(evaluations, list) or len(evaluations) == 0:
                raise ValueError("evaluations must be a non-empty list.")

            allowed_keys = {
                "student_id",
                "psychomotor_skill_id",
                "rating",
                "school_id",
                "school_class_id",
                "academic_term_id",
            }
            required_keys = ("student_id", "psychomotor_skill_id", "rating")

            seen_pairs: Set[Tuple[int, int]] = set()
            validated_rows = []
            submitted_student_ids: Set[int] = set()
            submitted_skill_ids: Set[int] = set()

            for idx, row in enumerate(evaluations):
                if not isinstance(row, dict):
                    raise ValueError(f"Evaluation row at index {idx} must be a valid JSON object.")

                disallowed = [k for k in row if k not in allowed_keys]
                if disallowed:
                    raise ValueError(
                        f"Fields not allowed in evaluation row at index {idx}: {', '.join(sorted(disallowed))}"
                    )

                for field in required_keys:
                    if field not in row:
                        raise ValueError(f"{field} is required in evaluation row at index {idx}.")
                    if row[field] is None:
                        raise ValueError(f"{field} cannot be null in evaluation row at index {idx}.")

                # Validate optional contextual IDs strictly before comparing
                if "school_id" in row and row["school_id"] is not None:
                    row_school_id = cls._validate_id(row["school_id"], f"school ID at index {idx}")
                    if row_school_id != school_id:
                        raise ValueError(f"school_id in row at index {idx} does not match target school.")
                if "school_class_id" in row and row["school_class_id"] is not None:
                    row_class_id = cls._validate_id(row["school_class_id"], f"school class ID at index {idx}")
                    if row_class_id != school_class_id:
                        raise ValueError(f"school_class_id in row at index {idx} does not match target class.")
                if "academic_term_id" in row and row["academic_term_id"] is not None:
                    row_term_id = cls._validate_id(row["academic_term_id"], f"academic term ID at index {idx}")
                    if row_term_id != academic_term_id:
                        raise ValueError(f"academic_term_id in row at index {idx} does not match target academic term.")

                student_id = cls._validate_id(row["student_id"], f"student ID at index {idx}")
                skill_id = cls._validate_id(row["psychomotor_skill_id"], f"psychomotor skill ID at index {idx}")
                rating = cls._validate_rating(row["rating"], f" in row at index {idx}")

                pair = (student_id, skill_id)
                if pair in seen_pairs:
                    raise ValueError(
                        f"Duplicate evaluation entry for student ID {student_id} and psychomotor skill ID {skill_id} in batch."
                    )
                seen_pairs.add(pair)
                submitted_student_ids.add(student_id)
                submitted_skill_ids.add(skill_id)

                validated_rows.append({
                    "student_id": student_id,
                    "psychomotor_skill_id": skill_id,
                    "rating": rating,
                })

            # 4. Lock and validate students, active enrollments, and current placements
            cls._validate_and_preload_students(
                student_ids=submitted_student_ids,
                school_id=school.id,
                school_class_id=school_class.id,
                term=term,
            )

            # 5. Lock and validate psychomotor skills (must exist, belong to school, and be active)
            cls._validate_and_preload_skills(
                skill_ids=submitted_skill_ids,
                school_id=school.id,
            )

            # 6. Lock and preload existing evaluations in deterministic ascending ID order
            existing_evals = (
                db.session.query(StudentPsychomotorEvaluation)
                .filter(
                    StudentPsychomotorEvaluation.school_id == school.id,
                    StudentPsychomotorEvaluation.academic_term_id == term.id,
                    StudentPsychomotorEvaluation.student_id.in_(sorted(submitted_student_ids)),
                    StudentPsychomotorEvaluation.psychomotor_skill_id.in_(sorted(submitted_skill_ids)),
                )
                .order_by(StudentPsychomotorEvaluation.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )

            existing_evals_map = {
                (e.student_id, e.psychomotor_skill_id): e
                for e in existing_evals
            }

            # 7. Perform atomic creates and updates
            current_time = datetime.now(timezone.utc)
            saved_evaluations: List[StudentPsychomotorEvaluation] = []

            for row in validated_rows:
                key = (row["student_id"], row["psychomotor_skill_id"])
                if key in existing_evals_map:
                    # UPDATE existing evaluation
                    eval_rec = existing_evals_map[key]
                    eval_rec.school_class_id = school_class.id
                    eval_rec.rating = row["rating"]
                    eval_rec.updated_by = user.id
                    eval_rec.updated_at = current_time
                    # Preserve original entered_by
                    saved_evaluations.append(eval_rec)
                else:
                    # CREATE new evaluation
                    new_eval = StudentPsychomotorEvaluation(
                        school_id=school.id,
                        student_id=row["student_id"],
                        academic_term_id=term.id,
                        school_class_id=school_class.id,
                        psychomotor_skill_id=row["psychomotor_skill_id"],
                        rating=row["rating"],
                        entered_by=user.id,
                        updated_by=None,
                        created_at=current_time,
                    )
                    db.session.add(new_eval)
                    saved_evaluations.append(new_eval)

            db.session.commit()
            return saved_evaluations

        except IntegrityError as e:
            db.session.rollback()
            if cls._is_unique_violation(e):
                raise ValueError(
                    "A duplicate psychomotor evaluation already exists for this student, term, and skill."
                ) from e
            raise
        except Exception:
            db.session.rollback()
            raise
