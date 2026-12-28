from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy import func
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
        Inspects an IntegrityError to determine whether it was caused by a violation
        of the unique constraint uq_student_term_psychomotor_skill.
        """
        orig = getattr(error, "orig", None)
        if orig is not None:
            diag = getattr(orig, "diag", None)
            if diag is not None:
                constraint_name = getattr(diag, "constraint_name", None)
                if constraint_name == cls.UNIQUE_CONSTRAINT_NAME:
                    return True
        return cls.UNIQUE_CONSTRAINT_NAME in str(error).lower()

    @classmethod
    def _validate_evaluator_and_assignment(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> Tuple[User, FormTeacherAssignment]:
        """
        Enforces psychomotor evaluation authorization:
        1. Resolves caller identity and rejects inactive users.
        2. Rejects platform administrators (SUPER_ADMIN) - evaluator role is strictly Form Teacher.
        3. Verifies teacher belongs to target school.
        4. Verifies caller has the active TEACHER role in the target school (rejects PRINCIPAL / ICT_ADMIN).
        5. Verifies caller has enter_psychomotor_scores permission for the target school.
        6. Verifies caller has an active FormTeacherAssignment for (teacher, class, term).
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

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

        # Verify active Form Teacher assignment
        assignment = FormTeacherAssignment.query.filter_by(
            teacher_id=user.id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            is_active=True,
        ).first()

        if not assignment:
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
    ) -> Tuple[School, SchoolClass, AcademicTerm]:
        """
        Validates academic integrity across school, class, term, and session:
        - School exists.
        - School class exists and belongs to the target school.
        - Academic term exists, its session exists, and belongs to the target school.
        - School class and academic term belong to the exact same academic session.
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")
        if school_class.school_id != school_id:
            raise ValueError("School class does not belong to this school.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")
        if session.school_id != school_id:
            raise ValueError("Academic term does not belong to this school.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("School class and academic term must belong to the same academic session.")

        return school, school_class, term

    @classmethod
    def _validate_and_preload_students(
        cls,
        student_ids: Set[int],
        school_id: int,
        school_class_id: int,
        term: AcademicTerm,
    ) -> Dict[int, Student]:
        """
        Validates that every submitted student:
        1. Exists in the database.
        2. Belongs to the target school.
        3. Has a current StudentTermPlacement for the specified academic term and session.
        4. Is placed in the specified school class.
        Performs validation in bounded queries to prevent N+1 overhead.
        """
        students = Student.query.filter(Student.id.in_(list(student_ids))).all()
        students_by_id = {s.id: s for s in students}

        for s_id in student_ids:
            if s_id not in students_by_id:
                raise ValueError(f"Student with ID {s_id} not found.")
            student = students_by_id[s_id]
            if student.school_id != school_id:
                raise ValueError(f"Student with ID {s_id} does not belong to this school.")
            if not student.is_active:
                raise ValueError(f"Cannot evaluate psychomotor skills for inactive student with ID {s_id}.")

        # Query active term placements for all submitted students
        placements = (
            db.session.query(
                StudentEnrollment.student_id,
                StudentTermPlacement.school_class_id,
            )
            .join(
                StudentTermPlacement,
                StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
            )
            .filter(
                StudentEnrollment.student_id.in_(list(student_ids)),
                StudentEnrollment.academic_session_id == term.academic_session_id,
                StudentTermPlacement.academic_term_id == term.id,
                StudentTermPlacement.is_current.is_(True),
            )
            .all()
        )
        placements_by_student = {student_id: class_id for student_id, class_id in placements}

        for s_id in student_ids:
            if s_id not in placements_by_student:
                raise ValueError(
                    f"Student with ID {s_id} does not have a current term placement for this academic term."
                )
            if placements_by_student[s_id] != school_class_id:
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
        1. Exists in the database.
        2. Belongs to the target school.
        3. Is active (rejects inactive skills for evaluation).
        Performs validation in a single bounded query.
        """
        skills = PsychomotorSkill.query.filter(PsychomotorSkill.id.in_(list(skill_ids))).all()
        skills_by_id = {s.id: s for s in skills}

        for skill_id in skill_ids:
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
        cls._validate_id(school_id, "school ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        # Validate authorization
        user, assignment = cls._validate_evaluator_and_assignment(
            calling_user=calling_user,
            school_id=school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        # Validate academic context
        school, school_class, term = cls._validate_academic_context(
            school_id=school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        # 1. Fetch active psychomotor skills for the school (do NOT expose inactive skills)
        active_skills = (
            PsychomotorSkill.query.filter_by(
                school_id=school_id,
                is_active=True,
            )
            .order_by(
                func.lower(PsychomotorSkill.name).asc(),
                PsychomotorSkill.id.asc(),
            )
            .all()
        )

        # 2. Fetch all students currently placed in the class and term
        students = (
            db.session.query(Student)
            .join(StudentEnrollment, StudentEnrollment.student_id == Student.id)
            .join(
                StudentTermPlacement,
                StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
            )
            .filter(
                Student.school_id == school_id,
                Student.is_active.is_(True),
                StudentEnrollment.academic_session_id == term.academic_session_id,
                StudentTermPlacement.academic_term_id == academic_term_id,
                StudentTermPlacement.school_class_id == school_class_id,
                StudentTermPlacement.is_current.is_(True),
            )
            .order_by(
                func.lower(Student.surname).asc(),
                func.lower(Student.first_name).asc(),
                Student.id.asc(),
            )
            .all()
        )

        # Deduplicate students preserving deterministic ordering
        seen_student_ids: Set[int] = set()
        unique_students: List[Student] = []
        for s in students:
            if s.id not in seen_student_ids:
                seen_student_ids.add(s.id)
                unique_students.append(s)

        # 3. Fetch existing evaluations for these placed students in this term
        existing_evaluations_map: Dict[Tuple[int, int], StudentPsychomotorEvaluation] = {}
        if seen_student_ids:
            evaluations = StudentPsychomotorEvaluation.query.filter(
                StudentPsychomotorEvaluation.school_id == school_id,
                StudentPsychomotorEvaluation.academic_term_id == academic_term_id,
                StudentPsychomotorEvaluation.student_id.in_(list(seen_student_ids)),
            ).all()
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

        return {
            "school": school,
            "school_class": school_class,
            "academic_term": term,
            "skills": active_skills,
            "students": students_data,
        }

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

            # 1. Authorize calling user & assignment
            user, assignment = cls._validate_evaluator_and_assignment(
                calling_user=calling_user,
                school_id=school_id,
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
            )

            # 2. Validate academic context
            school, school_class, term = cls._validate_academic_context(
                school_id=school_id,
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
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

                # Validate contextual consistency if provided in row
                if "school_id" in row and row["school_id"] is not None:
                    if row["school_id"] != school_id:
                        raise ValueError(f"school_id in row at index {idx} does not match target school.")
                if "school_class_id" in row and row["school_class_id"] is not None:
                    if row["school_class_id"] != school_class_id:
                        raise ValueError(f"school_class_id in row at index {idx} does not match target class.")
                if "academic_term_id" in row and row["academic_term_id"] is not None:
                    if row["academic_term_id"] != academic_term_id:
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

            # 4. Preload and validate students and their current placements
            cls._validate_and_preload_students(
                student_ids=submitted_student_ids,
                school_id=school_id,
                school_class_id=school_class_id,
                term=term,
            )

            # 5. Preload and validate psychomotor skills (must exist, belong to school, and be active)
            cls._validate_and_preload_skills(
                skill_ids=submitted_skill_ids,
                school_id=school_id,
            )

            # 6. Preload existing evaluations in a single bounded query
            existing_evals = StudentPsychomotorEvaluation.query.filter(
                StudentPsychomotorEvaluation.school_id == school_id,
                StudentPsychomotorEvaluation.academic_term_id == academic_term_id,
                StudentPsychomotorEvaluation.student_id.in_(list(submitted_student_ids)),
                StudentPsychomotorEvaluation.psychomotor_skill_id.in_(list(submitted_skill_ids)),
            ).all()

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
                    eval_rec.school_class_id = school_class_id
                    eval_rec.rating = row["rating"]
                    eval_rec.updated_by = user.id
                    eval_rec.updated_at = current_time
                    # Preserve original entered_by
                    saved_evaluations.append(eval_rec)
                else:
                    # CREATE new evaluation
                    new_eval = StudentPsychomotorEvaluation(
                        school_id=school_id,
                        student_id=row["student_id"],
                        academic_term_id=academic_term_id,
                        school_class_id=school_class_id,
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
            raise ValueError("Failed to save bulk psychomotor evaluations.") from e
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError("Failed to save bulk psychomotor evaluations.") from e
