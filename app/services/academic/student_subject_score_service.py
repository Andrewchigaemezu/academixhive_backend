from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple, Union

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.result_configuration_service import ResultConfigurationService
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService

_UNSET = object()


class StudentSubjectScoreService:
    ENTER_PERMISSION: str = "enter_scores"
    VIEW_PERMISSION: str = "view_score_sheets"
    UNIQUE_SCORE_CONSTRAINT_NAME: str = "uq_student_subject_score_student_offering"

    # -------------------------------------------------------------------------
    # Internal Validation Helpers
    # -------------------------------------------------------------------------

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _validate_ca_score(cls, score: Any, max_ca: int = 40) -> int:
        if score is None or isinstance(score, bool) or not isinstance(score, int):
            raise ValueError(f"ca_score must be an integer between 0 and {max_ca}.")
        if score < 0 or score > max_ca:
            raise ValueError(f"ca_score must be between 0 and {max_ca}.")
        return score

    @classmethod
    def _validate_exam_score(cls, score: Any, max_exam: int = 60) -> int:
        if score is None or isinstance(score, bool) or not isinstance(score, int):
            raise ValueError(f"exam_score must be an integer between 0 and {max_exam}.")
        if score < 0 or score > max_exam:
            raise ValueError(f"exam_score must be between 0 and {max_exam}.")
        return score

    @classmethod
    def _resolve_calling_user(cls, calling_user: Union[User, int]) -> User:
        return TargetSchoolResolver.resolve_calling_user(calling_user)

    @classmethod
    def _check_suspension(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> None:
        """
        Validates whether score entry is suspended globally or for the class/term.
        Raises ValueError if suspended.
        """
        is_suspended, scope, suspension = ScoreEntrySuspensionService.is_score_entry_suspended(
            school_id=school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )
        if is_suspended:
            scope_str = (
                "globally for this school"
                if scope == ScoreEntrySuspension.SCOPE_GLOBAL
                else "for this class and term"
            )
            msg = f"Score entry is suspended {scope_str}."
            if suspension and suspension.reason:
                msg = f"{msg} Reason: {suspension.reason}"
            raise ValueError(msg)

    @classmethod
    def _check_computation_lock(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> None:
        """
        Validates whether score entry or modification is locked due to an active
        ResultComputationRun in COMPUTED or PUBLISHED status for this school, class, and term.
        Raises ValueError if locked, explaining that results have already been computed or
        published and that an authorized unlock is required before scores can be modified.
        """
        ResultComputationService.check_score_mutation_lock(
            school_id=school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

    @classmethod
    def _is_unique_score_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a violation
        of the specific unique constraint `uq_student_subject_score_student_offering`.
        """
        orig = getattr(error, "orig", None)
        if orig is not None:
            diag = getattr(orig, "diag", None)
            if diag is not None:
                constraint_name = getattr(diag, "constraint_name", None)
                if constraint_name == cls.UNIQUE_SCORE_CONSTRAINT_NAME:
                    return True

        return cls.UNIQUE_SCORE_CONSTRAINT_NAME in str(error).lower()

    @classmethod
    def _validate_offering(cls, class_subject_offering_id: int) -> Tuple[ClassSubjectOffering, int]:
        cls._validate_id(class_subject_offering_id, "class subject offering ID")
        offering = db.session.get(ClassSubjectOffering, class_subject_offering_id)
        if not offering:
            raise ValueError(f"Class subject offering with ID {class_subject_offering_id} not found.")
        if not offering.is_active:
            raise ValueError("Class subject offering is inactive.")

        school_class = db.session.get(SchoolClass, offering.school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {offering.school_class_id} not found.")

        subject = db.session.get(Subject, offering.subject_id)
        if not subject:
            raise ValueError(f"Subject with ID {offering.subject_id} not found.")
        if not subject.is_active:
            raise ValueError("Subject is inactive.")

        term = db.session.get(AcademicTerm, offering.academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {offering.academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        school_id = school_class.school_id
        if subject.school_id != school_id:
            raise ValueError("Subject and school class must belong to the same school.")
        if session.school_id != school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Class subject offering has mismatched class and term academic sessions.")

        return offering, school_id

    @classmethod
    def _validate_student_placement(
        cls,
        student_id: int,
        offering: ClassSubjectOffering,
        school_id: int,
    ) -> Student:
        cls._validate_id(student_id, "student ID")
        student = db.session.get(Student, student_id)
        if not student:
            raise ValueError(f"Student with ID {student_id} not found.")
        if student.school_id != school_id:
            raise ValueError("Student does not belong to the same school as the offering.")
        if not student.is_active:
            raise ValueError(f"Cannot enter score for inactive student with ID {student_id}.")

        term = db.session.get(AcademicTerm, offering.academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {offering.academic_term_id} not found.")

        placement = (
            db.session.query(StudentTermPlacement)
            .join(
                StudentEnrollment,
                StudentEnrollment.id == StudentTermPlacement.student_enrollment_id,
            )
            .filter(
                StudentEnrollment.student_id == student.id,
                StudentEnrollment.academic_session_id == term.academic_session_id,
                StudentTermPlacement.academic_term_id == offering.academic_term_id,
                StudentTermPlacement.is_current.is_(True),
            )
            .first()
        )
        if not placement:
            raise ValueError("Student does not have a current term placement for this academic term.")
        if placement.school_class_id != offering.school_class_id:
            raise ValueError("Student's current class placement does not match the class subject offering.")

        return student

    @classmethod
    def _validate_teacher_and_assignment(
        cls,
        user: User,
        offering: ClassSubjectOffering,
        school_id: int,
    ) -> SubjectTeacherAssignment:
        if user.school_id != school_id:
            raise PermissionError("Teacher does not belong to the same school as the class subject offering.")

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
            raise PermissionError("User must be an active teacher with the TEACHER role to enter scores.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.ENTER_PERMISSION,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to enter scores for this school.")

        assignment = SubjectTeacherAssignment.query.filter_by(
            subject_id=offering.subject_id,
            school_class_id=offering.school_class_id,
            academic_term_id=offering.academic_term_id,
            is_active=True,
        ).first()

        if not assignment:
            raise PermissionError(
                "No active subject teacher assignment found for this subject, class, and term."
            )

        if assignment.teacher_id != user.id:
            raise PermissionError(
                "Authenticated teacher is not the assigned teacher for this subject, class, and term."
            )

        return assignment

    @classmethod
    def _can_view_score(
        cls,
        user: User,
        school_id: int,
        school_class_id: int,
        subject_id: int,
        academic_term_id: int,
    ) -> bool:
        """
        Determines whether the authenticated user may view a specific score based on:
        the score's class, subject, academic term, school, and user's role/permission.
        - For school administrators (SUPER_ADMIN, ICT_ADMIN, PRINCIPAL) with valid
          view_score_sheets permission, allow school-wide access within their authorized school.
        - For a TEACHER, requires:
          - active TEACHER role in that school
          - view_score_sheets permission
          - an active SubjectTeacherAssignment matching the score's exact subject + class + academic term
          - assignment.teacher_id == authenticated user's id
        - Does not allow an unrelated teacher to view the score simply because they have view_score_sheets.
        - Preserves existing school boundary and SUPER_ADMIN handling.
        """
        is_super_admin = AuthorizationService.is_super_admin(user)

        if not is_super_admin and user.school_id != school_id:
            return False

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.VIEW_PERMISSION,
            school_id=school_id,
        ):
            return False

        if is_super_admin:
            return True

        user_roles = {
            role_name
            for (role_name,) in (
                db.session.query(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .filter(
                    UserRole.user_id == user.id,
                    UserRole.school_id == school_id,
                )
                .all()
            )
        }

        # School administrators with view_score_sheets permission have school-wide access
        if user_roles & {"ICT_ADMIN", "PRINCIPAL"}:
            return True

        # For a TEACHER, require active assignment matching exact subject + class + term
        if "TEACHER" in user_roles:
            assignment = (
                db.session.query(SubjectTeacherAssignment.id)
                .filter(
                    SubjectTeacherAssignment.teacher_id == user.id,
                    SubjectTeacherAssignment.subject_id == subject_id,
                    SubjectTeacherAssignment.school_class_id == school_class_id,
                    SubjectTeacherAssignment.academic_term_id == academic_term_id,
                    SubjectTeacherAssignment.is_active.is_(True),
                )
                .first()
            )
            return assignment is not None

        return False

    # -------------------------------------------------------------------------
    # Core Public Methods
    # -------------------------------------------------------------------------

    @classmethod
    def create_score(
        cls,
        calling_user: Union[User, int],
        student_id: int,
        class_subject_offering_id: int,
        ca_score: int,
        exam_score: int,
    ) -> StudentSubjectScore:
        """
        Creates a new student subject score:
        - Requires and validates calling user (must be an active TEACHER with enter_scores permission)
        - Validates student exists and belongs to the same school as the offering
        - Validates class subject offering exists and its components (subject, class, term, session) are valid
        - Verifies student's current StudentTermPlacement in the offering's term belongs to the offering's class and session
        - Verifies an active SubjectTeacherAssignment exists for the offering and matches the calling user
        - Rejects unauthorized users (e.g. ICT_ADMIN, PRINCIPAL, or unassigned teachers)
        - Resolves effective CA/Exam weights under School shared lock (default 40/60)
        - Validates CA score (0..ca_weight) and Exam score (0..exam_weight), total <= 100
        - Rejects duplicate score creation for the same student and class subject offering
        - Sets entered_by to the calling user and updated_by to NULL
        - Commits once on success and rolls back on failure
        """
        try:
            user = cls._resolve_calling_user(calling_user)
            offering, school_id = cls._validate_offering(class_subject_offering_id)
            cls._validate_teacher_and_assignment(user, offering, school_id)

            cls._check_computation_lock(
                school_id=school_id,
                school_class_id=offering.school_class_id,
                academic_term_id=offering.academic_term_id,
            )
            ca_weight, exam_weight = ResultConfigurationService.get_effective_weights(school_id)

            student = cls._validate_student_placement(student_id, offering, school_id)
            cls._check_suspension(school_id, offering.school_class_id, offering.academic_term_id)

            validated_ca = cls._validate_ca_score(ca_score, ca_weight)
            validated_exam = cls._validate_exam_score(exam_score, exam_weight)
            if validated_ca + validated_exam > 100:
                raise ValueError("Combined CA and Exam score cannot exceed 100.")

            existing_score = StudentSubjectScore.query.filter_by(
                student_id=student.id,
                class_subject_offering_id=offering.id,
            ).first()
            if existing_score:
                raise ValueError(
                    "A score record already exists for this student and class subject offering."
                )

            score = StudentSubjectScore(
                student_id=student.id,
                class_subject_offering_id=offering.id,
                ca_score=validated_ca,
                exam_score=validated_exam,
                entered_by=user.id,
                updated_by=None,
            )
            db.session.add(score)
            db.session.flush()

            audit = StudentSubjectScoreAudit(
                school_id=school_id,
                student_subject_score_id=score.id,
                student_id=student.id,
                class_subject_offering_id=offering.id,
                action=StudentSubjectScoreAudit.ACTION_CREATE,
                old_ca_score=None,
                old_exam_score=None,
                new_ca_score=validated_ca,
                new_exam_score=validated_exam,
                changed_by=user.id,
                source="SINGLE_ENTRY",
            )
            db.session.add(audit)

            db.session.commit()
            return score
        except IntegrityError as e:
            db.session.rollback()
            if cls._is_unique_score_violation(e):
                raise ValueError(
                    "A score record already exists for this student and class subject offering."
                ) from e
            raise ValueError("Failed to create student subject score.") from e
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError("Failed to create student subject score.") from e

    @classmethod
    def update_score(
        cls,
        calling_user: Union[User, int],
        score_id: int,
        ca_score: Any = _UNSET,
        exam_score: Any = _UNSET,
        **kwargs: Any,
    ) -> StudentSubjectScore:
        """
        Updates an existing student subject score:
        - Disallows changing student_id, class_subject_offering_id, or entered_by
        - Requires at least one field (ca_score or exam_score) to update
        - Validates updated values against effective school (ca_weight, exam_weight) under shared school lock
        - Sets updated_by to the authenticated user and updates updated_at
        - Commits once on success and rolls back on failure
        """
        try:
            user = cls._resolve_calling_user(calling_user)
            cls._validate_id(score_id, "score ID")

            if kwargs:
                disallowed = ", ".join(sorted(kwargs.keys()))
                raise ValueError(f"Fields not allowed to change: {disallowed}")

            if ca_score is _UNSET and exam_score is _UNSET:
                raise ValueError("At least one field (ca_score or exam_score) must be provided for update.")

            score = db.session.get(StudentSubjectScore, score_id)
            if not score:
                raise ValueError(f"Student subject score with ID {score_id} not found.")

            offering, school_id = cls._validate_offering(score.class_subject_offering_id)
            cls._validate_teacher_and_assignment(user, offering, school_id)

            # 1. Lock School (SHARE) -> SchoolClass (UPDATE) -> ResultComputationRun (UPDATE)
            cls._check_computation_lock(
                school_id=school_id,
                school_class_id=offering.school_class_id,
                academic_term_id=offering.academic_term_id,
            )
            ca_weight, exam_weight = ResultConfigurationService.get_effective_weights(school_id)

            # 2. Reload and lock the score row with row-level lock (FOR UPDATE) after class lock
            locked_score = (
                db.session.query(StudentSubjectScore)
                .filter(StudentSubjectScore.id == score_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not locked_score:
                raise ValueError(f"Student subject score with ID {score_id} not found.")
            score = locked_score

            old_ca = score.ca_score
            old_exam = score.exam_score

            student = db.session.get(Student, score.student_id)
            if not student or not student.is_active:
                raise ValueError(f"Cannot update score for inactive student with ID {score.student_id}.")

            cls._check_suspension(school_id, offering.school_class_id, offering.academic_term_id)

            if ca_score is not _UNSET:
                new_ca = cls._validate_ca_score(ca_score, ca_weight)
            else:
                new_ca = old_ca

            if exam_score is not _UNSET:
                new_exam = cls._validate_exam_score(exam_score, exam_weight)
            else:
                new_exam = old_exam

            if new_ca + new_exam > 100:
                raise ValueError("Combined CA and Exam score cannot exceed 100.")

            is_no_op = (
                old_ca == new_ca
                and old_exam == new_exam
            )

            if not is_no_op:
                score.ca_score = new_ca
                score.exam_score = new_exam
                score.updated_by = user.id
                score.updated_at = datetime.now(timezone.utc)
                audit = StudentSubjectScoreAudit(
                    school_id=school_id,
                    student_subject_score_id=score.id,
                    student_id=score.student_id,
                    class_subject_offering_id=offering.id,
                    action=StudentSubjectScoreAudit.ACTION_UPDATE,
                    old_ca_score=old_ca,
                    old_exam_score=old_exam,
                    new_ca_score=new_ca,
                    new_exam_score=new_exam,
                    changed_by=user.id,
                    source="SINGLE_ENTRY",
                )
                db.session.add(audit)

            db.session.commit()
            return score
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError("Failed to update student subject score.") from e

    @classmethod
    def get_score(
        cls,
        calling_user: Union[User, int],
        score_id: int,
    ) -> StudentSubjectScore:
        """
        Retrieves a single student subject score by ID:
        - Validates calling user
        - Enforces school scope matching calling user's school
        - Verifies user has permission to view score-entry data for that school
        - Prevents exposing another school's score
        """
        user = cls._resolve_calling_user(calling_user)
        cls._validate_id(score_id, "score ID")

        score = db.session.get(StudentSubjectScore, score_id)
        if not score:
            raise ValueError(f"Student subject score with ID {score_id} not found.")

        offering = db.session.get(ClassSubjectOffering, score.class_subject_offering_id)
        if not offering:
            raise ValueError("Associated class subject offering not found.")

        school_class = db.session.get(SchoolClass, offering.school_class_id)
        if not school_class:
            raise ValueError("Associated school class not found.")

        school_id = school_class.school_id

        # Enforce school scope
        if user.school_id != school_id:
            if not AuthorizationService.is_super_admin(user):
                raise PermissionError("User does not have access to scores from another school.")

        # Enforce specific-score visibility check
        if not cls._can_view_score(
            user=user,
            school_id=school_id,
            school_class_id=offering.school_class_id,
            subject_id=offering.subject_id,
            academic_term_id=offering.academic_term_id,
        ):
            raise PermissionError("User does not have permission to view this score.")

        return score

    @classmethod
    def list_scores(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        student_id: Optional[int] = None,
        class_subject_offering_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
    ) -> List[StudentSubjectScore]:
        """
        Lists current score records with optional domain filters:
        - Enforces school boundary:
          - SUPER_ADMIN: explicit school_id required, cross-school access permitted
          - School-bound user: scoped strictly to own school (rejects foreign school_id)
        - Enforces permission to view score-entry data for that school
        - For PRINCIPAL/ICT_ADMIN or other authorized school-wide administrative users, retains
          school-wide listing behavior
        - For TEACHER users, restricts the query to score records whose class + subject + academic
          term has an active SubjectTeacherAssignment for that teacher
        - Validates all supplied filter parameters against that school scope
        - Returns scores in a deterministic order
        """
        user = cls._resolve_calling_user(calling_user)
        is_super = AuthorizationService.is_super_admin(user)

        if is_super:
            if (
                school_id is None
                or isinstance(school_id, bool)
                or not isinstance(school_id, int)
                or school_id <= 0
            ):
                raise ValueError("Target school_id is required for platform administrators.")
            resolved_school_id = school_id
        else:
            if user.school_id is None:
                raise PermissionError("User is not associated with any school.")
            if school_id is not None:
                if isinstance(school_id, bool) or not isinstance(school_id, int) or school_id <= 0:
                    raise ValueError("Valid school ID is required.")
                if school_id != user.school_id:
                    raise PermissionError("Cannot access or operate on another school.")
            resolved_school_id = user.school_id

        school = db.session.get(School, resolved_school_id)
        if not school:
            raise ValueError(f"School with ID {resolved_school_id} not found.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.VIEW_PERMISSION,
            school_id=resolved_school_id,
        ):
            raise PermissionError("User does not have permission to view scores for this school.")

        user_roles = {
            role_name
            for (role_name,) in (
                db.session.query(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .filter(
                    UserRole.user_id == user.id,
                    UserRole.school_id == resolved_school_id,
                )
                .all()
            )
        }

        is_admin = is_super or bool(user_roles & {"ICT_ADMIN", "PRINCIPAL"})
        is_teacher = "TEACHER" in user_roles

        if not is_admin and not is_teacher:
            raise PermissionError("User does not have permission to view scores for this school.")

        # Validate filter references
        if student_id is not None:
            cls._validate_id(student_id, "student ID")
            student = db.session.get(Student, student_id)
            if not student:
                raise ValueError(f"Student with ID {student_id} not found.")
            if student.school_id != resolved_school_id:
                raise ValueError("Student does not belong to this school.")

        if class_subject_offering_id is not None:
            cls._validate_id(class_subject_offering_id, "class subject offering ID")
            offering = db.session.get(ClassSubjectOffering, class_subject_offering_id)
            if not offering:
                raise ValueError(
                    f"Class subject offering with ID {class_subject_offering_id} not found."
                )
            offering_class = db.session.get(SchoolClass, offering.school_class_id)
            if not offering_class or offering_class.school_id != resolved_school_id:
                raise ValueError("Class subject offering does not belong to this school.")

            if school_class_id is not None and offering.school_class_id != school_class_id:
                raise ValueError("Class subject offering does not belong to the specified class.")
            if academic_term_id is not None and offering.academic_term_id != academic_term_id:
                raise ValueError("Class subject offering does not belong to the specified term.")

        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
            school_class = db.session.get(SchoolClass, school_class_id)
            if not school_class:
                raise ValueError(f"School class with ID {school_class_id} not found.")
            if school_class.school_id != resolved_school_id:
                raise ValueError("School class does not belong to this school.")

        if academic_term_id is not None:
            cls._validate_id(academic_term_id, "academic term ID")
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            session = db.session.get(AcademicSession, term.academic_session_id)
            if not session or session.school_id != resolved_school_id:
                raise ValueError("Academic term does not belong to this school.")

        # Base query joined through offering and school class to guarantee school boundary
        query = (
            StudentSubjectScore.query.join(
                ClassSubjectOffering,
                ClassSubjectOffering.id == StudentSubjectScore.class_subject_offering_id,
            )
            .join(SchoolClass, SchoolClass.id == ClassSubjectOffering.school_class_id)
            .filter(SchoolClass.school_id == resolved_school_id)
        )

        # For TEACHER users, restrict query to score records whose class + subject + term
        # has an active SubjectTeacherAssignment for that teacher
        if not is_admin and is_teacher:
            query = query.join(
                SubjectTeacherAssignment,
                (SubjectTeacherAssignment.subject_id == ClassSubjectOffering.subject_id)
                & (SubjectTeacherAssignment.school_class_id == ClassSubjectOffering.school_class_id)
                & (SubjectTeacherAssignment.academic_term_id == ClassSubjectOffering.academic_term_id)
                & (SubjectTeacherAssignment.teacher_id == user.id)
                & (SubjectTeacherAssignment.is_active.is_(True)),
            )

        if student_id is not None:
            query = query.filter(StudentSubjectScore.student_id == student_id)

        if class_subject_offering_id is not None:
            query = query.filter(
                StudentSubjectScore.class_subject_offering_id == class_subject_offering_id
            )

        if school_class_id is not None:
            query = query.filter(ClassSubjectOffering.school_class_id == school_class_id)

        if academic_term_id is not None:
            query = query.filter(ClassSubjectOffering.academic_term_id == academic_term_id)

        return query.order_by(
            ClassSubjectOffering.academic_term_id.asc(),
            ClassSubjectOffering.school_class_id.asc(),
            StudentSubjectScore.class_subject_offering_id.asc(),
            StudentSubjectScore.student_id.asc(),
            StudentSubjectScore.id.asc(),
        ).all()

    # -------------------------------------------------------------------------
    # Score-Sheet Retrieval Rule
    # -------------------------------------------------------------------------

    @classmethod
    def get_score_sheet(
        cls,
        calling_user: Union[User, int],
        class_subject_offering_id: int,
    ) -> dict:
        """
        Retrieves a full score-sheet for a specific class subject offering:
        - Resolves caller using _resolve_calling_user
        - Validate offering using _validate_offering
        - Enforces score-sheet viewing rules:
          - Teacher must have active SubjectTeacherAssignment matching offering
          - School admin must have view_score_sheets permission for the school
          - SUPER_ADMIN has platform-wide authority
        - Determines class, subject, term, session, and school from offering
        - Retrieves all students who have a current StudentTermPlacement for the offering's
          exact academic term and school class, using enrollment/session relationship rules
        - Left-joins existing StudentSubjectScore records for this exact offering
        - Returns one row for every eligible current student
        - Serializes existing scores; missing scores are represented as None (score: null)
        - Uses deterministic ordering (surname, first_name, id)
        """
        user = cls._resolve_calling_user(calling_user)
        offering, school_id = cls._validate_offering(class_subject_offering_id)

        # Enforce school scope
        if user.school_id != school_id and not AuthorizationService.is_super_admin(user):
            raise PermissionError("User does not have access to scores from another school.")

        # Enforce specific offering view authorization
        if not cls._can_view_score(
            user=user,
            school_id=school_id,
            school_class_id=offering.school_class_id,
            subject_id=offering.subject_id,
            academic_term_id=offering.academic_term_id,
        ):
            raise PermissionError("User does not have permission to view score sheet for this offering.")

        term = db.session.get(AcademicTerm, offering.academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {offering.academic_term_id} not found.")

        rows = (
            db.session.query(Student, StudentSubjectScore)
            .join(StudentEnrollment, StudentEnrollment.student_id == Student.id)
            .join(
                StudentTermPlacement,
                StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
            )
            .outerjoin(
                StudentSubjectScore,
                (StudentSubjectScore.student_id == Student.id)
                & (StudentSubjectScore.class_subject_offering_id == offering.id),
            )
            .filter(
                Student.school_id == school_id,
                Student.is_active.is_(True),
                StudentEnrollment.academic_session_id == term.academic_session_id,
                StudentTermPlacement.academic_term_id == offering.academic_term_id,
                StudentTermPlacement.school_class_id == offering.school_class_id,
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
        students_data = []
        for student, score in rows:
            if student.id in seen_student_ids:
                continue
            seen_student_ids.add(student.id)
            students_data.append({
                "student": student,
                "score": score,
            })

        weight_meta = ResultConfigurationService.get_effective_weight_metadata(school_id)

        return {
            "class_subject_offering_id": offering.id,
            "ca_weight": weight_meta["ca_weight"],
            "exam_weight": weight_meta["exam_weight"],
            "total_weight": weight_meta["ca_weight"] + weight_meta["exam_weight"],
            "weight_source": weight_meta["weight_source"],
            "is_using_default_weights": weight_meta["is_using_default_weights"],
            "students": students_data,
        }

    # -------------------------------------------------------------------------
    # Bulk Score-Sheet Save Rule
    # -------------------------------------------------------------------------

    @classmethod
    def bulk_save_scores(
        cls,
        calling_user: Union[User, int],
        class_subject_offering_id: int,
        scores: List[dict],
    ) -> List[StudentSubjectScore]:
        """
        Performs an atomic bulk create-or-update of student subject scores for a single offering:
        - Requires and validates calling user (must be an active TEACHER with enter_scores permission)
        - Verifies an active SubjectTeacherAssignment exists for the exact offering matching the calling user
        - Validates class_subject_offering_id and offering components (subject, class, term, session)
        - Pre-validation before lock:
          - Validates payload structure: non-empty list of JSON objects (dicts)
          - Validates allowed fields (student_id, ca_score, exam_score)
          - Validates required fields are present and non-null
          - Rejects duplicate student IDs in the payload
          - Validates student ID format (positive integer)
          - Validates CA and Exam score types and non-negative integer constraints before lock; effective school caps validated after lock
        - Authoritative validation after lock:
          - Acquires row-level locks in canonical sequence:
            1. School shared lock, SchoolClass exclusive lock, and active ResultComputationRun
               exclusive lock in canonical order via ResultComputationService.check_score_mutation_lock()
            2. Effective assessment weights resolved under lock via ResultConfigurationService
            3. StudentSubjectScore row locks / refreshed reads when required by the operation
          - Student placement is NOT authoritative until revalidated under this lock
          - Revalidates current StudentTermPlacement (_validate_student_placement()) for EVERY submitted student under the lock
          - Checks score entry suspension under the lock
          - Checks result computation lock under the lock
        - In one atomic transaction:
          - For existing student scores on this offering, updates scores, preserves entered_by, and sets updated_by
          - For new student scores, creates record with entered_by set to calling user and updated_by = NULL
          - Does not delete or affect existing scores for unmentioned students
        - On any failure (validation error, integrity error, exception), rolls back entire transaction
        - Commits once on success and returns saved records preserving the exact order of the submitted scores
        """
        try:
            user = cls._resolve_calling_user(calling_user)
            offering, school_id = cls._validate_offering(class_subject_offering_id)
            cls._validate_teacher_and_assignment(user, offering, school_id)

            if not isinstance(scores, list) or len(scores) == 0:
                raise ValueError("scores must be a non-empty list.")

            # Acquire School (SHARE) -> SchoolClass (UPDATE) -> ResultComputationRun (UPDATE) lock order first
            # so effective assessment weights are resolved atomically alongside score checks
            cls._check_computation_lock(
                school_id=school_id,
                school_class_id=offering.school_class_id,
                academic_term_id=offering.academic_term_id,
            )
            ca_weight, exam_weight = ResultConfigurationService.get_effective_weights(school_id)

            # Pre-validate entire payload before performing any writes
            allowed_keys = {"student_id", "ca_score", "exam_score"}
            seen_student_ids = set()
            validated_rows = []

            for idx, row in enumerate(scores):
                if not isinstance(row, dict):
                    raise ValueError(f"Score row at index {idx} must be a valid JSON object.")

                disallowed = [k for k in row if k not in allowed_keys]
                if disallowed:
                    raise ValueError(f"Fields not allowed in score row at index {idx}: {', '.join(sorted(disallowed))}")

                for field in ("student_id", "ca_score", "exam_score"):
                    if field not in row:
                        raise ValueError(f"{field} is required in score row at index {idx}.")
                    if row[field] is None:
                        raise ValueError(f"{field} cannot be null in score row at index {idx}.")

                student_id = cls._validate_id(row["student_id"], f"student ID at index {idx}")
                if student_id in seen_student_ids:
                    raise ValueError(f"Duplicate student ID {student_id} in score sheet.")
                seen_student_ids.add(student_id)

                validated_ca = cls._validate_ca_score(row["ca_score"], ca_weight)
                validated_exam = cls._validate_exam_score(row["exam_score"], exam_weight)
                if validated_ca + validated_exam > 100:
                    raise ValueError(f"Combined CA and Exam score cannot exceed 100 in score row at index {idx}.")

                validated_rows.append({
                    "student_id": student_id,
                    "ca_score": validated_ca,
                    "exam_score": validated_exam,
                })

            # Revalidate ALL student placements under that lock
            for item in validated_rows:
                cls._validate_student_placement(item["student_id"], offering, school_id)

            # Re-check suspension under the lock
            cls._check_suspension(school_id, offering.school_class_id, offering.academic_term_id)

            # Perform all upserts
            saved_scores: List[StudentSubjectScore] = []
            new_scores: List[StudentSubjectScore] = []
            audits: List[StudentSubjectScoreAudit] = []

            # Lock and reload existing scores in deterministic ID order after parent locks
            existing_scores_map = {
                score.student_id: score
                for score in (
                    db.session.query(StudentSubjectScore)
                    .filter(
                        StudentSubjectScore.class_subject_offering_id == offering.id,
                        StudentSubjectScore.student_id.in_(list(seen_student_ids)),
                    )
                    .order_by(StudentSubjectScore.id.asc())
                    .populate_existing()
                    .with_for_update()
                    .all()
                )
            }

            current_time = datetime.now(timezone.utc)

            for item in validated_rows:
                s_id = item["student_id"]
                if s_id in existing_scores_map:
                    # Update existing score only when CA or Exam actually changes
                    score_rec = existing_scores_map[s_id]

                    old_ca_score = score_rec.ca_score
                    old_exam_score = score_rec.exam_score
                    new_ca_score = item["ca_score"]
                    new_exam_score = item["exam_score"]

                    is_no_op = (
                        old_ca_score == new_ca_score
                        and old_exam_score == new_exam_score
                    )

                    if not is_no_op:
                        score_rec.ca_score = new_ca_score
                        score_rec.exam_score = new_exam_score
                        score_rec.updated_by = user.id
                        score_rec.updated_at = current_time
                        audits.append(
                            StudentSubjectScoreAudit(
                                school_id=school_id,
                                student_subject_score_id=score_rec.id,
                                student_id=score_rec.student_id,
                                class_subject_offering_id=offering.id,
                                action=StudentSubjectScoreAudit.ACTION_UPDATE,
                                old_ca_score=old_ca_score,
                                old_exam_score=old_exam_score,
                                new_ca_score=new_ca_score,
                                new_exam_score=new_exam_score,
                                changed_by=user.id,
                                source="BULK_SHEET",
                            )
                        )

                    saved_scores.append(score_rec)
                else:
                    # Create new score
                    new_score = StudentSubjectScore(
                        student_id=s_id,
                        class_subject_offering_id=offering.id,
                        ca_score=item["ca_score"],
                        exam_score=item["exam_score"],
                        entered_by=user.id,
                        updated_by=None,
                    )
                    db.session.add(new_score)
                    saved_scores.append(new_score)
                    new_scores.append(new_score)

            db.session.flush()

            for new_score in new_scores:
                audits.append(
                    StudentSubjectScoreAudit(
                        school_id=school_id,
                        student_subject_score_id=new_score.id,
                        student_id=new_score.student_id,
                        class_subject_offering_id=offering.id,
                        action=StudentSubjectScoreAudit.ACTION_CREATE,
                        old_ca_score=None,
                        old_exam_score=None,
                        new_ca_score=new_score.ca_score,
                        new_exam_score=new_score.exam_score,
                        changed_by=user.id,
                        source="BULK_SHEET",
                    )
                )

            if audits:
                db.session.add_all(audits)

            db.session.commit()
            return saved_scores
        except IntegrityError as e:
            db.session.rollback()
            if cls._is_unique_score_violation(e):
                raise ValueError(
                    "A score record already exists for this student and class subject offering."
                ) from e
            raise ValueError("Failed to save bulk score sheet.") from e
        except (ValueError, PermissionError):
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError("Failed to save bulk score sheet.") from e

    # -------------------------------------------------------------------------
    # Score Total Calculation Rule
    # -------------------------------------------------------------------------

    @classmethod
    def compute_total(
        cls,
        ca_score: Any,
        exam_score: Any,
        ca_weight: int = 40,
        exam_weight: int = 60,
    ) -> int:
        """
        Validates assessment weights (integers 1..99 summing to 100), validates
        ca_score (0..ca_weight) and exam_score (0..exam_weight), and returns their sum.
        """
        valid_ca_weight = ResultConfigurationService._validate_weight_value(
            ca_weight, "ca_weight"
        )
        valid_exam_weight = ResultConfigurationService._validate_weight_value(
            exam_weight, "exam_weight"
        )
        if valid_ca_weight + valid_exam_weight != 100:
            raise ValueError(
                f"ca_weight and exam_weight must add up to 100 "
                f"(received {valid_ca_weight} + {valid_exam_weight} = {valid_ca_weight + valid_exam_weight})."
            )

        valid_ca = cls._validate_ca_score(ca_score, valid_ca_weight)
        valid_exam = cls._validate_exam_score(exam_score, valid_exam_weight)
        return valid_ca + valid_exam
