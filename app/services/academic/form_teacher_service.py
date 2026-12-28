from typing import Any, List, Optional, Tuple, Union
from sqlalchemy.orm import joinedload

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school_class import SchoolClass
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService


class FormTeacherService:
    PERMISSION_NAME: str = "assign_form_teachers"

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if (
            value is None
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> None:
        if not calling_user:
            raise ValueError("Calling user is required.")
        cls._validate_id(school_id, "school ID")
        if not AuthorizationService.has_permission_for_school(
            user=calling_user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to assign form teachers for this school.")

    @classmethod
    def _validate_teacher(cls, teacher_id: int, school_id: int) -> User:
        teacher = (
            db.session.query(User)
            .filter(User.id == teacher_id)
            .with_for_update()
            .populate_existing()
            .first()
        )
        if not teacher:
            raise ValueError(f"Teacher with ID {teacher_id} not found.")

        if not teacher.is_active:
            raise ValueError("Teacher account is inactive.")

        if teacher.school_id != school_id:
            raise ValueError("Teacher does not belong to the same school as the class.")

        has_teacher_role = (
            db.session.query(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                UserRole.user_id == teacher.id,
                Role.name == "TEACHER",
                UserRole.school_id == school_id,
            )
            .first()
            is not None
        )
        if not has_teacher_role:
            raise ValueError("Teacher must have the TEACHER role.")

        return teacher

    @classmethod
    def _validate_and_get_scope(
        cls,
        school_class_id: int,
        academic_term_id: int,
    ) -> Tuple[SchoolClass, AcademicTerm, int]:
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        if session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError(
                "Academic term does not belong to the same academic session as the class."
            )

        return school_class, term, school_class.school_id

    @classmethod
    def assign_form_teacher(
        cls,
        calling_user: Union[User, int],
        teacher_id: int,
        school_class_id: int,
        academic_term_id: int,
        is_portfolio: bool = False,
    ) -> FormTeacherAssignment:
        """
        Assigns a teacher as a form teacher for a class and term:
        - Validates calling user and inputs
        - Loads the class and uses class.school_id as the authoritative school scope
        - Enforces assign_form_teachers permission for the school
        - Verifies the academic term exists and belongs to the same school through its session
        - Verifies the teacher exists, is active, and belongs to the same school
        - Verifies the teacher has the TEACHER role scoped to the school
        - Enforces at most one active portfolio assignment for a class + term
        - Prevents duplicate active assignment for the same teacher + class + term
        - Commits once and returns the created or reactivated FormTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(teacher_id, "teacher ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if not isinstance(is_portfolio, bool):
            raise ValueError("is_portfolio must be a boolean.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        cls._require_permission(calling_user, school_class.school_id)

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session or session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        teacher = cls._validate_teacher(teacher_id, school_class.school_id)

        existing_assignment = FormTeacherAssignment.query.filter_by(
            teacher_id=teacher.id,
            school_class_id=school_class.id,
            academic_term_id=term.id,
        ).first()

        if existing_assignment and existing_assignment.is_active:
            raise ValueError("An active form teacher assignment already exists for this teacher, class, and term.")

        if is_portfolio:
            active_portfolio_query = FormTeacherAssignment.query.filter(
                FormTeacherAssignment.school_class_id == school_class.id,
                FormTeacherAssignment.academic_term_id == term.id,
                FormTeacherAssignment.is_active.is_(True),
                FormTeacherAssignment.is_portfolio.is_(True),
            )
            if existing_assignment:
                active_portfolio_query = active_portfolio_query.filter(
                    FormTeacherAssignment.id != existing_assignment.id
                )
            if active_portfolio_query.first() is not None:
                raise ValueError("An active portfolio teacher already exists for this class and term.")

        if existing_assignment:
            existing_assignment.is_active = True
            existing_assignment.is_portfolio = is_portfolio
            db.session.commit()
            return existing_assignment

        assignment = FormTeacherAssignment(
            teacher_id=teacher.id,
            school_class_id=school_class.id,
            academic_term_id=term.id,
            is_portfolio=is_portfolio,
            is_active=True,
        )
        db.session.add(assignment)
        db.session.commit()

        return assignment

    @classmethod
    def list_form_teachers(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        is_active: Optional[bool] = None,
    ) -> List[FormTeacherAssignment]:
        """
        Lists all form teacher assignments for a class and term:
        - Validates calling user and inputs
        - Loads the class and uses class.school_id as the authoritative school scope
        - Enforces assign_form_teachers permission for the school
        - Verifies the academic term exists and belongs to the same school through its session
        - Returns assignments deterministically ordered by ID ascending
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        cls._require_permission(calling_user, school_class.school_id)

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session or session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        query = FormTeacherAssignment.query.filter(
            FormTeacherAssignment.school_class_id == school_class.id,
            FormTeacherAssignment.academic_term_id == term.id,
        )

        if is_active is not None:
            query = query.filter(FormTeacherAssignment.is_active.is_(is_active))

        return query.order_by(FormTeacherAssignment.id.asc()).all()

    @classmethod
    def list_form_teachers_by_teacher(
        cls,
        calling_user: Union[User, int],
        teacher_id: int,
        is_active: Optional[bool] = None,
    ) -> List[FormTeacherAssignment]:
        """
        Lists all FormTeacherAssignment records for a specific teacher:
        - Validates calling user and teacher ID
        - Validates that the teacher exists and has the TEACHER role
        - Enforces tenant isolation and assign_form_teachers permission for the teacher's school
        - Joins school_class, academic_term, and academic_session eagerly to prevent N+1 queries
        - Supports optional is_active boolean filter
        - Deterministically orders results: session -> term -> class level/arm -> id
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(teacher_id, "teacher ID")

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        teacher = db.session.get(User, teacher_id)
        if not teacher:
            raise ValueError(f"Teacher with ID {teacher_id} not found.")

        if not teacher.school_id:
            raise ValueError("Teacher is not associated with any school.")

        has_teacher_role = (
            db.session.query(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                UserRole.user_id == teacher.id,
                Role.name == "TEACHER",
                UserRole.school_id == teacher.school_id,
            )
            .first()
            is not None
        )
        if not has_teacher_role:
            raise ValueError("Teacher must have the TEACHER role.")

        cls._require_permission(calling_user, teacher.school_id)

        query = (
            FormTeacherAssignment.query
            .options(
                joinedload(FormTeacherAssignment.school_class),
                joinedload(FormTeacherAssignment.academic_term).joinedload(AcademicTerm.academic_session),
            )
            .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
            .join(AcademicTerm, AcademicTerm.id == FormTeacherAssignment.academic_term_id)
            .join(AcademicSession, AcademicSession.id == AcademicTerm.academic_session_id)
            .filter(
                FormTeacherAssignment.teacher_id == teacher.id,
                SchoolClass.school_id == teacher.school_id,
                AcademicSession.school_id == teacher.school_id,
                SchoolClass.academic_session_id == AcademicTerm.academic_session_id,
            )
        )

        if is_active is not None:
            query = query.filter(FormTeacherAssignment.is_active.is_(is_active))

        return query.order_by(
            AcademicSession.name.asc(),
            AcademicSession.id.asc(),
            AcademicTerm.term_number.asc(),
            AcademicTerm.id.asc(),
            SchoolClass.level.asc(),
            SchoolClass.arm.asc(),
            SchoolClass.id.asc(),
            FormTeacherAssignment.id.asc(),
        ).all()

    @classmethod
    def get_form_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
    ) -> FormTeacherAssignment:
        """
        Retrieves a single form teacher assignment by ID:
        - Validates calling user and assignment_id
        - Loads the assignment or raises ValueError if not found
        - Enforces assign_form_teachers permission for the assignment's class school
        - Returns the FormTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        _, _, school_id = cls._validate_and_get_scope(
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        return assignment

    @classmethod
    def update_form_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
        is_portfolio: Optional[bool] = None,
        is_active: Optional[bool] = None,
        **kwargs: Any,
    ) -> FormTeacherAssignment:
        """
        Updates allowed fields (is_portfolio, is_active) of a form teacher assignment:
        - Rejects changes to teacher_id, school_class_id, academic_term_id, or unknown kwargs
        - Validates calling user and assignment_id
        - Enforces assign_form_teachers permission for the assignment's class school
        - Revalidates assigned teacher when target_is_active is True
        - Re-checks portfolio uniqueness rule when target is active and portfolio
        - Allows deactivating portfolio assignments
        - Commits once and returns the updated FormTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if is_portfolio is None and is_active is None:
            raise ValueError("At least one field (is_portfolio or is_active) must be provided for update.")

        if is_portfolio is not None and not isinstance(is_portfolio, bool):
            raise ValueError("is_portfolio must be a boolean.")

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        school_class, _, school_id = cls._validate_and_get_scope(
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        target_is_portfolio = assignment.is_portfolio if is_portfolio is None else is_portfolio
        target_is_active = assignment.is_active if is_active is None else is_active

        if target_is_active:
            cls._validate_teacher(assignment.teacher_id, school_id)

            if target_is_portfolio:
                active_portfolio = FormTeacherAssignment.query.filter(
                    FormTeacherAssignment.school_class_id == assignment.school_class_id,
                    FormTeacherAssignment.academic_term_id == assignment.academic_term_id,
                    FormTeacherAssignment.is_active.is_(True),
                    FormTeacherAssignment.is_portfolio.is_(True),
                    FormTeacherAssignment.id != assignment.id,
                ).first()
                if active_portfolio:
                    raise ValueError("An active portfolio teacher already exists for this class and term.")

        assignment.is_portfolio = target_is_portfolio
        assignment.is_active = target_is_active
        db.session.commit()

        return assignment

    @classmethod
    def remove_form_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
    ) -> FormTeacherAssignment:
        """
        Deactivates a form teacher assignment rather than hard-deleting it:
        - Validates calling user and assignment_id
        - Loads the assignment or raises ValueError if not found
        - Enforces assign_form_teachers permission for the assignment's class school
        - Deactivates assignment (is_active = False) preserving assignment history
        - Commits once and returns the deactivated FormTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        _, _, school_id = cls._validate_and_get_scope(
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        assignment.is_active = False
        db.session.commit()

        return assignment

    @classmethod
    def deactivate_all_assignments_for_teacher(cls, teacher_id: int) -> int:
        """
        Soft-closes all active form teacher assignments for a teacher:
        - Acquires row-level locks on matching active assignments.
        - Sets is_active = False without deleting rows, preserving assignment history.
        - Flushes session changes (caller manages transaction boundary).
        - Returns the count of closed assignments.
        """
        if not teacher_id or not isinstance(teacher_id, int) or isinstance(teacher_id, bool) or teacher_id <= 0:
            raise ValueError("Valid teacher ID is required.")

        assignments = (
            db.session.query(FormTeacherAssignment)
            .filter(
                FormTeacherAssignment.teacher_id == teacher_id,
                FormTeacherAssignment.is_active.is_(True),
            )
            .with_for_update()
            .all()
        )

        if not assignments:
            return 0

        for assignment in assignments:
            assignment.is_active = False

        db.session.flush()
        return len(assignments)