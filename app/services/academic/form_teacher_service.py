from typing import Any, List, Optional, Tuple, Union
from sqlalchemy.orm import joinedload

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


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
    def _enforce_school_access(cls, user: User, school: School) -> None:
        """
        Enforces platform SUPER_ADMIN strict school ownership and active-school
        restrictions for school-bound callers against an authoritative School instance.
        """
        if AuthorizationService.is_super_admin(user):
            if school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")
            return

        if user.school_id is None:
            raise PermissionError("User is not associated with any school.")
        if user.school_id != school.id:
            raise PermissionError("Cannot access or operate on another school.")
        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

    @classmethod
    def _require_permission(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        is_resource: bool = False,
    ) -> User:
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(school_id, "school ID")

        if is_resource:
            target_school = TargetSchoolResolver.resolve_resource_school(
                calling_user=user,
                resource_school_id=school_id,
            )
        else:
            target_school = TargetSchoolResolver.resolve_target_school(
                calling_user=user,
                explicit_school_id=school_id,
            )

        # Refresh School from DB so concurrent deactivation/ownership updates are observed.
        fresh_school = (
            db.session.query(School)
            .filter(School.id == target_school.id)
            .populate_existing()
            .first()
        )
        if not fresh_school:
            raise ValueError(f"School with ID {school_id} not found.")
        cls._enforce_school_access(user=user, school=fresh_school)

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=fresh_school.id,
        ):
            raise PermissionError("User does not have permission to assign form teachers for this school.")

        return user

    @classmethod
    def _lock_school_class(cls, school_class_id: int, school_id: int) -> SchoolClass:
        """
        Acquires an exclusive row-level lock (FOR UPDATE) on SchoolClass after the
        parent School shared lock has been acquired, refreshing any cached instance.
        """
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(school_id, "school ID")

        school_class = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")
        if school_class.school_id != school_id:
            raise ValueError("School class does not belong to the authorized school.")
        return school_class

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
        populate_existing: bool = False,
    ) -> Tuple[SchoolClass, AcademicTerm, int]:
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        school_class = db.session.get(SchoolClass, school_class_id, populate_existing=populate_existing)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id, populate_existing=populate_existing)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id, populate_existing=populate_existing)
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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        cls._validate_id(teacher_id, "teacher ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if not isinstance(is_portfolio, bool):
            raise ValueError("is_portfolio must be a boolean.")

        school_class, term, school_id = cls._validate_and_get_scope(
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=False)

        try:
            # Canonical root lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User/Assignments (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(school_class.id, locked_school.id)

            _, refreshed_term, refreshed_school_id = cls._validate_and_get_scope(
                school_class_id=locked_class.id,
                academic_term_id=term.id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("School class does not belong to the authorized school.")

            # Lock User before FormTeacherAssignment rows to stay deadlock-free with StaffManagementService.deactivate_staff()
            teacher = cls._validate_teacher(teacher_id, locked_school.id)

            locked_assignments = (
                db.session.query(FormTeacherAssignment)
                .filter(
                    FormTeacherAssignment.school_class_id == locked_class.id,
                    FormTeacherAssignment.academic_term_id == refreshed_term.id,
                )
                .order_by(FormTeacherAssignment.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )

            existing_assignment = next(
                (a for a in locked_assignments if a.teacher_id == teacher.id),
                None,
            )

            if existing_assignment and existing_assignment.is_active:
                raise ValueError("An active form teacher assignment already exists for this teacher, class, and term.")

            if is_portfolio:
                existing_id = existing_assignment.id if existing_assignment else None
                has_active_portfolio = any(
                    a.is_active and a.is_portfolio and a.id != existing_id
                    for a in locked_assignments
                )
                if has_active_portfolio:
                    raise ValueError("An active portfolio teacher already exists for this class and term.")

            if existing_assignment:
                existing_assignment.is_active = True
                existing_assignment.is_portfolio = is_portfolio
                db.session.commit()
                return existing_assignment

            assignment = FormTeacherAssignment(
                teacher_id=teacher.id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_term.id,
                is_portfolio=is_portfolio,
                is_active=True,
            )
            db.session.add(assignment)
            db.session.commit()

            return assignment
        except Exception:
            db.session.rollback()
            raise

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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        school_class, term, school_id = cls._validate_and_get_scope(
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=False)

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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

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

        cls._require_permission(user, teacher.school_id, is_resource=True)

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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        _, _, school_id = cls._validate_and_get_scope(
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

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

        pre_assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not pre_assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        _, _, school_id = cls._validate_and_get_scope(
            school_class_id=pre_assignment.school_class_id,
            academic_term_id=pre_assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

        try:
            # Canonical root lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User/Assignments (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(pre_assignment.school_class_id, locked_school.id)

            refreshed_pre = (
                db.session.query(FormTeacherAssignment)
                .filter(FormTeacherAssignment.id == assignment_id)
                .populate_existing()
                .first()
            )
            if not refreshed_pre:
                raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")
            if refreshed_pre.school_class_id != locked_class.id:
                raise ValueError("Form teacher assignment does not belong to the locked school class.")

            # Validate/lock User before FormTeacherAssignment rows when target state is active
            # to preserve lock order compatibility with StaffManagementService.deactivate_staff()
            needs_active_teacher_check = (is_active is True) or (is_active is None and refreshed_pre.is_active)
            if needs_active_teacher_check:
                cls._validate_teacher(refreshed_pre.teacher_id, locked_school.id)

            locked_class_assignments = (
                db.session.query(FormTeacherAssignment)
                .filter(
                    FormTeacherAssignment.school_class_id == locked_class.id,
                    FormTeacherAssignment.academic_term_id == refreshed_pre.academic_term_id,
                )
                .order_by(FormTeacherAssignment.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )
            assignment = next(
                (a for a in locked_class_assignments if a.id == assignment_id),
                None,
            )
            if not assignment:
                raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

            _, _, refreshed_school_id = cls._validate_and_get_scope(
                school_class_id=assignment.school_class_id,
                academic_term_id=assignment.academic_term_id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("Form teacher assignment does not belong to the authorized school.")

            target_is_portfolio = assignment.is_portfolio if is_portfolio is None else is_portfolio
            target_is_active = assignment.is_active if is_active is None else is_active

            if target_is_active and target_is_portfolio:
                has_other_portfolio = any(
                    a.is_active and a.is_portfolio and a.id != assignment.id
                    for a in locked_class_assignments
                )
                if has_other_portfolio:
                    raise ValueError("An active portfolio teacher already exists for this class and term.")

            assignment.is_portfolio = target_is_portfolio
            assignment.is_active = target_is_active
            db.session.commit()

            return assignment
        except Exception:
            db.session.rollback()
            raise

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
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        cls._validate_id(assignment_id, "assignment ID")

        pre_assignment = db.session.get(FormTeacherAssignment, assignment_id)
        if not pre_assignment:
            raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")

        _, _, school_id = cls._validate_and_get_scope(
            school_class_id=pre_assignment.school_class_id,
            academic_term_id=pre_assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

        try:
            # Canonical root lock order: School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> FormTeacherAssignment (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(pre_assignment.school_class_id, locked_school.id)

            assignment = (
                db.session.query(FormTeacherAssignment)
                .filter(FormTeacherAssignment.id == assignment_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not assignment:
                raise ValueError(f"Form teacher assignment with ID {assignment_id} not found.")
            if assignment.school_class_id != locked_class.id:
                raise ValueError("Form teacher assignment does not belong to the locked school class.")

            _, _, refreshed_school_id = cls._validate_and_get_scope(
                school_class_id=assignment.school_class_id,
                academic_term_id=assignment.academic_term_id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("Form teacher assignment does not belong to the authorized school.")

            assignment.is_active = False
            db.session.commit()

            return assignment
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def deactivate_all_assignments_for_teacher(cls, teacher_id: int) -> int:
        """
        Soft-closes all active form teacher assignments for a teacher:
        - Acquires row-level locks on matching active assignments in deterministic ID order.
        - Sets is_active = False without deleting rows, preserving assignment history.
        - Flushes session changes (caller manages transaction boundary and parent School/User locks).
        - Returns the count of closed assignments.
        """
        cls._validate_id(teacher_id, "teacher ID")

        assignments = (
            db.session.query(FormTeacherAssignment)
            .filter(
                FormTeacherAssignment.teacher_id == teacher_id,
                FormTeacherAssignment.is_active.is_(True),
            )
            .order_by(FormTeacherAssignment.id.asc())
            .populate_existing()
            .with_for_update()
            .all()
        )

        if not assignments:
            return 0

        for assignment in assignments:
            assignment.is_active = False

        db.session.flush()
        return len(assignments)