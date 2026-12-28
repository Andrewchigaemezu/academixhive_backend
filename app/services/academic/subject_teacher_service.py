from typing import Any, List, Optional, Tuple, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.role import Role
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService


class SubjectTeacherService:
    PERMISSION_NAME: str = "assign_subject_teachers"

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
            raise PermissionError("User does not have permission to assign subject teachers for this school.")

    @classmethod
    def _validate_teacher(cls, teacher_id: int, school_id: int) -> User:
        cls._validate_id(teacher_id, "teacher ID")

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
            raise ValueError("Teacher does not belong to the same school as the subject and class.")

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
        subject_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> Tuple[Subject, SchoolClass, AcademicTerm, int]:
        cls._validate_id(subject_id, "subject ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        subject = db.session.get(Subject, subject_id)
        if not subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        if subject.school_id != school_class.school_id:
            raise ValueError("Subject and school class must belong to the same school.")

        if session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the subject and class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        return subject, school_class, term, school_class.school_id

    @classmethod
    def assign_subject_teacher(
        cls,
        calling_user: Union[User, int],
        teacher_id: int,
        subject_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> SubjectTeacherAssignment:
        """
        Assigns a teacher to a subject, class, and term:
        - Validates calling user and inputs
        - Authoritative school scope is derived from Subject, SchoolClass, and AcademicTerm
        - Enforces assign_subject_teachers permission for the school
        - Validates that the teacher exists, is active, belongs to the school, and has TEACHER role scoped to the school
        - Enforces that only one active teacher can be assigned to a Subject + Class + Term combination
        - Reactivates an existing inactive assignment or creates a new one
        - Commits once and returns the SubjectTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(teacher_id, "teacher ID")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=subject_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        if not subject.is_active:
            raise ValueError("Subject is inactive.")

        # Invariant: ClassSubjectOffering must exist and be active (locked FOR UPDATE)
        offering = (
            db.session.query(ClassSubjectOffering)
            .filter(
                ClassSubjectOffering.school_class_id == school_class.id,
                ClassSubjectOffering.subject_id == subject.id,
                ClassSubjectOffering.academic_term_id == term.id,
            )
            .with_for_update()
            .first()
        )
        if not offering:
            raise ValueError(
                f"Subject with ID {subject.id} is not offered for class {school_class.id} and term {term.id}."
            )
        if not offering.is_active:
            raise ValueError(
                f"Class subject offering for subject {subject.id}, class {school_class.id}, and term {term.id} is inactive and must be activated before assigning a teacher."
            )

        teacher = cls._validate_teacher(teacher_id, school_id)

        active_assignment = SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.subject_id == subject.id,
            SubjectTeacherAssignment.school_class_id == school_class.id,
            SubjectTeacherAssignment.academic_term_id == term.id,
            SubjectTeacherAssignment.is_active.is_(True),
        ).first()

        if active_assignment:
            if active_assignment.teacher_id == teacher.id:
                raise ValueError(
                    "An active subject teacher assignment already exists for this teacher, subject, class, and term."
                )
            raise ValueError("An active teacher is already assigned to this subject, class, and term.")

        existing_assignment = SubjectTeacherAssignment.query.filter_by(
            teacher_id=teacher.id,
            subject_id=subject.id,
            school_class_id=school_class.id,
            academic_term_id=term.id,
        ).first()

        if existing_assignment:
            existing_assignment.is_active = True
            assignment = existing_assignment
        else:
            assignment = SubjectTeacherAssignment(
                teacher_id=teacher.id,
                subject_id=subject.id,
                school_class_id=school_class.id,
                academic_term_id=term.id,
                is_active=True,
            )
            db.session.add(assignment)

        db.session.commit()
        return assignment

    @classmethod
    def list_subject_teacher_assignments(
        cls,
        calling_user: Union[User, int],
        school_class_id: Optional[int] = None,
        subject_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        teacher_id: Optional[int] = None,
        is_active: Optional[bool] = None,
    ) -> List[SubjectTeacherAssignment]:
        """
        Lists subject teacher assignments with optional filters:
        - Validates calling user and inputs
        - Derives authoritative school scope from filters or calling user's school
        - Enforces assign_subject_teachers permission for the school
        - Validates all provided IDs and rejects cross-school filter combinations
        - Supports filters: school_class_id, subject_id, academic_term_id, teacher_id, is_active
        - Returns assignments deterministically ordered by academic_term_id, school_class_id, subject_id, id
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        target_school_id: Optional[int] = None

        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
            school_class = db.session.get(SchoolClass, school_class_id)
            if not school_class:
                raise ValueError(f"School class with ID {school_class_id} not found.")
            target_school_id = school_class.school_id

        if subject_id is not None:
            cls._validate_id(subject_id, "subject ID")
            subject = db.session.get(Subject, subject_id)
            if not subject:
                raise ValueError(f"Subject with ID {subject_id} not found.")
            if target_school_id is not None and subject.school_id != target_school_id:
                raise ValueError("Subject does not belong to the same school as other filter parameters.")
            target_school_id = subject.school_id

        if academic_term_id is not None:
            cls._validate_id(academic_term_id, "academic term ID")
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            session = db.session.get(AcademicSession, term.academic_session_id)
            if not session:
                raise ValueError("Associated academic session not found.")
            if target_school_id is not None and session.school_id != target_school_id:
                raise ValueError("Academic term does not belong to the same school as other filter parameters.")
            target_school_id = session.school_id
            if school_class_id is not None and school_class.academic_session_id != term.academic_session_id:
                raise ValueError("Academic term does not belong to the same academic session as the class.")

        if teacher_id is not None:
            cls._validate_id(teacher_id, "teacher ID")
            teacher = db.session.get(User, teacher_id)
            if not teacher:
                raise ValueError(f"Teacher with ID {teacher_id} not found.")
            if target_school_id is not None and teacher.school_id != target_school_id:
                raise ValueError("Teacher does not belong to the same school as other filter parameters.")
            target_school_id = teacher.school_id

        if target_school_id is None:
            user_obj = calling_user if isinstance(calling_user, User) else db.session.get(User, calling_user)
            if not user_obj:
                raise ValueError("Calling user not found.")
            if not user_obj.school_id:
                raise ValueError(
                    "At least one filter (school_class_id, subject_id, academic_term_id, teacher_id) is required to determine the school scope."
                )
            target_school_id = user_obj.school_id

        cls._require_permission(calling_user, target_school_id)

        query = SubjectTeacherAssignment.query.join(
            SchoolClass, SchoolClass.id == SubjectTeacherAssignment.school_class_id
        ).filter(SchoolClass.school_id == target_school_id)

        if school_class_id is not None:
            query = query.filter(SubjectTeacherAssignment.school_class_id == school_class_id)

        if subject_id is not None:
            query = query.filter(SubjectTeacherAssignment.subject_id == subject_id)

        if academic_term_id is not None:
            query = query.filter(SubjectTeacherAssignment.academic_term_id == academic_term_id)

        if teacher_id is not None:
            query = query.filter(SubjectTeacherAssignment.teacher_id == teacher_id)

        if is_active is not None:
            query = query.filter(SubjectTeacherAssignment.is_active.is_(is_active))

        return query.order_by(
            SubjectTeacherAssignment.academic_term_id.asc(),
            SubjectTeacherAssignment.school_class_id.asc(),
            SubjectTeacherAssignment.subject_id.asc(),
            SubjectTeacherAssignment.id.asc(),
        ).all()

    @classmethod
    def get_subject_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
    ) -> SubjectTeacherAssignment:
        """
        Retrieves a single subject teacher assignment by ID:
        - Validates calling user and assignment_id
        - Loads assignment or raises ValueError if not found
        - Verifies associated subject, class, term, and session belong to a valid school
        - Enforces assign_subject_teachers permission for the school
        - Returns the SubjectTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=assignment.subject_id,
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        return assignment

    @classmethod
    def update_subject_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
        is_active: Optional[bool] = None,
        **kwargs: Any,
    ) -> SubjectTeacherAssignment:
        """
        Updates allowed fields (is_active only) of a subject teacher assignment:
        - Rejects changes to teacher_id, subject_id, school_class_id, academic_term_id, school_id, id, created_at, or unknown kwargs
        - Validates calling user and assignment_id
        - Verifies assignment and associated entities belong to a valid school
        - Enforces assign_subject_teachers permission for the school
        - When reactivating (is_active=True):
            - Validates teacher again (active, belongs to school, has TEACHER role scoped to school)
            - Verifies no other active teacher owns the same subject + class + term
        - Commits once and returns the updated SubjectTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if is_active is None:
            raise ValueError("is_active must be provided for update.")

        if not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=assignment.subject_id,
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        if is_active:
            cls._validate_teacher(assignment.teacher_id, school_id)

            if not subject.is_active:
                raise ValueError("Subject is inactive.")

            # Invariant: ClassSubjectOffering must exist and be active (locked FOR UPDATE)
            offering = (
                db.session.query(ClassSubjectOffering)
                .filter(
                    ClassSubjectOffering.school_class_id == assignment.school_class_id,
                    ClassSubjectOffering.subject_id == assignment.subject_id,
                    ClassSubjectOffering.academic_term_id == assignment.academic_term_id,
                )
                .with_for_update()
                .first()
            )
            if not offering:
                raise ValueError(
                    f"Subject with ID {assignment.subject_id} is not offered for class {assignment.school_class_id} and term {assignment.academic_term_id}."
                )
            if not offering.is_active:
                raise ValueError(
                    f"Class subject offering for subject {assignment.subject_id}, class {assignment.school_class_id}, and term {assignment.academic_term_id} is inactive and must be activated before assigning a teacher."
                )

            active_other = SubjectTeacherAssignment.query.filter(
                SubjectTeacherAssignment.subject_id == assignment.subject_id,
                SubjectTeacherAssignment.school_class_id == assignment.school_class_id,
                SubjectTeacherAssignment.academic_term_id == assignment.academic_term_id,
                SubjectTeacherAssignment.is_active.is_(True),
                SubjectTeacherAssignment.id != assignment.id,
            ).first()
            if active_other:
                raise ValueError("Another active teacher is already assigned to this subject, class, and term.")

        assignment.is_active = is_active
        db.session.commit()
        return assignment

    @classmethod
    def reassign_subject_teacher(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
        new_teacher_id: int,
    ) -> SubjectTeacherAssignment:
        """
        Reassigns a subject teacher assignment to a new teacher while preserving history:
        - Validates calling user, assignment_id, and new_teacher_id
        - Loads current assignment and verifies scope
        - Enforces assign_subject_teachers permission for the school
        - Validates subject active state (inactive subjects cannot be reassigned)
        - Prevents assigning the same teacher when they are already the active teacher
        - Integrity check: queries for active assignments for the same subject, class, and term
          excluding current_assignment.id, and rejects if another active assignment exists
        - Validates new teacher (active, belongs to school, has TEACHER role scoped to school)
        - Deactivates current assignment (is_active = False) without overwriting its teacher_id
        - Reactivates an existing inactive assignment for the new teacher if one exists,
          or creates a new active assignment
        - Commits once and returns the new active SubjectTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")
        cls._validate_id(new_teacher_id, "new teacher ID")

        current_assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not current_assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=current_assignment.subject_id,
            school_class_id=current_assignment.school_class_id,
            academic_term_id=current_assignment.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        if not subject.is_active:
            raise ValueError("Subject is inactive.")

        # Invariant: ClassSubjectOffering must exist and be active (locked FOR UPDATE)
        offering = (
            db.session.query(ClassSubjectOffering)
            .filter(
                ClassSubjectOffering.school_class_id == current_assignment.school_class_id,
                ClassSubjectOffering.subject_id == current_assignment.subject_id,
                ClassSubjectOffering.academic_term_id == current_assignment.academic_term_id,
            )
            .with_for_update()
            .first()
        )
        if not offering:
            raise ValueError(
                f"Subject with ID {current_assignment.subject_id} is not offered for class {current_assignment.school_class_id} and term {current_assignment.academic_term_id}."
            )
        if not offering.is_active:
            raise ValueError(
                f"Class subject offering for subject {current_assignment.subject_id}, class {current_assignment.school_class_id}, and term {current_assignment.academic_term_id} is inactive and must be activated before assigning a teacher."
            )

        if current_assignment.teacher_id == new_teacher_id:
            if current_assignment.is_active:
                raise ValueError("The specified teacher is already the active teacher for this subject, class, and term.")
            raise ValueError("Cannot reassign an assignment to the same teacher.")

        other_active_assignment = SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.subject_id == current_assignment.subject_id,
            SubjectTeacherAssignment.school_class_id == current_assignment.school_class_id,
            SubjectTeacherAssignment.academic_term_id == current_assignment.academic_term_id,
            SubjectTeacherAssignment.is_active.is_(True),
            SubjectTeacherAssignment.id != current_assignment.id,
        ).first()

        if other_active_assignment:
            raise ValueError("Multiple active teachers already exist for this subject, class, and term.")

        new_teacher = cls._validate_teacher(new_teacher_id, school_id)

        # Deactivate old assignment to preserve history
        current_assignment.is_active = False
        db.session.flush()

        # Reactivate existing row for new teacher if present, otherwise create new
        existing_new_assignment = SubjectTeacherAssignment.query.filter_by(
            teacher_id=new_teacher.id,
            subject_id=current_assignment.subject_id,
            school_class_id=current_assignment.school_class_id,
            academic_term_id=current_assignment.academic_term_id,
        ).first()

        if existing_new_assignment:
            existing_new_assignment.is_active = True
            target_assignment = existing_new_assignment
        else:
            target_assignment = SubjectTeacherAssignment(
                teacher_id=new_teacher.id,
                subject_id=current_assignment.subject_id,
                school_class_id=current_assignment.school_class_id,
                academic_term_id=current_assignment.academic_term_id,
                is_active=True,
            )
            db.session.add(target_assignment)

        db.session.commit()
        return target_assignment

    @classmethod
    def remove_subject_teacher_assignment(
        cls,
        calling_user: Union[User, int],
        assignment_id: int,
    ) -> SubjectTeacherAssignment:
        """
        Deactivates a subject teacher assignment rather than hard-deleting it:
        - Validates calling user and assignment_id
        - Loads assignment or raises ValueError if not found
        - Enforces assign_subject_teachers permission for the assignment's school
        - Deactivates assignment (is_active = False), preserving assignment history
        - Commits once and returns the deactivated SubjectTeacherAssignment
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=assignment.subject_id,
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
        Soft-closes all active subject teacher assignments for a teacher:
        - Acquires row-level locks on matching active assignments.
        - Sets is_active = False without deleting rows, preserving assignment history.
        - Flushes session changes (caller manages transaction boundary).
        - Returns the count of closed assignments.
        """
        if not teacher_id or not isinstance(teacher_id, int) or isinstance(teacher_id, bool) or teacher_id <= 0:
            raise ValueError("Valid teacher ID is required.")

        assignments = (
            db.session.query(SubjectTeacherAssignment)
            .filter(
                SubjectTeacherAssignment.teacher_id == teacher_id,
                SubjectTeacherAssignment.is_active.is_(True),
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
