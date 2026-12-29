from typing import Any, List, Optional, Tuple, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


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
            raise PermissionError("User does not have permission to assign subject teachers for this school.")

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
        populate_existing: bool = False,
    ) -> Tuple[Subject, SchoolClass, AcademicTerm, int]:
        cls._validate_id(subject_id, "subject ID")
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        subject = db.session.get(Subject, subject_id, populate_existing=populate_existing)
        if not subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        school_class = db.session.get(SchoolClass, school_class_id, populate_existing=populate_existing)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id, populate_existing=populate_existing)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id, populate_existing=populate_existing)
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
    def _lock_and_validate_active_offering(
        cls,
        subject_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> ClassSubjectOffering:
        """
        Acquires an exclusive row-level lock (FOR UPDATE) on the ClassSubjectOffering
        for the given scope and verifies that it exists and is active.
        Must be called after School (FOR SHARE), SchoolClass (FOR UPDATE), and any
        required User (FOR UPDATE) lock.
        """
        offering = (
            db.session.query(ClassSubjectOffering)
            .filter(
                ClassSubjectOffering.school_class_id == school_class_id,
                ClassSubjectOffering.subject_id == subject_id,
                ClassSubjectOffering.academic_term_id == academic_term_id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not offering:
            raise ValueError(
                f"Subject with ID {subject_id} is not offered for class {school_class_id} and term {academic_term_id}."
            )
        if not offering.is_active:
            raise ValueError(
                f"Class subject offering for subject {subject_id}, class {school_class_id}, and term {academic_term_id} is inactive and must be activated before assigning a teacher."
            )
        return offering

    @classmethod
    def _lock_assignments_for_scope(
        cls,
        subject_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> List[SubjectTeacherAssignment]:
        """
        Locks all SubjectTeacherAssignment rows in the given Subject + Class + Term scope
        in deterministic ascending ID order.
        """
        return (
            db.session.query(SubjectTeacherAssignment)
            .filter(
                SubjectTeacherAssignment.subject_id == subject_id,
                SubjectTeacherAssignment.school_class_id == school_class_id,
                SubjectTeacherAssignment.academic_term_id == academic_term_id,
            )
            .order_by(SubjectTeacherAssignment.id.asc())
            .populate_existing()
            .with_for_update()
            .all()
        )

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
        - Acquires locks in canonical order:
          School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User (FOR UPDATE) ->
          ClassSubjectOffering (FOR UPDATE) -> SubjectTeacherAssignment (id ASC, FOR UPDATE)
        - Revalidates relationships and active offering under lock
        - Enforces that only one active teacher can be assigned to a Subject + Class + Term combination
        - Reactivates an existing inactive assignment or creates a new one
        - Commits once and returns the SubjectTeacherAssignment
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(teacher_id, "teacher ID")

        subject, school_class, term, school_id = cls._validate_and_get_scope(
            subject_id=subject_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=False)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(school_class.id, locked_school.id)

            refreshed_subject, _, refreshed_term, refreshed_school_id = cls._validate_and_get_scope(
                subject_id=subject.id,
                school_class_id=locked_class.id,
                academic_term_id=term.id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("School class does not belong to the authorized school.")
            if not refreshed_subject.is_active:
                raise ValueError("Subject is inactive.")

            teacher = cls._validate_teacher(teacher_id, locked_school.id)

            # Invariant: ClassSubjectOffering must exist and be active (locked after User)
            cls._lock_and_validate_active_offering(
                subject_id=refreshed_subject.id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_term.id,
            )

            locked_assignments = cls._lock_assignments_for_scope(
                subject_id=refreshed_subject.id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_term.id,
            )

            active_assignment = next((a for a in locked_assignments if a.is_active), None)
            if active_assignment:
                if active_assignment.teacher_id == teacher.id:
                    raise ValueError(
                        "An active subject teacher assignment already exists for this teacher, subject, class, and term."
                    )
                raise ValueError("An active teacher is already assigned to this subject, class, and term.")

            existing_assignment = next((a for a in locked_assignments if a.teacher_id == teacher.id), None)
            if existing_assignment:
                existing_assignment.is_active = True
                assignment = existing_assignment
            else:
                assignment = SubjectTeacherAssignment(
                    teacher_id=teacher.id,
                    subject_id=refreshed_subject.id,
                    school_class_id=locked_class.id,
                    academic_term_id=refreshed_term.id,
                    is_active=True,
                )
                db.session.add(assignment)

            db.session.commit()
            return assignment
        except Exception:
            db.session.rollback()
            raise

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
        - Enforces assign_subject_teachers permission and school access policy
        - Validates all provided IDs and rejects cross-school filter combinations
        - Supports filters: school_class_id, subject_id, academic_term_id, teacher_id, is_active
        - Returns assignments deterministically ordered by academic_term_id, school_class_id, subject_id, id
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        target_school_id: Optional[int] = None
        school_class: Optional[SchoolClass] = None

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
            if school_class is not None and school_class.academic_session_id != term.academic_session_id:
                raise ValueError("Academic term does not belong to the same academic session as the class.")

        if teacher_id is not None:
            cls._validate_id(teacher_id, "teacher ID")
            teacher = db.session.get(User, teacher_id)
            if not teacher:
                raise ValueError(f"Teacher with ID {teacher_id} not found.")
            if not teacher.school_id:
                raise ValueError("Teacher is not associated with any school.")
            if target_school_id is not None and teacher.school_id != target_school_id:
                raise ValueError("Teacher does not belong to the same school as other filter parameters.")
            target_school_id = teacher.school_id

        if target_school_id is None:
            if AuthorizationService.is_super_admin(user):
                raise ValueError(
                    "At least one filter (school_class_id, subject_id, academic_term_id, teacher_id) is required to determine the school scope."
                )
            resolved_school = TargetSchoolResolver.resolve_target_school(
                calling_user=user,
                explicit_school_id=None,
            )
            target_school_id = resolved_school.id

        cls._require_permission(user, target_school_id, is_resource=False)

        query = (
            SubjectTeacherAssignment.query
            .join(SchoolClass, SchoolClass.id == SubjectTeacherAssignment.school_class_id)
            .join(Subject, Subject.id == SubjectTeacherAssignment.subject_id)
            .join(AcademicTerm, AcademicTerm.id == SubjectTeacherAssignment.academic_term_id)
            .join(AcademicSession, AcademicSession.id == AcademicTerm.academic_session_id)
            .filter(
                SchoolClass.school_id == target_school_id,
                Subject.school_id == target_school_id,
                AcademicSession.school_id == target_school_id,
                SchoolClass.academic_session_id == AcademicTerm.academic_session_id,
            )
        )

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
        - Enforces assign_subject_teachers permission and school access policy
        - Returns the SubjectTeacherAssignment
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(assignment_id, "assignment ID")

        assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            subject_id=assignment.subject_id,
            school_class_id=assignment.school_class_id,
            academic_term_id=assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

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
        - Acquires locks in canonical order:
          School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User (FOR UPDATE when reactivating) ->
          ClassSubjectOffering (FOR UPDATE when reactivating) -> SubjectTeacherAssignment (id ASC, FOR UPDATE)
        - When reactivating (is_active=True):
            - Validates teacher again (active, belongs to school, has TEACHER role scoped to school)
            - Verifies active ClassSubjectOffering and active Subject
            - Verifies no other active teacher owns the same subject + class + term
        - Commits once and returns the updated SubjectTeacherAssignment
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(assignment_id, "assignment ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if is_active is None:
            raise ValueError("is_active must be provided for update.")

        if not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        pre_assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not pre_assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            subject_id=pre_assignment.subject_id,
            school_class_id=pre_assignment.school_class_id,
            academic_term_id=pre_assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(pre_assignment.school_class_id, locked_school.id)

            refreshed_pre = (
                db.session.query(SubjectTeacherAssignment)
                .filter(SubjectTeacherAssignment.id == assignment_id)
                .populate_existing()
                .first()
            )
            if not refreshed_pre:
                raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
            if refreshed_pre.school_class_id != locked_class.id:
                raise ValueError("Subject teacher assignment does not belong to the locked school class.")

            refreshed_subject, _, refreshed_term, refreshed_school_id = cls._validate_and_get_scope(
                subject_id=refreshed_pre.subject_id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_pre.academic_term_id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("Subject teacher assignment does not belong to the authorized school.")

            if is_active:
                cls._validate_teacher(refreshed_pre.teacher_id, locked_school.id)

                if not refreshed_subject.is_active:
                    raise ValueError("Subject is inactive.")

                # Invariant: ClassSubjectOffering must exist and be active (locked after User)
                cls._lock_and_validate_active_offering(
                    subject_id=refreshed_subject.id,
                    school_class_id=locked_class.id,
                    academic_term_id=refreshed_term.id,
                )

                locked_assignments = cls._lock_assignments_for_scope(
                    subject_id=refreshed_subject.id,
                    school_class_id=locked_class.id,
                    academic_term_id=refreshed_term.id,
                )
                assignment = next((a for a in locked_assignments if a.id == assignment_id), None)
                if not assignment:
                    raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
                if (
                    assignment.subject_id != refreshed_subject.id
                    or assignment.school_class_id != locked_class.id
                    or assignment.academic_term_id != refreshed_term.id
                ):
                    raise ValueError("Subject teacher assignment does not belong to the authorized scope.")

                if any(a.is_active and a.id != assignment.id for a in locked_assignments):
                    raise ValueError("Another active teacher is already assigned to this subject, class, and term.")
            else:
                assignment = (
                    db.session.query(SubjectTeacherAssignment)
                    .filter(SubjectTeacherAssignment.id == assignment_id)
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not assignment:
                    raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
                if assignment.school_class_id != locked_class.id:
                    raise ValueError("Subject teacher assignment does not belong to the locked school class.")
                _, _, _, post_lock_school_id = cls._validate_and_get_scope(
                    subject_id=assignment.subject_id,
                    school_class_id=locked_class.id,
                    academic_term_id=assignment.academic_term_id,
                    populate_existing=True,
                )
                if post_lock_school_id != locked_school.id:
                    raise ValueError("Subject teacher assignment does not belong to the authorized school.")

            assignment.is_active = is_active
            db.session.commit()
            return assignment
        except Exception:
            db.session.rollback()
            raise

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
        - Acquires locks in canonical order:
          School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User (FOR UPDATE) ->
          ClassSubjectOffering (FOR UPDATE) -> SubjectTeacherAssignment (id ASC, FOR UPDATE)
        - Validates subject active state (inactive subjects cannot be reassigned) and active offering
        - Prevents assigning the same teacher when they are already the active teacher
        - Validates new teacher (active, belongs to school, has TEACHER role scoped to school)
        - Deactivates current assignment (is_active = False) without overwriting its teacher_id
        - Reactivates an existing inactive assignment for the new teacher if one exists,
          or creates a new active assignment
        - Commits once and returns the new active SubjectTeacherAssignment
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(assignment_id, "assignment ID")
        cls._validate_id(new_teacher_id, "new teacher ID")

        pre_assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not pre_assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            subject_id=pre_assignment.subject_id,
            school_class_id=pre_assignment.school_class_id,
            academic_term_id=pre_assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(pre_assignment.school_class_id, locked_school.id)

            refreshed_pre = (
                db.session.query(SubjectTeacherAssignment)
                .filter(SubjectTeacherAssignment.id == assignment_id)
                .populate_existing()
                .first()
            )
            if not refreshed_pre:
                raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
            if refreshed_pre.school_class_id != locked_class.id:
                raise ValueError("Subject teacher assignment does not belong to the locked school class.")

            refreshed_subject, _, refreshed_term, refreshed_school_id = cls._validate_and_get_scope(
                subject_id=refreshed_pre.subject_id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_pre.academic_term_id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("Subject teacher assignment does not belong to the authorized school.")

            if not refreshed_subject.is_active:
                raise ValueError("Subject is inactive.")

            new_teacher = cls._validate_teacher(new_teacher_id, locked_school.id)

            # Invariant: ClassSubjectOffering must exist and be active (locked after User)
            cls._lock_and_validate_active_offering(
                subject_id=refreshed_subject.id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_term.id,
            )

            locked_assignments = cls._lock_assignments_for_scope(
                subject_id=refreshed_subject.id,
                school_class_id=locked_class.id,
                academic_term_id=refreshed_term.id,
            )
            current_assignment = next((a for a in locked_assignments if a.id == assignment_id), None)
            if not current_assignment:
                raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
            if (
                current_assignment.subject_id != refreshed_subject.id
                or current_assignment.school_class_id != locked_class.id
                or current_assignment.academic_term_id != refreshed_term.id
            ):
                raise ValueError("Subject teacher assignment does not belong to the authorized scope.")

            if current_assignment.teacher_id == new_teacher.id:
                if current_assignment.is_active:
                    raise ValueError("The specified teacher is already the active teacher for this subject, class, and term.")
                raise ValueError("Cannot reassign an assignment to the same teacher.")

            other_active_assignment = next(
                (a for a in locked_assignments if a.is_active and a.id != current_assignment.id),
                None,
            )
            if other_active_assignment:
                raise ValueError("Multiple active teachers already exist for this subject, class, and term.")

            # Deactivate old assignment to preserve history
            current_assignment.is_active = False
            db.session.flush()

            # Reactivate existing row for new teacher if present, otherwise create new
            existing_new_assignment = next(
                (a for a in locked_assignments if a.teacher_id == new_teacher.id),
                None,
            )
            if existing_new_assignment:
                existing_new_assignment.is_active = True
                target_assignment = existing_new_assignment
            else:
                target_assignment = SubjectTeacherAssignment(
                    teacher_id=new_teacher.id,
                    subject_id=refreshed_subject.id,
                    school_class_id=locked_class.id,
                    academic_term_id=refreshed_term.id,
                    is_active=True,
                )
                db.session.add(target_assignment)

            db.session.commit()
            return target_assignment
        except Exception:
            db.session.rollback()
            raise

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
        - Acquires locks in canonical order:
          School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> SubjectTeacherAssignment (FOR UPDATE)
        - Deactivates assignment (is_active = False), preserving assignment history
        - Commits once and returns the deactivated SubjectTeacherAssignment
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(assignment_id, "assignment ID")

        pre_assignment = db.session.get(SubjectTeacherAssignment, assignment_id)
        if not pre_assignment:
            raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            subject_id=pre_assignment.subject_id,
            school_class_id=pre_assignment.school_class_id,
            academic_term_id=pre_assignment.academic_term_id,
        )

        cls._require_permission(user, school_id, is_resource=True)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_class = cls._lock_school_class(pre_assignment.school_class_id, locked_school.id)

            assignment = (
                db.session.query(SubjectTeacherAssignment)
                .filter(SubjectTeacherAssignment.id == assignment_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not assignment:
                raise ValueError(f"Subject teacher assignment with ID {assignment_id} not found.")
            if assignment.school_class_id != locked_class.id:
                raise ValueError("Subject teacher assignment does not belong to the locked school class.")

            _, _, _, refreshed_school_id = cls._validate_and_get_scope(
                subject_id=assignment.subject_id,
                school_class_id=locked_class.id,
                academic_term_id=assignment.academic_term_id,
                populate_existing=True,
            )
            if refreshed_school_id != locked_school.id:
                raise ValueError("Subject teacher assignment does not belong to the authorized school.")

            assignment.is_active = False
            db.session.commit()
            return assignment
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def deactivate_all_assignments_for_teacher(cls, teacher_id: int) -> int:
        """
        Soft-closes all active subject teacher assignments for a teacher:
        - Acquires row-level locks on matching active assignments in deterministic ID order.
        - Sets is_active = False without deleting rows, preserving assignment history.
        - Flushes session changes (caller manages transaction boundary and parent School/User locks).
        - Returns the count of closed assignments.
        """
        cls._validate_id(teacher_id, "teacher ID")

        assignments = (
            db.session.query(SubjectTeacherAssignment)
            .filter(
                SubjectTeacherAssignment.teacher_id == teacher_id,
                SubjectTeacherAssignment.is_active.is_(True),
            )
            .order_by(SubjectTeacherAssignment.id.asc())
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
