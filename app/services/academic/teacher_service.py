from typing import Any, Dict, List, Optional, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class TeacherService:
    PERMISSION_NAME: str = "assign_subject_teachers"

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> User:
        """
        Enforces school-scoped administrative authorization:
        - Resolves calling user and validates target school.
        - Requires assign_subject_teachers permission for all callers via AuthorizationService.
        - Rejects unauthorized callers or cross-school operations with PermissionError.
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_resource_school(
            calling_user=user,
            resource_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to view teachers for this school.")

        return user

    @classmethod
    def list_teachers(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        is_active: Optional[bool] = None,
    ) -> List[User]:
        """
        Lists real teacher identity records (User records with TEACHER role) for a school:
        - Validates calling user and enforces administrative permission for the target school
        - Filters by User.school_id == school_id and UserRole scoped to the school with Role.name == 'TEACHER'
        - Supports optional is_active boolean filter
        - Returns deterministic list ordered by full_name ASC, id ASC
        """
        cls._require_permission(calling_user=calling_user, school_id=school_id)

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        query = (
            db.session.query(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                User.school_id == school_id,
                UserRole.school_id == school_id,
                Role.name == "TEACHER",
            )
        )

        if is_active is not None:
            query = query.filter(User.is_active.is_(is_active))

        return (
            query.distinct()
            .order_by(User.full_name.asc(), User.id.asc())
            .all()
        )

    @classmethod
    def get_teacher(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        teacher_id: int,
    ) -> Optional[User]:
        """
        Retrieves a single teacher identity record (User record with TEACHER role) for a school:
        - Validates calling user and enforces administrative permission for the target school
        - Validates teacher_id
        - Filters by User.id == teacher_id, User.school_id == school_id,
          UserRole.school_id == school_id, and Role.name == 'TEACHER'
        - Returns the User record or None if not found / not a teacher in the school
        """
        cls._require_permission(calling_user=calling_user, school_id=school_id)

        if not teacher_id or not isinstance(teacher_id, int) or isinstance(teacher_id, bool) or teacher_id <= 0:
            raise ValueError("Valid teacher ID is required.")

        teacher = (
            db.session.query(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                User.id == teacher_id,
                User.school_id == school_id,
                UserRole.school_id == school_id,
                Role.name == "TEACHER",
            )
            .first()
        )

        return teacher

    @classmethod
    def get_my_assignments(cls, calling_user: Union[User, int]) -> Dict[str, Any]:
        """
        Retrieves active form teacher and subject teacher assignments for the authenticated teacher.

        Authorization & Scoping:
        - Resolves calling user via TargetSchoolResolver.
        - Verifies calling user is active and belongs to a school.
        - Verifies calling user has the TEACHER role within their school.
        - Strictly filters all assignments by teacher_id == user.id and is_active == True.
        - Enforces tenant isolation across all joined classes, subjects, and academic terms/sessions.
        - Deterministically orders results: session -> term -> class level/name -> subject name.
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not user or not user.is_active:
            raise PermissionError("Active teacher account is required.")

        if not user.school_id:
            raise PermissionError("Teacher must belong to a school.")

        school_id = user.school_id

        # Verify active TEACHER role in user.school_id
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
            raise PermissionError("User must have the TEACHER role to access self-assignment discovery.")

        # Teacher metadata
        parts = (user.full_name or "").strip().split(None, 1)
        first_name = parts[0] if parts else ""
        last_name = parts[1] if len(parts) > 1 else ""

        teacher_info = {
            "id": user.id,
            "full_name": user.full_name,
            "first_name": first_name,
            "last_name": last_name,
            "email": user.email,
            "school_id": user.school_id,
        }

        # 1. Form Teacher Assignments (joined with class, term, session)
        form_rows = (
            db.session.query(
                FormTeacherAssignment.id.label("assignment_id"),
                SchoolClass.id.label("school_class_id"),
                SchoolClass.level.label("class_level"),
                SchoolClass.arm.label("arm"),
                AcademicTerm.id.label("academic_term_id"),
                AcademicTerm.name.label("term_name"),
                AcademicSession.id.label("academic_session_id"),
                AcademicSession.name.label("session_name"),
                FormTeacherAssignment.is_active.label("is_active"),
            )
            .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
            .join(AcademicTerm, AcademicTerm.id == FormTeacherAssignment.academic_term_id)
            .join(AcademicSession, AcademicSession.id == AcademicTerm.academic_session_id)
            .filter(
                FormTeacherAssignment.teacher_id == user.id,
                FormTeacherAssignment.is_active.is_(True),
                SchoolClass.school_id == school_id,
                AcademicSession.school_id == school_id,
                SchoolClass.academic_session_id == AcademicTerm.academic_session_id,
            )
            .order_by(
                AcademicSession.name.asc(),
                AcademicSession.id.asc(),
                AcademicTerm.term_number.asc(),
                AcademicTerm.id.asc(),
                SchoolClass.level.asc(),
                SchoolClass.arm.asc(),
                SchoolClass.id.asc(),
                FormTeacherAssignment.id.asc(),
            )
            .all()
        )

        form_assignments = [
            {
                "assignment_id": row.assignment_id,
                "school_class_id": row.school_class_id,
                "class_name": f"{row.class_level} {row.arm}".strip(),
                "class_level": row.class_level,
                "arm": row.arm,
                "academic_term_id": row.academic_term_id,
                "term_name": row.term_name,
                "academic_session_id": row.academic_session_id,
                "session_name": row.session_name,
                "is_active": row.is_active,
            }
            for row in form_rows
        ]

        # 2. Subject Teacher Assignments (joined with class, subject, term, session, offering)
        subject_rows = (
            db.session.query(
                SubjectTeacherAssignment.id.label("assignment_id"),
                ClassSubjectOffering.id.label("class_subject_offering_id"),
                ClassSubjectOffering.display_order.label("display_order"),
                SchoolClass.id.label("school_class_id"),
                SchoolClass.level.label("class_level"),
                SchoolClass.arm.label("arm"),
                Subject.id.label("subject_id"),
                Subject.name.label("subject_name"),
                Subject.code.label("subject_code"),
                AcademicTerm.id.label("academic_term_id"),
                AcademicTerm.name.label("term_name"),
                AcademicSession.id.label("academic_session_id"),
                AcademicSession.name.label("session_name"),
                SubjectTeacherAssignment.is_active.label("is_active"),
            )
            .join(SchoolClass, SchoolClass.id == SubjectTeacherAssignment.school_class_id)
            .join(Subject, Subject.id == SubjectTeacherAssignment.subject_id)
            .join(AcademicTerm, AcademicTerm.id == SubjectTeacherAssignment.academic_term_id)
            .join(AcademicSession, AcademicSession.id == AcademicTerm.academic_session_id)
            .join(
                ClassSubjectOffering,
                (ClassSubjectOffering.school_class_id == SubjectTeacherAssignment.school_class_id)
                & (ClassSubjectOffering.subject_id == SubjectTeacherAssignment.subject_id)
                & (ClassSubjectOffering.academic_term_id == SubjectTeacherAssignment.academic_term_id)
                & (ClassSubjectOffering.is_active.is_(True)),
            )
            .filter(
                SubjectTeacherAssignment.teacher_id == user.id,
                SubjectTeacherAssignment.is_active.is_(True),
                SchoolClass.school_id == school_id,
                Subject.school_id == school_id,
                AcademicSession.school_id == school_id,
                SchoolClass.academic_session_id == AcademicTerm.academic_session_id,
            )
            .order_by(
                AcademicSession.name.asc(),
                AcademicSession.id.asc(),
                AcademicTerm.term_number.asc(),
                AcademicTerm.id.asc(),
                SchoolClass.level.asc(),
                SchoolClass.arm.asc(),
                SchoolClass.id.asc(),
                ClassSubjectOffering.display_order.asc(),
                Subject.name.asc(),
                Subject.id.asc(),
                SubjectTeacherAssignment.id.asc(),
            )
            .all()
        )

        subject_assignments = [
            {
                "assignment_id": row.assignment_id,
                "class_subject_offering_id": row.class_subject_offering_id,
                "school_class_id": row.school_class_id,
                "class_name": f"{row.class_level} {row.arm}".strip(),
                "class_level": row.class_level,
                "arm": row.arm,
                "subject_id": row.subject_id,
                "subject_name": row.subject_name,
                "subject_code": row.subject_code,
                "academic_term_id": row.academic_term_id,
                "term_name": row.term_name,
                "academic_session_id": row.academic_session_id,
                "session_name": row.session_name,
                "display_order": row.display_order,
                "is_active": row.is_active,
            }
            for row in subject_rows
        ]

        return {
            "teacher": teacher_info,
            "form_teacher_assignments": form_assignments,
            "subject_teacher_assignments": subject_assignments,
        }

