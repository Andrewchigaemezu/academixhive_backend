from typing import Any, List, Optional, Union
from sqlalchemy.orm import joinedload

from app.extensions import db
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.role import Role
from app.models.school_class import SchoolClass
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class StudentSubjectScoreHistoryService:
    PERMISSION_NAME: str = "view_score_history"

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def get_score_history(
        cls,
        calling_user: Union[User, int],
        score_id: int,
        school_id: Optional[int] = None,
    ) -> List[StudentSubjectScoreAudit]:
        """
        Retrieves the complete audit trail for a specific StudentSubjectScore:
        - Resolves calling user via TargetSchoolResolver.
        - Validates score_id as a positive integer.
        - Loads score, offering, and class to authoritatively derive score_school_id.
        - Enforces tenant isolation and target school resolution:
          - SUPER_ADMIN: explicit school_id is required; score must belong to that school.
          - School-bound users: scoped to user.school_id; explicit school_id must match.
        - Enforces view_score_history permission for non-SUPER_ADMIN users.
        - Role-based visibility check:
          - PRINCIPAL / ICT_ADMIN: authorized school-wide without assignment requirement.
          - TEACHER: restricted to active SubjectTeacherAssignment matching offering's subject + class + term.
          - Administrative roles take precedence over TEACHER.
          - Unauthorized roles rejected.
        - Returns ordered list of StudentSubjectScoreAudit ORM objects (chronological).
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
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

        score_school_id = school_class.school_id

        is_super = AuthorizationService.is_super_admin(user)

        if is_super:
            if (
                school_id is None
                or isinstance(school_id, bool)
                or not isinstance(school_id, int)
                or school_id <= 0
            ):
                raise ValueError("Target school_id is required for platform administrators.")

            if school_id != score_school_id:
                raise ValueError(f"Student subject score with ID {score_id} not found.")

            target_school = TargetSchoolResolver.resolve_target_school(
                calling_user=user,
                explicit_school_id=school_id,
            )
            target_school_id = target_school.id

            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.PERMISSION_NAME,
                school_id=target_school_id,
            ):
                raise PermissionError(
                    "User does not have permission to view score history for this school."
                )
        else:
            if user.school_id is None:
                raise PermissionError("User is not associated with any school.")

            if school_id is not None and school_id != user.school_id:
                raise PermissionError("Cannot access or operate on another school.")

            if user.school_id != score_school_id:
                raise PermissionError("User does not have access to scores from another school.")

            target_school_id = user.school_id

            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.PERMISSION_NAME,
                school_id=target_school_id,
            ):
                raise PermissionError(
                    "User does not have permission to view score history for this school."
                )

            user_roles = {
                role_name
                for (role_name,) in (
                    db.session.query(Role.name)
                    .join(UserRole, UserRole.role_id == Role.id)
                    .filter(
                        UserRole.user_id == user.id,
                        UserRole.school_id == target_school_id,
                    )
                    .all()
                )
            }

            if user_roles & {"ICT_ADMIN", "PRINCIPAL"}:
                pass
            elif "TEACHER" in user_roles:
                assignment = (
                    db.session.query(SubjectTeacherAssignment.id)
                    .filter(
                        SubjectTeacherAssignment.teacher_id == user.id,
                        SubjectTeacherAssignment.subject_id == offering.subject_id,
                        SubjectTeacherAssignment.school_class_id == offering.school_class_id,
                        SubjectTeacherAssignment.academic_term_id == offering.academic_term_id,
                        SubjectTeacherAssignment.is_active.is_(True),
                    )
                    .first()
                )
                if not assignment:
                    raise PermissionError(
                        "User does not have permission to view score history for this score."
                    )
            else:
                raise PermissionError("User does not have permission to view score history.")

        return (
            StudentSubjectScoreAudit.query.options(
                joinedload(StudentSubjectScoreAudit.changed_by_user)
            )
            .filter(
                StudentSubjectScoreAudit.school_id == target_school_id,
                StudentSubjectScoreAudit.student_subject_score_id == score.id,
            )
            .order_by(
                StudentSubjectScoreAudit.changed_at.asc(),
                StudentSubjectScoreAudit.id.asc(),
            )
            .all()
        )
