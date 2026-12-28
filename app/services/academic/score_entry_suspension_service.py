from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple, Union

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService


class SuspensionCheckResult:
    """
    Structured context returned by is_score_entry_suspended.
    Supports unpacking as (is_suspended, scope, suspension),
    attribute access, and boolean evaluation.
    """

    def __init__(
        self,
        is_suspended: bool,
        scope: Optional[str] = None,
        suspension: Optional[ScoreEntrySuspension] = None,
        message: Optional[str] = None,
    ):
        self.is_suspended = is_suspended
        self.scope = scope
        self.suspension = suspension
        self.reason = suspension.reason if suspension else None
        self.message = message

    def __bool__(self) -> bool:
        return self.is_suspended

    def __iter__(self):
        return iter((self.is_suspended, self.scope, self.suspension))

    def __getitem__(self, index):
        return (self.is_suspended, self.scope, self.suspension)[index]


class ScoreEntrySuspensionService:
    PERMISSION_NAME: str = "manage_score_entry_suspension"
    TEACHER_STATUS_PERMISSION: str = "enter_scores"

    # -------------------------------------------------------------------------
    # Internal Validation & Authorization Helpers
    # -------------------------------------------------------------------------

    @classmethod
    def _validate_positive_int(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _validate_reason(cls, reason: Any) -> Optional[str]:
        if reason is None:
            return None
        if not isinstance(reason, str):
            raise ValueError("reason must be a string.")
        cleaned = reason.strip()
        if len(cleaned) > 500:
            raise ValueError("reason must be 500 characters or fewer.")
        return cleaned if cleaned else None

    @classmethod
    def _require_permission(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
    ) -> Tuple[User, School]:
        """
        Validates calling user and resolves target school using TargetSchoolResolver:
        - SUPER_ADMIN: can operate across schools, school_id required
        - School-bound users: defaults to calling_user.school_id; if explicit school_id
          supplied, must match calling_user.school_id
        - Enforces manage_score_entry_suspension permission for that school
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if school_id is not None:
            cls._validate_positive_int(school_id, "school_id")
            explicit_school_id = school_id
        else:
            explicit_school_id = None

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=explicit_school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError(
                "User does not have permission to manage score entry suspensions for this school."
            )

        return user, target_school

    @classmethod
    def _authorize_status_check(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
    ) -> Tuple[User, School, bool, Optional[SchoolClass], Optional[AcademicTerm]]:
        """
        Authorizes read-only suspension status inspection:
        - Resolves calling user and authoritative target school via TargetSchoolResolver.
        - Validates paired school_class_id and academic_term_id parameters.
        - Users with manage_score_entry_suspension retain school-wide and class-term access.
        - Users without manage_score_entry_suspension must hold enter_scores and an active
          TEACHER role for the target school, must provide both school_class_id and
          academic_term_id belonging to that school, and must hold an active
          SubjectTeacherAssignment for that exact class and term.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if school_id is not None:
            cls._validate_positive_int(school_id, "school_id")
            explicit_school_id = school_id
        else:
            explicit_school_id = None

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=explicit_school_id,
        )

        has_class = school_class_id is not None
        has_term = academic_term_id is not None
        if has_class != has_term:
            raise ValueError(
                "Both school_class_id and academic_term_id must be supplied together."
            )

        has_manage_permission = AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        )

        school_class = None
        academic_term = None

        if has_manage_permission:
            if has_class and has_term:
                school_class, academic_term = cls._validate_class_term_scope(
                    school_class_id=school_class_id,
                    academic_term_id=academic_term_id,
                    expected_school_id=target_school.id,
                    school_label="target school",
                )
            return user, target_school, True, school_class, academic_term

        has_teacher_role = (
            db.session.query(UserRole.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(
                UserRole.user_id == user.id,
                Role.name == "TEACHER",
                UserRole.school_id == target_school.id,
            )
            .first()
            is not None
        )
        if not has_teacher_role or not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.TEACHER_STATUS_PERMISSION,
            school_id=target_school.id,
        ):
            raise PermissionError(
                "User does not have permission to view score entry suspension status for this school."
            )

        if not (has_class and has_term):
            raise PermissionError(
                "Both school_class_id and academic_term_id are required to check score entry suspension status."
            )

        school_class, academic_term = cls._validate_class_term_scope(
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            expected_school_id=target_school.id,
            school_label="target school",
        )

        assigned = (
            db.session.query(SubjectTeacherAssignment.id)
            .filter(
                SubjectTeacherAssignment.teacher_id == user.id,
                SubjectTeacherAssignment.school_class_id == school_class.id,
                SubjectTeacherAssignment.academic_term_id == academic_term.id,
                SubjectTeacherAssignment.is_active.is_(True),
            )
            .first()
            is not None
        )
        if not assigned:
            raise PermissionError(
                "Authenticated teacher does not have an active subject teacher assignment for this class and term."
            )

        return user, target_school, False, school_class, academic_term

    @classmethod
    def _validate_class_term_scope(
        cls,
        school_class_id: Any,
        academic_term_id: Any,
        expected_school_id: Optional[int] = None,
        school_label: str = "target school",
    ) -> Tuple[SchoolClass, AcademicTerm]:
        """
        Validates class and term identifiers, existence, school ownership,
        and mutual alignment:
        - Validates school_class_id and academic_term_id as positive integers
        - Loads SchoolClass and AcademicTerm
        - If expected_school_id is provided, verifies both belong to expected_school_id
        - Verifies class and term belong to the same school
        - Verifies class and term belong to the same academic session
        - Returns (SchoolClass, AcademicTerm)
        """
        cls._validate_positive_int(school_class_id, "school_class_id")
        cls._validate_positive_int(academic_term_id, "academic_term_id")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        academic_term = db.session.get(AcademicTerm, academic_term_id)
        if not academic_term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        term_session = academic_term.academic_session or db.session.get(
            AcademicSession, academic_term.academic_session_id
        )

        if expected_school_id is not None:
            if school_class.school_id != expected_school_id:
                raise ValueError(f"School class does not belong to the {school_label}.")
            if not term_session or term_session.school_id != expected_school_id:
                raise ValueError(f"Academic term does not belong to the {school_label}.")

        if term_session and school_class.school_id != term_session.school_id:
            raise ValueError("School class and academic term must belong to the same school.")

        if school_class.academic_session_id != academic_term.academic_session_id:
            raise ValueError(
                "Mismatched class and term: school class and academic term must belong to the same academic session."
            )

        return school_class, academic_term

    # -------------------------------------------------------------------------
    # Core Public Methods
    # -------------------------------------------------------------------------

    @classmethod
    def suspend_class_term(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        reason: Optional[str] = None,
        school_id: Optional[int] = None,
    ) -> ScoreEntrySuspension:
        """
        Suspends score entry for a specific school class and academic term:
        - Resolves target school using TargetSchoolResolver (SUPER_ADMIN must explicitly provide school_id)
        - Validates school_class_id and academic_term_id as positive integers
        - Validates both records exist and belong to the target school
        - Validates school_class.academic_session_id == academic_term.academic_session_id
        - Enforces manage_score_entry_suspension authorization
        - Idempotent: if an active suspension already exists, updates reason (if provided) and returns it
        - Returns active ScoreEntrySuspension
        """
        try:
            cleaned_reason = cls._validate_reason(reason)
            explicit_school_id = school_id if school_id is not None else None
            user, target_school = cls._require_permission(
                calling_user=calling_user,
                school_id=explicit_school_id,
            )

            school_class, academic_term = cls._validate_class_term_scope(
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
                expected_school_id=target_school.id,
                school_label="target school",
            )

            ScoreEntryControlLockService.lock_school_and_class(target_school.id, school_class.id)

            active_suspension = (
                db.session.query(ScoreEntrySuspension)
                .populate_existing()
                .filter(
                    ScoreEntrySuspension.school_id == target_school.id,
                    ScoreEntrySuspension.school_class_id == school_class.id,
                    ScoreEntrySuspension.academic_term_id == academic_term.id,
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                    ScoreEntrySuspension.is_active.is_(True),
                )
                .first()
            )
            if active_suspension:
                if cleaned_reason is not None and cleaned_reason != active_suspension.reason:
                    active_suspension.reason = cleaned_reason
                    active_suspension.updated_at = datetime.now(timezone.utc)
                db.session.commit()
                return active_suspension

            try:
                suspension = ScoreEntrySuspension(
                    school_id=target_school.id,
                    scope=ScoreEntrySuspension.SCOPE_CLASS_TERM,
                    school_class_id=school_class.id,
                    academic_term_id=academic_term.id,
                    is_active=True,
                    reason=cleaned_reason,
                    suspended_by=user.id,
                    suspended_at=datetime.now(timezone.utc),
                )
                db.session.add(suspension)
                db.session.commit()
                return suspension
            except IntegrityError:
                db.session.rollback()
                existing = (
                    db.session.query(ScoreEntrySuspension)
                    .populate_existing()
                    .filter(
                        ScoreEntrySuspension.school_id == target_school.id,
                        ScoreEntrySuspension.school_class_id == school_class.id,
                        ScoreEntrySuspension.academic_term_id == academic_term.id,
                        ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                        ScoreEntrySuspension.is_active.is_(True),
                    )
                    .first()
                )
                if existing:
                    db.session.commit()
                    return existing
                raise
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def lift_class_term(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        school_id: Optional[int] = None,
    ) -> ScoreEntrySuspension:
        """
        Lifts score entry suspension for a specific school class and academic term:
        - Resolves target school using TargetSchoolResolver (SUPER_ADMIN must explicitly provide school_id)
        - Validates school_class_id and academic_term_id as positive integers
        - Validates both records exist and belong to the target school
        - Validates school_class.academic_session_id == academic_term.academic_session_id
        - Deactivates current active CLASS_TERM record by setting is_active=False
        - Records lifted_by and lifted_at
        - Returns updated ScoreEntrySuspension
        """
        try:
            explicit_school_id = school_id if school_id is not None else None
            user, target_school = cls._require_permission(
                calling_user=calling_user,
                school_id=explicit_school_id,
            )

            school_class, academic_term = cls._validate_class_term_scope(
                school_class_id=school_class_id,
                academic_term_id=academic_term_id,
                expected_school_id=target_school.id,
                school_label="target school",
            )

            ScoreEntryControlLockService.lock_school_and_class(target_school.id, school_class.id)

            active_suspension = (
                db.session.query(ScoreEntrySuspension)
                .populate_existing()
                .filter(
                    ScoreEntrySuspension.school_id == target_school.id,
                    ScoreEntrySuspension.school_class_id == school_class.id,
                    ScoreEntrySuspension.academic_term_id == academic_term.id,
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                    ScoreEntrySuspension.is_active.is_(True),
                )
                .first()
            )
            if not active_suspension:
                raise ValueError("No active score entry suspension found for this class and term.")

            now = datetime.now(timezone.utc)
            active_suspension.is_active = False
            active_suspension.lifted_by = user.id
            active_suspension.lifted_at = now
            active_suspension.updated_at = now
            db.session.commit()
            return active_suspension
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def suspend_global(
        cls,
        calling_user: Union[User, int],
        reason: Optional[str] = None,
        school_id: Optional[int] = None,
    ) -> ScoreEntrySuspension:
        """
        Suspends score entry school-wide across all classes, sessions, and terms:
        - Resolves target school and authorizes caller
        - Only one active GLOBAL suspension allowed per school
        - Idempotent: if active global suspension exists, updates reason (if provided) and returns it
        - Returns active ScoreEntrySuspension
        """
        try:
            cleaned_reason = cls._validate_reason(reason)
            explicit_school_id = school_id if school_id is not None else None
            user, target_school = cls._require_permission(calling_user, explicit_school_id)

            ScoreEntryControlLockService.lock_school_exclusive(target_school.id)

            active_global = (
                db.session.query(ScoreEntrySuspension)
                .populate_existing()
                .filter(
                    ScoreEntrySuspension.school_id == target_school.id,
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                    ScoreEntrySuspension.is_active.is_(True),
                )
                .first()
            )
            if active_global:
                if cleaned_reason is not None and cleaned_reason != active_global.reason:
                    active_global.reason = cleaned_reason
                    active_global.updated_at = datetime.now(timezone.utc)
                db.session.commit()
                return active_global

            try:
                suspension = ScoreEntrySuspension(
                    school_id=target_school.id,
                    scope=ScoreEntrySuspension.SCOPE_GLOBAL,
                    school_class_id=None,
                    academic_term_id=None,
                    is_active=True,
                    reason=cleaned_reason,
                    suspended_by=user.id,
                    suspended_at=datetime.now(timezone.utc),
                )
                db.session.add(suspension)
                db.session.commit()
                return suspension
            except IntegrityError:
                db.session.rollback()
                existing = (
                    db.session.query(ScoreEntrySuspension)
                    .populate_existing()
                    .filter(
                        ScoreEntrySuspension.school_id == target_school.id,
                        ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                        ScoreEntrySuspension.is_active.is_(True),
                    )
                    .first()
                )
                if existing:
                    db.session.commit()
                    return existing
                raise
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def lift_global(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
    ) -> ScoreEntrySuspension:
        """
        Lifts school-wide global score entry suspension:
        - Resolves target school and authorizes caller
        - Marks active global record inactive, recording lifted_by and lifted_at
        - Returns updated ScoreEntrySuspension
        """
        try:
            explicit_school_id = school_id if school_id is not None else None
            user, target_school = cls._require_permission(calling_user, explicit_school_id)

            ScoreEntryControlLockService.lock_school_exclusive(target_school.id)

            active_global = (
                db.session.query(ScoreEntrySuspension)
                .populate_existing()
                .filter(
                    ScoreEntrySuspension.school_id == target_school.id,
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                    ScoreEntrySuspension.is_active.is_(True),
                )
                .first()
            )
            if not active_global:
                raise ValueError("No active global score entry suspension found for this school.")

            now = datetime.now(timezone.utc)
            active_global.is_active = False
            active_global.lifted_by = user.id
            active_global.lifted_at = now
            active_global.updated_at = now
            db.session.commit()
            return active_global
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def get_suspension_status(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        include_auth_context: bool = False,
    ) -> dict:
        """
        Retrieves current suspension status for a school, with optional class and term context:
        - When both school_class_id and academic_term_id are absent, returns school/global status.
        - When both are present, validates both, verifies existence and school ownership,
          verifies class.academic_session_id == term.academic_session_id, and queries CLASS_TERM
          suspension using school_id, school_class_id, academic_term_id, scope=CLASS_TERM, is_active=True.
        - When exactly one of school_class_id or academic_term_id is supplied, raises ValueError.
        """
        explicit_school_id = school_id if school_id is not None else None
        _user, target_school, can_manage, school_class, academic_term = cls._authorize_status_check(
            calling_user=calling_user,
            school_id=explicit_school_id,
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
        )

        global_suspension = (
            db.session.query(ScoreEntrySuspension)
            .filter(
                ScoreEntrySuspension.school_id == target_school.id,
                ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                ScoreEntrySuspension.is_active.is_(True),
            )
            .first()
        )

        class_term_suspension = None
        if school_class is not None and academic_term is not None:
            class_term_suspension = (
                db.session.query(ScoreEntrySuspension)
                .filter(
                    ScoreEntrySuspension.school_id == target_school.id,
                    ScoreEntrySuspension.school_class_id == school_class.id,
                    ScoreEntrySuspension.academic_term_id == academic_term.id,
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                    ScoreEntrySuspension.is_active.is_(True),
                )
                .first()
            )

        is_suspended = bool(global_suspension or class_term_suspension)
        effective_scope = (
            ScoreEntrySuspension.SCOPE_GLOBAL
            if global_suspension
            else (ScoreEntrySuspension.SCOPE_CLASS_TERM if class_term_suspension else None)
        )
        active_suspension = global_suspension or class_term_suspension

        result = {
            "is_suspended": is_suspended,
            "scope": effective_scope,
            "active_suspension": active_suspension,
            "global_suspension": global_suspension,
            "class_term_suspension": class_term_suspension,
        }
        if include_auth_context:
            result["target_school_id"] = target_school.id
            result["can_manage"] = can_manage
        return result

    @classmethod
    def list_suspensions(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        is_active: Optional[bool] = None,
        scope: Optional[str] = None,
    ) -> List[ScoreEntrySuspension]:
        """
        Lists score entry suspension records for a school with optional filters:
        - academic_session_id: filters suspensions where the term belongs to this session
        - academic_term_id: filters by exact academic term
        - school_class_id: filters by exact school class
        - is_active: boolean filter
        - scope: 'GLOBAL' or 'CLASS_TERM'
        - Rejects contradictory pairwise session/class/term combinations
        - Returns suspensions ordered by created_at descending, then id descending
        """
        explicit_school_id = school_id if school_id is not None else None
        user, target_school = cls._require_permission(calling_user, explicit_school_id)

        session = None
        if academic_session_id is not None:
            cls._validate_positive_int(academic_session_id, "academic_session_id")
            session = db.session.get(AcademicSession, academic_session_id)
            if not session:
                raise ValueError(f"Academic session with ID {academic_session_id} not found.")
            if session.school_id != target_school.id:
                raise ValueError("Academic session does not belong to this school.")

        term = None
        if academic_term_id is not None:
            cls._validate_positive_int(academic_term_id, "academic_term_id")
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            term_session = term.academic_session or db.session.get(
                AcademicSession, term.academic_session_id
            )
            if not term_session or term_session.school_id != target_school.id:
                raise ValueError("Academic term does not belong to this school.")

        school_class = None
        if school_class_id is not None:
            cls._validate_positive_int(school_class_id, "school_class_id")
            school_class = db.session.get(SchoolClass, school_class_id)
            if not school_class:
                raise ValueError(f"School class with ID {school_class_id} not found.")
            if school_class.school_id != target_school.id:
                raise ValueError("School class does not belong to this school.")

        # Cross-validations:
        # 1. If academic_session_id and school_class_id are both supplied:
        if academic_session_id is not None and school_class_id is not None:
            if school_class.academic_session_id != academic_session_id:
                raise ValueError(
                    "School class does not belong to the specified academic session."
                )

        # 2. If academic_session_id and academic_term_id are both supplied:
        if academic_session_id is not None and academic_term_id is not None:
            if term.academic_session_id != academic_session_id:
                raise ValueError(
                    "Academic term does not belong to the specified academic session."
                )

        # 3. If school_class_id and academic_term_id are both supplied:
        if school_class_id is not None and academic_term_id is not None:
            if school_class.academic_session_id != term.academic_session_id:
                raise ValueError(
                    "Mismatched class and term: school class and academic term must belong to the same academic session."
                )

        query = db.session.query(ScoreEntrySuspension).filter(
            ScoreEntrySuspension.school_id == target_school.id
        )

        if academic_session_id is not None:
            term_ids_subquery = (
                db.session.query(AcademicTerm.id)
                .filter(AcademicTerm.academic_session_id == academic_session_id)
                .subquery()
            )
            query = query.filter(ScoreEntrySuspension.academic_term_id.in_(term_ids_subquery))

        if academic_term_id is not None:
            query = query.filter(ScoreEntrySuspension.academic_term_id == academic_term_id)

        if school_class_id is not None:
            query = query.filter(ScoreEntrySuspension.school_class_id == school_class_id)

        if is_active is not None:
            if not isinstance(is_active, bool):
                raise ValueError("is_active filter must be a boolean.")
            query = query.filter(ScoreEntrySuspension.is_active.is_(is_active))

        if scope is not None:
            if scope not in ScoreEntrySuspension.VALID_SCOPES:
                raise ValueError(
                    f"Invalid scope: {scope}. Expected one of {sorted(ScoreEntrySuspension.VALID_SCOPES)}."
                )
            query = query.filter(ScoreEntrySuspension.scope == scope)

        return query.order_by(
            ScoreEntrySuspension.created_at.desc(),
            ScoreEntrySuspension.id.desc(),
        ).all()

    @classmethod
    def is_score_entry_suspended(
        cls,
        school_id: int,
        school_class_id: int,
        academic_term_id: int,
    ) -> SuspensionCheckResult:
        """
        Internal check used by score-writing services:
        1. Validates all three IDs as positive integers.
        2. Loads SchoolClass and AcademicTerm and defensively validates:
           - class belongs to school_id
           - term belongs to school_id
           - class.academic_session_id == term.academic_session_id
        3. Checks active GLOBAL suspension for the school.
        4. Checks active CLASS_TERM suspension for exact school_id, school_class_id, academic_term_id.
        5. Treats GLOBAL suspension as overriding all class/term states.
        6. Returns SuspensionCheckResult with rich context.
        """
        cls._validate_positive_int(school_id, "school_id")
        school_class, academic_term = cls._validate_class_term_scope(
            school_class_id=school_class_id,
            academic_term_id=academic_term_id,
            expected_school_id=school_id,
            school_label="specified school",
        )

        # 1. Check active GLOBAL suspension for the school
        global_suspension = (
            db.session.query(ScoreEntrySuspension)
            .filter(
                ScoreEntrySuspension.school_id == school_id,
                ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                ScoreEntrySuspension.is_active.is_(True),
            )
            .first()
        )
        if global_suspension:
            msg = "Score entry is suspended globally for this school."
            if global_suspension.reason:
                msg = f"{msg} Reason: {global_suspension.reason}"
            return SuspensionCheckResult(
                is_suspended=True,
                scope=ScoreEntrySuspension.SCOPE_GLOBAL,
                suspension=global_suspension,
                message=msg,
            )

        # 2. Check active CLASS_TERM suspension for the exact school, class, and term
        class_term_suspension = (
            db.session.query(ScoreEntrySuspension)
            .filter(
                ScoreEntrySuspension.school_id == school_id,
                ScoreEntrySuspension.school_class_id == school_class.id,
                ScoreEntrySuspension.academic_term_id == academic_term.id,
                ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                ScoreEntrySuspension.is_active.is_(True),
            )
            .first()
        )
        if class_term_suspension:
            msg = "Score entry is suspended for this class and term."
            if class_term_suspension.reason:
                msg = f"{msg} Reason: {class_term_suspension.reason}"
            return SuspensionCheckResult(
                is_suspended=True,
                scope=ScoreEntrySuspension.SCOPE_CLASS_TERM,
                suspension=class_term_suspension,
                message=msg,
            )

        return SuspensionCheckResult(
            is_suspended=False,
            scope=None,
            suspension=None,
            message=None,
        )
