from typing import Any, List, Optional, Union
from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class SchoolClassService:
    PERMISSION_NAME: str = "manage_classes"
    UNIQUE_INDEX_NAME: str = "uq_school_class_school_session_level_arm_ci"
    LEGACY_UNIQUE_CONSTRAINT_NAME: str = "uq_school_class_school_session_level_arm"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    PG_FOREIGN_KEY_VIOLATION_CODE: str = "23503"

    SESSION_FK_CONSTRAINTS: tuple[str, ...] = (
        "fk_school_classes_academic_session_id_academic_sessions",
        "school_classes_academic_session_id_fkey",
    )

    DEPENDENT_FK_CONSTRAINTS: tuple[str, ...] = (
        "student_term_placements_school_class_id_fkey",
        "class_subject_offerings_school_class_id_fkey",
        "form_teacher_assignments_school_class_id_fkey",
        "subject_teacher_assignments_school_class_id_fkey",
        "result_computation_runs_school_class_id_fkey",
        "score_entry_suspensions_school_class_id_fkey",
    )

    ALLOWED_LEVELS: tuple[str, ...] = (
        "Primary 1",
        "Primary 2",
        "Primary 3",
        "Primary 4",
        "Primary 5",
        "Primary 6",
        "JS 1",
        "JS 2",
        "JS 3",
        "SS 1",
        "SS 2",
        "SS 3",
    )

    LEVEL_MAP: dict[str, str] = {lvl.lower(): lvl for lvl in ALLOWED_LEVELS}

    @classmethod
    def _normalize_and_validate_level(cls, level: Any) -> str:
        if level is None or not isinstance(level, str):
            raise ValueError("Class level is required.")
        normalized = level.strip()
        if not normalized:
            raise ValueError("Class level is required.")
        canonical = cls.LEVEL_MAP.get(normalized.lower())
        if not canonical:
            raise ValueError(
                f"Invalid class level '{normalized}'. Allowed levels are: {', '.join(cls.ALLOWED_LEVELS)}."
            )
        return canonical

    @classmethod
    def _normalize_and_validate_arm(cls, arm: Any) -> str:
        if arm is None or not isinstance(arm, str):
            raise ValueError("Class arm is required.")
        normalized = arm.strip()
        if not normalized:
            raise ValueError("Class arm is required.")
        if len(normalized) > 50:
            raise ValueError("Class arm must not exceed 50 characters.")
        return normalized

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> User:
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school.id,
        ):
            raise PermissionError("User does not have permission to manage classes for this school.")

        return user

    @classmethod
    def _validate_academic_session(cls, academic_session_id: Any, school_id: int) -> AcademicSession:
        if (
            academic_session_id is None
            or isinstance(academic_session_id, bool)
            or not isinstance(academic_session_id, int)
            or academic_session_id <= 0
        ):
            raise ValueError("Valid academic session ID is required.")

        session = db.session.get(AcademicSession, academic_session_id)
        if not session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")
        if session.school_id != school_id:
            raise ValueError("Academic session does not belong to this school.")

        return session

    @classmethod
    def _lock_academic_session(cls, academic_session_id: Any, school_id: int) -> AcademicSession:
        """
        Locks the parent AcademicSession row with FOR UPDATE and populate_existing()
        to serialize concurrent modifications and establish canonical parent -> child lock ordering.
        Does not commit or rollback inside this helper.
        """
        if (
            academic_session_id is None
            or isinstance(academic_session_id, bool)
            or not isinstance(academic_session_id, int)
            or academic_session_id <= 0
        ):
            raise ValueError("Valid academic session ID is required.")

        session = (
            db.session.query(AcademicSession)
            .filter(AcademicSession.id == academic_session_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")
        if session.school_id != school_id:
            raise ValueError("Academic session does not belong to this school.")

        return session

    @classmethod
    def _is_session_fk_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a foreign-key
        violation (SQLSTATE 23503) on academic_session_id referencing academic_sessions.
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
        if sqlstate != cls.PG_FOREIGN_KEY_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        if constraint_name:
            return constraint_name in cls.SESSION_FK_CONSTRAINTS

        error_str = str(error)
        return any(fk in error_str for fk in cls.SESSION_FK_CONSTRAINTS)

    @classmethod
    def _is_unique_violation_error(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a unique-constraint
        violation (SQLSTATE 23505) on the session-scoped SchoolClass unique index.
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
        if constraint_name:
            return constraint_name in (cls.UNIQUE_INDEX_NAME, cls.LEGACY_UNIQUE_CONSTRAINT_NAME)

        error_str = str(error)
        return (
            cls.UNIQUE_INDEX_NAME in error_str
            or cls.LEGACY_UNIQUE_CONSTRAINT_NAME in error_str
        )

    @classmethod
    def _is_dependent_fk_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a foreign-key
        violation (SQLSTATE 23503) on one of the six direct SchoolClass dependency relationships.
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
        if sqlstate != cls.PG_FOREIGN_KEY_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        if constraint_name:
            return constraint_name in cls.DEPENDENT_FK_CONSTRAINTS

        error_str = str(error)
        return any(fk in error_str for fk in cls.DEPENDENT_FK_CONSTRAINTS)

    @classmethod
    def create_class(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
        level: str,
        arm: str,
    ) -> SchoolClass:
        """
        Creates a new class for a school within a specific academic session:
        - Validates calling user and enforces manage_classes authorization for the school
        - Verifies the school exists
        - Validates academic_session_id and verifies the session exists and belongs to the school
        - Normalizes and validates level against canonical standards and arm as a free-form string (<= 50 chars)
        - Prevents duplicate (school_id, academic_session_id, level, arm) combinations
        - Handles database uniqueness violations cleanly without masking unrelated integrity errors
        - Commits once and returns the created SchoolClass
        """
        cls._require_permission(calling_user, school_id)

        session = cls._lock_academic_session(academic_session_id, school_id)
        canonical_level = cls._normalize_and_validate_level(level)
        normalized_arm = cls._normalize_and_validate_arm(arm)

        existing = SchoolClass.query.filter(
            SchoolClass.school_id == school_id,
            SchoolClass.academic_session_id == session.id,
            func.lower(SchoolClass.level) == canonical_level.lower(),
            func.lower(SchoolClass.arm) == normalized_arm.lower(),
        ).first()
        if existing:
            raise ValueError(
                f"A class with level '{canonical_level}' and arm '{normalized_arm}' already exists for this academic session."
            )

        school_class = SchoolClass(
            school_id=school_id,
            academic_session_id=session.id,
            level=canonical_level,
            arm=normalized_arm,
        )
        db.session.add(school_class)
        try:
            db.session.commit()
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_unique_violation_error(exc):
                raise ValueError(
                    f"A class with level '{canonical_level}' and arm '{normalized_arm}' already exists for this academic session."
                )
            if cls._is_session_fk_violation(exc):
                raise ValueError(
                    f"Academic session with ID {academic_session_id} not found."
                )
            raise

        return school_class

    @classmethod
    def list_classes(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
    ) -> List[SchoolClass]:
        """
        Lists all classes belonging to a school strictly scoped to a specific academic session:
        - Validates calling user and enforces manage_classes authorization for the school
        - Verifies the school exists
        - Validates academic_session_id and verifies the session exists and belongs to the school
        - Returns classes ordered by academic level progression then arm, then id
        """
        cls._require_permission(calling_user, school_id)

        session = cls._validate_academic_session(academic_session_id, school_id)

        level_order_case = case(
            {level: index for index, level in enumerate(cls.ALLOWED_LEVELS)},
            value=SchoolClass.level,
            else_=len(cls.ALLOWED_LEVELS),
        )

        return (
            SchoolClass.query.filter_by(
                school_id=school_id,
                academic_session_id=session.id,
            )
            .order_by(level_order_case, func.lower(SchoolClass.arm), SchoolClass.id)
            .all()
        )

    @classmethod
    def get_class(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
    ) -> SchoolClass:
        """
        Retrieves a single class by ID:
        - Validates calling user
        - Verifies the class exists
        - Enforces manage_classes authorization for the class's school
        - Returns the SchoolClass
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            school_class_id is None
            or isinstance(school_class_id, bool)
            or not isinstance(school_class_id, int)
            or school_class_id <= 0
        ):
            raise ValueError("Valid school class ID is required.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        cls._require_permission(calling_user, school_class.school_id)

        return school_class

    @classmethod
    def update_class(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        level: Optional[str] = None,
        arm: Optional[str] = None,
        **kwargs: Any,
    ) -> SchoolClass:
        """
        Updates allowed fields (level, arm) of a class:
        - Disallows modifications to id, school_id, academic_session_id, created_at, or unknown fields
        - Pre-reads class to determine school_id for authorization
        - Acquires SchoolClass FOR UPDATE with populate_existing() for authoritative state
        - Reuses normalization and validation rules
        - Prevents duplicate (school_id, academic_session_id, level, arm) within the academic session
        - Handles database uniqueness violations cleanly without masking unrelated integrity errors
        - Commits and returns the updated SchoolClass
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            school_class_id is None
            or isinstance(school_class_id, bool)
            or not isinstance(school_class_id, int)
            or school_class_id <= 0
        ):
            raise ValueError("Valid school class ID is required.")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if level is None and arm is None:
            raise ValueError("At least one field (level or arm) must be provided for update.")

        # 1. Pre-read SchoolClass only to determine school_id
        pre_class = db.session.get(SchoolClass, school_class_id)
        if not pre_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        # 2. Resolve/authorize target school
        cls._require_permission(calling_user, pre_class.school_id)

        # 3. Acquire SchoolClass FOR UPDATE and refresh authoritative state
        school_class = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .with_for_update()
            .populate_existing()
            .first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        # 4. Calculate target level/arm from authoritative state
        target_level = cls._normalize_and_validate_level(level) if level is not None else school_class.level
        target_arm = cls._normalize_and_validate_arm(arm) if arm is not None else school_class.arm

        if (
            target_level.lower() != school_class.level.lower()
            or target_arm.lower() != school_class.arm.lower()
        ):
            existing = SchoolClass.query.filter(
                SchoolClass.school_id == school_class.school_id,
                SchoolClass.academic_session_id == school_class.academic_session_id,
                SchoolClass.id != school_class.id,
                func.lower(SchoolClass.level) == target_level.lower(),
                func.lower(SchoolClass.arm) == target_arm.lower(),
            ).first()
            if existing:
                raise ValueError(
                    f"A class with level '{target_level}' and arm '{target_arm}' already exists for this academic session."
                )
            school_class.level = target_level
            school_class.arm = target_arm

        try:
            db.session.commit()
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_unique_violation_error(exc):
                raise ValueError(
                    f"A class with level '{target_level}' and arm '{target_arm}' already exists for this academic session."
                )
            raise

        return school_class

    @classmethod
    def delete_class(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
    ) -> bool:
        """
        Deletes a class if no dependent academic records exist:
        - Validates school_class_id and pre-reads to determine school_id for authorization
        - Acquires SchoolClass FOR UPDATE with populate_existing()
        - Checks for dependent records:
          - StudentTermPlacement
          - ClassSubjectOffering
          - FormTeacherAssignment
          - SubjectTeacherAssignment
          - ResultComputationRun
          - ScoreEntrySuspension
        - Rejects deletion with a clear business-level error if dependencies exist
        - Deletes and commits if clean
        - Handles concurrent FK insertions with IntegrityError rollback and business-level ValueError
        - Returns True on successful deletion
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            school_class_id is None
            or isinstance(school_class_id, bool)
            or not isinstance(school_class_id, int)
            or school_class_id <= 0
        ):
            raise ValueError("Valid school class ID is required.")

        # 1. Pre-read class only to determine school_id
        pre_class = db.session.get(SchoolClass, school_class_id)
        if not pre_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        # 2. Authorize against class school
        cls._require_permission(calling_user, pre_class.school_id)

        # 3. Acquire SchoolClass FOR UPDATE and refresh authoritative class state
        school_class = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .with_for_update()
            .populate_existing()
            .first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        # 4. Dependency checks
        dependencies = []
        has_placements = (
            db.session.query(StudentTermPlacement.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_placements:
            dependencies.append("student term placements")

        has_offerings = (
            db.session.query(ClassSubjectOffering.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_offerings:
            dependencies.append("class subject offerings")

        has_form_assignments = (
            db.session.query(FormTeacherAssignment.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_form_assignments:
            dependencies.append("form teacher assignments")

        has_subject_assignments = (
            db.session.query(SubjectTeacherAssignment.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_subject_assignments:
            dependencies.append("subject teacher assignments")

        has_computation_runs = (
            db.session.query(ResultComputationRun.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_computation_runs:
            dependencies.append("result computation runs")

        has_score_entry_suspensions = (
            db.session.query(ScoreEntrySuspension.id).filter_by(school_class_id=school_class.id).first() is not None
        )
        if has_score_entry_suspensions:
            dependencies.append("score entry suspensions")

        if dependencies:
            raise ValueError(
                f"Cannot delete class with ID {school_class.id}: dependent {', '.join(dependencies)} exist."
            )

        target_class_id = school_class.id
        db.session.delete(school_class)

        try:
            db.session.commit()
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_dependent_fk_violation(exc):
                raise ValueError(
                    f"Cannot delete class with ID {target_class_id}: dependent records exist."
                )
            raise

        return True
