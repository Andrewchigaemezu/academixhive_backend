from datetime import date, datetime
from typing import Any, List, Optional, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.result_computation_run import ResultComputationRun
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student_enrollment import StudentEnrollment
from app.models.user import User
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class AcademicSessionService:
    PERMISSION_NAME: str = "manage_academic_sessions"
    PG_FOREIGN_KEY_VIOLATION_CODE: str = "23503"
    DEPENDENT_FK_CONSTRAINTS: tuple[str, ...] = (
        "fk_school_classes_academic_session_id_academic_sessions",
        "school_classes_academic_session_id_fkey",
        "result_computation_runs_academic_session_id_fkey",
        "academic_terms_academic_session_id_fkey",
        "student_enrollments_academic_session_id_fkey",
        "scratch_cards_academic_session_id_fkey",
    )

    @classmethod
    def _parse_date(cls, value: Union[date, str], field_name: str) -> date:
        if value is None:
            raise ValueError(f"{field_name} is required.")
        if isinstance(value, datetime):
            return value.date()
        if isinstance(value, date):
            return value
        if isinstance(value, str):
            clean_str = value.strip()
            if not clean_str:
                raise ValueError(f"{field_name} is required.")
            try:
                return date.fromisoformat(clean_str)
            except (ValueError, TypeError):
                raise ValueError(f"Invalid format for {field_name}. Expected YYYY-MM-DD.")
        raise ValueError(f"Invalid type for {field_name}. Expected date or ISO string.")

    @classmethod
    def _normalize_name(cls, name: str) -> str:
        if not name or not isinstance(name, str):
            raise ValueError("Session name is required.")
        normalized = name.strip()
        if not normalized:
            raise ValueError("Session name is required.")
        if len(normalized) > 50:
            raise ValueError("Session name must not exceed 50 characters.")
        return normalized

    @classmethod
    def _validate_positive_int(cls, value: Any, name: str) -> int:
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
        cls._validate_positive_int(school_id, "school ID")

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
            raise PermissionError("User does not have permission to manage academic sessions for this school.")

        return user

    @classmethod
    def create_session(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        name: str,
        start_date: Union[date, str],
        end_date: Union[date, str],
    ) -> AcademicSession:
        """
        Creates a new academic session for a school:
        - Validates calling user and enforces manage_academic_sessions permission for the school
        - Validates required inputs and verifies the school exists
        - Normalizes session name and prevents duplicates within the same school under School FOR UPDATE
        - Validates that start date is not after end date
        - Defaults is_active to False
        - Commits and returns the created AcademicSession
        """
        user = cls._require_permission(calling_user, school_id, is_resource=False)

        normalized_name = cls._normalize_name(name)
        parsed_start_date = cls._parse_date(start_date, "start_date")
        parsed_end_date = cls._parse_date(end_date, "end_date")

        if parsed_start_date > parsed_end_date:
            raise ValueError("Start date cannot be after end date.")

        try:
            # Canonical root lock order: School (FOR UPDATE) serializes case-insensitive session names
            locked_school = ScoreEntryControlLockService.lock_school_exclusive(school_id)
            cls._enforce_school_access(user=user, school=locked_school)

            existing = AcademicSession.query.filter(
                AcademicSession.school_id == locked_school.id,
                func.lower(AcademicSession.name) == normalized_name.lower(),
            ).first()
            if existing:
                raise ValueError(f"An academic session named '{normalized_name}' already exists for this school.")

            session = AcademicSession(
                school_id=locked_school.id,
                name=normalized_name,
                start_date=parsed_start_date,
                end_date=parsed_end_date,
                is_active=False,
            )
            db.session.add(session)
            db.session.commit()

            return session
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def list_sessions(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> List[AcademicSession]:
        """
        Lists all academic sessions belonging to a school:
        - Validates calling user and enforces manage_academic_sessions permission for the school
        - Verifies the school exists
        - Returns sessions ordered consistently by start date descending
        """
        cls._require_permission(calling_user, school_id, is_resource=False)

        return (
            AcademicSession.query.filter_by(school_id=school_id)
            .order_by(AcademicSession.start_date.desc(), AcademicSession.id.desc())
            .all()
        )

    @classmethod
    def get_session(
        cls,
        calling_user: Union[User, int],
        session_id: int,
    ) -> AcademicSession:
        """
        Retrieves a single academic session by ID:
        - Validates calling user
        - Verifies the session exists or raises a business error
        - Enforces manage_academic_sessions permission for the session's school
        - Returns the AcademicSession
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_positive_int(session_id, "session ID")

        session = db.session.get(AcademicSession, session_id)
        if not session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        cls._require_permission(user, session.school_id, is_resource=True)

        return session

    @classmethod
    def update_session(
        cls,
        calling_user: Union[User, int],
        session_id: int,
        name: Optional[str] = None,
        start_date: Optional[Union[date, str]] = None,
        end_date: Optional[Union[date, str]] = None,
        **kwargs: Any,
    ) -> AcademicSession:
        """
        Updates allowed fields of an academic session:
        - Reuses the same validation rules as creation
        - Serializes case-insensitive duplicate session-name checks under School FOR UPDATE
        - Validates that start date is not after end date
        - Prevents destructive behavior or unauthorized field modifications
        - Commits and returns the updated AcademicSession
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_positive_int(session_id, "session ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if name is None and start_date is None and end_date is None:
            raise ValueError("At least one field (name, start_date, or end_date) must be provided for update.")

        pre_session = db.session.get(AcademicSession, session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        cls._require_permission(user, pre_session.school_id, is_resource=True)

        try:
            # Canonical root lock order: School (FOR UPDATE) -> AcademicSession (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_exclusive(pre_session.school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            session = cls._lock_session(session_id=session_id, school_id=locked_school.id)

            if name is not None:
                normalized_name = cls._normalize_name(name)
                existing = AcademicSession.query.filter(
                    AcademicSession.school_id == session.school_id,
                    AcademicSession.id != session.id,
                    func.lower(AcademicSession.name) == normalized_name.lower(),
                ).first()
                if existing:
                    raise ValueError(f"An academic session named '{normalized_name}' already exists for this school.")
                session.name = normalized_name

            effective_start_date = (
                cls._parse_date(start_date, "start_date") if start_date is not None else session.start_date
            )
            effective_end_date = (
                cls._parse_date(end_date, "end_date") if end_date is not None else session.end_date
            )

            if start_date is not None or end_date is not None:
                if effective_start_date > effective_end_date:
                    raise ValueError("Start date cannot be after end date.")
                if start_date is not None:
                    session.start_date = effective_start_date
                if end_date is not None:
                    session.end_date = effective_end_date

            db.session.commit()
            return session
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def _is_dependent_fk_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a foreign-key
        violation (SQLSTATE 23503) on one of the direct AcademicSession dependency relationships.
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
    def _lock_session(cls, session_id: int, school_id: Optional[int] = None) -> AcademicSession:
        """
        Validates session_id and acquires an exclusive row-level lock on the AcademicSession.
        If school_id is provided, explicitly verifies AcademicSession.school_id == school_id.
        Does not commit or rollback inside this helper.
        """
        if (
            session_id is None
            or isinstance(session_id, bool)
            or not isinstance(session_id, int)
            or session_id <= 0
        ):
            raise ValueError("Valid academic session ID is required.")

        query = db.session.query(AcademicSession).filter(AcademicSession.id == session_id)
        if school_id is not None:
            if isinstance(school_id, bool) or not isinstance(school_id, int) or school_id <= 0:
                raise ValueError("Valid school ID is required.")
            query = query.filter(AcademicSession.school_id == school_id)

        session = query.populate_existing().with_for_update().first()
        if not session:
            if school_id is not None:
                raise ValueError(f"Academic session with ID {session_id} not found for school {school_id}.")
            raise ValueError(f"Academic session with ID {session_id} not found.")

        return session

    @classmethod
    def activate_session(
        cls,
        calling_user: Union[User, int],
        session_id: int,
    ) -> AcademicSession:
        """
        Activates an academic session for a school:
        - Validates calling user and session ID
        - Enforces manage_academic_sessions authorization
        - Acquires row locks following canonical lock order: School (FOR UPDATE) -> AcademicSession (FOR UPDATE)
        - Rechecks authoritative School access and AcademicSession ownership under locks
        - Deactivates any other active sessions for that school and flushes before activating target
        - Commits once and rolls back on any failure
        - Returns the activated AcademicSession
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_positive_int(session_id, "session ID")

        pre_session = db.session.get(AcademicSession, session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        cls._require_permission(user, pre_session.school_id, is_resource=True)

        try:
            # 1. Lock owning School row with FOR UPDATE first (canonical lock order: School -> AcademicSession)
            locked_school = ScoreEntryControlLockService.lock_school_exclusive(pre_session.school_id)
            cls._enforce_school_access(user=user, school=locked_school)

            # 2. Reload and lock target AcademicSession with FOR UPDATE second
            session = cls._lock_session(session_id=session_id, school_id=locked_school.id)

            # 3. Query and lock all other currently active sessions for that school and deactivate them
            currently_active_sessions = (
                db.session.query(AcademicSession)
                .filter(
                    AcademicSession.school_id == locked_school.id,
                    AcademicSession.is_active.is_(True),
                    AcademicSession.id != session.id,
                )
                .order_by(AcademicSession.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )
            for active_session in currently_active_sessions:
                active_session.is_active = False

            # 4. Flush deactivations to satisfy PostgreSQL partial unique index
            # before setting target session to active
            db.session.flush()

            # 5. Set target session to active and commit once
            session.is_active = True
            db.session.commit()

            return session
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def deactivate_session(
        cls,
        calling_user: Union[User, int],
        session_id: int,
    ) -> AcademicSession:
        """
        Deactivates an academic session:
        - Verifies the session exists and enforces permission
        - Acquires row locks using canonical ordering: School (FOR UPDATE) -> AcademicSession (FOR UPDATE)
        - Rechecks authoritative School access under locks
        - Deactivates the session and commits once, rolling back on any failure
        - Returns the session
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_positive_int(session_id, "session ID")

        pre_session = db.session.get(AcademicSession, session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        cls._require_permission(user, pre_session.school_id, is_resource=True)

        try:
            # 1. Lock owning School row with FOR UPDATE first
            locked_school = ScoreEntryControlLockService.lock_school_exclusive(pre_session.school_id)
            cls._enforce_school_access(user=user, school=locked_school)

            # 2. Lock target AcademicSession with FOR UPDATE second
            session = cls._lock_session(session_id=session_id, school_id=locked_school.id)

            session.is_active = False
            db.session.commit()

            return session
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def delete_session(
        cls,
        calling_user: Union[User, int],
        session_id: int,
    ) -> bool:
        """
        Deletes an academic session if no dependent academic or scratch-card records exist:
        - Verifies the session exists and enforces permission
        - Acquires School (FOR SHARE) -> AcademicSession (FOR UPDATE)
        - Rechecks authoritative School access under lock
        - Checks for dependent academic terms, student enrollments, school classes,
          result computation runs, and scratch cards
        - Rejects deletion with a clear business error if dependencies exist
        - Deletes and commits if clean, translating dependent FK violations to ValueError
        - Returns True on successful deletion
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_positive_int(session_id, "session ID")

        pre_session = db.session.get(AcademicSession, session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        cls._require_permission(user, pre_session.school_id, is_resource=True)

        try:
            # Canonical root lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(pre_session.school_id)
            cls._enforce_school_access(user=user, school=locked_school)
            session = cls._lock_session(session_id=session_id, school_id=locked_school.id)

            dependencies = []
            has_terms = db.session.query(AcademicTerm.id).filter_by(academic_session_id=session.id).first() is not None
            if has_terms:
                dependencies.append("academic terms")

            has_enrollments = db.session.query(StudentEnrollment.id).filter_by(academic_session_id=session.id).first() is not None
            if has_enrollments:
                dependencies.append("student enrollments")

            has_classes = (
                db.session.query(SchoolClass.id)
                .filter_by(academic_session_id=session.id)
                .first()
                is not None
            )
            if has_classes:
                dependencies.append("school classes")

            has_runs = (
                db.session.query(ResultComputationRun.id)
                .filter_by(academic_session_id=session.id)
                .first()
                is not None
            )
            if has_runs:
                dependencies.append("result computation runs")

            has_scratch_cards = (
                db.session.query(ScratchCard.id)
                .filter_by(academic_session_id=session.id)
                .first()
                is not None
            )
            if has_scratch_cards:
                dependencies.append("scratch cards")

            if dependencies:
                raise ValueError(
                    f"Cannot delete academic session with ID {session.id}: dependent {', '.join(dependencies)} exist."
                )

            target_session_id = session.id
            db.session.delete(session)
            try:
                db.session.commit()
            except IntegrityError as exc:
                db.session.rollback()
                if cls._is_dependent_fk_violation(exc):
                    raise ValueError(
                        f"Cannot delete academic session with ID {target_session_id}: dependent records exist."
                    )
                raise

            return True
        except Exception:
            db.session.rollback()
            raise
