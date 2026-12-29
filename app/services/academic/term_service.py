from datetime import date, datetime
from typing import Any, List, Optional, Tuple, Union
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.school import School
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.scratch_card import ScratchCard
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class AcademicTermService:
    PERMISSION_NAME: str = "manage_academic_sessions"
    PG_FOREIGN_KEY_VIOLATION_CODE: str = "23503"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    SESSION_NUMBER_UNIQUE_INDEX: str = "uq_academic_term_session_number"
    SESSION_NAME_CI_UNIQUE_INDEX: str = "uq_academic_term_session_name_ci"
    DEPENDENT_FK_CONSTRAINTS: tuple[str, ...] = (
        "student_term_placements_academic_term_id_fkey",
        "subject_teacher_assignments_academic_term_id_fkey",
        "form_teacher_assignments_academic_term_id_fkey",
        "class_subject_offerings_academic_term_id_fkey",
        "result_computation_runs_academic_term_id_fkey",
        "score_entry_suspensions_academic_term_id_fkey",
        "scratch_cards_academic_term_id_fkey",
        "student_psychomotor_evaluations_academic_term_id_fkey",
    )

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
            raise ValueError("Term name is required.")
        normalized = name.strip()
        if not normalized:
            raise ValueError("Term name is required.")
        if len(normalized) > 20:
            raise ValueError("Term name must not exceed 20 characters.")
        return normalized

    @classmethod
    def _validate_term_number(cls, term_number: Any) -> int:
        if term_number is None or isinstance(term_number, bool) or not isinstance(term_number, int):
            raise ValueError("Term number must be an integer from 1 through 3.")
        if term_number not in (1, 2, 3):
            raise ValueError("Term number must be an integer from 1 through 3.")
        return term_number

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
    ) -> Tuple[User, School]:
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
            raise PermissionError("User does not have permission to manage academic sessions for this school.")

        return user, fresh_school

    @classmethod
    def _revalidate_caller_in_transaction(
        cls,
        actor_id: int,
        locked_school: School,
    ) -> User:
        """
        Refreshes the acting User from the database inside the active transaction
        after acquiring the School FOR SHARE lock and revalidates active status,
        platform SUPER_ADMIN ownership or school-bound membership, active-school
        restrictions, and manage_academic_sessions permission against authoritative DB state.

        Does NOT acquire User or UserRole row locks so AcademicTermService remains
        deadlock-free with services that acquire School -> SchoolClass -> User
        (FormTeacherService, SubjectTeacherService) and School -> Actor User ->
        UserRole -> AcademicSession -> AcademicTerm (ScratchCardService,
        StudentPsychomotorEvaluationService).
        """
        fresh_actor = db.session.get(User, actor_id, populate_existing=True)
        if not fresh_actor:
            raise ValueError("Calling user not found.")
        resolved_actor = TargetSchoolResolver.resolve_calling_user(fresh_actor)
        cls._enforce_school_access(user=resolved_actor, school=locked_school)
        if not AuthorizationService.has_permission_for_school(
            user=resolved_actor,
            permission_name=cls.PERMISSION_NAME,
            school_id=locked_school.id,
        ):
            raise PermissionError(
                "User does not have permission to manage academic sessions for this school."
            )
        return resolved_actor

    @classmethod
    def _extract_pg_error_metadata(cls, exc: IntegrityError) -> Optional[Tuple[Optional[str], Optional[str], str]]:
        orig = getattr(exc, "orig", None)
        if orig is None:
            return None

        sqlstate = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
        diag = getattr(orig, "diag", None)
        if sqlstate is None and diag is not None:
            sqlstate = getattr(diag, "sqlstate", None)

        constraint_name = getattr(diag, "constraint_name", None) if diag is not None else None
        if not constraint_name:
            constraint_name = getattr(orig, "constraint_name", None)

        return sqlstate, constraint_name, str(orig).lower()

    @classmethod
    def _is_dependent_fk_violation(cls, exc: IntegrityError) -> bool:
        """
        Returns True only when IntegrityError is a PostgreSQL foreign-key violation
        (SQLSTATE 23503) referencing one of the eight tables that depend on
        academic_terms.id. Unrelated IntegrityError failures return False so callers
        re-raise them instead of misreporting them as dependency conflicts.
        """
        meta = cls._extract_pg_error_metadata(exc)
        if meta is None:
            return False
        sqlstate, constraint_name, error_text = meta

        if sqlstate != cls.PG_FOREIGN_KEY_VIOLATION_CODE:
            return False

        if constraint_name:
            return constraint_name in cls.DEPENDENT_FK_CONSTRAINTS

        return any(name in error_text for name in cls.DEPENDENT_FK_CONSTRAINTS)

    @classmethod
    def _translate_term_uniqueness_violation(
        cls,
        exc: IntegrityError,
        valid_term_number: Optional[int] = None,
        normalized_name: Optional[str] = None,
    ) -> Optional[ValueError]:
        """
        Translates PostgreSQL unique-constraint violations (SQLSTATE 23505) for
        uq_academic_term_session_number or uq_academic_term_session_name_ci into
        clear business ValueErrors. Returns None for all other IntegrityErrors so
        unrelated failures propagate unchanged.
        """
        meta = cls._extract_pg_error_metadata(exc)
        if meta is None:
            return None
        sqlstate, constraint_name, error_text = meta

        if sqlstate != cls.PG_UNIQUE_VIOLATION_CODE:
            return None

        if constraint_name:
            matched_constraint = constraint_name
        elif cls.SESSION_NUMBER_UNIQUE_INDEX in error_text:
            matched_constraint = cls.SESSION_NUMBER_UNIQUE_INDEX
        elif cls.SESSION_NAME_CI_UNIQUE_INDEX in error_text:
            matched_constraint = cls.SESSION_NAME_CI_UNIQUE_INDEX
        else:
            return None

        if matched_constraint == cls.SESSION_NUMBER_UNIQUE_INDEX:
            if valid_term_number is not None:
                return ValueError(f"Term number {valid_term_number} already exists for this academic session.")
            return ValueError("Term number already exists for this academic session.")

        if matched_constraint == cls.SESSION_NAME_CI_UNIQUE_INDEX:
            if normalized_name is not None:
                return ValueError(
                    f"An academic term named '{normalized_name}' already exists for this academic session."
                )
            return ValueError("An academic term with this name already exists for this academic session.")

        return None

    @classmethod
    def _lock_session(cls, session_id: int, school_id: Optional[int] = None) -> AcademicSession:
        """
        Validates session_id and acquires an exclusive row-level lock on the AcademicSession.
        When school_id is supplied, verifies that the refreshed AcademicSession still belongs
        to that authoritative school.

        Does not commit or rollback inside this helper.
        """
        cls._validate_id(session_id, "academic session ID")

        session = (
            db.session.query(AcademicSession)
            .filter(AcademicSession.id == session_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        if school_id is not None:
            cls._validate_id(school_id, "school ID")
            if session.school_id != school_id:
                raise ValueError("Academic session does not belong to the authorized school.")

        return session

    @classmethod
    def _lock_term_in_session(cls, term_id: int, session_id: int) -> AcademicTerm:
        """
        Acquires an exclusive row-level lock (FOR UPDATE) on an AcademicTerm within the
        already-locked AcademicSession, rejecting if missing or moved to another session.
        """
        term = (
            db.session.query(AcademicTerm)
            .filter(
                AcademicTerm.id == term_id,
                AcademicTerm.academic_session_id == session_id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not term:
            moved_term = db.session.query(AcademicTerm.id).filter(AcademicTerm.id == term_id).first()
            if moved_term is not None:
                raise ValueError(
                    f"Academic term with ID {term_id} no longer belongs to the authorized academic session."
                )
            raise ValueError(f"Academic term with ID {term_id} not found.")

        return term

    @classmethod
    def create_term(
        cls,
        calling_user: Union[User, int],
        academic_session_id: int,
        name: str,
        term_number: int,
        start_date: Union[date, str],
        end_date: Union[date, str],
    ) -> AcademicTerm:
        """
        Creates a new academic term for an academic session:
        - Accepts calling_user explicitly and locks School (FOR SHARE) then AcademicSession (FOR UPDATE)
        - Enforces manage_academic_sessions permission scoped to the session's school
        - Revalidates school access and session ownership after acquiring locks
        - Normalizes and validates the term name (max 20 characters)
        - Validates that term_number is an integer from 1 through 3
        - Prevents duplicate term numbers within the same academic session under session lock
        - Prevents duplicate term names within the same academic session, case-insensitively
        - Parses date values and validates start_date <= end_date
        - Requires the term's dates to fall within the parent academic session's date range
        - Defaults is_active to False
        - Commits once and returns the created AcademicTerm
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(academic_session_id, "academic session ID")

        pre_session = db.session.get(AcademicSession, academic_session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        user, authorized_school = cls._require_permission(
            caller,
            pre_session.school_id,
            is_resource=True,
        )

        try:
            # 2. Canonical lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(authorized_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )
            session = cls._lock_session(pre_session.id, school_id=locked_school.id)

            normalized_name = cls._normalize_name(name)
            valid_term_number = cls._validate_term_number(term_number)

            existing_number = AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == session.id,
                AcademicTerm.term_number == valid_term_number,
            ).first()
            if existing_number:
                raise ValueError(f"Term number {valid_term_number} already exists for this academic session.")

            existing_name = AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == session.id,
                func.lower(func.btrim(AcademicTerm.name)) == normalized_name.lower(),
            ).first()
            if existing_name:
                raise ValueError(f"An academic term named '{normalized_name}' already exists for this academic session.")

            parsed_start_date = cls._parse_date(start_date, "start_date")
            parsed_end_date = cls._parse_date(end_date, "end_date")

            if parsed_start_date > parsed_end_date:
                raise ValueError("Start date cannot be after end date.")

            if parsed_start_date < session.start_date or parsed_end_date > session.end_date:
                raise ValueError(
                    f"Term dates must fall within the parent academic session's date range ({session.start_date} to {session.end_date})."
                )

            term = AcademicTerm(
                academic_session_id=session.id,
                name=normalized_name,
                term_number=valid_term_number,
                start_date=parsed_start_date,
                end_date=parsed_end_date,
                is_active=False,
            )
            db.session.add(term)
            try:
                db.session.commit()
            except IntegrityError as exc:
                db.session.rollback()
                translated = cls._translate_term_uniqueness_violation(
                    exc,
                    valid_term_number=valid_term_number,
                    normalized_name=normalized_name,
                )
                if translated is not None:
                    raise translated from exc
                raise

            return term
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def list_terms(
        cls,
        calling_user: Union[User, int],
        academic_session_id: int,
    ) -> List[AcademicTerm]:
        """
        Lists all academic terms belonging to an academic session:
        - Accepts calling_user and academic_session_id
        - Verifies the session exists
        - Enforces manage_academic_sessions and school access policy for the session's school
        - Returns all terms belonging to that session ordered by term_number ascending
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(academic_session_id, "academic session ID")

        session = db.session.get(AcademicSession, academic_session_id)
        if not session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")

        cls._require_permission(caller, session.school_id, is_resource=True)

        return (
            AcademicTerm.query.filter_by(academic_session_id=session.id)
            .order_by(AcademicTerm.term_number.asc())
            .all()
        )

    @classmethod
    def get_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> AcademicTerm:
        """
        Retrieves a single academic term by ID:
        - Accepts calling_user and term_id
        - Verifies the term and parent session exist
        - Enforces manage_academic_sessions and school access policy for the term's session school
        - Returns the AcademicTerm
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(term_id, "term ID")

        term = db.session.get(AcademicTerm, term_id)
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError(f"Parent academic session with ID {term.academic_session_id} not found.")

        cls._require_permission(caller, session.school_id, is_resource=True)

        return term

    @classmethod
    def update_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
        name: Optional[str] = None,
        term_number: Optional[int] = None,
        start_date: Optional[Union[date, str]] = None,
        end_date: Optional[Union[date, str]] = None,
        **kwargs: Any,
    ) -> AcademicTerm:
        """
        Updates allowed fields of an academic term:
        - Accepts calling_user, term_id, and allowed fields (name, term_number, start_date, end_date)
        - Disallows modifications to id, academic_session_id, is_active, created_at
        - Acquires School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
        - Revalidates school ownership/activity, session ownership, and term parent session under locks
        - Reuses the same validation logic as creation
        - Prevents duplicate term number/name within the same session
        - Ensures dates remain within parent session's date range
        - Commits and returns the updated AcademicTerm
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(term_id, "term ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if name is None and term_number is None and start_date is None and end_date is None:
            raise ValueError("At least one field (name, term_number, start_date, or end_date) must be provided for update.")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        user, authorized_school = cls._require_permission(
            caller,
            pre_session.school_id,
            is_resource=True,
        )

        try:
            # 2. Canonical lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(authorized_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )
            session = cls._lock_session(pre_session.id, school_id=locked_school.id)

            # 3. Acquire AcademicTerm FOR UPDATE after verifying AcademicSession ownership
            term = cls._lock_term_in_session(term_id=term_id, session_id=session.id)

            normalized_name: Optional[str] = None
            valid_term_number: Optional[int] = None

            if name is not None:
                normalized_name = cls._normalize_name(name)
                existing_name = AcademicTerm.query.filter(
                    AcademicTerm.academic_session_id == session.id,
                    AcademicTerm.id != term.id,
                    func.lower(func.btrim(AcademicTerm.name)) == normalized_name.lower(),
                ).first()
                if existing_name:
                    raise ValueError(f"An academic term named '{normalized_name}' already exists for this academic session.")
                term.name = normalized_name

            if term_number is not None:
                valid_term_number = cls._validate_term_number(term_number)
                existing_number = AcademicTerm.query.filter(
                    AcademicTerm.academic_session_id == session.id,
                    AcademicTerm.id != term.id,
                    AcademicTerm.term_number == valid_term_number,
                ).first()
                if existing_number:
                    raise ValueError(f"Term number {valid_term_number} already exists for this academic session.")
                term.term_number = valid_term_number

            effective_start_date = (
                cls._parse_date(start_date, "start_date") if start_date is not None else term.start_date
            )
            effective_end_date = (
                cls._parse_date(end_date, "end_date") if end_date is not None else term.end_date
            )

            if start_date is not None or end_date is not None:
                if effective_start_date > effective_end_date:
                    raise ValueError("Start date cannot be after end date.")
                if effective_start_date < session.start_date or effective_end_date > session.end_date:
                    raise ValueError(
                        f"Term dates must fall within the parent academic session's date range ({session.start_date} to {session.end_date})."
                    )
                if start_date is not None:
                    term.start_date = effective_start_date
                if end_date is not None:
                    term.end_date = effective_end_date

            try:
                db.session.commit()
            except IntegrityError as exc:
                db.session.rollback()
                translated = cls._translate_term_uniqueness_violation(
                    exc,
                    valid_term_number=valid_term_number,
                    normalized_name=normalized_name,
                )
                if translated is not None:
                    raise translated from exc
                raise
            return term
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def activate_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> AcademicTerm:
        """
        Activates an academic term for an academic session:
        - Accepts calling_user and term_id
        - Locks School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (id ASC, FOR UPDATE)
        - Revalidates school ownership/activity, session ownership, and term parent session under locks
        - Enforces manage_academic_sessions for the term's school
        - Deactivates any other active term in the same academic session
        - Activates the requested term
        - Performs the operation transactionally, commits once, and returns the term
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(term_id, "term ID")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        user, authorized_school = cls._require_permission(
            caller,
            pre_session.school_id,
            is_resource=True,
        )

        try:
            # 2. Canonical lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(authorized_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )
            session = cls._lock_session(pre_session.id, school_id=locked_school.id)

            # 3. Acquire AcademicTerm row locks in deterministic ascending ID order
            locked_terms = (
                db.session.query(AcademicTerm)
                .filter(
                    AcademicTerm.academic_session_id == session.id,
                    or_(
                        AcademicTerm.id == term_id,
                        AcademicTerm.is_active.is_(True),
                    ),
                )
                .order_by(AcademicTerm.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )
            term = next((t for t in locked_terms if t.id == term_id), None)
            if not term:
                moved_term = db.session.query(AcademicTerm.id).filter(AcademicTerm.id == term_id).first()
                if moved_term is not None:
                    raise ValueError(
                        f"Academic term with ID {term_id} no longer belongs to the authorized academic session."
                    )
                raise ValueError(f"Academic term with ID {term_id} not found.")

            # Deactivate any other active term in the same academic session
            for active_term in locked_terms:
                if active_term.id != term.id and active_term.is_active:
                    active_term.is_active = False

            db.session.flush()

            term.is_active = True
            db.session.commit()

            return term
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def deactivate_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> AcademicTerm:
        """
        Deactivates an academic term:
        - Accepts calling_user and term_id
        - Locks School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
        - Revalidates school ownership/activity, session ownership, and term parent session under locks
        - Enforces manage_academic_sessions
        - Deactivates the term
        - Commits and returns it
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(term_id, "term ID")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        user, authorized_school = cls._require_permission(
            caller,
            pre_session.school_id,
            is_resource=True,
        )

        try:
            # 2. Canonical lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(authorized_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )
            session = cls._lock_session(pre_session.id, school_id=locked_school.id)

            # 3. Acquire AcademicTerm FOR UPDATE after verifying AcademicSession ownership
            term = cls._lock_term_in_session(term_id=term_id, session_id=session.id)

            term.is_active = False
            db.session.commit()

            return term
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def delete_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> bool:
        """
        Deletes an academic term if no dependent records exist:
        - Accepts calling_user and term_id
        - Locks School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
        - Revalidates school ownership/activity, session ownership, and term parent session under locks
        - Enforces manage_academic_sessions
        - Does NOT cascade-delete academic history
        - Checks for dependent records: StudentTermPlacement, SubjectTeacherAssignment, FormTeacherAssignment, ClassSubjectOffering, ResultComputationRun, ScoreEntrySuspension, ScratchCard, StudentPsychomotorEvaluation
        - If dependencies exist, rejects deletion with a clear business-level error
        - If there are no dependent records, deletes and commits
        - Handles concurrent FK insertions with IntegrityError rollback and translates dependent FK violations to ValueError
        - Returns True on successful deletion
        """
        caller = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(term_id, "term ID")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        user, authorized_school = cls._require_permission(
            caller,
            pre_session.school_id,
            is_resource=True,
        )

        try:
            # 2. Canonical lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(authorized_school.id)
            user = cls._revalidate_caller_in_transaction(
                actor_id=user.id,
                locked_school=locked_school,
            )
            session = cls._lock_session(pre_session.id, school_id=locked_school.id)

            # 3. Acquire AcademicTerm FOR UPDATE after verifying AcademicSession ownership
            term = cls._lock_term_in_session(term_id=term_id, session_id=session.id)

            dependencies = []
            has_placements = (
                db.session.query(StudentTermPlacement.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_placements:
                dependencies.append("student term placements")

            has_subject_assignments = (
                db.session.query(SubjectTeacherAssignment.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_subject_assignments:
                dependencies.append("subject teacher assignments")

            has_form_assignments = (
                db.session.query(FormTeacherAssignment.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_form_assignments:
                dependencies.append("form teacher assignments")

            has_offerings = (
                db.session.query(ClassSubjectOffering.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_offerings:
                dependencies.append("class subject offerings")

            has_runs = (
                db.session.query(ResultComputationRun.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_runs:
                dependencies.append("result computation runs")

            has_score_entry_suspensions = (
                db.session.query(ScoreEntrySuspension.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_score_entry_suspensions:
                dependencies.append("score entry suspensions")

            has_scratch_cards = (
                db.session.query(ScratchCard.id).filter_by(academic_term_id=term.id).first() is not None
            )
            if has_scratch_cards:
                dependencies.append("scratch cards")

            has_psychomotor_evaluations = (
                db.session.query(StudentPsychomotorEvaluation.id)
                .filter_by(academic_term_id=term.id)
                .first()
                is not None
            )
            if has_psychomotor_evaluations:
                dependencies.append("student psychomotor evaluations")

            if dependencies:
                raise ValueError(
                    f"Cannot delete academic term with ID {term.id}: dependent {', '.join(dependencies)} exist."
                )

            target_term_id = term.id
            db.session.delete(term)
            try:
                db.session.commit()
            except IntegrityError as exc:
                db.session.rollback()
                if cls._is_dependent_fk_violation(exc):
                    raise ValueError(
                        f"Cannot delete academic term with ID {target_term_id}: dependent records exist."
                    )
                raise

            return True
        except Exception:
            db.session.rollback()
            raise
