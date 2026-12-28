from datetime import date, datetime
from typing import Any, List, Optional, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class AcademicTermService:
    PERMISSION_NAME: str = "manage_academic_sessions"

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
    def _lock_session(cls, session_id: int) -> AcademicSession:
        """
        Validates session_id and acquires an exclusive row-level lock on the AcademicSession.

        Does not commit or rollback inside this helper.
        """
        if (
            session_id is None
            or isinstance(session_id, bool)
            or not isinstance(session_id, int)
            or session_id <= 0
        ):
            raise ValueError("Valid academic session ID is required.")

        session = (
            db.session.query(AcademicSession)
            .filter(AcademicSession.id == session_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not session:
            raise ValueError(f"Academic session with ID {session_id} not found.")

        return session

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> None:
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
        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to manage academic sessions for this school.")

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
        - Accepts calling_user explicitly and locks the parent academic session FOR UPDATE
        - Enforces manage_academic_sessions permission scoped to the session's school
        - Normalizes and validates the term name (max 20 characters)
        - Validates that term_number is an integer from 1 through 3
        - Prevents duplicate term numbers within the same academic session under session lock
        - Prevents duplicate term names within the same academic session, case-insensitively
        - Parses date values and validates start_date <= end_date
        - Requires the term's dates to fall within the parent academic session's date range
        - Defaults is_active to False
        - Commits once and returns the created AcademicTerm
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            academic_session_id is None
            or isinstance(academic_session_id, bool)
            or not isinstance(academic_session_id, int)
            or academic_session_id <= 0
        ):
            raise ValueError("Valid academic session ID is required.")

        pre_session = db.session.get(AcademicSession, academic_session_id)
        if not pre_session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        cls._require_permission(calling_user, pre_session.school_id)

        # 2. Acquire parent AcademicSession FOR UPDATE after authorization
        session = cls._lock_session(academic_session_id)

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
            func.lower(AcademicTerm.name) == normalized_name.lower(),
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
        db.session.commit()

        return term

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
        - Enforces manage_academic_sessions for the session's school
        - Returns all terms belonging to that session ordered by term_number ascending
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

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

        cls._require_permission(calling_user, session.school_id)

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
        - Verifies the term exists
        - Enforces manage_academic_sessions for the term's session school
        - Returns the AcademicTerm
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            term_id is None
            or isinstance(term_id, bool)
            or not isinstance(term_id, int)
            or term_id <= 0
        ):
            raise ValueError("Valid term ID is required.")

        term = db.session.get(AcademicTerm, term_id)
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        session = term.academic_session or db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError(f"Parent academic session with ID {term.academic_session_id} not found.")

        cls._require_permission(calling_user, session.school_id)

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
        - Acquires AcademicSession FOR UPDATE before duplicate checks and mutation
        - Re-fetches the current term state under the locked session context
        - Reuses the same validation logic as creation
        - Prevents duplicate term number/name within the same session
        - Ensures dates remain within parent session's date range
        - Commits and returns the updated AcademicTerm
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            term_id is None
            or isinstance(term_id, bool)
            or not isinstance(term_id, int)
            or term_id <= 0
        ):
            raise ValueError("Valid term ID is required.")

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
        cls._require_permission(calling_user, pre_session.school_id)

        # 2. Acquire parent AcademicSession FOR UPDATE first
        session = cls._lock_session(pre_session.id)

        # 3. Acquire AcademicTerm FOR UPDATE second
        term = (
            db.session.query(AcademicTerm)
            .filter(
                AcademicTerm.id == term_id,
                AcademicTerm.academic_session_id == session.id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        if name is not None:
            normalized_name = cls._normalize_name(name)
            existing_name = AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == session.id,
                AcademicTerm.id != term.id,
                func.lower(AcademicTerm.name) == normalized_name.lower(),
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

        db.session.commit()
        return term

    @classmethod
    def activate_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> AcademicTerm:
        """
        Activates an academic term for an academic session:
        - Accepts calling_user and term_id
        - Locks parent AcademicSession FOR UPDATE before reading/modifying active terms
        - Re-fetches current term state under the locked session context
        - Enforces manage_academic_sessions for the term's school
        - Deactivates any other active term in the same academic session
        - Activates the requested term
        - Performs the operation transactionally, commits once, and returns the term
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            term_id is None
            or isinstance(term_id, bool)
            or not isinstance(term_id, int)
            or term_id <= 0
        ):
            raise ValueError("Valid term ID is required.")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        cls._require_permission(calling_user, pre_session.school_id)

        # 2. Acquire parent AcademicSession FOR UPDATE first
        session = cls._lock_session(pre_session.id)

        # 3. Acquire AcademicTerm FOR UPDATE second
        term = (
            db.session.query(AcademicTerm)
            .filter(
                AcademicTerm.id == term_id,
                AcademicTerm.academic_session_id == session.id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        # Deactivate any other active term in the same academic session
        currently_active_terms = (
            AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == session.id,
                AcademicTerm.is_active.is_(True),
                AcademicTerm.id != term.id,
            )
            .all()
        )
        for active_term in currently_active_terms:
            active_term.is_active = False

        db.session.flush()

        term.is_active = True
        db.session.commit()

        return term

    @classmethod
    def deactivate_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> AcademicTerm:
        """
        Deactivates an academic term:
        - Accepts calling_user and term_id
        - Locks parent AcademicSession FOR UPDATE then AcademicTerm FOR UPDATE (canonical lock hierarchy)
        - Re-fetches current term state under the locked session context
        - Enforces manage_academic_sessions
        - Deactivates the term
        - Commits and returns it
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            term_id is None
            or isinstance(term_id, bool)
            or not isinstance(term_id, int)
            or term_id <= 0
        ):
            raise ValueError("Valid term ID is required.")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        cls._require_permission(calling_user, pre_session.school_id)

        # 2. Acquire parent AcademicSession FOR UPDATE first
        session = cls._lock_session(pre_session.id)

        # 3. Acquire AcademicTerm FOR UPDATE second
        term = (
            db.session.query(AcademicTerm)
            .filter(
                AcademicTerm.id == term_id,
                AcademicTerm.academic_session_id == session.id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        term.is_active = False
        db.session.commit()

        return term

    @classmethod
    def delete_term(
        cls,
        calling_user: Union[User, int],
        term_id: int,
    ) -> bool:
        """
        Deletes an academic term if no dependent records exist:
        - Accepts calling_user and term_id
        - Locks parent AcademicSession FOR UPDATE then AcademicTerm FOR UPDATE (canonical lock hierarchy)
        - Enforces manage_academic_sessions
        - Does NOT cascade-delete academic history
        - Checks for dependent records: StudentTermPlacement, SubjectTeacherAssignment, FormTeacherAssignment, ClassSubjectOffering, ResultComputationRun, ScoreEntrySuspension
        - If dependencies exist, rejects deletion with a clear business-level error
        - If there are no dependent records, deletes and commits
        - Handles concurrent FK insertions with IntegrityError rollback and business-level ValueError
        - Returns True on successful deletion
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        if (
            term_id is None
            or isinstance(term_id, bool)
            or not isinstance(term_id, int)
            or term_id <= 0
        ):
            raise ValueError("Valid term ID is required.")

        pre_term = db.session.get(AcademicTerm, term_id)
        if not pre_term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

        pre_session = db.session.get(AcademicSession, pre_term.academic_session_id)
        if not pre_session:
            raise ValueError(f"Parent academic session with ID {pre_term.academic_session_id} not found.")

        # 1. Authorize calling user before acquiring row locks
        cls._require_permission(calling_user, pre_session.school_id)

        # 2. Acquire parent AcademicSession FOR UPDATE first
        session = cls._lock_session(pre_session.id)

        # 3. Acquire AcademicTerm FOR UPDATE second
        term = (
            db.session.query(AcademicTerm)
            .filter(
                AcademicTerm.id == term_id,
                AcademicTerm.academic_session_id == session.id,
            )
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {term_id} not found.")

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

        if dependencies:
            raise ValueError(
                f"Cannot delete academic term with ID {term.id}: dependent {', '.join(dependencies)} exist."
            )

        db.session.delete(term)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            raise ValueError(
                f"Cannot delete academic term with ID {term.id}: dependent records exist."
            )

        return True
