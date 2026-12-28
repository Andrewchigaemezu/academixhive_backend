from typing import Any, List, Optional, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.school import School
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

_UNSET: Any = object()


class SubjectService:
    PERMISSION_NAME: str = "manage_subjects"

    @classmethod
    def _normalize_and_validate_name(cls, name: Any) -> str:
        if name is None:
            raise ValueError("Subject name is required.")
        if not isinstance(name, str) or isinstance(name, bool):
            raise ValueError("Subject name must be a string.")
        normalized = name.strip()
        if not normalized:
            raise ValueError("Subject name is required and cannot be empty.")
        if len(normalized) > 150:
            raise ValueError("Subject name must not exceed 150 characters.")
        return normalized

    @classmethod
    def _normalize_and_validate_code(cls, code: Any) -> Optional[str]:
        if code is None:
            return None
        if not isinstance(code, str) or isinstance(code, bool):
            raise ValueError("Subject code must be a string.")
        normalized = code.strip()
        if not normalized:
            raise ValueError("Subject code cannot be empty.")
        if len(normalized) > 30:
            raise ValueError("Subject code must not exceed 30 characters.")
        return normalized

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> None:
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to manage subjects for this school.")

    @classmethod
    def _lock_school(cls, school_id: int) -> School:
        """
        Validates school_id and acquires an exclusive row-level lock on the School.
        Does not commit or rollback inside this helper.
        """
        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        school = (
            db.session.query(School)
            .filter(School.id == school_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        return school

    @classmethod
    def _lock_subject(cls, subject_id: int, school_id: Optional[int] = None) -> Subject:
        """
        Validates subject_id and acquires an exclusive row-level lock on the Subject.
        Optionally verifies that the subject belongs to the given school_id.
        Does not commit or rollback inside this helper.
        """
        if (
            subject_id is None
            or isinstance(subject_id, bool)
            or not isinstance(subject_id, int)
            or subject_id <= 0
        ):
            raise ValueError("Valid subject ID is required.")

        query = db.session.query(Subject).filter(Subject.id == subject_id)
        if school_id is not None:
            if (
                isinstance(school_id, bool)
                or not isinstance(school_id, int)
                or school_id <= 0
            ):
                raise ValueError("Valid school ID is required.")
            query = query.filter(Subject.school_id == school_id)

        subject = query.populate_existing().with_for_update().first()
        if not subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        return subject

    @classmethod
    def create_subject(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        name: str,
        code: Optional[str] = None,
    ) -> Subject:
        """
        Creates a new subject for a school:
        - Validates calling user and enforces manage_subjects permission for the school before locking
        - Locks School FOR UPDATE before duplicate checks and mutation
        - Normalizes and validates subject name and optional code
        - Prevents duplicate subject names within the same school, case-insensitively
        - Prevents duplicate subject codes within the same school, case-insensitively (null codes excluded)
        - Commits once and returns the created Subject
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        pre_school = db.session.get(School, school_id)
        if not pre_school:
            raise ValueError(f"School with ID {school_id} not found.")

        # 1. Authorize calling user before acquiring locks
        cls._require_permission(calling_user, pre_school.id)

        # 2. Acquire School FOR UPDATE after authorization
        school = cls._lock_school(school_id)

        cleaned_name = cls._normalize_and_validate_name(name)
        cleaned_code = cls._normalize_and_validate_code(code)

        existing_name = Subject.query.filter(
            Subject.school_id == school.id,
            func.lower(Subject.name) == cleaned_name.lower(),
        ).first()
        if existing_name:
            raise ValueError(f"A subject named '{cleaned_name}' already exists for this school.")

        if cleaned_code is not None:
            existing_code = Subject.query.filter(
                Subject.school_id == school.id,
                func.lower(Subject.code) == cleaned_code.lower(),
            ).first()
            if existing_code:
                raise ValueError(f"A subject with code '{cleaned_code}' already exists for this school.")

        subject = Subject(
            school_id=school.id,
            name=cleaned_name,
            code=cleaned_code,
            is_active=True,
        )
        db.session.add(subject)
        db.session.commit()

        return subject

    @classmethod
    def list_subjects(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> List[Subject]:
        """
        Lists all subjects belonging to a school:
        - Validates calling user and enforces manage_subjects permission for the school
        - Verifies the school exists
        - Returns subjects ordered alphabetically by name case-insensitively, with ID as secondary sort
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool):
            raise ValueError("Valid school ID is required.")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        cls._require_permission(calling_user, school.id)

        return (
            Subject.query.filter_by(school_id=school.id)
            .order_by(func.lower(Subject.name).asc(), Subject.id.asc())
            .all()
        )

    @classmethod
    def get_subject(
        cls,
        calling_user: Union[User, int],
        subject_id: int,
    ) -> Subject:
        """
        Retrieves a single subject by ID:
        - Validates calling user and subject_id
        - Loads the subject or raises a clear ValueError if not found
        - Enforces manage_subjects permission for the subject's school
        - Returns the Subject
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not subject_id or not isinstance(subject_id, int) or isinstance(subject_id, bool):
            raise ValueError("Valid subject ID is required.")

        subject = db.session.get(Subject, subject_id)
        if not subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        cls._require_permission(calling_user, subject.school_id)

        return subject

    @classmethod
    def update_subject(
        cls,
        calling_user: Union[User, int],
        subject_id: int,
        name: Any = _UNSET,
        code: Any = _UNSET,
        **kwargs: Any,
    ) -> Subject:
        """
        Updates allowed fields (name, code) of a subject:
        - Disallows modifications to id, school_id, is_active, created_at, or unknown fields via kwargs
        - Verifies subject exists and enforces manage_subjects permission before acquiring locks
        - Locks School FOR UPDATE then Subject FOR UPDATE (canonical lock hierarchy)
        - Preserves existing name if name is omitted
        - Rejects explicit null for name with ValueError
        - Preserves existing code if code is omitted
        - Allows setting code to None to remove a subject code
        - Prevents duplicate name or code within the school, excluding the current subject
        - Commits once and returns the updated Subject
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            subject_id is None
            or isinstance(subject_id, bool)
            or not isinstance(subject_id, int)
            or subject_id <= 0
        ):
            raise ValueError("Valid subject ID is required.")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if name is _UNSET and code is _UNSET:
            raise ValueError("At least one field (name or code) must be provided for update.")

        pre_subject = db.session.get(Subject, subject_id)
        if not pre_subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        # 1. Authorize calling user before acquiring locks
        cls._require_permission(calling_user, pre_subject.school_id)

        # 2. Acquire School FOR UPDATE first
        school = cls._lock_school(pre_subject.school_id)

        # 3. Acquire Subject FOR UPDATE second
        subject = cls._lock_subject(subject_id, school.id)

        if name is not _UNSET:
            cleaned_name = cls._normalize_and_validate_name(name)
            existing_name = Subject.query.filter(
                Subject.school_id == school.id,
                Subject.id != subject.id,
                func.lower(Subject.name) == cleaned_name.lower(),
            ).first()
            if existing_name:
                raise ValueError(f"A subject named '{cleaned_name}' already exists for this school.")
            subject.name = cleaned_name

        if code is not _UNSET:
            cleaned_code = cls._normalize_and_validate_code(code)
            if cleaned_code is not None:
                existing_code = Subject.query.filter(
                    Subject.school_id == school.id,
                    Subject.id != subject.id,
                    func.lower(Subject.code) == cleaned_code.lower(),
                ).first()
                if existing_code:
                    raise ValueError(f"A subject with code '{cleaned_code}' already exists for this school.")
            subject.code = cleaned_code

        db.session.commit()
        return subject

    @classmethod
    def delete_subject(
        cls,
        calling_user: Union[User, int],
        subject_id: int,
    ) -> bool:
        """
        Deletes a subject if no dependent academic records exist:
        - Verifies the subject exists and enforces manage_subjects permission before acquiring locks
        - Locks School FOR UPDATE then Subject FOR UPDATE (canonical lock hierarchy)
        - Checks for dependent SubjectTeacherAssignment and ClassSubjectOffering records
        - Rejects deletion with a clear ValueError if dependencies exist
        - Handles concurrent FK insertions with IntegrityError rollback and business-level ValueError
        - Deletes and commits once if clean
        - Returns True on successful deletion
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if (
            subject_id is None
            or isinstance(subject_id, bool)
            or not isinstance(subject_id, int)
            or subject_id <= 0
        ):
            raise ValueError("Valid subject ID is required.")

        pre_subject = db.session.get(Subject, subject_id)
        if not pre_subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        # 1. Authorize calling user before acquiring locks
        cls._require_permission(calling_user, pre_subject.school_id)

        # 2. Acquire School FOR UPDATE first
        school = cls._lock_school(pre_subject.school_id)

        # 3. Acquire Subject FOR UPDATE second
        subject = cls._lock_subject(subject_id, school.id)

        dependencies = []
        has_assignments = (
            db.session.query(SubjectTeacherAssignment.id).filter_by(subject_id=subject.id).first() is not None
        )
        if has_assignments:
            dependencies.append("subject teacher assignments")

        has_offerings = (
            db.session.query(ClassSubjectOffering.id).filter_by(subject_id=subject.id).first() is not None
        )
        if has_offerings:
            dependencies.append("class subject offerings")

        if dependencies:
            raise ValueError(
                f"Cannot delete subject with ID {subject.id}: dependent {', '.join(dependencies)} exist."
            )

        db.session.delete(subject)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            raise ValueError(
                f"Cannot delete subject with ID {subject.id}: dependent records exist."
            )

        return True

