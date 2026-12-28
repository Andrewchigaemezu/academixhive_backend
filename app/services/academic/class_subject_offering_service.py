from typing import Any, List, Optional, Tuple, Union

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService


class ClassSubjectOfferingService:
    PERMISSION_NAME: str = "manage_subjects"

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if not value or not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _validate_display_order(cls, display_order: Any) -> int:
        if (
            display_order is None
            or not isinstance(display_order, int)
            or isinstance(display_order, bool)
            or display_order <= 0
        ):
            raise ValueError("display_order must be a positive integer.")
        return display_order

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> None:
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")
        if not AuthorizationService.has_permission_for_school(
            user=calling_user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school_id,
        ):
            raise PermissionError("User does not have permission to manage subjects for this school.")

    @classmethod
    def _validate_and_get_scope(
        cls,
        school_class_id: int,
        subject_id: int,
        academic_term_id: int,
    ) -> Tuple[SchoolClass, Subject, AcademicTerm, int]:
        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(subject_id, "subject ID")
        cls._validate_id(academic_term_id, "academic term ID")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        subject = db.session.get(Subject, subject_id)
        if not subject:
            raise ValueError(f"Subject with ID {subject_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        school_id = school_class.school_id

        if subject.school_id != school_id:
            raise ValueError("Subject and school class must belong to the same school.")

        if session.school_id != school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        return school_class, subject, term, school_id

    @classmethod
    def create_offering(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        subject_id: int,
        academic_term_id: int,
        display_order: int,
    ) -> ClassSubjectOffering:
        """
        Creates or reactivates a class subject offering:
        - Validates calling user and positive integer display_order
        - Authoritative school scope is derived from SchoolClass.school_id
        - Enforces manage_subjects permission for that school
        - Verifies class, subject, term, and session belong to the same school
        - Verifies subject is active
        - Enforces active display_order uniqueness for the class + term
        - Reactivates an existing inactive offering or creates a new one
        - Commits once and returns the ClassSubjectOffering
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        validated_order = cls._validate_display_order(display_order)

        school_class, subject, term, school_id = cls._validate_and_get_scope(
            school_class_id=school_class_id,
            subject_id=subject_id,
            academic_term_id=academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        if not subject.is_active:
            raise ValueError("Subject is inactive.")

        existing_offering = (
            ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id == school_class.id,
                ClassSubjectOffering.subject_id == subject.id,
                ClassSubjectOffering.academic_term_id == term.id,
            )
            .with_for_update()
            .first()
        )

        if existing_offering:
            if existing_offering.is_active:
                raise ValueError(
                    "An active class subject offering already exists for this class, subject, and term."
                )

            conflicting_order = ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id == school_class.id,
                ClassSubjectOffering.academic_term_id == term.id,
                ClassSubjectOffering.display_order == validated_order,
                ClassSubjectOffering.is_active.is_(True),
                ClassSubjectOffering.id != existing_offering.id,
            ).first()
            if conflicting_order:
                raise ValueError(
                    f"An active offering for this class and term already uses display order {validated_order}."
                )

            existing_offering.display_order = validated_order
            existing_offering.is_active = True
            offering = existing_offering
        else:
            conflicting_order = ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id == school_class.id,
                ClassSubjectOffering.academic_term_id == term.id,
                ClassSubjectOffering.display_order == validated_order,
                ClassSubjectOffering.is_active.is_(True),
            ).first()
            if conflicting_order:
                raise ValueError(
                    f"An active offering for this class and term already uses display order {validated_order}."
                )

            offering = ClassSubjectOffering(
                school_class_id=school_class.id,
                subject_id=subject.id,
                academic_term_id=term.id,
                display_order=validated_order,
                is_active=True,
            )
            db.session.add(offering)

        db.session.commit()
        return offering

    @classmethod
    def list_offerings(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        is_active: Optional[bool] = None,
    ) -> List[ClassSubjectOffering]:
        """
        Lists class subject offerings for a specific class and term:
        - Requires and validates school_class_id and academic_term_id
        - Authoritative school scope is derived from SchoolClass.school_id
        - Enforces manage_subjects permission for that school
        - Verifies class, term, and session belong to the same school
        - Supports optional is_active boolean filter
        - Returns offerings ordered by display_order ascending, then id ascending
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        if session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        cls._require_permission(calling_user, school_class.school_id)

        query = ClassSubjectOffering.query.filter(
            ClassSubjectOffering.school_class_id == school_class.id,
            ClassSubjectOffering.academic_term_id == term.id,
        )

        if is_active is not None:
            query = query.filter(ClassSubjectOffering.is_active.is_(is_active))

        return query.order_by(
            ClassSubjectOffering.display_order.asc(),
            ClassSubjectOffering.id.asc(),
        ).all()

    @classmethod
    def get_offering(
        cls,
        calling_user: Union[User, int],
        offering_id: int,
    ) -> ClassSubjectOffering:
        """
        Retrieves a single class subject offering by ID:
        - Validates calling user and offering_id
        - Loads offering or raises ValueError if not found
        - Enforces manage_subjects permission for the offering's school
        - Returns the ClassSubjectOffering
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(offering_id, "offering ID")

        offering = db.session.get(ClassSubjectOffering, offering_id)
        if not offering:
            raise ValueError(f"Class subject offering with ID {offering_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            school_class_id=offering.school_class_id,
            subject_id=offering.subject_id,
            academic_term_id=offering.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        return offering

    @classmethod
    def update_offering(
        cls,
        calling_user: Union[User, int],
        offering_id: int,
        display_order: Optional[int] = None,
        is_active: Optional[bool] = None,
        **kwargs: Any,
    ) -> ClassSubjectOffering:
        """
        Updates allowed fields (display_order, is_active) of a class subject offering:
        - Rejects changes to school_class_id, subject_id, academic_term_id, id, created_at, school_id, or unknown kwargs
        - Validates calling user and offering_id
        - Enforces manage_subjects permission for the offering's school
        - When reactivating (is_active changing from False to True):
            - Revalidates subject exists and is active
            - Revalidates class/term/school relationships
            - Revalidates display_order is not used by another active offering
        - When display_order changes, verifies uniqueness among active offerings for that class + term
        - Does not silently renumber other subjects
        - Commits once and returns the updated ClassSubjectOffering
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(offering_id, "offering ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if display_order is None and is_active is None:
            raise ValueError("At least one field (display_order or is_active) must be provided for update.")

        validated_order = None
        if display_order is not None:
            validated_order = cls._validate_display_order(display_order)

        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")

        offering = (
            db.session.query(ClassSubjectOffering)
            .filter(ClassSubjectOffering.id == offering_id)
            .with_for_update()
            .first()
        )
        if not offering:
            raise ValueError(f"Class subject offering with ID {offering_id} not found.")

        _, subject, _, school_id = cls._validate_and_get_scope(
            school_class_id=offering.school_class_id,
            subject_id=offering.subject_id,
            academic_term_id=offering.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        target_is_active = is_active if is_active is not None else offering.is_active
        target_display_order = validated_order if validated_order is not None else offering.display_order
        reactivating = (offering.is_active is False) and (is_active is True)
        order_changing = (validated_order is not None) and (validated_order != offering.display_order)

        if reactivating:
            if not subject.is_active:
                raise ValueError("Subject is inactive.")

        if target_is_active and (reactivating or order_changing):
            conflicting_order = ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id == offering.school_class_id,
                ClassSubjectOffering.academic_term_id == offering.academic_term_id,
                ClassSubjectOffering.display_order == target_display_order,
                ClassSubjectOffering.is_active.is_(True),
                ClassSubjectOffering.id != offering.id,
            ).first()
            if conflicting_order:
                raise ValueError(
                    f"An active offering for this class and term already uses display order {target_display_order}."
                )

        if validated_order is not None:
            offering.display_order = validated_order

        if is_active is not None:
            offering.is_active = is_active
            if is_active is False:
                # Invariant: Deactivate any active SubjectTeacherAssignment for this offering
                active_assignments = (
                    db.session.query(SubjectTeacherAssignment)
                    .filter(
                        SubjectTeacherAssignment.school_class_id == offering.school_class_id,
                        SubjectTeacherAssignment.subject_id == offering.subject_id,
                        SubjectTeacherAssignment.academic_term_id == offering.academic_term_id,
                        SubjectTeacherAssignment.is_active.is_(True),
                    )
                    .with_for_update()
                    .all()
                )
                for assignment in active_assignments:
                    assignment.is_active = False

        db.session.commit()
        return offering

    @classmethod
    def remove_offering(
        cls,
        calling_user: Union[User, int],
        offering_id: int,
    ) -> ClassSubjectOffering:
        """
        Soft-deletes/deactivates a class subject offering (is_active = False):
        - Preserves historical class-subject configuration without hard deleting
        - Validates calling user and offering_id
        - Loads offering with row-level lock FOR UPDATE
        - Enforces manage_subjects permission for the offering's school
        - Invariant: Automatically deactivates any active SubjectTeacherAssignment for this offering's class, subject, and term
        - Commits once and returns the updated inactive ClassSubjectOffering
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(offering_id, "offering ID")

        offering = (
            db.session.query(ClassSubjectOffering)
            .filter(ClassSubjectOffering.id == offering_id)
            .with_for_update()
            .first()
        )
        if not offering:
            raise ValueError(f"Class subject offering with ID {offering_id} not found.")

        _, _, _, school_id = cls._validate_and_get_scope(
            school_class_id=offering.school_class_id,
            subject_id=offering.subject_id,
            academic_term_id=offering.academic_term_id,
        )

        cls._require_permission(calling_user, school_id)

        offering.is_active = False

        # Invariant: Deactivate any active SubjectTeacherAssignment for this offering
        active_assignments = (
            db.session.query(SubjectTeacherAssignment)
            .filter(
                SubjectTeacherAssignment.school_class_id == offering.school_class_id,
                SubjectTeacherAssignment.subject_id == offering.subject_id,
                SubjectTeacherAssignment.academic_term_id == offering.academic_term_id,
                SubjectTeacherAssignment.is_active.is_(True),
            )
            .with_for_update()
            .all()
        )
        for assignment in active_assignments:
            assignment.is_active = False

        db.session.commit()
        return offering

    @classmethod
    def sync_offerings(
        cls,
        calling_user: Union[User, int],
        school_class_id: int,
        academic_term_id: int,
        subject_ids: List[int],
    ) -> List[ClassSubjectOffering]:
        """
        Synchronizes the complete subject configuration for a class and term:
        - Makes active offerings exactly match the ordered subject_ids list
        - Validates calling user, school_class_id, academic_term_id, and subject_ids
        - Verifies class and term belong to the same school
        - Enforces manage_subjects permission for that school
        - Verifies all subjects exist, belong to the school, and are active
        - Authoritative order of subject_ids defines display_order (1, 2, ...)
        - Reactivates existing inactive offerings, creates new ones, deactivates unlisted ones
        - Temporarily deactivates existing active offerings inside the transaction to prevent
          display_order uniqueness conflicts during reordering
        - Invariant: Reordering preserved subjects keeps their active teacher assignments intact;
          only offerings truly removed in the final subject_ids list have their teacher assignments deactivated.
        - Commits exactly once upon success; rolls back on any error
        - Returns the final active ClassSubjectOffering records ordered by display_order, then id
        """
        if not calling_user:
            raise ValueError("Calling user is required.")

        cls._validate_id(school_class_id, "school class ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if not isinstance(subject_ids, list) or len(subject_ids) == 0:
            raise ValueError("subject_ids must be a non-empty list.")

        for s_id in subject_ids:
            if s_id is None or isinstance(s_id, bool) or not isinstance(s_id, int) or s_id <= 0:
                raise ValueError("Every item in subject_ids must be a positive integer.")

        if len(subject_ids) != len(set(subject_ids)):
            raise ValueError("subject_ids must not contain duplicate subject IDs.")

        school_class = db.session.get(SchoolClass, school_class_id)
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        term = db.session.get(AcademicTerm, academic_term_id)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")

        session = db.session.get(AcademicSession, term.academic_session_id)
        if not session:
            raise ValueError("Associated academic session not found.")

        if session.school_id != school_class.school_id:
            raise ValueError("Academic term does not belong to the same school as the class.")

        if school_class.academic_session_id != term.academic_session_id:
            raise ValueError("Academic term does not belong to the same academic session as the class.")

        school_id = school_class.school_id
        cls._require_permission(calling_user, school_id)

        for s_id in subject_ids:
            subject = db.session.get(Subject, s_id)
            if not subject:
                raise ValueError(f"Subject with ID {s_id} not found.")
            if subject.school_id != school_id:
                raise ValueError(f"Subject with ID {s_id} does not belong to the same school as the class.")
            if not subject.is_active:
                raise ValueError(f"Subject with ID {s_id} is inactive.")

        existing_offerings = (
            ClassSubjectOffering.query.filter(
                ClassSubjectOffering.school_class_id == school_class.id,
                ClassSubjectOffering.academic_term_id == term.id,
            )
            .with_for_update()
            .all()
        )

        existing_by_subject = {off.subject_id: off for off in existing_offerings}
        final_subject_id_set = set(subject_ids)

        # Identify which subjects were active before sync and are absent from the final list
        final_removed_subject_ids = [
            off.subject_id
            for off in existing_offerings
            if off.is_active and off.subject_id not in final_subject_id_set
        ]

        try:
            # Temporarily deactivate existing active offerings to avoid unique index conflicts on display_order
            active_existing = [off for off in existing_offerings if off.is_active]
            if active_existing:
                for off in active_existing:
                    off.is_active = False
                db.session.flush()

            for position, s_id in enumerate(subject_ids, start=1):
                if s_id in existing_by_subject:
                    offering = existing_by_subject[s_id]
                    offering.display_order = position
                    offering.is_active = True
                else:
                    offering = ClassSubjectOffering(
                        school_class_id=school_class.id,
                        subject_id=s_id,
                        academic_term_id=term.id,
                        display_order=position,
                        is_active=True,
                    )
                    db.session.add(offering)
                    existing_by_subject[s_id] = offering

            # Deactivate active teacher assignments ONLY for subjects truly removed in the final sync
            if final_removed_subject_ids:
                removed_assignments = (
                    db.session.query(SubjectTeacherAssignment)
                    .filter(
                        SubjectTeacherAssignment.school_class_id == school_class.id,
                        SubjectTeacherAssignment.academic_term_id == term.id,
                        SubjectTeacherAssignment.subject_id.in_(final_removed_subject_ids),
                        SubjectTeacherAssignment.is_active.is_(True),
                    )
                    .with_for_update()
                    .all()
                )
                for assignment in removed_assignments:
                    assignment.is_active = False

            db.session.commit()
        except ValueError:
            db.session.rollback()
            raise
        except Exception as e:
            db.session.rollback()
            raise ValueError(f"Failed to synchronize class subject offerings: {str(e)}")

        return ClassSubjectOffering.query.filter(
            ClassSubjectOffering.school_class_id == school_class.id,
            ClassSubjectOffering.academic_term_id == term.id,
            ClassSubjectOffering.is_active.is_(True),
        ).order_by(
            ClassSubjectOffering.display_order.asc(),
            ClassSubjectOffering.id.asc(),
        ).all()

