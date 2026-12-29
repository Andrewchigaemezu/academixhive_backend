from typing import List, Optional, Union
from sqlalchemy import or_

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_class import SchoolClass
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.school_access_code_service import ConflictError
from app.services.auth.target_school_resolver import TargetSchoolResolver


class SchoolService:
    """
    Service for school discovery and inspection operations.
    Enforces platform-level SUPER_ADMIN discovery and school-bound administrator access.
    """

    @classmethod
    def list_schools(
        cls,
        calling_user: Union[User, int],
        search: Optional[str] = None,
    ) -> List[School]:
        """
        Lists schools on the platform:
        - Restricted strictly to universal SUPER_ADMIN.
        - Returns only schools strictly owned by the calling SUPER_ADMIN (unowned schools are excluded).
        - Supports a case-insensitive search filter on school name.
        - Returns list of School instances ordered by name.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not AuthorizationService.is_super_admin(user):
            raise PermissionError("Only platform administrators can discover schools.")

        # Multi-Super-Admin isolation: return only schools strictly owned by caller
        query = School.query.filter(School.owner_id == user.id)

        if search is not None:
            if isinstance(search, bool) or not isinstance(search, str):
                raise ValueError("Search query must be a string.")
            search_term = search.strip()
            if search_term:
                escaped = (
                    search_term.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                query = query.filter(School.name.ilike(f"%{escaped}%", escape="\\"))

        return query.order_by(School.name.asc(), School.id.asc()).all()

    @classmethod
    def get_school(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> School:
        """
        Retrieves details for a specific school:
        - Validates school_id and verifies the school exists.
        - SUPER_ADMIN may retrieve only schools strictly owned by their account (unowned schools and other Super Admins' schools are rejected).
        - A school-bound authorized administrator with manage_school may retrieve only their own school (if active).
        - Ordinary teachers and cross-school callers are rejected with PermissionError.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        school = TargetSchoolResolver.resolve_resource_school(
            calling_user=user,
            resource_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name="manage_school",
            school_id=school.id,
        ):
            raise PermissionError("User does not have permission to view this school.")

        return school

    @classmethod
    def deactivate_school(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> School:
        """
        Deactivates a school on the platform:
        - Restricted strictly to universal SUPER_ADMIN.
        - Requires the calling SUPER_ADMIN to strictly own the target school (unowned schools and other Super Admins' schools are rejected).
        - Validates school_id and verifies the school exists.
        - Acquires an exclusive row-level lock (FOR UPDATE).
        - Sets is_active = False.
        - Preserves all school-owned data, users, and historical records.
        - Returns the updated School.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not AuthorizationService.is_super_admin(user):
            raise PermissionError("Only platform administrators can deactivate schools.")

        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        try:
            school = (
                db.session.query(School)
                .populate_existing()
                .filter(School.id == school_id)
                .with_for_update()
                .first()
            )
            if not school:
                raise ValueError(f"School with ID {school_id} not found.")

            auth_user = cls._reverify_super_admin_in_transaction(
                actor_id=user.id,
                denied_message="Only platform administrators can deactivate schools.",
            )

            if school.owner_id != auth_user.id:
                raise PermissionError("Access denied: You do not own this school.")

            school.is_active = False
            db.session.commit()
            return school
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def reactivate_school(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> School:
        """
        Reactivates a deactivated school on the platform:
        - Restricted strictly to universal SUPER_ADMIN.
        - Requires the calling SUPER_ADMIN to strictly own the target school (unowned schools and other Super Admins' schools are rejected).
        - Validates school_id and verifies the school exists.
        - Acquires an exclusive row-level lock (FOR UPDATE).
        - Sets is_active = True.
        - Restores school access without recreating any records.
        - Returns the updated School.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not AuthorizationService.is_super_admin(user):
            raise PermissionError("Only platform administrators can reactivate schools.")

        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        try:
            school = (
                db.session.query(School)
                .populate_existing()
                .filter(School.id == school_id)
                .with_for_update()
                .first()
            )
            if not school:
                raise ValueError(f"School with ID {school_id} not found.")

            auth_user = cls._reverify_super_admin_in_transaction(
                actor_id=user.id,
                denied_message="Only platform administrators can reactivate schools.",
            )

            if school.owner_id != auth_user.id:
                raise PermissionError("Access denied: You do not own this school.")

            school.is_active = True
            db.session.commit()
            return school
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def delete_school(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        confirmation_name: str,
    ) -> dict:
        """
        Permanently and irreversibly deletes a school and all exclusively school-owned records:
        - Restricted strictly to universal SUPER_ADMIN.
        - Requires the calling SUPER_ADMIN to strictly own the target school (unowned schools and other Super Admins' schools are rejected).
        - Validates school_id and verifies the school exists.
        - Acquires an exclusive row-level lock (FOR UPDATE) on the target School.
        - Requires exact current school name confirmation (no trimming, lowercasing, or loose matching).
        - Prevents deletion or modification of the calling SUPER_ADMIN account.
        - Preserves approved platform registration provenance permanently (physical deletion
          is rejected via ConflictError when an approved application references the school or
          its principal; callers should deactivate the school instead).
        - Protects global roles, permissions, and SUPER_ADMIN users.
        - Deletes all dependent records in strict dependency order within a single atomic database transaction.
        - Commits only after all deletions succeed, rolling back fully on any error.
        - Returns a dictionary with deletion details.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not AuthorizationService.is_super_admin(user):
            raise PermissionError("Only platform administrators can permanently delete schools.")

        if (
            school_id is None
            or isinstance(school_id, bool)
            or not isinstance(school_id, int)
            or school_id <= 0
        ):
            raise ValueError("Valid school ID is required.")

        if confirmation_name is None:
            raise ValueError("Exact school name confirmation is required.")
        if not isinstance(confirmation_name, str) or isinstance(confirmation_name, bool):
            raise ValueError("Exact school name confirmation must be a string.")
        if not confirmation_name:
            raise ValueError("Exact school name confirmation cannot be empty.")

        try:
            # 1. Acquire exclusive row-level lock on target school
            school = (
                db.session.query(School)
                .populate_existing()
                .filter(School.id == school_id)
                .with_for_update()
                .first()
            )
            if not school:
                raise ValueError(f"School with ID {school_id} not found.")

            # Re-verify caller's active status and SUPER_ADMIN role inside the
            # transaction against authoritative database state after locking.
            auth_user = cls._reverify_super_admin_in_transaction(
                actor_id=user.id,
                denied_message="Only platform administrators can permanently delete schools.",
            )

            if school.owner_id != auth_user.id:
                raise PermissionError("Access denied: You do not own this school.")

            # 2. Re-verify exact name match against the locked record
            if confirmation_name != school.name:
                raise ValueError("School name confirmation does not match the target school's exact name.")

            target_school_id = school.id
            school_name = school.name

            # -------------------------------------------------------------
            # STEP A: Collect target school's authoritative entity IDs
            # -------------------------------------------------------------
            school_user_ids = [
                uid for (uid,) in db.session.query(User.id)
                .filter(User.school_id == target_school_id)
                .all()
            ]

            # Defensive guard: calling administrator cannot be deleted
            if auth_user.id in school_user_ids:
                raise ValueError("Cannot delete school containing calling administrator.")

            # Super admin check: school users must not hold the SUPER_ADMIN role
            super_admin_role = Role.query.filter_by(name="SUPER_ADMIN").first()
            if super_admin_role and school_user_ids:
                sa_user_role = db.session.query(UserRole).filter(
                    UserRole.user_id.in_(school_user_ids),
                    UserRole.role_id == super_admin_role.id,
                ).first()
                if sa_user_role:
                    raise ValueError("Data integrity error: School contains a user with the SUPER_ADMIN role.")

            school_session_ids = [
                ssid for (ssid,) in db.session.query(AcademicSession.id)
                .filter(AcademicSession.school_id == target_school_id)
                .all()
            ]

            school_term_ids = [
                tid for (tid,) in db.session.query(AcademicTerm.id)
                .filter(AcademicTerm.academic_session_id.in_(school_session_ids))
                .all()
            ] if school_session_ids else []

            school_class_ids = [
                cid for (cid,) in db.session.query(SchoolClass.id)
                .filter(SchoolClass.school_id == target_school_id)
                .all()
            ]

            school_subject_ids = [
                sub_id for (sub_id,) in db.session.query(Subject.id)
                .filter(Subject.school_id == target_school_id)
                .all()
            ]

            school_skill_ids = [
                sk_id for (sk_id,) in db.session.query(PsychomotorSkill.id)
                .filter(PsychomotorSkill.school_id == target_school_id)
                .all()
            ]

            school_grading_band_ids = [
                gb_id for (gb_id,) in db.session.query(ResultGradingBand.id)
                .filter(ResultGradingBand.school_id == target_school_id)
                .all()
            ]

            school_cfg_ids = [
                cfg_id for (cfg_id,) in db.session.query(SchoolResultConfiguration.id)
                .filter(SchoolResultConfiguration.school_id == target_school_id)
                .all()
            ]

            school_student_ids = [
                sid for (sid,) in db.session.query(Student.id)
                .filter(Student.school_id == target_school_id)
                .all()
            ]

            # -------------------------------------------------------------
            # STEP B: Cross-School Consistency Validations
            # Fail safely if any relationship crosses school boundaries.
            # -------------------------------------------------------------

            # 1. SchoolClass <-> AcademicSession
            if school_class_ids and not school_session_ids:
                bad_class = db.session.query(SchoolClass).filter(
                    SchoolClass.school_id == target_school_id
                ).first()
                if bad_class:
                    raise ValueError(
                        f"Data integrity error: SchoolClass (ID {bad_class.id}) references an AcademicSession from another school."
                    )

            if school_class_ids and school_session_ids:
                bad_class = db.session.query(SchoolClass).filter(
                    SchoolClass.school_id == target_school_id,
                    or_(
                        SchoolClass.academic_session_id.is_(None),
                        ~SchoolClass.academic_session_id.in_(school_session_ids),
                    ),
                ).first()
                if bad_class:
                    raise ValueError(
                        f"Data integrity error: SchoolClass (ID {bad_class.id}) references an AcademicSession from another school."
                    )

            if school_session_ids:
                bad_foreign_class = db.session.query(SchoolClass).filter(
                    or_(
                        SchoolClass.school_id.is_(None),
                        SchoolClass.school_id != target_school_id,
                    ),
                    SchoolClass.academic_session_id.in_(school_session_ids),
                ).first()
                if bad_foreign_class:
                    raise ValueError(
                        f"Data integrity error: External SchoolClass (ID {bad_foreign_class.id}) references an AcademicSession belonging to target school."
                    )

            # 2. StudentEnrollment <-> Student & AcademicSession
            if school_student_ids and not school_session_ids:
                bad_enrollment_1 = db.session.query(StudentEnrollment).filter(
                    StudentEnrollment.student_id.in_(school_student_ids)
                ).first()
                if bad_enrollment_1:
                    raise ValueError(
                        f"Data integrity error: StudentEnrollment (ID {bad_enrollment_1.id}) pairs target Student with an external AcademicSession."
                    )

            if not school_student_ids and school_session_ids:
                bad_enrollment_2 = db.session.query(StudentEnrollment).filter(
                    StudentEnrollment.academic_session_id.in_(school_session_ids)
                ).first()
                if bad_enrollment_2:
                    raise ValueError(
                        f"Data integrity error: StudentEnrollment (ID {bad_enrollment_2.id}) pairs target AcademicSession with an external Student."
                    )

            if school_student_ids and school_session_ids:
                bad_enrollment_1 = db.session.query(StudentEnrollment).filter(
                    StudentEnrollment.student_id.in_(school_student_ids),
                    or_(
                        StudentEnrollment.academic_session_id.is_(None),
                        ~StudentEnrollment.academic_session_id.in_(school_session_ids),
                    ),
                ).first()
                if bad_enrollment_1:
                    raise ValueError(
                        f"Data integrity error: StudentEnrollment (ID {bad_enrollment_1.id}) pairs target Student with an external AcademicSession."
                    )

                bad_enrollment_2 = db.session.query(StudentEnrollment).filter(
                    or_(
                        StudentEnrollment.student_id.is_(None),
                        ~StudentEnrollment.student_id.in_(school_student_ids),
                    ),
                    StudentEnrollment.academic_session_id.in_(school_session_ids),
                ).first()
                if bad_enrollment_2:
                    raise ValueError(
                        f"Data integrity error: StudentEnrollment (ID {bad_enrollment_2.id}) pairs target AcademicSession with an external Student."
                    )

            school_enrollment_ids = [
                eid for (eid,) in db.session.query(StudentEnrollment.id)
                .filter(
                    StudentEnrollment.student_id.in_(school_student_ids),
                    StudentEnrollment.academic_session_id.in_(school_session_ids),
                ).all()
            ] if (school_student_ids and school_session_ids) else []

            # 3. ClassSubjectOffering <-> SchoolClass, Subject, AcademicTerm
            offering_any_target = []
            if school_class_ids:
                offering_any_target.append(ClassSubjectOffering.school_class_id.in_(school_class_ids))
            if school_subject_ids:
                offering_any_target.append(ClassSubjectOffering.subject_id.in_(school_subject_ids))
            if school_term_ids:
                offering_any_target.append(ClassSubjectOffering.academic_term_id.in_(school_term_ids))

            if offering_any_target:
                if not (school_class_ids and school_subject_ids and school_term_ids):
                    inconsistent_offering = db.session.query(ClassSubjectOffering).filter(
                        or_(*offering_any_target)
                    ).first()
                else:
                    inconsistent_offering = db.session.query(ClassSubjectOffering).filter(
                        or_(*offering_any_target),
                        or_(
                            ClassSubjectOffering.school_class_id.is_(None),
                            ~ClassSubjectOffering.school_class_id.in_(school_class_ids),
                            ClassSubjectOffering.subject_id.is_(None),
                            ~ClassSubjectOffering.subject_id.in_(school_subject_ids),
                            ClassSubjectOffering.academic_term_id.is_(None),
                            ~ClassSubjectOffering.academic_term_id.in_(school_term_ids),
                        ),
                    ).first()
                if inconsistent_offering:
                    raise ValueError(
                        f"Data integrity error: ClassSubjectOffering (ID {inconsistent_offering.id}) has mismatched cross-school references."
                    )

            school_offering_ids = [
                cso_id for (cso_id,) in db.session.query(ClassSubjectOffering.id)
                .filter(
                    ClassSubjectOffering.school_class_id.in_(school_class_ids),
                    ClassSubjectOffering.subject_id.in_(school_subject_ids),
                    ClassSubjectOffering.academic_term_id.in_(school_term_ids),
                ).all()
            ] if (school_class_ids and school_subject_ids and school_term_ids) else []

            # 4. StudentTermPlacement <-> StudentEnrollment, AcademicTerm, SchoolClass
            placement_any_target = []
            if school_enrollment_ids:
                placement_any_target.append(StudentTermPlacement.student_enrollment_id.in_(school_enrollment_ids))
            if school_term_ids:
                placement_any_target.append(StudentTermPlacement.academic_term_id.in_(school_term_ids))
            if school_class_ids:
                placement_any_target.append(StudentTermPlacement.school_class_id.in_(school_class_ids))

            if placement_any_target:
                if not (school_enrollment_ids and school_term_ids and school_class_ids):
                    inconsistent_placement = db.session.query(StudentTermPlacement).filter(
                        or_(*placement_any_target)
                    ).first()
                else:
                    inconsistent_placement = db.session.query(StudentTermPlacement).filter(
                        or_(*placement_any_target),
                        or_(
                            StudentTermPlacement.student_enrollment_id.is_(None),
                            ~StudentTermPlacement.student_enrollment_id.in_(school_enrollment_ids),
                            StudentTermPlacement.academic_term_id.is_(None),
                            ~StudentTermPlacement.academic_term_id.in_(school_term_ids),
                            StudentTermPlacement.school_class_id.is_(None),
                            ~StudentTermPlacement.school_class_id.in_(school_class_ids),
                        ),
                    ).first()
                if inconsistent_placement:
                    raise ValueError(
                        f"Data integrity error: StudentTermPlacement (ID {inconsistent_placement.id}) has mismatched cross-school references."
                    )

            school_placement_ids = [
                pid for (pid,) in db.session.query(StudentTermPlacement.id)
                .filter(
                    StudentTermPlacement.student_enrollment_id.in_(school_enrollment_ids),
                    StudentTermPlacement.academic_term_id.in_(school_term_ids),
                    StudentTermPlacement.school_class_id.in_(school_class_ids),
                ).all()
            ] if (school_enrollment_ids and school_term_ids and school_class_ids) else []

            # 5. SubjectTeacherAssignment <-> teacher, subject, class, term
            sta_any_target = []
            if school_user_ids:
                sta_any_target.append(SubjectTeacherAssignment.teacher_id.in_(school_user_ids))
            if school_subject_ids:
                sta_any_target.append(SubjectTeacherAssignment.subject_id.in_(school_subject_ids))
            if school_class_ids:
                sta_any_target.append(SubjectTeacherAssignment.school_class_id.in_(school_class_ids))
            if school_term_ids:
                sta_any_target.append(SubjectTeacherAssignment.academic_term_id.in_(school_term_ids))

            if sta_any_target:
                if not (school_user_ids and school_subject_ids and school_class_ids and school_term_ids):
                    inconsistent_sta = db.session.query(SubjectTeacherAssignment).filter(
                        or_(*sta_any_target)
                    ).first()
                else:
                    inconsistent_sta = db.session.query(SubjectTeacherAssignment).filter(
                        or_(*sta_any_target),
                        or_(
                            SubjectTeacherAssignment.teacher_id.is_(None),
                            ~SubjectTeacherAssignment.teacher_id.in_(school_user_ids),
                            SubjectTeacherAssignment.subject_id.is_(None),
                            ~SubjectTeacherAssignment.subject_id.in_(school_subject_ids),
                            SubjectTeacherAssignment.school_class_id.is_(None),
                            ~SubjectTeacherAssignment.school_class_id.in_(school_class_ids),
                            SubjectTeacherAssignment.academic_term_id.is_(None),
                            ~SubjectTeacherAssignment.academic_term_id.in_(school_term_ids),
                        ),
                    ).first()
                if inconsistent_sta:
                    raise ValueError(
                        f"Data integrity error: SubjectTeacherAssignment (ID {inconsistent_sta.id}) has mismatched cross-school references."
                    )

            school_sta_ids = [
                sta_id for (sta_id,) in db.session.query(SubjectTeacherAssignment.id)
                .filter(
                    SubjectTeacherAssignment.teacher_id.in_(school_user_ids),
                    SubjectTeacherAssignment.subject_id.in_(school_subject_ids),
                    SubjectTeacherAssignment.school_class_id.in_(school_class_ids),
                    SubjectTeacherAssignment.academic_term_id.in_(school_term_ids),
                ).all()
            ] if (school_user_ids and school_subject_ids and school_class_ids and school_term_ids) else []

            # 6. FormTeacherAssignment <-> teacher, class, term
            fta_any_target = []
            if school_user_ids:
                fta_any_target.append(FormTeacherAssignment.teacher_id.in_(school_user_ids))
            if school_class_ids:
                fta_any_target.append(FormTeacherAssignment.school_class_id.in_(school_class_ids))
            if school_term_ids:
                fta_any_target.append(FormTeacherAssignment.academic_term_id.in_(school_term_ids))

            if fta_any_target:
                if not (school_user_ids and school_class_ids and school_term_ids):
                    inconsistent_fta = db.session.query(FormTeacherAssignment).filter(
                        or_(*fta_any_target)
                    ).first()
                else:
                    inconsistent_fta = db.session.query(FormTeacherAssignment).filter(
                        or_(*fta_any_target),
                        or_(
                            FormTeacherAssignment.teacher_id.is_(None),
                            ~FormTeacherAssignment.teacher_id.in_(school_user_ids),
                            FormTeacherAssignment.school_class_id.is_(None),
                            ~FormTeacherAssignment.school_class_id.in_(school_class_ids),
                            FormTeacherAssignment.academic_term_id.is_(None),
                            ~FormTeacherAssignment.academic_term_id.in_(school_term_ids),
                        ),
                    ).first()
                if inconsistent_fta:
                    raise ValueError(
                        f"Data integrity error: FormTeacherAssignment (ID {inconsistent_fta.id}) has mismatched cross-school references."
                    )

            school_fta_ids = [
                fta_id for (fta_id,) in db.session.query(FormTeacherAssignment.id)
                .filter(
                    FormTeacherAssignment.teacher_id.in_(school_user_ids),
                    FormTeacherAssignment.school_class_id.in_(school_class_ids),
                    FormTeacherAssignment.academic_term_id.in_(school_term_ids),
                ).all()
            ] if (school_user_ids and school_class_ids and school_term_ids) else []

            # 7. StudentSubjectScore <-> Student & Offering
            score_any_target = []
            if school_student_ids:
                score_any_target.append(StudentSubjectScore.student_id.in_(school_student_ids))
            if school_offering_ids:
                score_any_target.append(StudentSubjectScore.class_subject_offering_id.in_(school_offering_ids))

            if score_any_target:
                if not (school_student_ids and school_offering_ids):
                    inconsistent_score = db.session.query(StudentSubjectScore).filter(
                        or_(*score_any_target)
                    ).first()
                else:
                    inconsistent_score = db.session.query(StudentSubjectScore).filter(
                        or_(*score_any_target),
                        or_(
                            StudentSubjectScore.student_id.is_(None),
                            ~StudentSubjectScore.student_id.in_(school_student_ids),
                            StudentSubjectScore.class_subject_offering_id.is_(None),
                            ~StudentSubjectScore.class_subject_offering_id.in_(school_offering_ids),
                        ),
                    ).first()
                if inconsistent_score:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectScore (ID {inconsistent_score.id}) has mismatched cross-school references."
                    )

            school_score_ids = [
                sc_id for (sc_id,) in db.session.query(StudentSubjectScore.id)
                .filter(
                    StudentSubjectScore.student_id.in_(school_student_ids),
                    StudentSubjectScore.class_subject_offering_id.in_(school_offering_ids),
                ).all()
            ] if (school_student_ids and school_offering_ids) else []

            if school_user_ids:
                target_score_user_match = (
                    StudentSubjectScore.entered_by.in_(school_user_ids) |
                    (
                        StudentSubjectScore.updated_by.isnot(None) &
                        StudentSubjectScore.updated_by.in_(school_user_ids)
                    )
                )
                if school_student_ids and school_offering_ids:
                    bad_external_score = db.session.query(StudentSubjectScore).filter(
                        target_score_user_match,
                        or_(
                            StudentSubjectScore.student_id.is_(None),
                            ~StudentSubjectScore.student_id.in_(school_student_ids),
                            StudentSubjectScore.class_subject_offering_id.is_(None),
                            ~StudentSubjectScore.class_subject_offering_id.in_(school_offering_ids),
                        ),
                    ).first()
                else:
                    bad_external_score = db.session.query(StudentSubjectScore).filter(
                        target_score_user_match
                    ).first()
                if bad_external_score:
                    raise ValueError(
                        f"Data integrity error: External StudentSubjectScore (ID {bad_external_score.id}) references target school user."
                    )

            if school_score_ids:
                foreign_entered_score = db.session.query(StudentSubjectScore).join(
                    User, StudentSubjectScore.entered_by == User.id
                ).filter(
                    StudentSubjectScore.id.in_(school_score_ids),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_entered_score:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectScore (ID {foreign_entered_score.id}) entered by external school user."
                    )

                foreign_updated_score = db.session.query(StudentSubjectScore).join(
                    User, StudentSubjectScore.updated_by == User.id
                ).filter(
                    StudentSubjectScore.id.in_(school_score_ids),
                    StudentSubjectScore.updated_by.isnot(None),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_updated_score:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectScore (ID {foreign_updated_score.id}) updated by external school user."
                    )

            # 7b. StudentSubjectScoreAudit <-> Score, Student, Offering, User (Correction B)
            school_audit_ids = [
                aid for (aid,) in db.session.query(StudentSubjectScoreAudit.id)
                .filter(StudentSubjectScoreAudit.school_id == target_school_id)
                .all()
            ]
            if school_audit_ids:
                if not (school_score_ids and school_student_ids and school_offering_ids):
                    raise ValueError("Data integrity error: StudentSubjectScoreAudit exists without valid target scores.")
                bad_audit = db.session.query(StudentSubjectScoreAudit).filter(
                    StudentSubjectScoreAudit.school_id == target_school_id,
                    or_(
                        StudentSubjectScoreAudit.student_subject_score_id.is_(None),
                        ~StudentSubjectScoreAudit.student_subject_score_id.in_(school_score_ids),
                        StudentSubjectScoreAudit.student_id.is_(None),
                        ~StudentSubjectScoreAudit.student_id.in_(school_student_ids),
                        StudentSubjectScoreAudit.class_subject_offering_id.is_(None),
                        ~StudentSubjectScoreAudit.class_subject_offering_id.in_(school_offering_ids),
                    ),
                ).first()
                if bad_audit:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectScoreAudit (ID {bad_audit.id}) has mismatched cross-school references."
                    )

                foreign_user_audit = db.session.query(StudentSubjectScoreAudit).join(
                    User, StudentSubjectScoreAudit.changed_by == User.id
                ).filter(
                    StudentSubjectScoreAudit.school_id == target_school_id,
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_user_audit:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectScoreAudit (ID {foreign_user_audit.id}) was modified by an external school user."
                    )

            # Check external audit records referencing ANY target school entity
            foreign_audit_check = []
            if school_score_ids:
                foreign_audit_check.append(StudentSubjectScoreAudit.student_subject_score_id.in_(school_score_ids))
            if school_student_ids:
                foreign_audit_check.append(StudentSubjectScoreAudit.student_id.in_(school_student_ids))
            if school_offering_ids:
                foreign_audit_check.append(StudentSubjectScoreAudit.class_subject_offering_id.in_(school_offering_ids))
            if school_user_ids:
                foreign_audit_check.append(StudentSubjectScoreAudit.changed_by.in_(school_user_ids))

            if foreign_audit_check:
                foreign_audit = db.session.query(StudentSubjectScoreAudit).filter(
                    or_(
                        StudentSubjectScoreAudit.school_id.is_(None),
                        StudentSubjectScoreAudit.school_id != target_school_id,
                    ),
                    or_(*foreign_audit_check),
                ).first()
                if foreign_audit:
                    raise ValueError(
                        f"Data integrity error: External StudentSubjectScoreAudit (ID {foreign_audit.id}) references target school entities."
                    )

            # 8. ResultComputationRun <-> session, term, class, user
            school_run_ids = [
                rid for (rid,) in db.session.query(ResultComputationRun.id)
                .filter(ResultComputationRun.school_id == target_school_id)
                .all()
            ]
            if school_run_ids:
                if not (school_session_ids and school_term_ids and school_class_ids):
                    raise ValueError(
                        "Data integrity error: ResultComputationRun exists without valid target academic entities."
                    )
                inconsistent_run = db.session.query(ResultComputationRun).filter(
                    ResultComputationRun.id.in_(school_run_ids),
                    or_(
                        ResultComputationRun.academic_session_id.is_(None),
                        ~ResultComputationRun.academic_session_id.in_(school_session_ids),
                        ResultComputationRun.academic_term_id.is_(None),
                        ~ResultComputationRun.academic_term_id.in_(school_term_ids),
                        ResultComputationRun.school_class_id.is_(None),
                        ~ResultComputationRun.school_class_id.in_(school_class_ids),
                    ),
                ).first()
                if inconsistent_run:
                    raise ValueError(
                        f"Data integrity error: ResultComputationRun (ID {inconsistent_run.id}) references external academic entities."
                    )

                foreign_run_user = db.session.query(ResultComputationRun).join(
                    User, ResultComputationRun.computed_by == User.id
                ).filter(
                    ResultComputationRun.id.in_(school_run_ids),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_run_user:
                    raise ValueError(
                        f"Data integrity error: ResultComputationRun (ID {foreign_run_user.id}) computed by external school user."
                    )

                foreign_pub_user = db.session.query(ResultComputationRun).join(
                    User, ResultComputationRun.published_by == User.id
                ).filter(
                    ResultComputationRun.id.in_(school_run_ids),
                    ResultComputationRun.published_by.isnot(None),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_pub_user:
                    raise ValueError(
                        f"Data integrity error: ResultComputationRun (ID {foreign_pub_user.id}) published by external school user."
                    )

                foreign_unlock_user = db.session.query(ResultComputationRun).join(
                    User, ResultComputationRun.unlocked_by == User.id
                ).filter(
                    ResultComputationRun.id.in_(school_run_ids),
                    ResultComputationRun.unlocked_by.isnot(None),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_unlock_user:
                    raise ValueError(
                        f"Data integrity error: ResultComputationRun (ID {foreign_unlock_user.id}) unlocked by external school user."
                    )

            foreign_run_check = []
            if school_session_ids:
                foreign_run_check.append(ResultComputationRun.academic_session_id.in_(school_session_ids))
            if school_term_ids:
                foreign_run_check.append(ResultComputationRun.academic_term_id.in_(school_term_ids))
            if school_class_ids:
                foreign_run_check.append(ResultComputationRun.school_class_id.in_(school_class_ids))
            if school_user_ids:
                foreign_run_check.append(ResultComputationRun.computed_by.in_(school_user_ids))
                foreign_run_check.append(
                    ResultComputationRun.published_by.isnot(None) &
                    ResultComputationRun.published_by.in_(school_user_ids)
                )
                foreign_run_check.append(
                    ResultComputationRun.unlocked_by.isnot(None) &
                    ResultComputationRun.unlocked_by.in_(school_user_ids)
                )

            if foreign_run_check:
                foreign_run = db.session.query(ResultComputationRun).filter(
                    or_(
                        ResultComputationRun.school_id.is_(None),
                        ResultComputationRun.school_id != target_school_id,
                    ),
                    or_(*foreign_run_check),
                ).first()
                if foreign_run:
                    raise ValueError(
                        f"Data integrity error: External ResultComputationRun (ID {foreign_run.id}) references target school academic entities."
                    )

            # 9. StudentTermResult <-> Run, Student, Enrollment, Placement
            tr_any_target = []
            if school_run_ids:
                tr_any_target.append(StudentTermResult.computation_run_id.in_(school_run_ids))
            if school_student_ids:
                tr_any_target.append(StudentTermResult.student_id.in_(school_student_ids))
            if school_enrollment_ids:
                tr_any_target.append(StudentTermResult.student_enrollment_id.in_(school_enrollment_ids))
            if school_placement_ids:
                tr_any_target.append(StudentTermResult.student_term_placement_id.in_(school_placement_ids))

            if tr_any_target:
                if not (school_run_ids and school_student_ids and school_enrollment_ids and school_placement_ids):
                    inconsistent_tr = db.session.query(StudentTermResult).filter(
                        or_(*tr_any_target)
                    ).first()
                else:
                    inconsistent_tr = db.session.query(StudentTermResult).filter(
                        or_(*tr_any_target),
                        or_(
                            StudentTermResult.computation_run_id.is_(None),
                            ~StudentTermResult.computation_run_id.in_(school_run_ids),
                            StudentTermResult.student_id.is_(None),
                            ~StudentTermResult.student_id.in_(school_student_ids),
                            StudentTermResult.student_enrollment_id.is_(None),
                            ~StudentTermResult.student_enrollment_id.in_(school_enrollment_ids),
                            StudentTermResult.student_term_placement_id.is_(None),
                            ~StudentTermResult.student_term_placement_id.in_(school_placement_ids),
                        ),
                    ).first()
                if inconsistent_tr:
                    raise ValueError(
                        f"Data integrity error: StudentTermResult (ID {inconsistent_tr.id}) has mismatched cross-school references."
                    )

            school_term_result_ids = [
                tr_id for (tr_id,) in db.session.query(StudentTermResult.id)
                .filter(
                    StudentTermResult.computation_run_id.in_(school_run_ids),
                    StudentTermResult.student_id.in_(school_student_ids),
                    StudentTermResult.student_enrollment_id.in_(school_enrollment_ids),
                    StudentTermResult.student_term_placement_id.in_(school_placement_ids),
                ).all()
            ] if (school_run_ids and school_student_ids and school_enrollment_ids and school_placement_ids) else []

            # 10. StudentSubjectResult <-> Term Result, Run, Student, Offering, Subject, Score, Grading Band (Correction A & C)
            ssr_any_target = []
            if school_term_result_ids:
                ssr_any_target.append(StudentSubjectResult.student_term_result_id.in_(school_term_result_ids))
            if school_run_ids:
                ssr_any_target.append(StudentSubjectResult.computation_run_id.in_(school_run_ids))
            if school_student_ids:
                ssr_any_target.append(StudentSubjectResult.student_id.in_(school_student_ids))
            if school_offering_ids:
                ssr_any_target.append(StudentSubjectResult.class_subject_offering_id.in_(school_offering_ids))
            if school_subject_ids:
                ssr_any_target.append(StudentSubjectResult.subject_id.in_(school_subject_ids))
            if school_score_ids:
                ssr_any_target.append(StudentSubjectResult.raw_score_id.in_(school_score_ids))
            if school_grading_band_ids:
                ssr_any_target.append(StudentSubjectResult.grading_band_id.in_(school_grading_band_ids))

            if ssr_any_target:
                if not (school_term_result_ids and school_run_ids and school_student_ids and school_offering_ids and school_subject_ids):
                    inconsistent_ssr = db.session.query(StudentSubjectResult).filter(
                        or_(*ssr_any_target)
                    ).first()
                else:
                    bad_raw_cond = (
                        StudentSubjectResult.raw_score_id.isnot(None) &
                        ~StudentSubjectResult.raw_score_id.in_(school_score_ids)
                    ) if school_score_ids else StudentSubjectResult.raw_score_id.isnot(None)

                    bad_band_cond = (
                        StudentSubjectResult.grading_band_id.isnot(None) &
                        ~StudentSubjectResult.grading_band_id.in_(school_grading_band_ids)
                    ) if school_grading_band_ids else StudentSubjectResult.grading_band_id.isnot(None)

                    inconsistent_ssr = db.session.query(StudentSubjectResult).filter(
                        or_(*ssr_any_target),
                        or_(
                            StudentSubjectResult.student_term_result_id.is_(None),
                            ~StudentSubjectResult.student_term_result_id.in_(school_term_result_ids),
                            StudentSubjectResult.computation_run_id.is_(None),
                            ~StudentSubjectResult.computation_run_id.in_(school_run_ids),
                            StudentSubjectResult.student_id.is_(None),
                            ~StudentSubjectResult.student_id.in_(school_student_ids),
                            StudentSubjectResult.class_subject_offering_id.is_(None),
                            ~StudentSubjectResult.class_subject_offering_id.in_(school_offering_ids),
                            StudentSubjectResult.subject_id.is_(None),
                            ~StudentSubjectResult.subject_id.in_(school_subject_ids),
                            bad_raw_cond,
                            bad_band_cond,
                        ),
                    ).first()
                if inconsistent_ssr:
                    raise ValueError(
                        f"Data integrity error: StudentSubjectResult (ID {inconsistent_ssr.id}) has mismatched cross-school references."
                    )

            if school_term_result_ids and school_run_ids and school_student_ids and school_offering_ids and school_subject_ids:
                raw_cond = (
                    (StudentSubjectResult.raw_score_id.is_(None) | StudentSubjectResult.raw_score_id.in_(school_score_ids))
                    if school_score_ids else
                    StudentSubjectResult.raw_score_id.is_(None)
                )
                band_cond = (
                    (StudentSubjectResult.grading_band_id.is_(None) | StudentSubjectResult.grading_band_id.in_(school_grading_band_ids))
                    if school_grading_band_ids else
                    StudentSubjectResult.grading_band_id.is_(None)
                )
                school_subject_result_ids = [
                    ssr_id for (ssr_id,) in db.session.query(StudentSubjectResult.id)
                    .filter(
                        StudentSubjectResult.student_term_result_id.in_(school_term_result_ids),
                        StudentSubjectResult.computation_run_id.in_(school_run_ids),
                        StudentSubjectResult.student_id.in_(school_student_ids),
                        StudentSubjectResult.class_subject_offering_id.in_(school_offering_ids),
                        StudentSubjectResult.subject_id.in_(school_subject_ids),
                        raw_cond,
                        band_cond,
                    ).all()
                ]
            else:
                school_subject_result_ids = []

            # 10b. ResultComputationRunGradingBand <-> Run, Source Grading Band
            run_band_any_target = []
            if school_run_ids:
                run_band_any_target.append(
                    ResultComputationRunGradingBand.computation_run_id.in_(school_run_ids)
                )
            if school_grading_band_ids:
                run_band_any_target.append(
                    ResultComputationRunGradingBand.source_grading_band_id.in_(
                        school_grading_band_ids
                    )
                )

            if run_band_any_target:
                if not school_run_ids:
                    inconsistent_run_band = db.session.query(
                        ResultComputationRunGradingBand
                    ).filter(or_(*run_band_any_target)).first()
                else:
                    bad_source_cond = (
                        ResultComputationRunGradingBand.source_grading_band_id.isnot(None)
                        & ~ResultComputationRunGradingBand.source_grading_band_id.in_(
                            school_grading_band_ids
                        )
                    ) if school_grading_band_ids else (
                        ResultComputationRunGradingBand.source_grading_band_id.isnot(None)
                    )

                    inconsistent_run_band = db.session.query(
                        ResultComputationRunGradingBand
                    ).filter(
                        or_(*run_band_any_target),
                        or_(
                            ResultComputationRunGradingBand.computation_run_id.is_(None),
                            ~ResultComputationRunGradingBand.computation_run_id.in_(
                                school_run_ids
                            ),
                            bad_source_cond,
                        ),
                    ).first()

                if inconsistent_run_band:
                    raise ValueError(
                        f"Data integrity error: ResultComputationRunGradingBand "
                        f"(ID {inconsistent_run_band.id}) has mismatched cross-school references."
                    )

            if school_run_ids:
                source_cond = (
                    (
                        ResultComputationRunGradingBand.source_grading_band_id.is_(None)
                        | ResultComputationRunGradingBand.source_grading_band_id.in_(
                            school_grading_band_ids
                        )
                    )
                    if school_grading_band_ids
                    else ResultComputationRunGradingBand.source_grading_band_id.is_(None)
                )
                school_run_grading_band_ids = [
                    rbg_id
                    for (rbg_id,) in db.session.query(ResultComputationRunGradingBand.id)
                    .filter(
                        ResultComputationRunGradingBand.computation_run_id.in_(
                            school_run_ids
                        ),
                        source_cond,
                    )
                    .all()
                ]
            else:
                school_run_grading_band_ids = []

            # 11. ScratchCard <-> Student, Class, Session, Term, User
            card_any_target = [ScratchCard.school_id == target_school_id]
            if school_student_ids:
                card_any_target.append(ScratchCard.student_id.in_(school_student_ids))
            if school_class_ids:
                card_any_target.append(ScratchCard.school_class_id.in_(school_class_ids))
            if school_session_ids:
                card_any_target.append(ScratchCard.academic_session_id.in_(school_session_ids))
            if school_term_ids:
                card_any_target.append(ScratchCard.academic_term_id.in_(school_term_ids))
            if school_user_ids:
                card_any_target.append(ScratchCard.created_by.in_(school_user_ids))

            if not (school_student_ids and school_class_ids and school_session_ids and school_term_ids):
                inconsistent_card = db.session.query(ScratchCard).filter(
                    or_(*card_any_target)
                ).first()
            else:
                inconsistent_card = db.session.query(ScratchCard).filter(
                    or_(*card_any_target),
                    or_(
                        ScratchCard.school_id.is_(None),
                        ScratchCard.school_id != target_school_id,
                        ScratchCard.student_id.is_(None),
                        ~ScratchCard.student_id.in_(school_student_ids),
                        ScratchCard.school_class_id.is_(None),
                        ~ScratchCard.school_class_id.in_(school_class_ids),
                        ScratchCard.academic_session_id.is_(None),
                        ~ScratchCard.academic_session_id.in_(school_session_ids),
                        ScratchCard.academic_term_id.is_(None),
                        ~ScratchCard.academic_term_id.in_(school_term_ids),
                    ),
                ).first()
            if inconsistent_card:
                raise ValueError(
                    f"Data integrity error: ScratchCard (ID {inconsistent_card.id}) has mismatched cross-school references."
                )

            school_card_ids = [
                cid for (cid,) in db.session.query(ScratchCard.id)
                .filter(ScratchCard.school_id == target_school_id)
                .all()
            ]

            if school_card_ids:
                foreign_card_user = db.session.query(ScratchCard).join(
                    User, ScratchCard.created_by == User.id
                ).filter(
                    ScratchCard.id.in_(school_card_ids),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_card_user:
                    raise ValueError(
                        f"Data integrity error: ScratchCard (ID {foreign_card_user.id}) created by external school user."
                    )

            foreign_card_check = []
            if school_student_ids:
                foreign_card_check.append(ScratchCard.student_id.in_(school_student_ids))
            if school_class_ids:
                foreign_card_check.append(ScratchCard.school_class_id.in_(school_class_ids))
            if school_session_ids:
                foreign_card_check.append(ScratchCard.academic_session_id.in_(school_session_ids))
            if school_term_ids:
                foreign_card_check.append(ScratchCard.academic_term_id.in_(school_term_ids))
            if school_user_ids:
                foreign_card_check.append(ScratchCard.created_by.in_(school_user_ids))

            if foreign_card_check:
                foreign_card = db.session.query(ScratchCard).filter(
                    or_(
                        ScratchCard.school_id.is_(None),
                        ScratchCard.school_id != target_school_id,
                    ),
                    or_(*foreign_card_check),
                ).first()
                if foreign_card:
                    raise ValueError(
                        f"Data integrity error: External ScratchCard (ID {foreign_card.id}) references target school entities."
                    )

            # 12. StudentPsychomotorEvaluation <-> Student, Term, Class, Skill, User
            eval_any_target = [StudentPsychomotorEvaluation.school_id == target_school_id]
            if school_student_ids:
                eval_any_target.append(StudentPsychomotorEvaluation.student_id.in_(school_student_ids))
            if school_term_ids:
                eval_any_target.append(StudentPsychomotorEvaluation.academic_term_id.in_(school_term_ids))
            if school_class_ids:
                eval_any_target.append(StudentPsychomotorEvaluation.school_class_id.in_(school_class_ids))
            if school_skill_ids:
                eval_any_target.append(StudentPsychomotorEvaluation.psychomotor_skill_id.in_(school_skill_ids))
            if school_user_ids:
                eval_any_target.append(StudentPsychomotorEvaluation.entered_by.in_(school_user_ids))
                eval_any_target.append(
                    StudentPsychomotorEvaluation.updated_by.isnot(None) &
                    StudentPsychomotorEvaluation.updated_by.in_(school_user_ids)
                )

            if not (school_student_ids and school_term_ids and school_class_ids and school_skill_ids):
                inconsistent_eval = db.session.query(StudentPsychomotorEvaluation).filter(
                    or_(*eval_any_target)
                ).first()
            else:
                inconsistent_eval = db.session.query(StudentPsychomotorEvaluation).filter(
                    or_(*eval_any_target),
                    or_(
                        StudentPsychomotorEvaluation.school_id.is_(None),
                        StudentPsychomotorEvaluation.school_id != target_school_id,
                        StudentPsychomotorEvaluation.student_id.is_(None),
                        ~StudentPsychomotorEvaluation.student_id.in_(school_student_ids),
                        StudentPsychomotorEvaluation.academic_term_id.is_(None),
                        ~StudentPsychomotorEvaluation.academic_term_id.in_(school_term_ids),
                        StudentPsychomotorEvaluation.school_class_id.is_(None),
                        ~StudentPsychomotorEvaluation.school_class_id.in_(school_class_ids),
                        StudentPsychomotorEvaluation.psychomotor_skill_id.is_(None),
                        ~StudentPsychomotorEvaluation.psychomotor_skill_id.in_(school_skill_ids),
                    ),
                ).first()
            if inconsistent_eval:
                raise ValueError(
                    f"Data integrity error: StudentPsychomotorEvaluation (ID {inconsistent_eval.id}) has mismatched cross-school references."
                )

            school_eval_ids = [
                eid for (eid,) in db.session.query(StudentPsychomotorEvaluation.id)
                .filter(StudentPsychomotorEvaluation.school_id == target_school_id)
                .all()
            ]

            if school_eval_ids:
                foreign_entered_eval = db.session.query(StudentPsychomotorEvaluation).join(
                    User, StudentPsychomotorEvaluation.entered_by == User.id
                ).filter(
                    StudentPsychomotorEvaluation.id.in_(school_eval_ids),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_entered_eval:
                    raise ValueError(
                        f"Data integrity error: StudentPsychomotorEvaluation (ID {foreign_entered_eval.id}) entered by external school user."
                    )

                foreign_updated_eval = db.session.query(StudentPsychomotorEvaluation).join(
                    User, StudentPsychomotorEvaluation.updated_by == User.id
                ).filter(
                    StudentPsychomotorEvaluation.id.in_(school_eval_ids),
                    StudentPsychomotorEvaluation.updated_by.isnot(None),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_updated_eval:
                    raise ValueError(
                        f"Data integrity error: StudentPsychomotorEvaluation (ID {foreign_updated_eval.id}) updated by external school user."
                    )

            foreign_eval_check = []
            if school_student_ids:
                foreign_eval_check.append(StudentPsychomotorEvaluation.student_id.in_(school_student_ids))
            if school_term_ids:
                foreign_eval_check.append(StudentPsychomotorEvaluation.academic_term_id.in_(school_term_ids))
            if school_class_ids:
                foreign_eval_check.append(StudentPsychomotorEvaluation.school_class_id.in_(school_class_ids))
            if school_skill_ids:
                foreign_eval_check.append(StudentPsychomotorEvaluation.psychomotor_skill_id.in_(school_skill_ids))
            if school_user_ids:
                foreign_eval_check.append(StudentPsychomotorEvaluation.entered_by.in_(school_user_ids))
                foreign_eval_check.append(
                    StudentPsychomotorEvaluation.updated_by.isnot(None) &
                    StudentPsychomotorEvaluation.updated_by.in_(school_user_ids)
                )

            if foreign_eval_check:
                foreign_eval = db.session.query(StudentPsychomotorEvaluation).filter(
                    or_(
                        StudentPsychomotorEvaluation.school_id.is_(None),
                        StudentPsychomotorEvaluation.school_id != target_school_id,
                    ),
                    or_(*foreign_eval_check),
                ).first()
                if foreign_eval:
                    raise ValueError(
                        f"Data integrity error: External StudentPsychomotorEvaluation (ID {foreign_eval.id}) references target school entities."
                    )

            # 13. ScoreEntrySuspension <-> Class, Term (handling nullable scope targets)
            susp_any_target = [ScoreEntrySuspension.school_id == target_school_id]
            if school_class_ids:
                susp_any_target.append(ScoreEntrySuspension.school_class_id.in_(school_class_ids))
            if school_term_ids:
                susp_any_target.append(ScoreEntrySuspension.academic_term_id.in_(school_term_ids))
            if school_user_ids:
                susp_any_target.append(ScoreEntrySuspension.suspended_by.in_(school_user_ids))
                susp_any_target.append(
                    ScoreEntrySuspension.lifted_by.isnot(None) &
                    ScoreEntrySuspension.lifted_by.in_(school_user_ids)
                )

            # 13a. CLASS_TERM scope check
            if not (school_class_ids and school_term_ids):
                bad_class_term_susp = db.session.query(ScoreEntrySuspension).filter(
                    or_(*susp_any_target),
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                ).first()
            else:
                bad_class_term_susp = db.session.query(ScoreEntrySuspension).filter(
                    or_(*susp_any_target),
                    ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_CLASS_TERM,
                    or_(
                        ScoreEntrySuspension.school_id.is_(None),
                        ScoreEntrySuspension.school_id != target_school_id,
                        ScoreEntrySuspension.school_class_id.is_(None),
                        ~ScoreEntrySuspension.school_class_id.in_(school_class_ids),
                        ScoreEntrySuspension.academic_term_id.is_(None),
                        ~ScoreEntrySuspension.academic_term_id.in_(school_term_ids),
                    ),
                ).first()
            if bad_class_term_susp:
                raise ValueError(
                    f"Data integrity error: ScoreEntrySuspension (ID {bad_class_term_susp.id}) has mismatched cross-school references."
                )

            # 13b. GLOBAL scope check
            bad_global_susp = db.session.query(ScoreEntrySuspension).filter(
                or_(*susp_any_target),
                ScoreEntrySuspension.scope == ScoreEntrySuspension.SCOPE_GLOBAL,
                or_(
                    ScoreEntrySuspension.school_id.is_(None),
                    ScoreEntrySuspension.school_id != target_school_id,
                    ScoreEntrySuspension.school_class_id.isnot(None),
                    ScoreEntrySuspension.academic_term_id.isnot(None),
                ),
            ).first()
            if bad_global_susp:
                raise ValueError(
                    f"Data integrity error: ScoreEntrySuspension (ID {bad_global_susp.id}) has mismatched cross-school references."
                )

            school_susp_ids = [
                sid for (sid,) in db.session.query(ScoreEntrySuspension.id)
                .filter(ScoreEntrySuspension.school_id == target_school_id)
                .all()
            ]

            if school_susp_ids:
                foreign_suspended = db.session.query(ScoreEntrySuspension).join(
                    User, ScoreEntrySuspension.suspended_by == User.id
                ).filter(
                    ScoreEntrySuspension.id.in_(school_susp_ids),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_suspended:
                    raise ValueError(
                        f"Data integrity error: ScoreEntrySuspension (ID {foreign_suspended.id}) suspended by external school user."
                    )

                foreign_lifted = db.session.query(ScoreEntrySuspension).join(
                    User, ScoreEntrySuspension.lifted_by == User.id
                ).filter(
                    ScoreEntrySuspension.id.in_(school_susp_ids),
                    ScoreEntrySuspension.lifted_by.isnot(None),
                    User.school_id.isnot(None),
                    User.school_id != target_school_id,
                ).first()
                if foreign_lifted:
                    raise ValueError(
                        f"Data integrity error: ScoreEntrySuspension (ID {foreign_lifted.id}) lifted by external school user."
                    )

            foreign_susp_check = []
            if school_class_ids:
                foreign_susp_check.append(ScoreEntrySuspension.school_class_id.in_(school_class_ids))
            if school_term_ids:
                foreign_susp_check.append(ScoreEntrySuspension.academic_term_id.in_(school_term_ids))
            if school_user_ids:
                foreign_susp_check.append(ScoreEntrySuspension.suspended_by.in_(school_user_ids))
                foreign_susp_check.append(
                    ScoreEntrySuspension.lifted_by.isnot(None) &
                    ScoreEntrySuspension.lifted_by.in_(school_user_ids)
                )

            if foreign_susp_check:
                foreign_susp = db.session.query(ScoreEntrySuspension).filter(
                    or_(
                        ScoreEntrySuspension.school_id.is_(None),
                        ScoreEntrySuspension.school_id != target_school_id,
                    ),
                    or_(*foreign_susp_check),
                ).first()
                if foreign_susp:
                    raise ValueError(
                        f"Data integrity error: External ScoreEntrySuspension (ID {foreign_susp.id}) references target school entities."
                    )

            # 14. UserRole cross-school and global assignment checks (Correction D)
            if school_user_ids:
                # Target school users must NOT hold any global role assignments (school_id is None)
                bad_global_ur = db.session.query(UserRole).filter(
                    UserRole.user_id.in_(school_user_ids),
                    UserRole.school_id.is_(None),
                ).first()
                if bad_global_ur:
                    raise ValueError(
                        f"Data integrity error: School user (ID {bad_global_ur.user_id}) holds a global role assignment."
                    )

                # Target school users must NOT hold role assignments in other schools
                bad_foreign_ur = db.session.query(UserRole).filter(
                    UserRole.user_id.in_(school_user_ids),
                    UserRole.school_id.isnot(None),
                    UserRole.school_id != target_school_id,
                ).first()
                if bad_foreign_ur:
                    raise ValueError(
                        f"Data integrity error: School user (ID {bad_foreign_ur.user_id}) holds a role assignment in another school."
                    )

                inconsistent_ur = db.session.query(UserRole).filter(
                    UserRole.school_id == target_school_id,
                    or_(
                        UserRole.user_id.is_(None),
                        ~UserRole.user_id.in_(school_user_ids),
                    ),
                ).first()
            else:
                inconsistent_ur = db.session.query(UserRole).filter(
                    UserRole.school_id == target_school_id,
                ).first()

            if inconsistent_ur:
                raise ValueError(
                    f"Data integrity error: UserRole (ID {inconsistent_ur.id}) binds target school to external user."
                )

            school_user_role_ids = [
                ur_id for (ur_id,) in db.session.query(UserRole.id)
                .filter(
                    UserRole.school_id == target_school_id,
                    UserRole.user_id.in_(school_user_ids),
                ).all()
            ] if school_user_ids else []

            # 15. VerificationCode cross-school checks
            if not school_user_ids:
                inconsistent_vc = db.session.query(VerificationCode).filter(
                    VerificationCode.school_id == target_school_id,
                    VerificationCode.user_id.isnot(None),
                ).first()
            else:
                inconsistent_vc = db.session.query(VerificationCode).filter(
                    VerificationCode.school_id == target_school_id,
                    VerificationCode.user_id.isnot(None),
                    ~VerificationCode.user_id.in_(school_user_ids),
                ).first()
            if inconsistent_vc:
                raise ValueError(
                    f"Data integrity error: VerificationCode (ID {inconsistent_vc.id}) binds target school to external user."
                )

            if school_user_ids:
                foreign_vc = db.session.query(VerificationCode).filter(
                    VerificationCode.school_id.isnot(None),
                    VerificationCode.school_id != target_school_id,
                    VerificationCode.user_id.in_(school_user_ids),
                ).first()
                if foreign_vc:
                    raise ValueError(
                        f"Data integrity error: External VerificationCode (ID {foreign_vc.id}) references target school user."
                    )

            school_verification_code_ids = [
                vc_id for (vc_id,) in db.session.query(VerificationCode.id)
                .filter(
                    (VerificationCode.school_id == target_school_id) |
                    (
                        VerificationCode.school_id.is_(None) &
                        VerificationCode.user_id.in_(school_user_ids)
                    ) if school_user_ids else (VerificationCode.school_id == target_school_id)
                ).all()
            ]

            if school_user_ids:
                bad_owned_school = db.session.query(School).filter(
                    School.owner_id.in_(school_user_ids)
                ).first()
                if bad_owned_school:
                    raise ValueError(
                        f"Data integrity error: School user (ID {bad_owned_school.owner_id}) cannot own a school record."
                    )

                bad_issued_code = db.session.query(SchoolAccessCode).filter(
                    SchoolAccessCode.issuer_id.in_(school_user_ids)
                ).first()
                if bad_issued_code:
                    raise ValueError(
                        f"Data integrity error: School user (ID {bad_issued_code.issuer_id}) cannot be an access code issuer."
                    )

                bad_revoked_code = db.session.query(SchoolAccessCode).filter(
                    SchoolAccessCode.revoked_by_id.isnot(None),
                    SchoolAccessCode.revoked_by_id.in_(school_user_ids),
                ).first()
                if bad_revoked_code:
                    raise ValueError(
                        f"Data integrity error: School user (ID {bad_revoked_code.revoked_by_id}) cannot be an access code revoker."
                    )

            # -------------------------------------------------------------
            # STEP C: Historical Registration Provenance Guard (No Disassociation)
            # -------------------------------------------------------------
            cls._validate_registration_provenance_for_deletion(
                target_school_id=target_school_id,
                school_user_ids=school_user_ids,
                school_verification_code_ids=school_verification_code_ids,
                target_access_code_id=school.access_code_id,
            )

            # -------------------------------------------------------------
            # STEP D: Delete in strict reverse dependency order
            # (Strictly target-owned validated IDs from Step B)
            # -------------------------------------------------------------
            # Level 1: Results & Run Grading Scale Snapshots
            if school_subject_result_ids:
                db.session.query(StudentSubjectResult).filter(
                    StudentSubjectResult.id.in_(school_subject_result_ids)
                ).delete(synchronize_session=False)

            if school_term_result_ids:
                db.session.query(StudentTermResult).filter(
                    StudentTermResult.id.in_(school_term_result_ids)
                ).delete(synchronize_session=False)

            if school_run_grading_band_ids:
                db.session.query(ResultComputationRunGradingBand).filter(
                    ResultComputationRunGradingBand.id.in_(school_run_grading_band_ids)
                ).delete(synchronize_session=False)

            # Level 2: Score Audits & Raw Scores
            if school_audit_ids:
                db.session.query(StudentSubjectScoreAudit).filter(
                    StudentSubjectScoreAudit.id.in_(school_audit_ids)
                ).delete(synchronize_session=False)

            if school_score_ids:
                db.session.query(StudentSubjectScore).filter(
                    StudentSubjectScore.id.in_(school_score_ids)
                ).delete(synchronize_session=False)

            # Level 3: Computation runs, Evaluations, Scratch Cards, Suspensions
            if school_run_ids:
                db.session.query(ResultComputationRun).filter(
                    ResultComputationRun.id.in_(school_run_ids)
                ).delete(synchronize_session=False)

            if school_eval_ids:
                db.session.query(StudentPsychomotorEvaluation).filter(
                    StudentPsychomotorEvaluation.id.in_(school_eval_ids)
                ).delete(synchronize_session=False)

            if school_card_ids:
                db.session.query(ScratchCard).filter(
                    ScratchCard.id.in_(school_card_ids)
                ).delete(synchronize_session=False)

            if school_susp_ids:
                db.session.query(ScoreEntrySuspension).filter(
                    ScoreEntrySuspension.id.in_(school_susp_ids)
                ).delete(synchronize_session=False)

            # Level 4: Term Placements & Enrollments
            if school_placement_ids:
                db.session.query(StudentTermPlacement).filter(
                    StudentTermPlacement.id.in_(school_placement_ids)
                ).delete(synchronize_session=False)

            if school_enrollment_ids:
                db.session.query(StudentEnrollment).filter(
                    StudentEnrollment.id.in_(school_enrollment_ids)
                ).delete(synchronize_session=False)

            # Level 5: Offerings & Teacher Assignments
            if school_offering_ids:
                db.session.query(ClassSubjectOffering).filter(
                    ClassSubjectOffering.id.in_(school_offering_ids)
                ).delete(synchronize_session=False)

            if school_sta_ids:
                db.session.query(SubjectTeacherAssignment).filter(
                    SubjectTeacherAssignment.id.in_(school_sta_ids)
                ).delete(synchronize_session=False)

            if school_fta_ids:
                db.session.query(FormTeacherAssignment).filter(
                    FormTeacherAssignment.id.in_(school_fta_ids)
                ).delete(synchronize_session=False)

            # Level 6: Students, School Classes, Subjects, Academic Terms, Academic Sessions,
            # Grading Bands, School Result Configurations, Psychomotor Skills
            if school_student_ids:
                db.session.query(Student).filter(
                    Student.id.in_(school_student_ids)
                ).delete(synchronize_session=False)

            if school_class_ids:
                db.session.query(SchoolClass).filter(
                    SchoolClass.id.in_(school_class_ids)
                ).delete(synchronize_session=False)

            if school_subject_ids:
                db.session.query(Subject).filter(
                    Subject.id.in_(school_subject_ids)
                ).delete(synchronize_session=False)

            if school_term_ids:
                db.session.query(AcademicTerm).filter(
                    AcademicTerm.id.in_(school_term_ids)
                ).delete(synchronize_session=False)

            if school_session_ids:
                db.session.query(AcademicSession).filter(
                    AcademicSession.id.in_(school_session_ids)
                ).delete(synchronize_session=False)

            if school_grading_band_ids:
                db.session.query(ResultGradingBand).filter(
                    ResultGradingBand.id.in_(school_grading_band_ids)
                ).delete(synchronize_session=False)

            if school_cfg_ids:
                db.session.query(SchoolResultConfiguration).filter(
                    SchoolResultConfiguration.id.in_(school_cfg_ids)
                ).delete(synchronize_session=False)

            if school_skill_ids:
                db.session.query(PsychomotorSkill).filter(
                    PsychomotorSkill.id.in_(school_skill_ids)
                ).delete(synchronize_session=False)

            # Level 7: Verification Codes, User Roles, School Users
            if school_verification_code_ids:
                db.session.query(VerificationCode).filter(
                    VerificationCode.id.in_(school_verification_code_ids)
                ).delete(synchronize_session=False)

            if school_user_role_ids:
                db.session.query(UserRole).filter(
                    UserRole.id.in_(school_user_role_ids)
                ).delete(synchronize_session=False)

            if school_user_ids:
                db.session.query(User).filter(
                    User.id.in_(school_user_ids)
                ).delete(synchronize_session=False)

            # Level 8: The target School itself
            db.session.query(School).filter(
                School.id == target_school_id
            ).delete(synchronize_session=False)

            # Commit the atomic transaction
            db.session.commit()

            return {
                "deleted": True,
                "school_id": target_school_id,
                "school_name": school_name,
            }
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def _reverify_super_admin_in_transaction(
        cls,
        actor_id: int,
        denied_message: str,
    ) -> User:
        """
        Re-loads and shared-locks the calling User inside the active transaction
        after acquiring the target School lock, confirming the caller remains active
        and holds the SUPER_ADMIN role against authoritative database state.
        """
        auth_user = (
            db.session.query(User)
            .filter(User.id == actor_id)
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )
        if not auth_user:
            raise ValueError("Calling user not found.")
        if not auth_user.is_active:
            raise ValueError("User account is inactive.")

        super_admin_role = Role.query.filter_by(name=AuthorizationService.SUPER_ADMIN_ROLE).first()
        has_super_admin = (
            super_admin_role is not None
            and db.session.query(UserRole.id)
            .filter(
                UserRole.user_id == auth_user.id,
                UserRole.role_id == super_admin_role.id,
                UserRole.school_id.is_(None),
            )
            .populate_existing()
            .with_for_update(read=True)
            .first()
            is not None
        )
        if not has_super_admin:
            raise PermissionError(denied_message)

        return auth_user

    @classmethod
    def _validate_registration_provenance_for_deletion(
        cls,
        target_school_id: int,
        school_user_ids: List[int],
        school_verification_code_ids: List[int],
        target_access_code_id: Optional[int] = None,
    ) -> None:
        """
        Protects approved platform registration applications, access-code reservations,
        and access-code redemptions from physical deletion or cascading loss.
        """
        app_filters = [
            SchoolRegistrationApplication.created_school_id == target_school_id,
        ]
        if target_access_code_id is not None:
            app_filters.append(
                (SchoolRegistrationApplication.access_code_id == target_access_code_id)
                & SchoolRegistrationApplication.status.in_(
                    (
                        SchoolRegistrationApplication.STATUS_PENDING,
                        SchoolRegistrationApplication.STATUS_APPROVED,
                    )
                )
            )
        if school_user_ids:
            app_filters.append(
                SchoolRegistrationApplication.created_principal_id.in_(school_user_ids)
            )
            app_filters.append(
                SchoolRegistrationApplication.reviewed_by_user_id.in_(school_user_ids)
            )
        if school_verification_code_ids:
            app_filters.append(
                SchoolRegistrationApplication.verification_code_id.in_(school_verification_code_ids)
            )

        blocking_app = db.session.query(SchoolRegistrationApplication).filter(
            or_(*app_filters)
        ).first()
        if blocking_app:
            raise ConflictError(
                "Cannot permanently delete school because historical registration application "
                "provenance permanently references this school or its principal. "
                "Deactivate the school instead."
            )

        if target_access_code_id is not None:
            blocking_reservation = db.session.query(SchoolAccessCodeReservation).filter(
                SchoolAccessCodeReservation.access_code_id == target_access_code_id,
                SchoolAccessCodeReservation.status.in_(
                    (
                        SchoolAccessCodeReservation.STATUS_ACTIVE,
                        SchoolAccessCodeReservation.STATUS_CONVERTED,
                    )
                ),
            ).first()
            if blocking_reservation:
                raise ConflictError(
                    "Cannot permanently delete school because an active or converted access-code "
                    "reservation is bound to this school's access code. Deactivate the school instead."
                )

        redemption_filters = [
            SchoolAccessCodeRedemption.school_id == target_school_id,
        ]
        if target_access_code_id is not None:
            redemption_filters.append(
                SchoolAccessCodeRedemption.access_code_id == target_access_code_id
            )

        blocking_redemption = db.session.query(SchoolAccessCodeRedemption).filter(
            or_(*redemption_filters)
        ).first()
        if blocking_redemption:
            raise ConflictError(
                "Cannot permanently delete school because a historical access-code redemption "
                "permanently references this school. Deactivate the school instead."
            )

