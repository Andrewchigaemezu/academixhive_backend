from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import ast
import hashlib
import json
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import patch
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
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
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService
from app.services.academic.session_service import AcademicSessionService
from app.services.academic.student_service import StudentService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import ConflictError
from app.services.result.public_result_service import PublicResultService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestSchoolDeletion(unittest.TestCase):
    """
    Dedicated test suite for permanent School deletion:
    1. SUPER_ADMIN authorization and role enforcement.
    2. Exact school-name confirmation enforcement.
    3. Complete dependent record deletion in reverse dependency order.
    4. Preservation of global roles, permissions, SUPER_ADMIN accounts, and platform registration history.
    5. Atomic transaction safety, concurrency locks, and rollback on error.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_school_del")

        cls.test_hmac_secret = "test_school_deletion_hmac_secret_32b!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. System roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        # 2. Super Admin user first (global, school_id=None)
        cls.user_super_admin = User(
            full_name="Deletion Super Admin",
            email="superadmin_deletion_test@test.com",
            phone="08099999101",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # 3. Control school (must NEVER be deleted) with valid access code & owner
        cls.control_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"CONTROL_DELETION_ACCESS_CODE").hexdigest(),
            code_prefix="ACX-CTRL",
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.control_code)
        db.session.flush()

        cls.school_control = School(
            name="Deletion Control Academy",
            email="control_deletion_school@test.com",
            phone="08091111001",
            address="1 Control Way",
            is_active=True,
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.control_code.id,
        )
        db.session.add(cls.school_control)
        db.session.flush()

        # Control school Principal
        cls.user_control_principal = User(
            full_name="Control Principal",
            email="control_principal@test.com",
            phone="08099999102",
            school_id=cls.school_control.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_control_principal)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_control_principal.id, role_id=cls.role_principal.id, school_id=cls.school_control.id))

        db.session.commit()

        # Tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_control_principal = AuthService.create_access_token(user=cls.user_control_principal)

        cls.created_school_ids = [cls.school_control.id]
        cls.created_user_ids = [cls.user_super_admin.id, cls.user_control_principal.id]
        cls.created_reg_app_ids = []

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    def _create_populated_test_school(self, suffix: str, with_approved_application: bool = False) -> dict:
        """
        Creates a test-owned School with instances across tenant entities.
        Returns a dict containing references and IDs.
        """
        hashed_password = generate_password_hash(self.test_password)
        now = datetime.now(timezone.utc)
        today = date.today()

        # 1. Access Code & School
        school_code = SchoolAccessCode(
            code_hash=hashlib.sha256(f"DEL_CODE_{suffix}".encode("utf-8")).hexdigest(),
            code_prefix=f"ACX-{suffix[:8]}",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add(school_code)
        db.session.flush()

        school = School(
            name=f"Permanent Deletion Target {suffix}",
            email=f"del_target_{suffix}@test.com",
            phone=f"080{suffix[:8]}",
            address=f"{suffix} Deletion Blvd",
            is_active=True,
            owner_id=self.user_super_admin.id,
            access_code_id=school_code.id,
        )
        db.session.add(school)
        db.session.flush()

        # 2. Config & Grading Band & Psychomotor Skill
        cfg = SchoolResultConfiguration(
            school_id=school.id,
            ca_weight=40,
            exam_weight=60,
        )
        band = ResultGradingBand(
            school_id=school.id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        skill = PsychomotorSkill(
            school_id=school.id,
            name=f"Handwriting_{suffix}",
            is_active=True,
        )
        db.session.add_all([cfg, band, skill])
        db.session.flush()

        # 3. Users (Principal, ICT Admin, Teacher)
        user_p = User(
            full_name=f"Principal {suffix}",
            email=f"principal_{suffix}@test.com",
            school_id=school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        user_ict = User(
            full_name=f"ICT {suffix}",
            email=f"ict_{suffix}@test.com",
            school_id=school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        user_t = User(
            full_name=f"Teacher {suffix}",
            email=f"teacher_{suffix}@test.com",
            school_id=school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([user_p, user_ict, user_t])
        db.session.flush()

        ur_p = UserRole(user_id=user_p.id, role_id=self.role_principal.id, school_id=school.id)
        ur_ict = UserRole(user_id=user_ict.id, role_id=self.role_ict_admin.id, school_id=school.id)
        ur_t = UserRole(user_id=user_t.id, role_id=self.role_teacher.id, school_id=school.id)
        db.session.add_all([ur_p, ur_ict, ur_t])
        db.session.flush()

        # 4. Verification Code
        vc = VerificationCode(
            school_id=school.id,
            email=user_p.email,
            user_id=user_p.id,
            code_hash="fakehash123",
            purpose=VerificationPurpose.REGISTRATION.value,
            expires_at=now + timedelta(hours=1),
        )
        db.session.add(vc)
        db.session.flush()

        # 5. Academic Session & Term
        session = AcademicSession(
            school_id=school.id,
            name=f"2025/2026 {suffix}",
            start_date=today,
            end_date=today + timedelta(days=365),
            is_active=True,
        )
        db.session.add(session)
        db.session.flush()

        term = AcademicTerm(
            academic_session_id=session.id,
            name="First Term",
            term_number=1,
            start_date=today,
            end_date=today + timedelta(days=90),
            is_active=True,
        )
        db.session.add(term)
        db.session.flush()

        # 6. SchoolClass & Subject
        s_class = SchoolClass(
            school_id=school.id,
            academic_session_id=session.id,
            level="SS1",
            arm=f"A_{suffix}",
        )
        subject = Subject(
            school_id=school.id,
            name=f"Mathematics {suffix}",
            code=f"MTH_{suffix[:4]}",
            is_active=True,
        )
        db.session.add_all([s_class, subject])
        db.session.flush()

        # 7. Class Subject Offering
        offering = ClassSubjectOffering(
            school_class_id=s_class.id,
            subject_id=subject.id,
            academic_term_id=term.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(offering)
        db.session.flush()

        # 8. Teacher Assignments
        sta = SubjectTeacherAssignment(
            teacher_id=user_t.id,
            subject_id=subject.id,
            school_class_id=s_class.id,
            academic_term_id=term.id,
            is_active=True,
        )
        fta = FormTeacherAssignment(
            teacher_id=user_t.id,
            school_class_id=s_class.id,
            academic_term_id=term.id,
            is_portfolio=False,
            is_active=True,
        )
        db.session.add_all([sta, fta])
        db.session.flush()

        # 9. Student, Enrollment, Placement
        student = Student(
            school_id=school.id,
            registration_number=f"REG_{suffix}",
            surname="Doe",
            first_name="Jane",
            gender="Female",
            date_of_birth=today - timedelta(days=5000),
            is_active=True,
        )
        db.session.add(student)
        db.session.flush()

        enrollment = StudentEnrollment(
            student_id=student.id,
            academic_session_id=session.id,
            enrollment_date=today,
            status="active",
        )
        db.session.add(enrollment)
        db.session.flush()

        placement = StudentTermPlacement(
            student_enrollment_id=enrollment.id,
            academic_term_id=term.id,
            school_class_id=s_class.id,
            placement_date=today,
            is_current=True,
        )
        db.session.add(placement)
        db.session.flush()

        # 10. StudentSubjectScore & Audit
        score = StudentSubjectScore(
            student_id=student.id,
            class_subject_offering_id=offering.id,
            ca_score=38,
            exam_score=50,
            entered_by=user_t.id,
        )
        db.session.add(score)
        db.session.flush()

        audit = StudentSubjectScoreAudit(
            school_id=school.id,
            student_subject_score_id=score.id,
            student_id=student.id,
            class_subject_offering_id=offering.id,
            action=StudentSubjectScoreAudit.ACTION_CREATE,
            new_ca_score=38,
            new_exam_score=50,
            changed_by=user_t.id,
            source="manual",
        )
        db.session.add(audit)
        db.session.flush()

        # 11. Student Psychomotor Evaluation
        eval_item = StudentPsychomotorEvaluation(
            school_id=school.id,
            student_id=student.id,
            academic_term_id=term.id,
            school_class_id=s_class.id,
            psychomotor_skill_id=skill.id,
            rating=4,
            entered_by=user_t.id,
        )
        db.session.add(eval_item)
        db.session.flush()

        # 12. Score Entry Suspension
        suspension = ScoreEntrySuspension(
            school_id=school.id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
            reason="Holiday period",
            suspended_by=user_p.id,
        )
        db.session.add(suspension)
        db.session.flush()

        # 13. Scratch Card
        pin_raw = f"{abs(hash(suffix)) % 1000000000000:012d}"
        card = ScratchCard(
            school_id=school.id,
            student_id=student.id,
            school_class_id=s_class.id,
            academic_session_id=session.id,
            academic_term_id=term.id,
            pin=pin_raw,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin_raw),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=user_p.id,
        )
        db.session.add(card)
        db.session.flush()

        # 14. Result Computation Run & Results
        run = ResultComputationRun(
            school_id=school.id,
            academic_session_id=session.id,
            academic_term_id=term.id,
            school_class_id=s_class.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=user_p.id,
        )
        db.session.add(run)
        db.session.flush()

        run_band = ResultComputationRunGradingBand(
            computation_run_id=run.id,
            source_grading_band_id=band.id,
            grade=band.grade,
            min_score=band.min_score,
            max_score=band.max_score,
            remark=band.remark,
            display_order=band.display_order,
        )
        db.session.add(run_band)
        db.session.flush()

        term_result = StudentTermResult(
            computation_run_id=run.id,
            student_id=student.id,
            student_enrollment_id=enrollment.id,
            student_term_placement_id=placement.id,
            total_score=88,
            divisor=1,
            average_score=Decimal("88.00"),
            position=1,
            class_size=1,
        )
        db.session.add(term_result)
        db.session.flush()

        subject_result = StudentSubjectResult(
            student_term_result_id=term_result.id,
            computation_run_id=run.id,
            student_id=student.id,
            class_subject_offering_id=offering.id,
            subject_id=subject.id,
            raw_score_id=score.id,
            ca_score=38,
            exam_score=50,
            total_score=88,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
            grading_band_id=band.id,
        )
        db.session.add(subject_result)
        db.session.flush()

        # 15. Optional Platform SchoolRegistrationApplication (linked to this school and principal)
        reg_app_id = None
        if with_approved_application:
            app_vc = VerificationCode(
                email=f"applicant_{suffix}@test.com",
                code_hash="approved_vc_hash",
                purpose=VerificationPurpose.SCHOOL_REGISTRATION.value,
                expires_at=now + timedelta(hours=1),
                used_at=now,
            )
            db.session.add(app_vc)
            db.session.flush()

            reg_app = SchoolRegistrationApplication(
                school_name=school.name,
                school_email=f"app_{suffix}@test.com",
                school_phone="08012345678",
                school_address="123 App Road",
                applicant_name=f"Applicant {suffix}",
                applicant_email=app_vc.email,
                applicant_phone="08087654321",
                access_code_id=school_code.id,
                verification_code_id=app_vc.id,
                principal_email_verified=True,
                principal_email_verified_at=now,
                status=SchoolRegistrationApplication.STATUS_APPROVED,
                created_school_id=school.id,
                created_principal_id=user_p.id,
                reviewed_by_user_id=self.user_super_admin.id,
                reviewed_at=now,
            )
            db.session.add(reg_app)
            db.session.flush()
            self.created_reg_app_ids.append(reg_app.id)
            reg_app_id = reg_app.id

        db.session.commit()

        return {
            "school_id": school.id,
            "school_name": school.name,
            "user_ids": [user_p.id, user_ict.id, user_t.id],
            "principal_id": user_p.id,
            "session_id": session.id,
            "term_id": term.id,
            "class_id": s_class.id,
            "subject_id": subject.id,
            "offering_id": offering.id,
            "student_id": student.id,
            "enrollment_id": enrollment.id,
            "placement_id": placement.id,
            "score_id": score.id,
            "audit_id": audit.id,
            "eval_id": eval_item.id,
            "suspension_id": suspension.id,
            "card_id": card.id,
            "run_id": run.id,
            "term_result_id": term_result.id,
            "subject_result_id": subject_result.id,
            "reg_app_id": reg_app_id,
            "cfg_id": cfg.id,
            "band_id": band.id,
            "skill_id": skill.id,
            "pin_raw": pin_raw,
            "reg_no": f"REG_{suffix}",
            "token_principal": AuthService.create_access_token(user=user_p),
            "token_ict": AuthService.create_access_token(user=user_ict),
            "token_teacher": AuthService.create_access_token(user=user_t),
        }

    # =========================================================================
    # 1. Authorization
    # =========================================================================

    def test_01_super_admin_can_permanently_delete_school_service(self):
        """Super Admin can permanently delete a school via SchoolService with exact confirmation."""
        data = self._create_populated_test_school("srv_auth")
        school_id = data["school_id"]
        school_name = data["school_name"]

        result = SchoolService.delete_school(
            calling_user=self.user_super_admin,
            school_id=school_id,
            confirmation_name=school_name,
        )
        self.assertTrue(result["deleted"])
        self.assertEqual(result["school_id"], school_id)

        # Verify school is gone
        db.session.expire_all()
        self.assertIsNone(db.session.get(School, school_id))

    def test_02_super_admin_can_permanently_delete_school_endpoint(self):
        """DELETE /api/schools/<school_id> succeeds for Super Admin with exact confirmation."""
        data = self._create_populated_test_school("ep_auth")
        school_id = data["school_id"]
        school_name = data["school_name"]

        resp = self.client.delete(
            f"/api/schools/{school_id}",
            json={"confirmation_name": school_name},
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp.status_code, 200)
        resp_data = resp.get_json()
        self.assertEqual(resp_data["deleted_school_id"], school_id)

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, school_id))

    def test_03_non_super_admin_roles_rejected_from_deletion(self):
        """Principal, ICT Admin, Teacher, and unauthenticated requests are rejected (403/401)."""
        data = self._create_populated_test_school("non_admin")
        school_id = data["school_id"]
        school_name = data["school_name"]

        try:
            # 1. Unauthenticated request
            resp_anon = self.client.delete(
                f"/api/schools/{school_id}",
                json={"confirmation_name": school_name},
            )
            self.assertEqual(resp_anon.status_code, 401)

            # 2. Principal
            resp_p = self.client.delete(
                f"/api/schools/{school_id}",
                json={"confirmation_name": school_name},
                headers=self._headers(data["token_principal"]),
            )
            self.assertEqual(resp_p.status_code, 403)

            # 3. ICT Admin
            resp_ict = self.client.delete(
                f"/api/schools/{school_id}",
                json={"confirmation_name": school_name},
                headers=self._headers(data["token_ict"]),
            )
            self.assertEqual(resp_ict.status_code, 403)

            # 4. Teacher
            resp_t = self.client.delete(
                f"/api/schools/{school_id}",
                json={"confirmation_name": school_name},
                headers=self._headers(data["token_teacher"]),
            )
            self.assertEqual(resp_t.status_code, 403)

            # Database remains completely untouched
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, school_id))
        finally:
            # Clean up test school
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    # =========================================================================
    # 2. Exact School-Name Confirmation Validation
    # =========================================================================

    def test_04_confirmation_name_variations_rejected(self):
        """Mismatched, empty, case-different, whitespace-different, and boolean confirmations are rejected."""
        data = self._create_populated_test_school("confirm_var")
        school_id = data["school_id"]
        school_name = data["school_name"]

        try:
            test_cases = [
                ("wrong name", {"confirmation_name": "Totally Wrong School Name"}),
                ("lowercase", {"confirmation_name": school_name.lower()}),
                ("uppercase", {"confirmation_name": school_name.upper()}),
                ("leading space", {"confirmation_name": f" {school_name}"}),
                ("trailing space", {"confirmation_name": f"{school_name} "}),
                ("empty string", {"confirmation_name": ""}),
                ("missing field", {}),
                ("null field", {"confirmation_name": None}),
                ("boolean field", {"confirmation_name": True}),
                ("generic boolean confirm", {"confirm": True}),
            ]

            for label, payload in test_cases:
                resp = self.client.delete(
                    f"/api/schools/{school_id}",
                    json=payload,
                    headers=self._headers(self.token_super_admin),
                )
                self.assertEqual(
                    resp.status_code,
                    400,
                    f"Failed case: {label} (payload={payload}) did not return 400. Got {resp.status_code}",
                )

            # Target school and all data remain untouched
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, school_id))
            self.assertIsNotNone(db.session.get(Student, data["student_id"]))
        finally:
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    # =========================================================================
    # 3. Complete Dependent Records Deletion
    # =========================================================================

    def test_05_complete_dependent_records_deletion_and_no_orphans(self):
        """Permanent deletion removes all dependent entities across all 29 models."""
        data = self._create_populated_test_school("complete_del")
        school_id = data["school_id"]
        school_name = data["school_name"]

        # Delete the school
        result = SchoolService.delete_school(self.user_super_admin, school_id, school_name)
        self.assertTrue(result["deleted"])

        db.session.expire_all()

        # Check that target school is gone
        self.assertIsNone(db.session.get(School, school_id))

        # Check all child models
        self.assertIsNone(db.session.get(SchoolResultConfiguration, data["cfg_id"]))
        self.assertIsNone(db.session.get(ResultGradingBand, data["band_id"]))
        self.assertIsNone(db.session.get(PsychomotorSkill, data["skill_id"]))
        self.assertIsNone(db.session.get(AcademicSession, data["session_id"]))
        self.assertIsNone(db.session.get(AcademicTerm, data["term_id"]))
        self.assertIsNone(db.session.get(SchoolClass, data["class_id"]))
        self.assertIsNone(db.session.get(Subject, data["subject_id"]))
        self.assertIsNone(db.session.get(ClassSubjectOffering, data["offering_id"]))
        self.assertIsNone(db.session.get(Student, data["student_id"]))
        self.assertIsNone(db.session.get(StudentEnrollment, data["enrollment_id"]))
        self.assertIsNone(db.session.get(StudentTermPlacement, data["placement_id"]))
        self.assertIsNone(db.session.get(StudentSubjectScore, data["score_id"]))
        self.assertIsNone(db.session.get(StudentSubjectScoreAudit, data["audit_id"]))
        self.assertIsNone(db.session.get(StudentPsychomotorEvaluation, data["eval_id"]))
        self.assertIsNone(db.session.get(ScoreEntrySuspension, data["suspension_id"]))
        self.assertIsNone(db.session.get(ScratchCard, data["card_id"]))
        self.assertIsNone(db.session.get(ResultComputationRun, data["run_id"]))
        self.assertIsNone(db.session.get(StudentTermResult, data["term_result_id"]))
        self.assertIsNone(db.session.get(StudentSubjectResult, data["subject_result_id"]))

        # Check that school-owned users are gone
        for uid in data["user_ids"]:
            self.assertIsNone(db.session.get(User, uid))
            # Verification codes and UserRoles for these users are gone
            self.assertEqual(UserRole.query.filter_by(user_id=uid).count(), 0)
            self.assertEqual(VerificationCode.query.filter_by(user_id=uid).count(), 0)

    # =========================================================================
    # 4. Preservation of Global, Platform, and Other School Records
    # =========================================================================

    def test_06_approved_application_provenance_blocks_physical_deletion_and_prefers_deactivation(self):
        """Approved application references are permanent; physical deletion is blocked and deactivation preserves provenance."""
        data = self._create_populated_test_school("reg_preserv", with_approved_application=True)
        school_id = data["school_id"]
        school_name = data["school_name"]
        principal_id = data["principal_id"]
        reg_app_id = data["reg_app_id"]

        # 1. Service refuses physical deletion and never nullifies created_school_id or created_principal_id
        with self.assertRaises(ConflictError) as ctx:
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)
        self.assertIn("deactivate", str(ctx.exception).lower())

        # 2. HTTP DELETE returns 409 Conflict
        resp_del = self.client.delete(
            f"/api/schools/{school_id}",
            json={"confirmation_name": school_name},
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_del.status_code, 409)

        # 3. Direct SQL nullification on APPROVED application violates check constraint
        with self.assertRaises(IntegrityError):
            db.session.execute(
                sa.text(
                    "UPDATE school_registration_applications "
                    "SET created_school_id = NULL WHERE id = :app_id"
                ),
                {"app_id": reg_app_id},
            )
            db.session.commit()
        db.session.rollback()

        with self.assertRaises(IntegrityError):
            db.session.execute(
                sa.text(
                    "UPDATE school_registration_applications "
                    "SET created_principal_id = NULL WHERE id = :app_id"
                ),
                {"app_id": reg_app_id},
            )
            db.session.commit()
        db.session.rollback()

        # 4. Direct SQL DELETE of provisioned Principal or School is blocked by ON DELETE RESTRICT
        with self.assertRaises(IntegrityError):
            db.session.execute(sa.delete(User).where(User.id == principal_id))
            db.session.commit()
        db.session.rollback()

        with self.assertRaises(IntegrityError):
            db.session.execute(sa.delete(School).where(School.id == school_id))
            db.session.commit()
        db.session.rollback()

        # 5. Deactivation via service and HTTP endpoint preserves approved application provenance permanently
        deactivated = SchoolService.deactivate_school(self.user_super_admin, school_id)
        self.assertFalse(deactivated.is_active)

        resp_deact = self.client.post(
            f"/api/schools/{school_id}/deactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_deact.status_code, 200)
        self.assertFalse(resp_deact.get_json()["is_active"])

        db.session.expire_all()
        reg_app = db.session.get(SchoolRegistrationApplication, reg_app_id)
        self.assertIsNotNone(reg_app)
        self.assertEqual(reg_app.status, SchoolRegistrationApplication.STATUS_APPROVED)
        self.assertEqual(reg_app.created_school_id, school_id)
        self.assertEqual(reg_app.created_principal_id, principal_id)
        self.assertEqual(reg_app.reviewed_by_user_id, self.user_super_admin.id)
        self.assertIsNotNone(db.session.get(School, school_id))
        self.assertIsNotNone(db.session.get(User, principal_id))

    def test_07_preservation_of_global_roles_super_admin_and_other_schools(self):
        """Global Roles, Permissions, SUPER_ADMIN user, and Control School remain completely intact."""
        data = self._create_populated_test_school("global_preserv")
        school_id = data["school_id"]
        school_name = data["school_name"]

        # Count global roles and permissions before
        role_count_before = Role.query.count()
        perm_count_before = Permission.query.count()
        role_perm_count_before = RolePermission.query.count()

        SchoolService.delete_school(self.user_super_admin, school_id, school_name)

        db.session.expire_all()

        # Roles and permissions unchanged
        self.assertEqual(Role.query.count(), role_count_before)
        self.assertEqual(Permission.query.count(), perm_count_before)
        self.assertEqual(RolePermission.query.count(), role_perm_count_before)

        # SUPER_ADMIN account intact
        fresh_super_admin = db.session.get(User, self.user_super_admin.id)
        self.assertIsNotNone(fresh_super_admin)
        self.assertTrue(fresh_super_admin.is_active)
        self.assertIsNone(fresh_super_admin.school_id)

        # Control School intact
        fresh_control_school = db.session.get(School, self.school_control.id)
        self.assertIsNotNone(fresh_control_school)
        self.assertTrue(fresh_control_school.is_active)

        # Control School Principal intact
        fresh_control_principal = db.session.get(User, self.user_control_principal.id)
        self.assertIsNotNone(fresh_control_principal)
        self.assertEqual(fresh_control_principal.school_id, self.school_control.id)

    # =========================================================================
    # 5. Transaction Safety and Concurrency
    # =========================================================================

    def test_08_atomic_transaction_rollback_on_failure(self):
        """If an error occurs mid-transaction, all changes roll back and nothing is deleted."""
        data = self._create_populated_test_school("rollback_safe")
        school_id = data["school_id"]
        school_name = data["school_name"]

        try:
            # Patch db.session.commit to simulate an unexpected failure right before commit
            with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated DB failure")):
                with self.assertRaises(RuntimeError):
                    SchoolService.delete_school(self.user_super_admin, school_id, school_name)

            # Transaction must have rolled back completely
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, school_id))
            self.assertIsNotNone(db.session.get(Student, data["student_id"]))
            self.assertIsNotNone(db.session.get(AcademicSession, data["session_id"]))
            for uid in data["user_ids"]:
                self.assertIsNotNone(db.session.get(User, uid))
        finally:
            # Clean up test school
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_09_repeated_deletion_returns_not_found(self):
        """Deleting an already deleted school returns 400 (not found)."""
        data = self._create_populated_test_school("repeat_del")
        school_id = data["school_id"]
        school_name = data["school_name"]

        # First deletion succeeds
        resp1 = self.client.delete(
            f"/api/schools/{school_id}",
            json={"confirmation_name": school_name},
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp1.status_code, 200)

        # Second deletion fails cleanly with 400
        resp2 = self.client.delete(
            f"/api/schools/{school_id}",
            json={"confirmation_name": school_name},
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp2.status_code, 400)
        self.assertIn("not found", resp2.get_json().get("error", "").lower())

    def test_10_endpoint_rejects_query_parameters_and_non_json(self):
        """Endpoint strictly rejects query parameters and non-JSON request bodies."""
        data = self._create_populated_test_school("bad_req")
        school_id = data["school_id"]
        school_name = data["school_name"]

        try:
            # Query parameter rejected
            resp_qp = self.client.delete(
                f"/api/schools/{school_id}?extra=1",
                json={"confirmation_name": school_name},
                headers=self._headers(self.token_super_admin),
            )
            self.assertEqual(resp_qp.status_code, 400)
            self.assertIn("Invalid query parameters", resp_qp.get_json().get("error", ""))

            # Non-JSON body rejected
            resp_non_json = self.client.delete(
                f"/api/schools/{school_id}",
                data="not json",
                headers={
                    "Authorization": f"Bearer {self.token_super_admin}",
                    "Content-Type": "text/plain",
                },
            )
            self.assertEqual(resp_non_json.status_code, 400)
        finally:
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    # =========================================================================
    # 6. Cross-School Inconsistency and Lifecycle Preservation
    # =========================================================================

    def test_11_cross_school_inconsistent_relationship_fails_safely(self):
        """Cross-school foreign key inconsistency halts deletion with ValueError and rolls back."""
        tgt = self._create_populated_test_school("cs_tgt")
        oth = self._create_populated_test_school("cs_oth")

        bad_enrollment = None
        bad_offering = None
        try:
            # 1. Inconsistent StudentEnrollment: Target Student enrolled in Other School's Session
            bad_enrollment = StudentEnrollment(
                student_id=tgt["student_id"],
                academic_session_id=oth["session_id"],
                enrollment_date=date.today(),
                status="active",
            )
            db.session.add(bad_enrollment)
            db.session.commit()

            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentEnrollment", str(ctx.exception))

            # Endpoint also returns 400 with safe error message
            resp = self.client.delete(
                f"/api/schools/{tgt['school_id']}",
                json={"confirmation_name": tgt["school_name"]},
                headers=self._headers(self.token_super_admin),
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn("Data integrity error", resp.get_json().get("error", ""))

            # Verify no records were deleted in target or other school
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
            self.assertIsNotNone(db.session.get(Student, tgt["student_id"]))
            self.assertIsNotNone(db.session.get(Student, oth["student_id"]))

            # Clean up bad enrollment
            db.session.delete(bad_enrollment)
            db.session.commit()
            bad_enrollment = None

            # 2. Inconsistent ClassSubjectOffering: Target Class offering Other School's Subject
            bad_offering = ClassSubjectOffering(
                school_class_id=tgt["class_id"],
                subject_id=oth["subject_id"],
                academic_term_id=tgt["term_id"],
                display_order=99,
                is_active=True,
            )
            db.session.add(bad_offering)
            db.session.commit()

            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ClassSubjectOffering", str(ctx.exception))

            # Verify no records deleted
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))

            # Clean up bad offering
            db.session.delete(bad_offering)
            db.session.commit()
            bad_offering = None

        finally:
            if bad_enrollment and db.session.get(StudentEnrollment, bad_enrollment.id):
                db.session.delete(bad_enrollment)
            if bad_offering and db.session.get(ClassSubjectOffering, bad_offering.id):
                db.session.delete(bad_offering)
            db.session.commit()

            SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])

    def test_12_existing_deactivation_reactivation_behavior_preserved(self):
        """School deactivation/reactivation remains reversible and does not delete records."""
        data = self._create_populated_test_school("deact_react")
        school_id = data["school_id"]
        school_name = data["school_name"]

        try:
            # 1. Deactivate
            deact_result = SchoolService.deactivate_school(self.user_super_admin, school_id)
            self.assertFalse(deact_result.is_active)

            db.session.expire_all()
            school = db.session.get(School, school_id)
            self.assertIsNotNone(school)
            self.assertFalse(school.is_active)
            # Records are NOT deleted
            self.assertIsNotNone(db.session.get(Student, data["student_id"]))
            self.assertIsNotNone(db.session.get(AcademicSession, data["session_id"]))
            self.assertIsNotNone(db.session.get(User, data["user_ids"][0]))

            # 2. Reactivate
            react_result = SchoolService.reactivate_school(self.user_super_admin, school_id)
            self.assertTrue(react_result.is_active)

            db.session.expire_all()
            school = db.session.get(School, school_id)
            self.assertIsNotNone(school)
            self.assertTrue(school.is_active)
        finally:
            SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_13_school_with_no_academic_entities_deleted_cleanly(self):
        """A bare school with no sessions, terms, classes, subjects, or students is deleted cleanly."""
        bare_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"BARE_DEL_CODE").hexdigest(),
            code_prefix="ACX-BARE",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(bare_code)
        db.session.flush()

        school = School(
            name="Bare Deletion Target Test",
            email="bare_del_target@test.com",
            phone="08099881122",
            address="100 Bare School Way",
            is_active=True,
            owner_id=self.user_super_admin.id,
            access_code_id=bare_code.id,
        )
        db.session.add(school)
        db.session.commit()

        school_id = school.id
        school_name = school.name

        try:
            result = SchoolService.delete_school(self.user_super_admin, school_id, school_name)
            self.assertTrue(result["deleted"])
            db.session.expire_all()
            self.assertIsNone(db.session.get(School, school_id))
        finally:
            if db.session.get(School, school_id):
                SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_14_empty_list_validation_paths_and_partial_entities(self):
        """School with only academic session & term (empty classes, subjects, students) validates and deletes without error."""
        today = date.today()
        partial_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"PARTIAL_DEL_CODE").hexdigest(),
            code_prefix="ACX-PART",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(partial_code)
        db.session.flush()

        school = School(
            name="Partial Entity Deletion Target",
            email="partial_del_target@test.com",
            phone="08099881133",
            address="101 Partial School Way",
            is_active=True,
            owner_id=self.user_super_admin.id,
            access_code_id=partial_code.id,
        )
        db.session.add(school)
        db.session.flush()

        session = AcademicSession(
            school_id=school.id,
            name="2025/2026 Partial",
            start_date=today,
            end_date=today + timedelta(days=365),
            is_active=True,
        )
        db.session.add(session)
        db.session.flush()

        term = AcademicTerm(
            academic_session_id=session.id,
            name="First Term",
            term_number=1,
            start_date=today,
            end_date=today + timedelta(days=90),
            is_active=True,
        )
        db.session.add(term)
        db.session.commit()

        school_id = school.id
        school_name = school.name
        session_id = session.id
        term_id = term.id

        try:
            result = SchoolService.delete_school(self.user_super_admin, school_id, school_name)
            self.assertTrue(result["deleted"])
            db.session.expire_all()
            self.assertIsNone(db.session.get(School, school_id))
            self.assertIsNone(db.session.get(AcademicSession, session_id))
            self.assertIsNone(db.session.get(AcademicTerm, term_id))
        finally:
            if db.session.get(School, school_id):
                SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_15_valid_nullable_foreign_keys_not_treated_as_inconsistency(self):
        """Valid NULL values in nullable foreign keys (GLOBAL suspension, missing score result, userless code) do not fail."""
        data = self._create_populated_test_school("null_fk")
        school_id = data["school_id"]
        school_name = data["school_name"]
        now = datetime.now(timezone.utc)

        try:
            # 1. Verification code with user_id=None
            vc_null_user = VerificationCode(
                school_id=school_id,
                email="null_user_code@test.com",
                user_id=None,
                code_hash="nulluserhash123",
                purpose=VerificationPurpose.REGISTRATION.value,
                expires_at=now + timedelta(hours=1),
            )
            db.session.add(vc_null_user)

            # 2. Add an extra subject offering for a subject with missing score (raw_score_id=None, grading_band_id=None)
            extra_sub = Subject(
                school_id=school_id,
                name="Extra Sub Null FK",
                code="EX_NULL",
                is_active=True,
            )
            db.session.add(extra_sub)
            db.session.flush()

            extra_offering = ClassSubjectOffering(
                school_class_id=data["class_id"],
                subject_id=extra_sub.id,
                academic_term_id=data["term_id"],
                display_order=2,
                is_active=True,
            )
            db.session.add(extra_offering)
            db.session.flush()

            ssr_null_raw = StudentSubjectResult(
                student_term_result_id=data["term_result_id"],
                computation_run_id=data["run_id"],
                student_id=data["student_id"],
                class_subject_offering_id=extra_offering.id,
                subject_id=extra_sub.id,
                raw_score_id=None,
                ca_score=0,
                exam_score=0,
                total_score=0,
                is_score_missing=True,
                grade=None,
                remark=None,
                grading_band_id=None,
            )
            db.session.add(ssr_null_raw)
            db.session.commit()

            ssr_id = ssr_null_raw.id
            vc_id = vc_null_user.id

            # Deletion must succeed without false integrity errors
            result = SchoolService.delete_school(self.user_super_admin, school_id, school_name)
            self.assertTrue(result["deleted"])

            db.session.expire_all()
            self.assertIsNone(db.session.get(School, school_id))
            self.assertIsNone(db.session.get(StudentSubjectResult, ssr_id))
            self.assertIsNone(db.session.get(VerificationCode, vc_id))
        finally:
            if db.session.get(School, school_id):
                SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_16_public_result_access_behavior_preserved_for_deactivated_school(self):
        """Public result redemption works for deactivated schools, but permanent deletion removes result data."""
        data = self._create_populated_test_school("pub_deact")
        school_id = data["school_id"]
        school_name = data["school_name"]
        pin_raw = data["pin_raw"]

        try:
            # 1. Deactivate school
            SchoolService.deactivate_school(self.user_super_admin, school_id)

            # 2. Public Result Access via scratch card works even while school is deactivated
            redemption = PublicResultService.redeem_scratch_card(
                school_id=school_id,
                academic_term_id=data["term_id"],
                school_class_id=data["class_id"],
                registration_number=data["reg_no"],
                pin=pin_raw,
            )
            self.assertEqual(redemption["token_context"]["school_id"], school_id)
            self.assertEqual(redemption["token_context"]["student_term_result_id"], data["term_result_id"])

            # 3. Permanent deletion removes the school and result entirely
            result = SchoolService.delete_school(self.user_super_admin, school_id, school_name)
            self.assertTrue(result["deleted"])

            db.session.expire_all()
            self.assertIsNone(db.session.get(School, school_id))
            self.assertIsNone(db.session.get(StudentTermResult, data["term_result_id"]))
            self.assertIsNone(db.session.get(ScratchCard, data["card_id"]))
        finally:
            if db.session.get(School, school_id):
                SchoolService.delete_school(self.user_super_admin, school_id, school_name)

    def test_17_student_subject_result_cross_reference_raw_score_fails_safely(self):
        """StudentSubjectResult whose only target reference is raw_score_id triggers safe failure and rollback."""
        tgt = self._create_populated_test_school("ssr_rs_tgt")
        oth = self._create_populated_test_school("ssr_rs_oth")

        # Point oth's StudentSubjectResult.raw_score_id to tgt's score
        oth_ssr = db.session.get(StudentSubjectResult, oth["subject_result_id"])
        original_raw_score_id = oth_ssr.raw_score_id
        oth_ssr.raw_score_id = tgt["score_id"]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectResult", str(ctx.exception))

            # Verify complete rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentSubjectScore, tgt["score_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            # Revert the cross-school reference before cleanup
            oth_ssr = db.session.get(StudentSubjectResult, oth["subject_result_id"])
            if oth_ssr:
                oth_ssr.raw_score_id = original_raw_score_id
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_18_student_subject_result_cross_reference_grading_band_fails_safely(self):
        """StudentSubjectResult whose only target reference is grading_band_id triggers safe failure and rollback."""
        tgt = self._create_populated_test_school("ssr_gb_tgt")
        oth = self._create_populated_test_school("ssr_gb_oth")

        # Point oth's StudentSubjectResult.grading_band_id to tgt's grading band
        oth_ssr = db.session.get(StudentSubjectResult, oth["subject_result_id"])
        original_grading_band_id = oth_ssr.grading_band_id
        oth_ssr.grading_band_id = tgt["band_id"]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectResult", str(ctx.exception))

            # Verify complete rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ResultGradingBand, tgt["band_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            # Revert the cross-school reference before cleanup
            oth_ssr = db.session.get(StudentSubjectResult, oth["subject_result_id"])
            if oth_ssr:
                oth_ssr.grading_band_id = original_grading_band_id
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_19_student_subject_score_audit_cross_reference_fails_safely(self):
        """External StudentSubjectScoreAudit referencing target student/offering/user triggers safe failure and rollback."""
        tgt = self._create_populated_test_school("aud_tgt")
        oth = self._create_populated_test_school("aud_oth")

        # Create external audit record in oth referencing tgt student
        bad_audit_student = StudentSubjectScoreAudit(
            school_id=oth["school_id"],
            student_subject_score_id=oth["score_id"],
            student_id=tgt["student_id"],
            class_subject_offering_id=oth["offering_id"],
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
            old_ca_score=35,
            old_exam_score=40,
            new_ca_score=38,
            new_exam_score=50,
            changed_by=oth["user_ids"][2],
            source="manual",
        )
        db.session.add(bad_audit_student)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectScoreAudit", str(ctx.exception))

            # Verify complete rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(Student, tgt["student_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            if db.session.get(StudentSubjectScoreAudit, bad_audit_student.id):
                db.session.delete(bad_audit_student)
                db.session.commit()

        # Next check: external audit referencing target offering
        bad_audit_offering = StudentSubjectScoreAudit(
            school_id=oth["school_id"],
            student_subject_score_id=oth["score_id"],
            student_id=oth["student_id"],
            class_subject_offering_id=tgt["offering_id"],
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
            old_ca_score=35,
            old_exam_score=40,
            new_ca_score=38,
            new_exam_score=50,
            changed_by=oth["user_ids"][2],
            source="manual",
        )
        db.session.add(bad_audit_offering)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectScoreAudit", str(ctx.exception))

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ClassSubjectOffering, tgt["offering_id"]))
        finally:
            if db.session.get(StudentSubjectScoreAudit, bad_audit_offering.id):
                db.session.delete(bad_audit_offering)
                db.session.commit()

        # Next check: external audit referencing target user in changed_by
        bad_audit_user = StudentSubjectScoreAudit(
            school_id=oth["school_id"],
            student_subject_score_id=oth["score_id"],
            student_id=oth["student_id"],
            class_subject_offering_id=oth["offering_id"],
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
            old_ca_score=35,
            old_exam_score=40,
            new_ca_score=38,
            new_exam_score=50,
            changed_by=tgt["user_ids"][2],
            source="manual",
        )
        db.session.add(bad_audit_user)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectScoreAudit", str(ctx.exception))

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(User, tgt["user_ids"][2]))
        finally:
            if db.session.get(StudentSubjectScoreAudit, bad_audit_user.id):
                db.session.delete(bad_audit_user)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_20_user_role_inconsistent_foreign_scope_fails_safely(self):
        """Target school user holding a role assignment in another school causes safe failure and rollback."""
        tgt = self._create_populated_test_school("ur_scope_tgt")
        oth = self._create_populated_test_school("ur_scope_oth")

        # Assign tgt user a role scoped to oth
        bad_ur = UserRole(
            user_id=tgt["user_ids"][2],
            role_id=self.role_teacher.id,
            school_id=oth["school_id"],
        )
        db.session.add(bad_ur)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("role assignment in another school", str(ctx.exception))

            # Verify rollback: bad_ur still exists, schools still exist
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(UserRole, bad_ur.id))
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            if db.session.get(UserRole, bad_ur.id):
                db.session.delete(bad_ur)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_21_external_verification_code_referencing_target_user_fails_safely(self):
        """External VerificationCode referencing target school user triggers safe failure and rollback."""
        tgt = self._create_populated_test_school("vc_ext_tgt")
        oth = self._create_populated_test_school("vc_ext_oth")

        bad_vc = VerificationCode(
            school_id=oth["school_id"],
            email="ext_code@test.com",
            user_id=tgt["user_ids"][0],
            code_hash="fakehash999",
            purpose=VerificationPurpose.PASSWORD_RESET.value,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
        db.session.add(bad_vc)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("VerificationCode", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(VerificationCode, bad_vc.id))
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            if db.session.get(VerificationCode, bad_vc.id):
                db.session.delete(bad_vc)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_22_psychomotor_evaluation_external_entered_by_fails_safely(self):
        """StudentPsychomotorEvaluation entered_by pointing to external school user fails safely and rolls back."""
        tgt = self._create_populated_test_school("eval_ent_tgt")
        oth = self._create_populated_test_school("eval_ent_oth")

        eval_rec = db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"])
        eval_rec.entered_by = oth["user_ids"][2]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentPsychomotorEvaluation", str(ctx.exception))
            self.assertIn("entered by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            eval_rec = db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"])
            if eval_rec:
                eval_rec.entered_by = tgt["user_ids"][2]
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_23_psychomotor_evaluation_external_updated_by_fails_safely_and_null_preserved(self):
        """StudentPsychomotorEvaluation updated_by pointing to external user fails; valid NULL updated_by preserved."""
        tgt = self._create_populated_test_school("eval_upd_tgt")
        oth = self._create_populated_test_school("eval_upd_oth")

        # In baseline fixture, updated_by is NULL. Let's set it to an external user.
        eval_rec = db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"])
        self.assertIsNone(eval_rec.updated_by)
        eval_rec.updated_by = oth["user_ids"][2]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentPsychomotorEvaluation", str(ctx.exception))
            self.assertIn("updated by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            eval_rec = db.session.get(StudentPsychomotorEvaluation, tgt["eval_id"])
            if eval_rec:
                eval_rec.updated_by = None
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_24_score_entry_suspension_external_suspended_by_fails_safely(self):
        """ScoreEntrySuspension suspended_by pointing to external user fails safely and rolls back."""
        tgt = self._create_populated_test_school("susp_by_tgt")
        oth = self._create_populated_test_school("susp_by_oth")

        susp_rec = db.session.get(ScoreEntrySuspension, tgt["suspension_id"])
        susp_rec.suspended_by = oth["user_ids"][0]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ScoreEntrySuspension", str(ctx.exception))
            self.assertIn("suspended by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ScoreEntrySuspension, tgt["suspension_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            susp_rec = db.session.get(ScoreEntrySuspension, tgt["suspension_id"])
            if susp_rec:
                susp_rec.suspended_by = tgt["user_ids"][0]
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_25_score_entry_suspension_external_lifted_by_fails_safely_and_null_preserved(self):
        """ScoreEntrySuspension lifted_by pointing to external user fails; valid NULL lifted_by preserved."""
        tgt = self._create_populated_test_school("lift_by_tgt")
        oth = self._create_populated_test_school("lift_by_oth")

        # Lift the suspension with external user
        susp_rec = db.session.get(ScoreEntrySuspension, tgt["suspension_id"])
        susp_rec.is_active = False
        susp_rec.lifted_by = oth["user_ids"][0]
        susp_rec.lifted_at = datetime.now(timezone.utc)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ScoreEntrySuspension", str(ctx.exception))
            self.assertIn("lifted by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ScoreEntrySuspension, tgt["suspension_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            susp_rec = db.session.get(ScoreEntrySuspension, tgt["suspension_id"])
            if susp_rec:
                susp_rec.is_active = True
                susp_rec.lifted_by = None
                susp_rec.lifted_at = None
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_26_score_entry_suspension_external_referencing_target_class_fails_safely(self):
        """External ScoreEntrySuspension referencing target school's class triggers safe failure and rollback."""
        tgt = self._create_populated_test_school("susp_cls_tgt")
        oth = self._create_populated_test_school("susp_cls_oth")

        # Create external suspension referencing target school's class
        bad_susp = ScoreEntrySuspension(
            school_id=oth["school_id"],
            scope=ScoreEntrySuspension.SCOPE_CLASS_TERM,
            school_class_id=tgt["class_id"],
            academic_term_id=oth["term_id"],
            is_active=True,
            reason="External cross-school suspension",
            suspended_by=oth["user_ids"][0],
        )
        db.session.add(bad_susp)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ScoreEntrySuspension", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(ScoreEntrySuspension, bad_susp.id))
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            if db.session.get(ScoreEntrySuspension, bad_susp.id):
                db.session.delete(bad_susp)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_27_student_subject_score_external_updated_by_fails_safely(self):
        """StudentSubjectScore updated_by pointing to external user fails safely and rolls back."""
        tgt = self._create_populated_test_school("score_upd_tgt")
        oth = self._create_populated_test_school("score_upd_oth")

        score_rec = db.session.get(StudentSubjectScore, tgt["score_id"])
        score_rec.updated_by = oth["user_ids"][2]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectScore", str(ctx.exception))
            self.assertIn("updated by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentSubjectScore, tgt["score_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            score_rec = db.session.get(StudentSubjectScore, tgt["score_id"])
            if score_rec:
                score_rec.updated_by = None
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_28_scratch_card_external_created_by_fails_safely(self):
        """ScratchCard created_by pointing to external user fails safely and rolls back."""
        tgt = self._create_populated_test_school("card_usr_tgt")
        oth = self._create_populated_test_school("card_usr_oth")

        card_rec = db.session.get(ScratchCard, tgt["card_id"])
        card_rec.created_by = oth["user_ids"][0]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ScratchCard", str(ctx.exception))
            self.assertIn("created by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ScratchCard, tgt["card_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            card_rec = db.session.get(ScratchCard, tgt["card_id"])
            if card_rec:
                card_rec.created_by = tgt["user_ids"][0]
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_29_result_computation_run_external_published_by_fails_safely(self):
        """ResultComputationRun published_by pointing to external user fails safely and rolls back."""
        tgt = self._create_populated_test_school("run_pub_tgt")
        oth = self._create_populated_test_school("run_pub_oth")

        run_rec = db.session.get(ResultComputationRun, tgt["run_id"])
        run_rec.published_by = oth["user_ids"][0]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ResultComputationRun", str(ctx.exception))
            self.assertIn("published by external school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ResultComputationRun, tgt["run_id"]))
            self.assertIsNotNone(db.session.get(School, oth["school_id"]))
        finally:
            run_rec = db.session.get(ResultComputationRun, tgt["run_id"])
            if run_rec:
                run_rec.published_by = tgt["user_ids"][0]
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_30_school_result_configuration_deleted_by_scoped_id(self):
        """SchoolResultConfiguration deleted via scoped ID list while preserving other schools' configurations."""
        tgt = self._create_populated_test_school("cfg_del_tgt")
        oth = self._create_populated_test_school("cfg_del_oth")

        tgt_cfg_id = tgt["cfg_id"]
        oth_cfg_id = oth["cfg_id"]

        self.assertIsNotNone(db.session.get(SchoolResultConfiguration, tgt_cfg_id))
        self.assertIsNotNone(db.session.get(SchoolResultConfiguration, oth_cfg_id))

        res = SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
        self.assertTrue(res["deleted"])

        # Target config deleted, external config preserved
        self.assertIsNone(db.session.get(SchoolResultConfiguration, tgt_cfg_id))
        self.assertIsNotNone(db.session.get(SchoolResultConfiguration, oth_cfg_id))

        # Clean up oth
        SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])
        self.assertIsNone(db.session.get(SchoolResultConfiguration, oth_cfg_id))

    def test_31_student_subject_result_external_grading_band_fails_safely_and_rolls_back(self):
        """StudentSubjectResult referencing an external school's ResultGradingBand fails safely and rolls back."""
        tgt = self._create_populated_test_school("band_ext_tgt")
        oth = self._create_populated_test_school("band_ext_oth")

        # Point target subject result's grading_band_id to external school's grading band
        ssr = db.session.get(StudentSubjectResult, tgt["subject_result_id"])
        ssr.grading_band_id = oth["band_id"]
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("StudentSubjectResult", str(ctx.exception))
            self.assertIn("mismatched cross-school references", str(ctx.exception))

            # Verify rollback: everything is preserved
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentSubjectResult, tgt["subject_result_id"]))
            self.assertIsNotNone(db.session.get(ResultGradingBand, oth["band_id"]))
        finally:
            ssr = db.session.get(StudentSubjectResult, tgt["subject_result_id"])
            if ssr:
                ssr.grading_band_id = tgt["band_id"]
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_32_student_subject_result_valid_null_raw_score_and_grading_band_succeeds(self):
        """StudentSubjectResult with valid NULL optional foreign keys (raw_score_id and grading_band_id) deletes cleanly."""
        tgt = self._create_populated_test_school("null_fk_tgt")

        ssr = db.session.get(StudentSubjectResult, tgt["subject_result_id"])
        ssr.grading_band_id = None
        ssr.raw_score_id = None
        db.session.commit()

        res = SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
        self.assertTrue(res["deleted"])
        self.assertIsNone(db.session.get(School, tgt["school_id"]))
        self.assertIsNone(db.session.get(StudentSubjectResult, tgt["subject_result_id"]))

    def test_33_external_verification_code_null_school_id_for_target_user_deleted_cleanly(self):
        """VerificationCode with school_id=None for target user is cleanly collected and deleted."""
        tgt = self._create_populated_test_school("null_vc_tgt")

        null_vc = VerificationCode(
            school_id=None,
            email="null_scoped_code@test.com",
            user_id=tgt["user_ids"][0],
            code_hash="nullscopedhash123",
            purpose=VerificationPurpose.PASSWORD_RESET.value,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
        )
        db.session.add(null_vc)
        db.session.commit()
        null_vc_id = null_vc.id

        self.assertIsNotNone(db.session.get(VerificationCode, null_vc_id))

        res = SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
        self.assertTrue(res["deleted"])

        # Target school and its user's NULL-scoped verification code are deleted
        self.assertIsNone(db.session.get(School, tgt["school_id"]))
        self.assertIsNone(db.session.get(VerificationCode, null_vc_id))

    def test_34_external_verification_code_with_foreign_school_id_referencing_target_user_fails_safely(self):
        """VerificationCode belonging to another school referencing target school user fails safely and rolls back."""
        tgt = self._create_populated_test_school("fgn_vc_tgt")
        oth = self._create_populated_test_school("fgn_vc_oth")

        bad_vc = VerificationCode(
            school_id=oth["school_id"],
            email="bad_vc@test.com",
            user_id=tgt["user_ids"][0],
            code_hash="badhash123",
            purpose=VerificationPurpose.REGISTRATION.value,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
        db.session.add(bad_vc)
        db.session.commit()
        bad_vc_id = bad_vc.id

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("External VerificationCode", str(ctx.exception))
            self.assertIn("references target school user", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(VerificationCode, bad_vc_id))
        finally:
            if db.session.get(VerificationCode, bad_vc_id):
                db.session.delete(bad_vc)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_35_external_score_audit_referencing_target_score_fails_safely_and_rolls_back(self):
        """External StudentSubjectScoreAudit referencing target school score triggers safe rejection and rollback."""
        tgt = self._create_populated_test_school("ext_aud_tgt")
        oth = self._create_populated_test_school("ext_aud_oth")

        bad_audit = StudentSubjectScoreAudit(
            school_id=oth["school_id"],
            student_subject_score_id=tgt["score_id"],
            student_id=oth["student_id"],
            class_subject_offering_id=oth["offering_id"],
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
            old_ca_score=35,
            old_exam_score=40,
            new_ca_score=38,
            new_exam_score=50,
            changed_by=oth["user_ids"][0],
            source="manual",
        )
        db.session.add(bad_audit)
        db.session.commit()
        bad_audit_id = bad_audit.id

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("External StudentSubjectScoreAudit", str(ctx.exception))
            self.assertIn("references target school entities", str(ctx.exception))

            # Verify rollback
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(StudentSubjectScoreAudit, bad_audit_id))
        finally:
            if db.session.get(StudentSubjectScoreAudit, bad_audit_id):
                db.session.delete(bad_audit)
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_36_snapshot_referencing_external_grading_band_fails_safely_and_rolls_back(self):
        """Target run snapshot referencing another school's grading band triggers safe rejection and rollback."""
        tgt = self._create_populated_test_school("snap_ext_tgt")
        oth = self._create_populated_test_school("snap_ext_oth")

        tgt_run = ResultComputationRun.query.filter_by(school_id=tgt["school_id"]).first()
        oth_band = ResultGradingBand.query.filter_by(school_id=oth["school_id"]).first()

        bad_snap = ResultComputationRunGradingBand(
            computation_run_id=tgt_run.id,
            source_grading_band_id=oth_band.id,
            grade="X",
            min_score=0,
            max_score=0,
            remark="Corrupt",
            display_order=2,
        )
        db.session.add(bad_snap)
        db.session.commit()
        bad_snap_id = bad_snap.id

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ResultComputationRunGradingBand", str(ctx.exception))

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ResultComputationRunGradingBand, bad_snap_id))
        finally:
            if db.session.get(ResultComputationRunGradingBand, bad_snap_id):
                db.session.query(ResultComputationRunGradingBand).filter_by(id=bad_snap_id).delete(
                    synchronize_session=False
                )
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])


    def test_37_external_snapshot_referencing_target_grading_band_fails_safely_and_rolls_back(self):
        """External run snapshot referencing target school's grading band triggers safe rejection and rollback."""
        tgt = self._create_populated_test_school("ext_snap_tgt")
        oth = self._create_populated_test_school("ext_snap_oth")

        oth_run = ResultComputationRun.query.filter_by(school_id=oth["school_id"]).first()
        tgt_band = ResultGradingBand.query.filter_by(school_id=tgt["school_id"]).first()

        bad_snap = ResultComputationRunGradingBand(
            computation_run_id=oth_run.id,
            source_grading_band_id=tgt_band.id,
            grade="Y",
            min_score=0,
            max_score=0,
            remark="External Corrupt",
            display_order=2,
        )
        db.session.add(bad_snap)
        db.session.commit()
        bad_snap_id = bad_snap.id

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            self.assertIn("Data integrity error", str(ctx.exception))
            self.assertIn("ResultComputationRunGradingBand", str(ctx.exception))

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
            self.assertIsNotNone(db.session.get(ResultComputationRunGradingBand, bad_snap_id))
        finally:
            if db.session.get(ResultComputationRunGradingBand, bad_snap_id):
                db.session.query(ResultComputationRunGradingBand).filter_by(id=bad_snap_id).delete(
                    synchronize_session=False
                )
                db.session.commit()

            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(self.user_super_admin, tgt["school_id"], tgt["school_name"])
            if db.session.get(School, oth["school_id"]):
                SchoolService.delete_school(self.user_super_admin, oth["school_id"], oth["school_name"])

    def test_38_verification_code_app_provenance_and_scratch_card_rollback_integrity(self):
        """
        Proves:
        1. SchoolRegistrationApplication referencing a target user's VerificationCode raises ConflictError
           and rolls back cleanly without deleting the target school or its ScratchCard records.
        """
        tgt = self._create_populated_test_school("prov_vc_38")
        target_school_id = tgt["school_id"]
        target_school_name = tgt["school_name"]
        target_user_id = tgt["principal_id"]

        vc = VerificationCode(
            school_id=None,
            user_id=target_user_id,
            email="vc_prov_38@test.com",
            code_hash=generate_password_hash("123456"),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION.value,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        db.session.add(vc)
        db.session.flush()

        pending_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"PROV_VC_38_CODE").hexdigest(),
            code_prefix="ACX-PV38",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_RESERVED,
            reserved_at=datetime.now(timezone.utc),
        )
        db.session.add(pending_code)
        db.session.flush()

        pending_app = SchoolRegistrationApplication(
            school_name="VC Provenance Block Academy",
            school_email="vc_prov_block@test.com",
            school_phone="08091113838",
            school_address="38 Prov Rd",
            applicant_name="Applicant 38",
            applicant_email="vc_prov_38@test.com",
            applicant_phone="08092223838",
            access_code_id=pending_code.id,
            verification_code_id=vc.id,
            principal_email_verified=True,
            principal_email_verified_at=datetime.now(timezone.utc),
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        db.session.add(pending_app)
        db.session.commit()

        cards_before = ScratchCard.query.filter_by(school_id=target_school_id).count()
        self.assertGreater(cards_before, 0)

        try:
            with self.assertRaises(ConflictError) as ctx:
                SchoolService.delete_school(self.user_super_admin, target_school_id, target_school_name)
            self.assertIn("provenance", str(ctx.exception).lower())

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, target_school_id))
            self.assertEqual(ScratchCard.query.filter_by(school_id=target_school_id).count(), cards_before)
        finally:
            db.session.query(SchoolRegistrationApplication).filter_by(id=pending_app.id).delete(
                synchronize_session=False
            )
            db.session.query(SchoolAccessCode).filter_by(id=pending_code.id).delete(
                synchronize_session=False
            )
            db.session.query(VerificationCode).filter_by(id=vc.id).delete(synchronize_session=False)
            db.session.commit()
            if db.session.get(School, target_school_id):
                SchoolService.delete_school(self.user_super_admin, target_school_id, target_school_name)

    def test_39_concurrent_delete_school_and_school_lock_operation_serialize_atomically(self):
        """
        Concurrency test on PostgreSQL:
        Races SchoolService.delete_school() (School FOR UPDATE) against
        ScoreEntrySuspensionService.suspend_global() (School FOR UPDATE).
        Verifies both serialize cleanly with zero deadlocks, zero partial deletions,
        and no orphaned child or suspension records afterward.
        """
        tgt = self._create_populated_test_school("conc_del_39")
        target_school_id = tgt["school_id"]
        target_school_name = tgt["school_name"]
        super_admin_id = self.user_super_admin.id

        barrier = threading.Barrier(2)

        def delete_worker():
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=target_school_id,
                        confirmation_name=target_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
            except Exception as exc:
                return ("DELETE_ERR", type(exc).__name__, str(exc))
            finally:
                with self.app.app_context():
                    db.session.remove()

        def suspend_worker():
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    susp = ScoreEntrySuspensionService.suspend_global(
                        calling_user=super_admin_id,
                        school_id=target_school_id,
                        reason="Concurrent suspension check",
                    )
                    return ("SUSPEND_OK", susp.id)
            except (ValueError, PermissionError, ConflictError) as exc:
                return ("SUSPEND_REJECTED", type(exc).__name__, str(exc))
            except Exception as exc:
                return ("SUSPEND_ERR", type(exc).__name__, str(exc))
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_del = executor.submit(delete_worker)
            f_susp = executor.submit(suspend_worker)
            del_res = f_del.result(timeout=20)
            susp_res = f_susp.result(timeout=20)

        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIn(susp_res[0], ("SUSPEND_OK", "SUSPEND_REJECTED"), f"Unexpected suspend result: {susp_res}")

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, target_school_id))
        self.assertEqual(ScoreEntrySuspension.query.filter_by(school_id=target_school_id).count(), 0)
        self.assertEqual(ScratchCard.query.filter_by(school_id=target_school_id).count(), 0)
        self.assertEqual(User.query.filter_by(school_id=target_school_id).count(), 0)

    def test_40_duplicate_helper_absence_issuer_and_redemption_provenance_guards(self):
        """
        Verifies:
        1. SchoolService has zero duplicate method/helper definitions (specifically _validate_registration_provenance_for_deletion == 1).
        2. SchoolAccessCode with issuer_id pointing to a target school user blocks deletion (ValueError + rollback).
        3. Direct SchoolAccessCodeRedemption provenance check blocks deletion with ConflictError and preserves ScratchCard history.
        """
        # 1. AST uniqueness verification
        service_path = os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                "..",
                "app",
                "services",
                "academic",
                "school_service.py",
            )
        )
        with open(service_path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        school_service_cls = next(
            n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "SchoolService"
        )
        method_names = [
            n.name for n in school_service_cls.body if isinstance(n, ast.FunctionDef)
        ]
        self.assertEqual(
            method_names.count("_validate_registration_provenance_for_deletion"), 1
        )
        self.assertEqual(len(method_names), len(set(method_names)))

        # 2. Access-code issuer protection
        tgt = self._create_populated_test_school("issuer_guard_40")
        target_school_id = tgt["school_id"]
        target_school_name = tgt["school_name"]
        target_principal_id = tgt["principal_id"]

        bad_issued_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"ISSUER_GUARD_40").hexdigest(),
            code_prefix="ACX-IG40",
            issuer_id=target_principal_id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(bad_issued_code)
        db.session.commit()
        cards_before = ScratchCard.query.filter_by(school_id=target_school_id).count()
        self.assertGreater(cards_before, 0)

        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.delete_school(
                    self.user_super_admin, target_school_id, target_school_name
                )
            self.assertIn("access code issuer", str(ctx.exception).lower())

            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, target_school_id))
            self.assertEqual(
                ScratchCard.query.filter_by(school_id=target_school_id).count(),
                cards_before,
            )
        finally:
            db.session.query(SchoolAccessCode).filter_by(id=bad_issued_code.id).delete(
                synchronize_session=False
            )
            db.session.commit()
            if db.session.get(School, target_school_id):
                SchoolService.delete_school(
                    self.user_super_admin, target_school_id, target_school_name
                )

        # 3. Direct SchoolAccessCodeRedemption guard & provenance preservation
        prov = self._create_populated_test_school("redemption_guard_40", with_approved_application=True)
        red_school_id = prov["school_id"]
        red_school_name = prov["school_name"]
        red_app_id = prov["reg_app_id"]

        reg_app_obj = db.session.get(SchoolRegistrationApplication, red_app_id)
        redemption_rec = SchoolAccessCodeRedemption(
            access_code_id=reg_app_obj.access_code_id,
            school_id=red_school_id,
            application_id=reg_app_obj.id,
            redeemed_by_applicant_email=reg_app_obj.applicant_email,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(redemption_rec)
        db.session.commit()

        # Verify ConflictError is raised cleanly by delete_school()
        with self.assertRaises(ConflictError):
            SchoolService.delete_school(self.user_super_admin, red_school_id, red_school_name)

        # Independently verify the SchoolAccessCodeRedemption branch inside
        # _validate_registration_provenance_for_deletion() fires directly too
        orig_query = db.session.query

        def selective_query(*entities, **kwargs):
            q = orig_query(*entities, **kwargs)
            if entities and entities[0] is SchoolRegistrationApplication:
                return SimpleNamespace(
                    filter=lambda *a, **k: SimpleNamespace(first=lambda: None)
                )
            return q

        with patch.object(db.session, "query", side_effect=selective_query):
            with self.assertRaises(ConflictError) as r_ctx:
                SchoolService._validate_registration_provenance_for_deletion(
                    target_school_id=red_school_id,
                    school_user_ids=[],
                    school_verification_code_ids=[],
                )
            self.assertIn("access-code redemption", str(r_ctx.exception).lower())

    def test_41_concurrent_delete_school_and_session_creation_atomic(self):
        """
        Concurrency test on PostgreSQL:
        Races SchoolService.delete_school() against SessionService.create_session().
        Verifies atomic serialization without deadlocks or orphaned sessions/scratch cards.
        """
        tgt = self._create_populated_test_school("conc_sess_41")
        target_school_id = tgt["school_id"]
        target_school_name = tgt["school_name"]
        super_admin_id = self.user_super_admin.id

        barrier = threading.Barrier(2)

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=target_school_id,
                        confirmation_name=target_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def session_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    created = AcademicSessionService.create_session(
                        calling_user=super_admin_id,
                        school_id=target_school_id,
                        name="2099/2100 Concurrent Session",
                        start_date="2099-09-01",
                        end_date="2100-07-01",
                    )
                    return ("SESSION_OK", created.id)
                except (ValueError, PermissionError, ConflictError, IntegrityError) as exc:
                    db.session.rollback()
                    return ("SESSION_REJECTED", type(exc).__name__, str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("SESSION_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_del = executor.submit(delete_worker)
            f_sess = executor.submit(session_worker)
            del_res = f_del.result(timeout=20)
            sess_res = f_sess.result(timeout=20)

        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIn(sess_res[0], ("SESSION_OK", "SESSION_REJECTED"), f"Unexpected session result: {sess_res}")

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, target_school_id))
        self.assertEqual(AcademicSession.query.filter_by(school_id=target_school_id).count(), 0)
        self.assertEqual(ScratchCard.query.filter_by(school_id=target_school_id).count(), 0)
        self.assertEqual(User.query.filter_by(school_id=target_school_id).count(), 0)

    def test_42_reservation_and_revoker_provenance_guards(self):
        """
        Verifies:
        1. Active or CONVERTED SchoolAccessCodeReservation tied to the target school's access code
           blocks permanent deletion with ConflictError.
        2. SchoolAccessCode with revoked_by_id pointing to a target school user blocks deletion (ValueError).
        """
        # 1. CONVERTED reservation linked to target school's access_code_id
        prov = self._create_populated_test_school("res_conv_42", with_approved_application=True)
        prov_school_id = prov["school_id"]
        prov_school_name = prov["school_name"]
        reg_app_obj = db.session.get(SchoolRegistrationApplication, prov["reg_app_id"])
        conv_res = SchoolAccessCodeReservation(
            access_code_id=reg_app_obj.access_code_id,
            application_id=reg_app_obj.id,
            applicant_email=reg_app_obj.applicant_email,
            status=SchoolAccessCodeReservation.STATUS_CONVERTED,
            converted_at=datetime.now(timezone.utc),
        )
        db.session.add(conv_res)
        db.session.commit()

        orig_query = db.session.query

        def bypass_app_only(*entities, **kwargs):
            q = orig_query(*entities, **kwargs)
            if entities and entities[0] is SchoolRegistrationApplication:
                return SimpleNamespace(
                    filter=lambda *a, **k: SimpleNamespace(first=lambda: None)
                )
            return q

        with patch.object(db.session, "query", side_effect=bypass_app_only):
            with self.assertRaises(ConflictError) as ctx:
                SchoolService._validate_registration_provenance_for_deletion(
                    target_school_id=prov_school_id,
                    school_user_ids=[],
                    school_verification_code_ids=[],
                    target_access_code_id=reg_app_obj.access_code_id,
                )
            self.assertIn("reservation", str(ctx.exception).lower())

        # Full delete_school() also refuses cleanly with ConflictError
        with self.assertRaises(ConflictError):
            SchoolService.delete_school(self.user_super_admin, prov_school_id, prov_school_name)

        # 2. SchoolAccessCode.revoked_by_id pointing to a target school user blocks deletion
        tgt = self._create_populated_test_school("rev_guard_42")
        bad_revoked_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"REVOKER_GUARD_42").hexdigest(),
            code_prefix="ACX-RG42",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REVOKED,
            revoked_at=datetime.now(timezone.utc),
            revoked_by_id=tgt["principal_id"],
            revocation_reason="Corrupt revoker check",
        )
        db.session.add(bad_revoked_code)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as r_ctx:
                SchoolService.delete_school(
                    self.user_super_admin, tgt["school_id"], tgt["school_name"]
                )
            self.assertIn("revoker", str(r_ctx.exception).lower())
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, tgt["school_id"]))
        finally:
            db.session.query(SchoolAccessCode).filter_by(id=bad_revoked_code.id).delete(
                synchronize_session=False
            )
            db.session.commit()
            if db.session.get(School, tgt["school_id"]):
                SchoolService.delete_school(
                    self.user_super_admin, tgt["school_id"], tgt["school_name"]
                )

    def test_43_deactivation_financial_preservation_and_concurrent_scratch_card_write(self):
        """
        Verifies:
        1. Deactivation preserves ACTIVE (including usage metrics) and REVOKED ScratchCard
           records and timestamps, while blocked provenance deletion leaves all ScratchCard
           records untouched.
        2. Concurrent SchoolService.delete_school() vs SUPER_ADMIN ScratchCardService.generate_scratch_card()
           never leaves partial deletions or orphaned ScratchCard rows.
        """
        # Part 1: Provenanced school with ACTIVE (used twice) and REVOKED ScratchCards
        prov = self._create_populated_test_school("fin_pres_43", with_approved_application=True)
        prov_school_id = prov["school_id"]
        prov_school_name = prov["school_name"]

        now = datetime.now(timezone.utc)
        existing_active = ScratchCard.query.filter_by(school_id=prov_school_id, status=ScratchCard.STATUS_ACTIVE).first()
        self.assertIsNotNone(existing_active)
        existing_active.record_use(existing_active.created_at + timedelta(microseconds=1))
        existing_active.record_use(existing_active.created_at + timedelta(microseconds=2))
        active_id = existing_active.id

        revoked_pin = ScratchCardService.generate_pin()
        card_revoked = ScratchCard(
            school_id=prov_school_id,
            student_id=prov["student_id"],
            school_class_id=prov["class_id"],
            academic_session_id=prov["session_id"],
            academic_term_id=prov["term_id"],
            pin=revoked_pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(revoked_pin),
            status=ScratchCard.STATUS_REVOKED,
            created_by=self.user_super_admin.id,
            created_at=now - timedelta(minutes=5),
            revoked_at=now,
        )
        db.session.add(card_revoked)
        db.session.commit()
        revoked_id = card_revoked.id

        # Deactivation succeeds and preserves all ScratchCard states and timestamps
        deactivated = SchoolService.deactivate_school(self.user_super_admin, prov_school_id)
        self.assertFalse(deactivated.is_active)
        # Reactivate & confirm cards remain intact
        SchoolService.reactivate_school(self.user_super_admin, prov_school_id)
        db.session.expire_all()
        self.assertEqual(ScratchCard.query.filter_by(school_id=prov_school_id).count(), 2)
        refreshed_active = db.session.get(ScratchCard, active_id)
        self.assertEqual(refreshed_active.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(refreshed_active.usage_count, 2)
        self.assertIsNotNone(refreshed_active.first_used_at)
        self.assertIsNotNone(refreshed_active.last_used_at)
        self.assertEqual(db.session.get(ScratchCard, revoked_id).status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(db.session.get(ScratchCard, revoked_id).revoked_at)

        # Permanent deletion blocked by provenance; all 2 ScratchCards untouched
        with self.assertRaises(ConflictError):
            SchoolService.delete_school(self.user_super_admin, prov_school_id, prov_school_name)
        db.session.expire_all()
        self.assertIsNotNone(db.session.get(School, prov_school_id))
        self.assertEqual(ScratchCard.query.filter_by(school_id=prov_school_id).count(), 2)

        # Part 2: Concurrent delete_school() vs SUPER_ADMIN ScratchCardService.generate_scratch_card()
        conc = self._create_populated_test_school("fin_conc_43")
        c_school_id = conc["school_id"]
        c_school_name = conc["school_name"]
        c_student_id = conc["student_id"]
        c_session_id = conc["session_id"]
        c_enr_id = conc["enrollment_id"]
        c_class_id = conc["class_id"]
        c_term2 = AcademicTerm(
            academic_session_id=c_session_id,
            term_number=2,
            name="Second Term",
            start_date=date(2099, 1, 10),
            end_date=date(2099, 4, 10),
            is_active=False,
        )
        db.session.add(c_term2)
        db.session.flush()
        db.session.add(
            StudentTermPlacement(
                student_enrollment_id=c_enr_id,
                academic_term_id=c_term2.id,
                school_class_id=c_class_id,
                placement_date=date(2099, 1, 10),
                is_current=True,
            )
        )
        db.session.commit()
        c_term2_id = c_term2.id
        super_admin_id = self.user_super_admin.id

        barrier = threading.Barrier(2)

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        confirmation_name=c_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ROLLED_BACK", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def card_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    card, _pin = ScratchCardService.generate_scratch_card(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        student_id=c_student_id,
                        academic_session_id=c_session_id,
                        academic_term_id=c_term2_id,
                    )
                    return ("CARD_OK", card.id)
                except Exception as exc:
                    db.session.rollback()
                    return ("CARD_REJECTED", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_del = executor.submit(delete_worker)
            f_card = executor.submit(card_worker)
            del_res = f_del.result(timeout=20)
            card_res = f_card.result(timeout=20)

        db.session.expire_all()
        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIsNone(db.session.get(School, c_school_id))
        self.assertEqual(ScratchCard.query.filter_by(school_id=c_school_id).count(), 0)
        self.assertIn(card_res[0], ("CARD_OK", "CARD_REJECTED"))

    def test_44_concurrent_school_deletion_and_student_creation(self):
        """
        Concurrency test on PostgreSQL:
        Races SchoolService.delete_school() against StudentService.create_student().
        Canonical lock order (School -> Student/Enrollment/Placement) guarantees zero
        deadlocks, zero partial deletions, and zero orphaned Student records.
        """
        tgt = self._create_populated_test_school("conc_stu_44")
        c_school_id = tgt["school_id"]
        c_school_name = tgt["school_name"]
        c_session_id = tgt["session_id"]
        c_term_id = tgt["term_id"]
        c_class_id = tgt["class_id"]
        super_admin_id = self.user_super_admin.id

        barrier = threading.Barrier(2)

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        confirmation_name=c_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def student_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    st = StudentService.create_student(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        registration_number="REG_CONC_44_NEW",
                        surname="Concurrent",
                        first_name="Student",
                        other_name=None,
                        gender="Male",
                        date_of_birth="2010-05-10",
                        academic_session_id=c_session_id,
                        academic_term_id=c_term_id,
                        school_class_id=c_class_id,
                    )
                    return ("STUDENT_OK", st.id)
                except (ValueError, PermissionError, ConflictError) as exc:
                    db.session.rollback()
                    return ("STUDENT_REJECTED", type(exc).__name__, str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("STUDENT_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_del = executor.submit(delete_worker)
            f_stu = executor.submit(student_worker)
            del_res = f_del.result(timeout=20)
            stu_res = f_stu.result(timeout=20)

        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIn(stu_res[0], ("STUDENT_OK", "STUDENT_REJECTED"), f"Unexpected student result: {stu_res}")

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, c_school_id))
        self.assertEqual(Student.query.filter_by(school_id=c_school_id).count(), 0)
        self.assertEqual(StudentEnrollment.query.filter_by(academic_session_id=c_session_id).count(), 0)
        self.assertEqual(StudentTermPlacement.query.filter_by(academic_term_id=c_term_id).count(), 0)

    def test_45_concurrent_school_deletion_and_score_modification(self):
        """
        Concurrency test on PostgreSQL:
        Races SchoolService.delete_school() against StudentSubjectScoreService.update_score().
        Verifies clean serialization under School root locks with zero deadlocks or orphaned scores/audits.
        """
        tgt = self._create_populated_test_school("conc_scr_45")
        c_school_id = tgt["school_id"]
        c_school_name = tgt["school_name"]
        c_score_id = tgt["score_id"]
        c_teacher_id = tgt["user_ids"][2]
        super_admin_id = self.user_super_admin.id

        # Lift active suspension via service and unlock run so update_score is otherwise permitted
        ScoreEntrySuspensionService.lift_global(super_admin_id, c_school_id)
        db.session.query(ResultComputationRun).filter_by(school_id=c_school_id).update(
            {"status": ResultComputationRun.STATUS_UNLOCKED}, synchronize_session=False
        )
        db.session.commit()

        barrier = threading.Barrier(2)

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        confirmation_name=c_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def score_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    updated = StudentSubjectScoreService.update_score(
                        calling_user=c_teacher_id,
                        score_id=c_score_id,
                        ca_score=39,
                        exam_score=55,
                    )
                    return ("SCORE_OK", updated.id)
                except (ValueError, PermissionError, ConflictError) as exc:
                    db.session.rollback()
                    return ("SCORE_REJECTED", type(exc).__name__, str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("SCORE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_del = executor.submit(delete_worker)
            f_scr = executor.submit(score_worker)
            del_res = f_del.result(timeout=20)
            scr_res = f_scr.result(timeout=20)

        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIn(scr_res[0], ("SCORE_OK", "SCORE_REJECTED"), f"Unexpected score result: {scr_res}")

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, c_school_id))
        self.assertEqual(StudentSubjectScore.query.filter_by(id=c_score_id).count(), 0)
        self.assertEqual(StudentSubjectScoreAudit.query.filter_by(school_id=c_school_id).count(), 0)

    def test_46_concurrent_school_deletion_session_update_and_teacher_assignment(self):
        """
        Concurrency test on PostgreSQL:
        Races SchoolService.delete_school() concurrently with AcademicSessionService.update_session()
        and SubjectTeacherService.remove_subject_teacher_assignment().
        Verifies canonical School root locking prevents deadlocks and partial deletions.
        """
        tgt = self._create_populated_test_school("conc_mod_46")
        c_school_id = tgt["school_id"]
        c_school_name = tgt["school_name"]
        c_session_id = tgt["session_id"]
        super_admin_id = self.user_super_admin.id
        sta_obj = SubjectTeacherAssignment.query.filter_by(
            school_class_id=tgt["class_id"],
            subject_id=tgt["subject_id"],
            academic_term_id=tgt["term_id"],
        ).first()
        c_sta_id = sta_obj.id

        barrier = threading.Barrier(3)

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    res = SchoolService.delete_school(
                        calling_user=super_admin_id,
                        school_id=c_school_id,
                        confirmation_name=c_school_name,
                    )
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def session_mod_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    sess = AcademicSessionService.update_session(
                        calling_user=super_admin_id,
                        session_id=c_session_id,
                        name="2025/2026 Renamed Concurrent",
                    )
                    return ("SESS_MOD_OK", sess.id)
                except (ValueError, PermissionError, ConflictError) as exc:
                    db.session.rollback()
                    return ("SESS_MOD_REJECTED", type(exc).__name__, str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("SESS_MOD_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def assignment_mod_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=10)
                    sta = SubjectTeacherService.remove_subject_teacher_assignment(
                        calling_user=super_admin_id,
                        assignment_id=c_sta_id,
                    )
                    return ("STA_MOD_OK", sta.id)
                except (ValueError, PermissionError, ConflictError) as exc:
                    db.session.rollback()
                    return ("STA_MOD_REJECTED", type(exc).__name__, str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("STA_MOD_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=3) as executor:
            f_del = executor.submit(delete_worker)
            f_sess = executor.submit(session_mod_worker)
            f_sta = executor.submit(assignment_mod_worker)
            del_res = f_del.result(timeout=20)
            sess_res = f_sess.result(timeout=20)
            sta_res = f_sta.result(timeout=20)

        self.assertEqual(del_res[0], "DELETE_OK", f"Unexpected delete result: {del_res}")
        self.assertIn(sess_res[0], ("SESS_MOD_OK", "SESS_MOD_REJECTED"), f"Unexpected session mod: {sess_res}")
        self.assertIn(sta_res[0], ("STA_MOD_OK", "STA_MOD_REJECTED"), f"Unexpected sta mod: {sta_res}")

        db.session.expire_all()
        self.assertIsNone(db.session.get(School, c_school_id))
        self.assertEqual(AcademicSession.query.filter_by(id=c_session_id).count(), 0)
        self.assertEqual(SubjectTeacherAssignment.query.filter_by(id=c_sta_id).count(), 0)

    def test_47_concurrent_school_deletion_and_authorization_revocation(self):
        """
        Concurrency test on PostgreSQL:
        1. A secondary SUPER_ADMIN begins SchoolService.delete_school() (passes pre-lock
           authorization check), blocks on School FOR UPDATE held by a concurrent transaction
           that revokes their SUPER_ADMIN UserRole and commits.
           Once School lock releases, delete_school() re-verifies caller role inside the
           transaction and rejects with PermissionError without deleting the school.
        2. Repeats for concurrent caller deactivation (User.is_active = False), rejecting
           cleanly with ValueError without deleting the school.
        """
        import time

        hashed_password = generate_password_hash(self.test_password)
        sa2 = User(
            full_name="Secondary Revocable Super Admin",
            email="sa2_revocable_47@test.com",
            phone="08099999470",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(sa2)
        db.session.flush()
        sa2_role = UserRole(user_id=sa2.id, role_id=self.role_super_admin.id, school_id=None)
        db.session.add(sa2_role)
        db.session.flush()

        code47 = SchoolAccessCode(
            code_hash=hashlib.sha256(b"AUTH_REVOCATION_CODE_47").hexdigest(),
            code_prefix="ACX-AR47",
            issuer_id=sa2.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(code47)
        db.session.flush()

        school47 = School(
            name="Auth Revocation Target 47",
            email="auth_rev_47@test.com",
            phone="08091114747",
            address="47 Revocation Rd",
            is_active=True,
            owner_id=sa2.id,
            access_code_id=code47.id,
        )
        db.session.add(school47)
        db.session.commit()

        sa2_id = sa2.id
        school47_id = school47.id
        school47_name = school47.name
        super_admin_role_id = self.role_super_admin.id

        try:
            # Scenario 1: Concurrent SUPER_ADMIN UserRole deletion while delete_school waits on School FOR UPDATE
            lock_acquired_evt = threading.Event()

            def blocker_and_role_revoker():
                with self.app.app_context():
                    try:
                        # Lock School FOR UPDATE first so delete_worker passes pre-lock check then blocks on School
                        locked = (
                            db.session.query(School)
                            .filter(School.id == school47_id)
                            .with_for_update()
                            .first()
                        )
                        self.assertIsNotNone(locked)
                        lock_acquired_evt.set()
                        time.sleep(0.35)
                        # Revoke caller's SUPER_ADMIN role and release School lock
                        db.session.query(UserRole).filter_by(
                            user_id=sa2_id,
                            role_id=super_admin_role_id,
                        ).delete(synchronize_session=False)
                        db.session.commit()
                        return ("REVOKED_OK",)
                    except Exception as exc:
                        db.session.rollback()
                        return ("REVOKED_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def delete_after_role_revoke():
                self.assertTrue(lock_acquired_evt.wait(timeout=10))
                with self.app.app_context():
                    try:
                        res = SchoolService.delete_school(sa2_id, school47_id, school47_name)
                        return ("DELETE_OK", res)
                    except Exception as exc:
                        db.session.rollback()
                        return ("DELETE_REJECTED", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            with ThreadPoolExecutor(max_workers=2) as executor:
                f_rev = executor.submit(blocker_and_role_revoker)
                f_del = executor.submit(delete_after_role_revoke)
                rev_res = f_rev.result(timeout=20)
                del_res = f_del.result(timeout=20)

            self.assertEqual(rev_res[0], "REVOKED_OK", f"Unexpected revoke result: {rev_res}")
            self.assertEqual(del_res[0], "DELETE_REJECTED")
            self.assertEqual(del_res[1], "PermissionError", f"Expected PermissionError, got {del_res}")
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, school47_id))

            # Scenario 2: Restore role, then concurrently deactivate caller (is_active=False) while delete waits
            db.session.add(UserRole(user_id=sa2_id, role_id=super_admin_role_id, school_id=None))
            db.session.commit()

            lock2_evt = threading.Event()

            def blocker_and_user_deactivator():
                with self.app.app_context():
                    try:
                        db.session.query(School).filter(School.id == school47_id).with_for_update().first()
                        lock2_evt.set()
                        time.sleep(0.35)
                        u = db.session.query(User).filter(User.id == sa2_id).with_for_update().first()
                        u.is_active = False
                        db.session.commit()
                        return ("DEACT_OK",)
                    except Exception as exc:
                        db.session.rollback()
                        return ("DEACT_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def delete_after_deact():
                self.assertTrue(lock2_evt.wait(timeout=10))
                with self.app.app_context():
                    try:
                        res = SchoolService.delete_school(sa2_id, school47_id, school47_name)
                        return ("DELETE_OK", res)
                    except Exception as exc:
                        db.session.rollback()
                        return ("DELETE_REJECTED", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            with ThreadPoolExecutor(max_workers=2) as executor:
                f_deact = executor.submit(blocker_and_user_deactivator)
                f_del2 = executor.submit(delete_after_deact)
                deact_res = f_deact.result(timeout=20)
                del2_res = f_del2.result(timeout=20)

            self.assertEqual(deact_res[0], "DEACT_OK", f"Unexpected deactivate result: {deact_res}")
            self.assertEqual(del2_res[0], "DELETE_REJECTED")
            self.assertEqual(del2_res[1], "ValueError", f"Expected ValueError (inactive account), got {del2_res}")
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, school47_id))
        finally:
            # Restore sa2 active + SUPER_ADMIN so clean teardown can delete school47 cleanly
            sa2_row = db.session.get(User, sa2_id)
            if sa2_row:
                sa2_row.is_active = True
            has_role = UserRole.query.filter_by(user_id=sa2_id, role_id=super_admin_role_id).first()
            if not has_role:
                db.session.add(UserRole(user_id=sa2_id, role_id=super_admin_role_id, school_id=None))
            db.session.commit()
            if db.session.get(School, school47_id):
                SchoolService.delete_school(sa2_id, school47_id, school47_name)
            db.session.query(SchoolAccessCode).filter_by(id=code47.id).delete(synchronize_session=False)
            db.session.query(UserRole).filter_by(user_id=sa2_id).delete(synchronize_session=False)
            db.session.query(User).filter_by(id=sa2_id).delete(synchronize_session=False)
            db.session.commit()

    def test_48_rejected_application_provenance_and_reservation_preservation(self):
        """
        Verifies single-use access-code rejected application provenance policy:
        1. A REJECTED application releases its reservation cleanly, and if a school is later
           provisioned/approved on that access code, permanent deletion is blocked by ConflictError.
        2. Even when an access code has only an earlier REJECTED application + RELEASED reservation
           referencing a target-school verification code or reviewer, permanent deletion raises
           ConflictError and leaves the REJECTED application and RELEASED reservation intact.
        """
        tgt = self._create_populated_test_school("rej_prov_48")
        t_school_id = tgt["school_id"]
        t_school_name = tgt["school_name"]
        t_principal_id = tgt["principal_id"]

        now = datetime.now(timezone.utc)
        vc = VerificationCode(
            school_id=None,
            user_id=None,
            email="rej_applicant_48@test.com",
            code_hash=generate_password_hash("123456"),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION.value,
            expires_at=now + timedelta(minutes=15),
        )
        db.session.add(vc)
        db.session.flush()

        rej_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"REJ_PROV_CODE_48").hexdigest(),
            code_prefix="ACX-RP48",
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(rej_code)
        db.session.flush()

        rej_app = SchoolRegistrationApplication(
            school_name="Rejected Provenance Academy",
            school_email="rej_school_48@test.com",
            school_phone="08091114848",
            school_address="48 Rejected Rd",
            applicant_name="Rejected Applicant 48",
            applicant_email="rej_applicant_48@test.com",
            applicant_phone="08092224848",
            access_code_id=rej_code.id,
            verification_code_id=vc.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            status=SchoolRegistrationApplication.STATUS_REJECTED,
            rejection_reason="Incomplete documentation",
            reviewed_by_user_id=t_principal_id,
            reviewed_at=now,
        )
        db.session.add(rej_app)
        db.session.flush()

        rel_res = SchoolAccessCodeReservation(
            access_code_id=rej_code.id,
            application_id=rej_app.id,
            applicant_email=rej_app.applicant_email,
            status=SchoolAccessCodeReservation.STATUS_RELEASED,
            released_at=now,
        )
        db.session.add(rel_res)
        db.session.commit()

        try:
            # 1. Because reviewed_by_user_id points to target school user, deletion MUST fail with ConflictError
            with self.assertRaises(ConflictError):
                SchoolService.delete_school(self.user_super_admin, t_school_id, t_school_name)

            # Rejected application and released reservation remain intact
            db.session.expire_all()
            self.assertIsNotNone(db.session.get(School, t_school_id))
            self.assertEqual(
                db.session.get(SchoolRegistrationApplication, rej_app.id).status,
                SchoolRegistrationApplication.STATUS_REJECTED,
            )
            self.assertEqual(
                db.session.get(SchoolAccessCodeReservation, rel_res.id).status,
                SchoolAccessCodeReservation.STATUS_RELEASED,
            )

            # 2. If reviewer is global SUPER_ADMIN and only access_code_id matches target school,
            # deleting the un-provenanced test school preserves both the REJECTED app and RELEASED reservation intact.
            rej_app_db = db.session.get(SchoolRegistrationApplication, rej_app.id)
            rej_app_db.reviewed_by_user_id = self.user_super_admin.id
            school_db = db.session.get(School, t_school_id)
            orig_code_id = school_db.access_code_id
            school_db.access_code_id = rej_code.id
            db.session.commit()

            del_result = SchoolService.delete_school(self.user_super_admin, t_school_id, t_school_name)
            self.assertTrue(del_result["deleted"])
            db.session.expire_all()
            self.assertIsNone(db.session.get(School, t_school_id))
            self.assertIsNotNone(db.session.get(SchoolRegistrationApplication, rej_app.id))
            self.assertIsNotNone(db.session.get(SchoolAccessCodeReservation, rel_res.id))
            self.assertEqual(db.session.get(SchoolAccessCode, rej_code.id).id, rej_code.id)
            _ = orig_code_id
        finally:
            db.session.query(SchoolAccessCodeReservation).filter_by(id=rel_res.id).delete(
                synchronize_session=False
            )
            db.session.query(SchoolRegistrationApplication).filter_by(id=rej_app.id).delete(
                synchronize_session=False
            )
            db.session.query(SchoolAccessCode).filter_by(id=rej_code.id).delete(
                synchronize_session=False
            )
            db.session.query(VerificationCode).filter_by(id=vc.id).delete(
                synchronize_session=False
            )
            db.session.commit()
            if db.session.get(School, t_school_id):
                SchoolService.delete_school(self.user_super_admin, t_school_id, t_school_name)

    def _ensure_block_result_access_permission_for_principal(self):
        perm = Permission.query.filter_by(name=ResultComputationService.PERMISSION_BLOCK_ACCESS).first()
        if not perm:
            perm = Permission(
                name=ResultComputationService.PERMISSION_BLOCK_ACCESS,
                description="Block or unblock student term result access",
            )
            db.session.add(perm)
            db.session.flush()
        rp = RolePermission.query.filter_by(
            role_id=self.role_principal.id,
            permission_id=perm.id,
        ).first()
        if not rp:
            db.session.add(
                RolePermission(role_id=self.role_principal.id, permission_id=perm.id)
            )
        db.session.commit()

    def test_49_concurrent_access_block_and_deactivate_school_serialize_atomically(self):
        """
        Concurrency test on PostgreSQL:
        1. set_term_result_access_block() passes unlocked pre-lock checks while school is active,
           then blocks on School FOR SHARE while deactivate_school() holds School FOR UPDATE and
           commits is_active=False. Once released, set_term_result_access_block() revalidates the
           locked school and rejects the school-bound caller with PermissionError, leaving
           is_access_blocked=False and school.is_active=False.
        2. When set_term_result_access_block() acquires School FOR SHARE first and pauses before
           commit, deactivate_school() blocks on School FOR UPDATE until set_term_result_access_block()
           commits is_access_blocked=True, then commits is_active=False (serializing cleanly with
           final state school.is_active=False and is_access_blocked=True).
        """
        import time

        self._ensure_block_result_access_permission_for_principal()
        tgt = self._create_populated_test_school("conc_blk_deact_49")
        c_school_id = tgt["school_id"]
        c_school_name = tgt["school_name"]
        c_principal_id = tgt["principal_id"]
        c_term_result_id = tgt["term_result_id"]
        super_admin_id = self.user_super_admin.id

        try:
            # Scenario 1: deactivate_school holds School FOR UPDATE before set_term_result_access_block locks School FOR SHARE
            deact_locked = threading.Event()
            prelock_passed = threading.Event()
            orig_lock_shared = ScoreEntryControlLockService.lock_school_shared
            orig_reverify = SchoolService._reverify_super_admin_in_transaction

            def hook_wait_before_shared(school_id):
                if school_id == c_school_id:
                    prelock_passed.set()
                    self.assertTrue(deact_locked.wait(timeout=10))
                return orig_lock_shared(school_id)

            def hook_reverify_in_deact(actor_id, denied_message):
                auth_user = orig_reverify(actor_id, denied_message)
                deact_locked.set()
                time.sleep(0.35)
                return auth_user

            def deactivate_first_worker():
                with self.app.app_context():
                    try:
                        self.assertTrue(prelock_passed.wait(timeout=10))
                        school = SchoolService.deactivate_school(super_admin_id, c_school_id)
                        return ("DEACT_OK", school.is_active)
                    except Exception as exc:
                        db.session.rollback()
                        return ("DEACT_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def block_after_deact_worker():
                with self.app.app_context():
                    try:
                        res = ResultComputationService.set_term_result_access_block(
                            calling_user=c_principal_id,
                            term_result_id=c_term_result_id,
                            is_access_blocked=True,
                            school_id=c_school_id,
                        )
                        return ("BLOCK_OK", res.is_access_blocked)
                    except PermissionError as exc:
                        db.session.rollback()
                        return ("BLOCK_REJECTED", str(exc))
                    except Exception as exc:
                        db.session.rollback()
                        return ("BLOCK_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            with (
                patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_wait_before_shared),
                patch.object(SchoolService, "_reverify_super_admin_in_transaction", side_effect=hook_reverify_in_deact),
            ):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    f_blk = executor.submit(block_after_deact_worker)
                    f_deact = executor.submit(deactivate_first_worker)
                    deact_res = f_deact.result(timeout=20)
                    blk_res = f_blk.result(timeout=20)

            self.assertEqual(deact_res, ("DEACT_OK", False), f"Unexpected deact result: {deact_res}")
            self.assertEqual(blk_res[0], "BLOCK_REJECTED", f"Expected PermissionError rejection, got: {blk_res}")
            self.assertIn("deactivated", blk_res[1].lower())
            db.session.expire_all()
            self.assertFalse(db.session.get(School, c_school_id).is_active)
            self.assertFalse(db.session.get(StudentTermResult, c_term_result_id).is_access_blocked)

            # Scenario 2: Reactivate school, then set_term_result_access_block holds School FOR SHARE first
            SchoolService.reactivate_school(super_admin_id, c_school_id)
            db.session.commit()

            block_holding_lock = threading.Event()

            def hook_hold_shared(school_id):
                locked = orig_lock_shared(school_id)
                if school_id == c_school_id:
                    block_holding_lock.set()
                    time.sleep(0.35)
                return locked

            def block_first_worker():
                with self.app.app_context():
                    try:
                        res = ResultComputationService.set_term_result_access_block(
                            calling_user=c_principal_id,
                            term_result_id=c_term_result_id,
                            is_access_blocked=True,
                            school_id=c_school_id,
                        )
                        return ("BLOCK_OK", res.is_access_blocked)
                    except Exception as exc:
                        db.session.rollback()
                        return ("BLOCK_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            def deactivate_second_worker():
                with self.app.app_context():
                    try:
                        self.assertTrue(block_holding_lock.wait(timeout=10))
                        school = SchoolService.deactivate_school(super_admin_id, c_school_id)
                        return ("DEACT_OK", school.is_active)
                    except Exception as exc:
                        db.session.rollback()
                        return ("DEACT_ERR", type(exc).__name__, str(exc))
                    finally:
                        db.session.remove()

            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_hold_shared):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    f_blk2 = executor.submit(block_first_worker)
                    f_deact2 = executor.submit(deactivate_second_worker)
                    blk2_res = f_blk2.result(timeout=20)
                    deact2_res = f_deact2.result(timeout=20)

            self.assertEqual(blk2_res, ("BLOCK_OK", True), f"Unexpected block result: {blk2_res}")
            self.assertEqual(deact2_res, ("DEACT_OK", False), f"Unexpected deact result: {deact2_res}")
            db.session.expire_all()
            self.assertFalse(db.session.get(School, c_school_id).is_active)
            self.assertTrue(db.session.get(StudentTermResult, c_term_result_id).is_access_blocked)
        finally:
            if db.session.get(School, c_school_id):
                SchoolService.delete_school(super_admin_id, c_school_id, c_school_name)

    def test_50_concurrent_access_block_and_delete_school_serialize_atomically(self):
        """
        Concurrency test on PostgreSQL:
        1. set_term_result_access_block() acquires School FOR SHARE first and holds it briefly;
           SchoolService.delete_school() blocks on School FOR UPDATE until the block update commits,
           then deletes the school and StudentTermResult cleanly with zero orphans or deadlocks.
        2. delete_school() holds School FOR UPDATE while set_term_result_access_block() passes
           unlocked pre-lookup and blocks on School FOR SHARE; once deletion commits,
           set_term_result_access_block() rejects cleanly with ValueError without leaving stale rows.
        """
        import time

        self._ensure_block_result_access_permission_for_principal()
        super_admin_id = self.user_super_admin.id
        orig_lock_shared = ScoreEntryControlLockService.lock_school_shared

        # Scenario 1: set_term_result_access_block holds School FOR SHARE before delete_school acquires School FOR UPDATE
        tgt1 = self._create_populated_test_school("conc_blk_del1_50")
        s1_id = tgt1["school_id"]
        s1_name = tgt1["school_name"]
        s1_principal_id = tgt1["principal_id"]
        s1_tr_id = tgt1["term_result_id"]

        blk1_locked = threading.Event()

        def hook_hold_shared_del1(school_id):
            locked = orig_lock_shared(school_id)
            if school_id == s1_id:
                blk1_locked.set()
                time.sleep(0.35)
            return locked

        def block_first_s1():
            with self.app.app_context():
                try:
                    res = ResultComputationService.set_term_result_access_block(
                        calling_user=s1_principal_id,
                        term_result_id=s1_tr_id,
                        is_access_blocked=True,
                        school_id=s1_id,
                    )
                    return ("BLOCK_OK", res.is_access_blocked)
                except Exception as exc:
                    db.session.rollback()
                    return ("BLOCK_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def delete_second_s1():
            with self.app.app_context():
                try:
                    self.assertTrue(blk1_locked.wait(timeout=10))
                    res = SchoolService.delete_school(super_admin_id, s1_id, s1_name)
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        try:
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_hold_shared_del1):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    f_blk1 = executor.submit(block_first_s1)
                    f_del1 = executor.submit(delete_second_s1)
                    blk1_res = f_blk1.result(timeout=20)
                    del1_res = f_del1.result(timeout=20)

            self.assertEqual(blk1_res, ("BLOCK_OK", True), f"Unexpected block result: {blk1_res}")
            self.assertEqual(del1_res, ("DELETE_OK", True), f"Unexpected delete result: {del1_res}")
            db.session.expire_all()
            self.assertIsNone(db.session.get(School, s1_id))
            self.assertEqual(StudentTermResult.query.filter_by(id=s1_tr_id).count(), 0)
        finally:
            if db.session.get(School, s1_id):
                SchoolService.delete_school(super_admin_id, s1_id, s1_name)

        # Scenario 2: delete_school locks School FOR UPDATE first; set_term_result_access_block blocks on School FOR SHARE
        tgt2 = self._create_populated_test_school("conc_blk_del2_50")
        s2_id = tgt2["school_id"]
        s2_name = tgt2["school_name"]
        s2_principal_id = tgt2["principal_id"]
        s2_tr_id = tgt2["term_result_id"]

        prelock_ready = threading.Event()
        delete_locked = threading.Event()
        orig_reverify_del = SchoolService._reverify_super_admin_in_transaction

        def hook_wait_during_delete(school_id):
            if school_id == s2_id:
                prelock_ready.set()
                self.assertTrue(delete_locked.wait(timeout=10))
            return orig_lock_shared(school_id)

        def hook_reverify_in_delete(actor_id, denied_message):
            auth_user = orig_reverify_del(actor_id, denied_message)
            delete_locked.set()
            time.sleep(0.35)
            return auth_user

        def delete_first_s2():
            with self.app.app_context():
                try:
                    self.assertTrue(prelock_ready.wait(timeout=10))
                    res = SchoolService.delete_school(super_admin_id, s2_id, s2_name)
                    return ("DELETE_OK", res["deleted"])
                except Exception as exc:
                    db.session.rollback()
                    return ("DELETE_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        def block_after_delete_s2():
            with self.app.app_context():
                try:
                    res = ResultComputationService.set_term_result_access_block(
                        calling_user=s2_principal_id,
                        term_result_id=s2_tr_id,
                        is_access_blocked=True,
                        school_id=s2_id,
                    )
                    return ("BLOCK_OK", res.is_access_blocked)
                except ValueError as exc:
                    db.session.rollback()
                    return ("BLOCK_NOT_FOUND", str(exc))
                except Exception as exc:
                    db.session.rollback()
                    return ("BLOCK_ERR", type(exc).__name__, str(exc))
                finally:
                    db.session.remove()

        try:
            with (
                patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_wait_during_delete),
                patch.object(SchoolService, "_reverify_super_admin_in_transaction", side_effect=hook_reverify_in_delete),
            ):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    f_blk2 = executor.submit(block_after_delete_s2)
                    f_del2 = executor.submit(delete_first_s2)
                    del2_res = f_del2.result(timeout=20)
                    blk2_res = f_blk2.result(timeout=20)

            self.assertEqual(del2_res, ("DELETE_OK", True), f"Unexpected delete result: {del2_res}")
            self.assertEqual(blk2_res[0], "BLOCK_NOT_FOUND", f"Expected ValueError not-found rejection, got: {blk2_res}")
            self.assertIn("not found", blk2_res[1].lower())
            db.session.expire_all()
            self.assertIsNone(db.session.get(School, s2_id))
            self.assertEqual(StudentTermResult.query.filter_by(id=s2_tr_id).count(), 0)
        finally:
            if db.session.get(School, s2_id):
                SchoolService.delete_school(super_admin_id, s2_id, s2_name)



