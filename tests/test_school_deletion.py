from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import json
import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import patch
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
from app.services.auth.auth_service import AuthService
from app.services.result.public_result_service import PublicResultService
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

        # 2. Control school (must NEVER be deleted)
        cls.school_control = School(
            name="Deletion Control Academy",
            email="control_deletion_school@test.com",
            phone="08091111001",
            address="1 Control Way",
            is_active=True,
        )
        db.session.add(cls.school_control)
        db.session.flush()

        # 3. Super Admin user (global, school_id=None)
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
        cls.school_control.owner_id = cls.user_super_admin.id
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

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

    def _create_populated_test_school(self, suffix: str) -> dict:
        """
        Creates a test-owned School with instances across all 29 entities.
        Returns a dict containing references and IDs.
        """
        hashed_password = generate_password_hash(self.test_password)
        now = datetime.now(timezone.utc)
        today = date.today()

        # 1. School
        school = School(
            name=f"Permanent Deletion Target {suffix}",
            email=f"del_target_{suffix}@test.com",
            phone=f"080{suffix[:8]}",
            address=f"{suffix} Deletion Blvd",
            is_active=True,
        )
        db.session.add(school)
        db.session.flush()
        school.owner_id = self.user_super_admin.id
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
            academic_session_id=session.id,
            academic_term_id=term.id,
            pin_hash=ScratchCardService.hash_pin(pin_raw),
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

        # 15. Platform SchoolRegistrationApplication (linked to this school and principal)
        reg_app = SchoolRegistrationApplication(
            school_name=school.name,
            school_email=f"app_{suffix}@test.com",
            school_phone="08012345678",
            school_address="123 App Road",
            applicant_name=f"Applicant {suffix}",
            applicant_email=f"applicant_{suffix}@test.com",
            applicant_phone="08087654321",
            status=SchoolRegistrationApplication.STATUS_APPROVED,
            created_school_id=school.id,
            created_principal_id=user_p.id,
            reviewed_by_user_id=self.user_super_admin.id,
            reviewed_at=now,
        )
        db.session.add(reg_app)
        db.session.flush()
        self.created_reg_app_ids.append(reg_app.id)

        db.session.commit()

        return {
            "school_id": school.id,
            "school_name": school.name,
            "user_ids": [user_p.id, user_ict.id, user_t.id],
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
            "reg_app_id": reg_app.id,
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

    def test_06_preservation_of_platform_registration_applications(self):
        """Platform registration applications are PRESERVED with foreign keys nullified."""
        data = self._create_populated_test_school("reg_preserv")
        school_id = data["school_id"]
        school_name = data["school_name"]
        reg_app_id = data["reg_app_id"]

        SchoolService.delete_school(self.user_super_admin, school_id, school_name)

        db.session.expire_all()

        # The registration application row MUST still exist
        reg_app = db.session.get(SchoolRegistrationApplication, reg_app_id)
        self.assertIsNotNone(reg_app, "SchoolRegistrationApplication was unexpectedly deleted!")
        self.assertEqual(reg_app.school_name, school_name)
        # Foreign keys nullified cleanly
        self.assertIsNone(reg_app.created_school_id)
        self.assertIsNone(reg_app.created_principal_id)
        # Platform audit history remains
        self.assertEqual(reg_app.reviewed_by_user_id, self.user_super_admin.id)

        # Cleanup the test application
        db.session.delete(reg_app)
        db.session.commit()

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
        school = School(
            name="Bare Deletion Target Test",
            email="bare_del_target@test.com",
            phone="08099881122",
            address="100 Bare School Way",
            is_active=True,
            owner_id=self.user_super_admin.id,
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
        school = School(
            name="Partial Entity Deletion Target",
            email="partial_del_target@test.com",
            phone="08099881133",
            address="101 Partial School Way",
            is_active=True,
            owner_id=self.user_super_admin.id,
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


