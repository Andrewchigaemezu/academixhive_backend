from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import hashlib
import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.auth.auth_service import AuthService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_token_service import ReportCardTokenService
from app.services.result.scratch_card_service import ScratchCardService


class TestSchoolLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_school_lc")

        cls.test_hmac_secret = "test_school_lifecycle_hmac_secret_32b!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        cls.created_school_ids = []
        cls.created_user_ids = []
        cls.created_session_ids = []
        cls.created_term_ids = []
        cls.created_class_ids = []
        cls.created_config_ids = []
        cls.created_grading_band_ids = []
        cls.created_subject_ids = []
        cls.created_offering_ids = []
        cls.created_subject_assignment_ids = []
        cls.created_form_assignment_ids = []
        cls.created_student_ids = []
        cls.created_enrollment_ids = []
        cls.created_placement_ids = []
        cls.created_run_ids = []
        cls.created_card_ids = []

        # 2. Create SUPER_ADMIN owner and single-use access codes first
        cls.user_super_admin = User(
            full_name="Lifecycle Super Admin",
            email="superadmin_lifecycle@test.com",
            phone="08089999101",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        now = datetime.now(timezone.utc)
        cls.code_active_school = SchoolAccessCode(
            code_prefix="ACX-LC1",
            code_hash=hashlib.sha256(b"SCHOOL_LIFECYCLE_ACTIVE_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        cls.code_target_school = SchoolAccessCode(
            code_prefix="ACX-LC2",
            code_hash=hashlib.sha256(b"SCHOOL_LIFECYCLE_TARGET_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([cls.code_active_school, cls.code_target_school])
        db.session.flush()

        # 3. Create test schools
        cls.school_active = School(
            name="SchoolLifecycle Active Academy",
            email="active_school_lifecycle@test.com",
            phone="08081111001",
            address="1 Active Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.code_active_school.id,
            is_active=True,
        )
        cls.school_target = School(
            name="SchoolLifecycle Target Academy",
            email="target_school_lifecycle@test.com",
            phone="08081111002",
            address="2 Target Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.code_target_school.id,
            is_active=True,
        )
        db.session.add_all([cls.school_active, cls.school_target])
        db.session.flush()
        cls.created_school_ids = [cls.school_active.id, cls.school_target.id]

        # PRINCIPAL for target school
        cls.user_principal_target = User(
            full_name="Lifecycle Principal Target",
            email="principal_target_lifecycle@test.com",
            phone="08089999102",
            school_id=cls.school_target.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_target)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_target.id)
        db.session.add(UserRole(user_id=cls.user_principal_target.id, role_id=cls.role_principal.id, school_id=cls.school_target.id))

        # ICT_ADMIN for target school
        cls.user_ict_target = User(
            full_name="Lifecycle ICT Target",
            email="ict_target_lifecycle@test.com",
            phone="08089999103",
            school_id=cls.school_target.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_target)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_target.id)
        db.session.add(UserRole(user_id=cls.user_ict_target.id, role_id=cls.role_ict_admin.id, school_id=cls.school_target.id))

        # TEACHER for target school
        cls.user_teacher_target = User(
            full_name="Lifecycle Teacher Target",
            email="teacher_target_lifecycle@test.com",
            phone="08089999104",
            school_id=cls.school_target.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_target)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_target.id)
        db.session.add(UserRole(user_id=cls.user_teacher_target.id, role_id=cls.role_teacher.id, school_id=cls.school_target.id))

        # 4. Academic Structure for target school
        cls.session_target = AcademicSession(
            school_id=cls.school_target.id,
            name="2025/2026 Academic Session",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_target)
        db.session.flush()
        cls.created_session_ids.append(cls.session_target.id)

        cls.term_target = AcademicTerm(
            academic_session_id=cls.session_target.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_unpublished = AcademicTerm(
            academic_session_id=cls.session_target.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 10),
            is_active=False,
        )
        db.session.add_all([cls.term_target, cls.term_unpublished])
        db.session.flush()
        cls.created_term_ids.extend([cls.term_target.id, cls.term_unpublished.id])

        cls.class_target = SchoolClass(
            school_id=cls.school_target.id,
            academic_session_id=cls.session_target.id,
            level="SS1",
            arm="A",
        )
        db.session.add(cls.class_target)
        db.session.flush()
        cls.created_class_ids.append(cls.class_target.id)

        # Result configuration & grading bands
        cls.result_config = SchoolResultConfiguration(
            school_id=cls.school_target.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add(cls.result_config)
        cls.created_config_ids.append(cls.school_target.id)

        bands = [
            ResultGradingBand(school_id=cls.school_target.id, min_score=75, max_score=100, grade="A1", remark="Excellent", display_order=1),
            ResultGradingBand(school_id=cls.school_target.id, min_score=60, max_score=74, grade="B2", remark="Good", display_order=2),
            ResultGradingBand(school_id=cls.school_target.id, min_score=50, max_score=59, grade="C4", remark="Credit", display_order=3),
            ResultGradingBand(school_id=cls.school_target.id, min_score=0, max_score=49, grade="F9", remark="Fail", display_order=4),
        ]
        db.session.add_all(bands)
        db.session.flush()
        cls.created_grading_band_ids.extend([b.id for b in bands])

        # Subject & offering
        cls.subject_target = Subject(
            school_id=cls.school_target.id,
            name="Mathematics",
            code="MTH-LC",
            is_active=True,
        )
        db.session.add(cls.subject_target)
        db.session.flush()
        cls.created_subject_ids.append(cls.subject_target.id)

        cls.offering_target = ClassSubjectOffering(
            school_class_id=cls.class_target.id,
            subject_id=cls.subject_target.id,
            academic_term_id=cls.term_target.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_target)
        db.session.flush()
        cls.created_offering_ids.append(cls.offering_target.id)

        # Teaching assignments
        cls.subject_assign_target = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_target.id,
            subject_id=cls.subject_target.id,
            school_class_id=cls.class_target.id,
            academic_term_id=cls.term_target.id,
            is_active=True,
        )
        cls.form_assign_target = FormTeacherAssignment(
            teacher_id=cls.user_teacher_target.id,
            school_class_id=cls.class_target.id,
            academic_term_id=cls.term_target.id,
            is_portfolio=False,
            is_active=True,
        )
        db.session.add_all([cls.subject_assign_target, cls.form_assign_target])
        db.session.flush()
        cls.created_subject_assignment_ids.append(cls.subject_assign_target.id)
        cls.created_form_assignment_ids.append(cls.form_assign_target.id)

        # Student, enrollment, and placement
        cls.student_target = Student(
            school_id=cls.school_target.id,
            registration_number="REG/LC/001",
            first_name="Tunde",
            surname="Adeyemi",
            gender="Male",
            date_of_birth=date(2010, 1, 1),
            is_active=True,
        )
        db.session.add(cls.student_target)
        db.session.flush()
        cls.created_student_ids.append(cls.student_target.id)

        cls.enrollment_target = StudentEnrollment(
            student_id=cls.student_target.id,
            academic_session_id=cls.session_target.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(cls.enrollment_target)
        db.session.flush()
        cls.created_enrollment_ids.append(cls.enrollment_target.id)

        cls.placement_target = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_target.id,
            academic_term_id=cls.term_target.id,
            school_class_id=cls.class_target.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(cls.placement_target)
        db.session.flush()
        cls.created_placement_ids.append(cls.placement_target.id)

        # Published and Unpublished Computation Runs
        cls.run_published = ResultComputationRun(
            school_id=cls.school_target.id,
            academic_session_id=cls.session_target.id,
            academic_term_id=cls.term_target.id,
            school_class_id=cls.class_target.id,
            computation_version=1,
            divisor=1,
            student_count=1,
            computed_by=cls.user_principal_target.id,
            is_active=True,
            status=ResultComputationRun.STATUS_PUBLISHED,
            published_at=datetime.now(timezone.utc),
            published_by=cls.user_principal_target.id,
        )
        cls.run_unpublished = ResultComputationRun(
            school_id=cls.school_target.id,
            academic_session_id=cls.session_target.id,
            academic_term_id=cls.term_unpublished.id,
            school_class_id=cls.class_target.id,
            computation_version=1,
            divisor=1,
            student_count=1,
            computed_by=cls.user_principal_target.id,
            is_active=True,
            status=ResultComputationRun.STATUS_COMPUTED,
        )
        db.session.add_all([cls.run_published, cls.run_unpublished])
        db.session.flush()
        cls.created_run_ids.extend([cls.run_published.id, cls.run_unpublished.id])

        for b in bands:
            db.session.add(
                ResultComputationRunGradingBand(
                    computation_run_id=cls.run_published.id,
                    source_grading_band_id=b.id,
                    grade=b.grade,
                    min_score=b.min_score,
                    max_score=b.max_score,
                    remark=b.remark,
                    display_order=b.display_order,
                )
            )
        db.session.flush()

        cls.term_result_target = StudentTermResult(
            computation_run_id=cls.run_published.id,
            student_id=cls.student_target.id,
            student_enrollment_id=cls.enrollment_target.id,
            student_term_placement_id=cls.placement_target.id,
            total_score=85,
            divisor=1,
            average_score=Decimal("85.00"),
            position=1,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(cls.term_result_target)
        db.session.flush()

        cls.subj_result_target = StudentSubjectResult(
            student_term_result_id=cls.term_result_target.id,
            computation_run_id=cls.run_published.id,
            student_id=cls.student_target.id,
            class_subject_offering_id=cls.offering_target.id,
            subject_id=cls.subject_target.id,
            ca_score=35,
            exam_score=50,
            total_score=85,
            ca_weight=40,
            exam_weight=60,
            grade="A1",
            remark="Excellent",
        )
        db.session.add(cls.subj_result_target)
        db.session.flush()

        # Scratch Cards for verification tests
        cls.pin_valid = "123456789012"
        cls.card_valid = ScratchCard(
            school_id=cls.school_target.id,
            pin=cls.pin_valid,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(cls.pin_valid),
            academic_session_id=cls.session_target.id,
            academic_term_id=cls.term_target.id,
            school_class_id=cls.class_target.id,
            student_id=cls.student_target.id,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=cls.user_super_admin.id,
        )
        cls.pin_revoked = "987654321098"
        now = datetime.now(timezone.utc)
        cls.card_revoked = ScratchCard(
            school_id=cls.school_target.id,
            pin=cls.pin_revoked,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(cls.pin_revoked),
            academic_session_id=cls.session_target.id,
            academic_term_id=cls.term_target.id,
            school_class_id=cls.class_target.id,
            student_id=cls.student_target.id,
            status=ScratchCard.STATUS_REVOKED,
            created_at=now - timedelta(hours=1),
            revoked_at=now,
            created_by=cls.user_super_admin.id,
        )
        cls.pin_unpublished = "111222333444"
        cls.card_unpublished = ScratchCard(
            school_id=cls.school_target.id,
            pin=cls.pin_unpublished,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(cls.pin_unpublished),
            academic_session_id=cls.session_target.id,
            academic_term_id=cls.term_unpublished.id,
            school_class_id=cls.class_target.id,
            student_id=cls.student_target.id,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=cls.user_super_admin.id,
        )
        db.session.add_all([cls.card_valid, cls.card_revoked, cls.card_unpublished])
        db.session.flush()
        cls.created_card_ids.extend([cls.card_valid.id, cls.card_revoked.id, cls.card_unpublished.id])

        db.session.commit()

        # JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal = AuthService.create_access_token(user=cls.user_principal_target)
        cls.token_ict = AuthService.create_access_token(user=cls.user_ict_target)
        cls.token_teacher = AuthService.create_access_token(user=cls.user_teacher_target)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # =========================================================================
    # 1. School Deactivation & Reactivation by SUPER_ADMIN
    # =========================================================================

    def test_01_super_admin_deactivates_and_reactivates_school_service(self):
        """Super Admin can deactivate and reactivate school via SchoolService."""
        # Deactivate
        deactivated = SchoolService.deactivate_school(
            calling_user=self.user_super_admin,
            school_id=self.school_target.id,
        )
        self.assertFalse(deactivated.is_active)

        # Verify DB persistence
        fresh_school = db.session.get(School, self.school_target.id)
        self.assertFalse(fresh_school.is_active)

        # Reactivate
        reactivated = SchoolService.reactivate_school(
            calling_user=self.user_super_admin,
            school_id=self.school_target.id,
        )
        self.assertTrue(reactivated.is_active)

        fresh_school_reactivated = db.session.get(School, self.school_target.id)
        self.assertTrue(fresh_school_reactivated.is_active)

    def test_02_super_admin_deactivates_and_reactivates_school_endpoints(self):
        """Super Admin can deactivate and reactivate school via HTTP endpoints."""
        # POST /api/schools/<id>/deactivate
        resp_deact = self.client.post(
            f"/api/schools/{self.school_target.id}/deactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_deact.status_code, 200)
        data_deact = resp_deact.get_json()
        self.assertFalse(data_deact["is_active"])

        # POST /api/schools/<id>/reactivate
        resp_react = self.client.post(
            f"/api/schools/{self.school_target.id}/reactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_react.status_code, 200)
        data_react = resp_react.get_json()
        self.assertTrue(data_react["is_active"])

    # =========================================================================
    # 2. Non-Super-Admin Denied From Deactivation/Reactivation
    # =========================================================================

    def test_03_non_super_admin_denied_from_deactivation(self):
        """Principal, ICT Admin, and Teacher cannot deactivate a school (403)."""
        for token, role_name in [
            (self.token_principal, "Principal"),
            (self.token_ict, "ICT Admin"),
            (self.token_teacher, "Teacher"),
        ]:
            resp = self.client.post(
                f"/api/schools/{self.school_target.id}/deactivate",
                headers=self._headers(token),
            )
            self.assertEqual(resp.status_code, 403, f"{role_name} was not rejected with 403")

    def test_04_non_super_admin_denied_from_reactivation(self):
        """Principal, ICT Admin, and Teacher cannot reactivate a school (403)."""
        # Ensure school is deactivated first
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            for token, role_name in [
                (self.token_principal, "Principal"),
                (self.token_ict, "ICT Admin"),
                (self.token_teacher, "Teacher"),
            ]:
                resp = self.client.post(
                    f"/api/schools/{self.school_target.id}/reactivate",
                    headers=self._headers(token),
                )
                self.assertEqual(resp.status_code, 403, f"{role_name} was not rejected with 403")
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    # =========================================================================
    # 3. Input Validation on Deactivation / Reactivation
    # =========================================================================

    def test_05_deactivation_validation_invalid_and_missing_ids(self):
        """Deactivation rejects invalid, non-existent, and negative school IDs."""
        with self.assertRaises(ValueError):
            SchoolService.deactivate_school(self.user_super_admin, 0)

        with self.assertRaises(ValueError):
            SchoolService.deactivate_school(self.user_super_admin, -10)

        with self.assertRaises(ValueError):
            SchoolService.deactivate_school(self.user_super_admin, 9999999)

    def test_06_reactivation_validation_invalid_and_missing_ids(self):
        """Reactivation rejects invalid, non-existent, and negative school IDs."""
        with self.assertRaises(ValueError):
            SchoolService.reactivate_school(self.user_super_admin, 0)

        with self.assertRaises(ValueError):
            SchoolService.reactivate_school(self.user_super_admin, -10)

        with self.assertRaises(ValueError):
            SchoolService.reactivate_school(self.user_super_admin, 9999999)

    # =========================================================================
    # 4. User Status Independence (Account Status Preserved)
    # =========================================================================

    def test_07_school_deactivation_preserves_entity_is_active_statuses(self):
        """Deactivating school sets school.is_active=False but does not change User, Student, or Assignment is_active."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # Target school is inactive
            school = db.session.get(School, self.school_target.id)
            self.assertFalse(school.is_active)

            # Target users remain individually active
            principal = db.session.get(User, self.user_principal_target.id)
            self.assertTrue(principal.is_active)

            ict = db.session.get(User, self.user_ict_target.id)
            self.assertTrue(ict.is_active)

            teacher = db.session.get(User, self.user_teacher_target.id)
            self.assertTrue(teacher.is_active)

            # Target student remains active
            student = db.session.get(Student, self.student_target.id)
            self.assertTrue(student.is_active)

            # Target assignments remain active
            sa = db.session.get(SubjectTeacherAssignment, self.subject_assign_target.id)
            self.assertTrue(sa.is_active)

            fa = db.session.get(FormTeacherAssignment, self.form_assign_target.id)
            self.assertTrue(fa.is_active)
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

        # Confirm all remain active after reactivation
        self.assertTrue(db.session.get(User, self.user_principal_target.id).is_active)
        self.assertTrue(db.session.get(Student, self.student_target.id).is_active)
        self.assertTrue(db.session.get(SubjectTeacherAssignment, self.subject_assign_target.id).is_active)
        self.assertTrue(db.session.get(FormTeacherAssignment, self.form_assign_target.id).is_active)

    # =========================================================================
    # 5. Enforcement Across Authentication & School-Scoped Operations
    # =========================================================================

    def test_08_login_rejected_for_user_of_deactivated_school(self):
        """Login attempt by tenant user of deactivated school returns 403 SCHOOL_DEACTIVATED."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            resp = self.client.post(
                "/api/auth/login",
                json={
                    "email": self.user_principal_target.email,
                    "password": self.test_password,
                },
            )
            self.assertEqual(resp.status_code, 403)
            data = resp.get_json()
            self.assertEqual(data.get("code"), "SCHOOL_DEACTIVATED")
            self.assertIn("School has been deactivated", data.get("error", ""))
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_09_auth_me_rejected_for_user_of_deactivated_school(self):
        """GET /api/auth/me with token of deactivated school user returns 403 SCHOOL_DEACTIVATED."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            resp = self.client.get(
                "/api/auth/me",
                headers=self._headers(self.token_principal),
            )
            self.assertEqual(resp.status_code, 403)
            data = resp.get_json()
            self.assertEqual(data.get("code"), "SCHOOL_DEACTIVATED")
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_10_jwt_protected_requests_rejected_for_deactivated_school(self):
        """JWT-protected requests by tenant user of deactivated school return 403 SCHOOL_DEACTIVATED."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            resp = self.client.get(
                f"/api/schools/{self.school_target.id}",
                headers=self._headers(self.token_principal),
            )
            self.assertEqual(resp.status_code, 403)
            data = resp.get_json()
            self.assertEqual(data.get("code"), "SCHOOL_DEACTIVATED")
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_11_target_school_resolver_rejects_inactive_school_for_tenant_users(self):
        """TargetSchoolResolver rejects deactivated schools for tenant users."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            with self.assertRaises(PermissionError) as ctx:
                TargetSchoolResolver.resolve_target_school(
                    calling_user=self.user_principal_target,
                    explicit_school_id=self.school_target.id,
                )
            self.assertIn("School is deactivated", str(ctx.exception))

            with self.assertRaises(PermissionError) as ctx:
                TargetSchoolResolver.resolve_resource_school(
                    calling_user=self.user_principal_target,
                    resource_school_id=self.school_target.id,
                )
            self.assertIn("School is deactivated", str(ctx.exception))
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    # =========================================================================
    # 6. Continued Ability for SUPER_ADMIN to Manage/Reactivate Inactive School
    # =========================================================================

    def test_12_super_admin_can_view_and_reactivate_inactive_school(self):
        """Super Admin is not blocked from inspecting or reactivating a deactivated school."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # Super Admin can get school
            school = SchoolService.get_school(
                calling_user=self.user_super_admin,
                school_id=self.school_target.id,
            )
            self.assertEqual(school.id, self.school_target.id)
            self.assertFalse(school.is_active)

            # Super Admin can call GET /api/schools/<id>
            resp = self.client.get(
                f"/api/schools/{self.school_target.id}",
                headers=self._headers(self.token_super_admin),
            )
            self.assertEqual(resp.status_code, 200)
            self.assertFalse(resp.get_json()["is_active"])

            # Super Admin can resolve target and resource school
            resolved_target = TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_super_admin,
                explicit_school_id=self.school_target.id,
            )
            self.assertEqual(resolved_target.id, self.school_target.id)

            resolved_resource = TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_super_admin,
                resource_school_id=self.school_target.id,
            )
            self.assertEqual(resolved_resource.id, self.school_target.id)

            # Super Admin can reactivate
            reactivated = SchoolService.reactivate_school(
                calling_user=self.user_super_admin,
                school_id=self.school_target.id,
            )
            self.assertTrue(reactivated.is_active)
        finally:
            fresh = db.session.get(School, self.school_target.id)
            if not fresh.is_active:
                fresh.is_active = True
                db.session.commit()

    # =========================================================================
    # 7. Post-Reactivation Authentication & Access Restoration
    # =========================================================================

    def test_13_reactivation_restores_user_login_and_authenticated_access(self):
        """Reactivation restores login and authenticated access without recreating users or academic records."""
        principal_id = self.user_principal_target.id
        school_id = self.school_target.id
        student_id = self.student_target.id
        sa_id = self.subject_assign_target.id

        # 1. Deactivate
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # Login rejected while deactivated
            resp_fail = self.client.post(
                "/api/auth/login",
                json={
                    "email": self.user_principal_target.email,
                    "password": self.test_password,
                },
            )
            self.assertEqual(resp_fail.status_code, 403)
            self.assertEqual(resp_fail.get_json().get("code"), "SCHOOL_DEACTIVATED")

            # 2. Reactivate
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

            # 3. Login now succeeds
            resp_login = self.client.post(
                "/api/auth/login",
                json={
                    "email": self.user_principal_target.email,
                    "password": self.test_password,
                },
            )
            self.assertEqual(resp_login.status_code, 200)
            login_data = resp_login.get_json()
            new_token = login_data.get("access_token")
            self.assertIsNotNone(new_token)
            self.assertEqual(login_data["user"]["id"], principal_id)
            self.assertEqual(login_data["user"]["school"]["id"], school_id)

            # 4. Authenticated request succeeds with new token
            resp_me = self.client.get(
                "/api/auth/me",
                headers=self._headers(new_token),
            )
            self.assertEqual(resp_me.status_code, 200)
            me_data = resp_me.get_json()
            self.assertEqual(me_data["user"]["id"], principal_id)
            self.assertEqual(me_data["user"]["school"]["id"], school_id)

            # 5. Verify records were NOT recreated (IDs are strictly identical)
            db.session.expire_all()
            self.assertEqual(db.session.get(User, principal_id).id, principal_id)
            self.assertEqual(db.session.get(School, school_id).id, school_id)
            self.assertEqual(db.session.get(Student, student_id).id, student_id)
            self.assertEqual(db.session.get(SubjectTeacherAssignment, sa_id).id, sa_id)
        finally:
            fresh = db.session.get(School, self.school_target.id)
            if not fresh.is_active:
                fresh.is_active = True
                db.session.commit()

    # =========================================================================
    # 8. Preservation of Published Results for Deactivated Schools
    # =========================================================================

    def test_14_published_result_remains_accessible_for_deactivated_school(self):
        """Previously published results remain discoverable and redeemable while school is deactivated."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # 1. Discover published terms for deactivated school
            resp_terms = self.client.get(f"/api/public/schools/{self.school_target.id}/terms")
            self.assertEqual(resp_terms.status_code, 200)
            terms_data = resp_terms.get_json()
            self.assertIsInstance(terms_data, list)
            term_ids = [t["id"] for t in terms_data]
            self.assertIn(self.term_target.id, term_ids)
            self.assertNotIn(self.term_unpublished.id, term_ids)

            # 2. Discover published classes for deactivated school
            resp_classes = self.client.get(
                f"/api/public/schools/{self.school_target.id}/classes?academic_term_id={self.term_target.id}"
            )
            self.assertEqual(resp_classes.status_code, 200)
            classes_data = resp_classes.get_json()
            class_ids = [c["id"] for c in classes_data]
            self.assertIn(self.class_target.id, class_ids)

            # 3. Redeem valid scratch card for published result
            resp_redeem = self.client.post(
                "/api/public/results/redeem",
                json={
                    "school_id": self.school_target.id,
                    "academic_term_id": self.term_target.id,
                    "school_class_id": self.class_target.id,
                    "registration_number": self.student_target.registration_number,
                    "pin": self.pin_valid,
                },
            )
            self.assertEqual(resp_redeem.status_code, 200)
            redeem_data = resp_redeem.get_json()
            self.assertIn("report_card", redeem_data)
            self.assertIn("download_token", redeem_data)
            self.assertIn("download_url", redeem_data)
            self.assertEqual(
                redeem_data["report_card"]["student"]["registration_number"],
                self.student_target.registration_number,
            )

            # Reusable card stays ACTIVE and increments usage_count in DB
            db.session.expire_all()
            card = db.session.get(ScratchCard, self.card_valid.id)
            self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
            self.assertGreaterEqual(card.usage_count, 1)
            self.assertIsNotNone(card.first_used_at)
            self.assertIsNotNone(card.last_used_at)
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_15_report_card_pdf_downloadable_for_deactivated_school(self):
        """Report card PDF remains retrievable using valid download token while school is deactivated."""
        download_token = ReportCardTokenService.create_download_token(
            school_id=self.school_target.id,
            student_id=self.student_target.id,
            school_class_id=self.class_target.id,
            academic_session_id=self.session_target.id,
            academic_term_id=self.term_target.id,
            student_term_result_id=self.term_result_target.id,
            scratch_card_id=self.card_valid.id,
        )

        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            resp_pdf = self.client.get(
                "/api/public/results/report-cards/download",
                headers={"Authorization": f"Bearer {download_token}"},
            )
            self.assertEqual(resp_pdf.status_code, 200)
            self.assertEqual(resp_pdf.headers.get("Content-Type"), "application/pdf")
            self.assertIn("attachment", resp_pdf.headers.get("Content-Disposition", ""))
            self.assertTrue(resp_pdf.data.startswith(b"%PDF"))
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_16_unpublished_result_remains_inaccessible_for_deactivated_school(self):
        """Unpublished results cannot be redeemed or discovered even with a valid pin."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # Term listing does not include unpublished term
            resp_terms = self.client.get(f"/api/public/schools/{self.school_target.id}/terms")
            self.assertEqual(resp_terms.status_code, 200)
            term_ids = [t["id"] for t in resp_terms.get_json()]
            self.assertNotIn(self.term_unpublished.id, term_ids)

            # Class listing for unpublished term returns empty list
            resp_classes = self.client.get(
                f"/api/public/schools/{self.school_target.id}/classes?academic_term_id={self.term_unpublished.id}"
            )
            self.assertEqual(resp_classes.status_code, 200)
            self.assertEqual(resp_classes.get_json(), [])

            # Redemption for unpublished result is rejected
            resp_redeem = self.client.post(
                "/api/public/results/redeem",
                json={
                    "school_id": self.school_target.id,
                    "academic_term_id": self.term_unpublished.id,
                    "school_class_id": self.class_target.id,
                    "registration_number": self.student_target.registration_number,
                    "pin": self.pin_unpublished,
                },
            )
            self.assertEqual(resp_redeem.status_code, 400)
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_17_invalid_and_revoked_scratch_cards_rejected_for_deactivated_school(self):
        """Invalid PINs, revoked cards, and tampered download tokens continue to be rejected."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # 1. Revoked scratch card rejected
            resp_revoked = self.client.post(
                "/api/public/results/redeem",
                json={
                    "school_id": self.school_target.id,
                    "academic_term_id": self.term_target.id,
                    "school_class_id": self.class_target.id,
                    "registration_number": self.student_target.registration_number,
                    "pin": self.pin_revoked,
                },
            )
            self.assertEqual(resp_revoked.status_code, 400)
            self.assertEqual(resp_revoked.get_json().get("error"), PublicResultService.GENERIC_REDEMPTION_ERROR)

            # 2. Non-existent / invalid PIN rejected
            resp_bad_pin = self.client.post(
                "/api/public/results/redeem",
                json={
                    "school_id": self.school_target.id,
                    "academic_term_id": self.term_target.id,
                    "school_class_id": self.class_target.id,
                    "registration_number": self.student_target.registration_number,
                    "pin": "000000000000",
                },
            )
            self.assertEqual(resp_bad_pin.status_code, 400)
            self.assertEqual(resp_bad_pin.get_json().get("error"), PublicResultService.GENERIC_REDEMPTION_ERROR)

            # 3. Tampered / invalid download token rejected
            resp_bad_token = self.client.get(
                "/api/public/results/report-cards/download",
                headers={"Authorization": "Bearer invalid.token.payload"},
            )
            self.assertEqual(resp_bad_token.status_code, 401)
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_18_authenticated_school_operations_remain_blocked_while_deactivated(self):
        """School-scoped academic operations remain strictly blocked while school is deactivated."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            # Principal cannot list students
            resp_students = self.client.get(
                "/api/academic/students",
                headers=self._headers(self.token_principal),
            )
            self.assertEqual(resp_students.status_code, 403)
            self.assertEqual(resp_students.get_json().get("code"), "SCHOOL_DEACTIVATED")

            # Teacher cannot view score sheets
            resp_scores = self.client.get(
                f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_target.id}",
                headers=self._headers(self.token_teacher),
            )
            self.assertEqual(resp_scores.status_code, 403)
            self.assertEqual(resp_scores.get_json().get("code"), "SCHOOL_DEACTIVATED")
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

    def test_19_deactivated_school_excluded_from_public_school_discovery(self):
        """Deactivated schools are excluded from general public dropdown discovery."""
        SchoolService.deactivate_school(self.user_super_admin, self.school_target.id)
        try:
            resp = self.client.get("/api/public/schools")
            self.assertEqual(resp.status_code, 200)
            schools_data = resp.get_json()
            school_ids = [s["id"] for s in schools_data]
            self.assertNotIn(self.school_target.id, school_ids)
            self.assertIn(self.school_active.id, school_ids)
        finally:
            SchoolService.reactivate_school(self.user_super_admin, self.school_target.id)

        # Once reactivated, target school appears in public discovery again
        resp_after = self.client.get("/api/public/schools")
        self.assertEqual(resp_after.status_code, 200)
        school_ids_after = [s["id"] for s in resp_after.get_json()]
        self.assertIn(self.school_target.id, school_ids_after)
