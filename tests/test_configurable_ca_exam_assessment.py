import csv
import io
import threading
import unittest
from datetime import date
from unittest.mock import patch

import openpyxl
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.auth.auth_service import AuthService
from tests.test_schema_isolation_helper import create_test_school
from app.services.result.scratch_card_service import ScratchCardService
from app.services.result.report_card_pdf_service import ReportCardPdfService
from app.services.result.report_export_service import ReportExportService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.result_configuration_service import ResultConfigurationService
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema


STANDARD_BANDS = [
    {"grade": "A", "min_score": 70, "max_score": 100, "remark": "Excellent", "display_order": 1},
    {"grade": "B", "min_score": 60, "max_score": 69, "remark": "Very Good", "display_order": 2},
    {"grade": "C", "min_score": 50, "max_score": 59, "remark": "Good", "display_order": 3},
    {"grade": "D", "min_score": 45, "max_score": 49, "remark": "Pass", "display_order": 4},
    {"grade": "F", "min_score": 0, "max_score": 44, "remark": "Fail", "display_order": 5},
]


class TestConfigurableCaExamAssessment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_cfg_ca_exam")
        hashed_password = generate_password_hash("ConfigurablePass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from isolated schema.")

        required_perms = {
            "manage_result_settings": [cls.role_super_admin, cls.role_principal],
            "enter_scores": [cls.role_teacher],
            "edit_scores": [cls.role_teacher],
            "view_score_history": [cls.role_principal, cls.role_teacher],
            "compute_results": [cls.role_principal, cls.role_ict_admin],
            "publish_results": [cls.role_principal],
            "unlock_results": [cls.role_principal],
            "view_master_sheets": [cls.role_principal],
            "view_broadsheets": [cls.role_principal],
        }
        for perm_name, roles in required_perms.items():
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=f"Test permission {perm_name}")
                db.session.add(perm)
                db.session.flush()
            for r in roles:
                if not RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first():
                    db.session.add(RolePermission(role_id=r.id, permission_id=perm.id))
        db.session.flush()

        cls.user_super_admin = User(
            full_name="Platform Super Admin",
            email="super_cfg@academixhive.test",
            phone="08020000001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None)
        )

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Configurable CA Exam Academy A",
            email="cfg_a@academixhive.test",
            phone="08010000001",
            address="1 Assessment Way, Lagos",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Configurable CA Exam Academy B",
            email="cfg_b@academixhive.test",
            phone="08010000002",
            address="2 Assessment Way, Abuja",
        )

        cls.user_principal_a = User(
            full_name="Principal Alpha",
            email="principal_a_cfg@academixhive.test",
            phone="08020000002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="Teacher Alpha",
            email="teacher_a_cfg@academixhive.test",
            phone="08020000003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Principal Beta",
            email="principal_b_cfg@academixhive.test",
            phone="08020000004",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_b = User(
            full_name="Teacher Beta",
            email="teacher_b_cfg@academixhive.test",
            phone="08020000005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_teacher_a,
            cls.user_principal_b,
            cls.user_teacher_b,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
            UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
        ])
        db.session.flush()

        # Academic structure for School A and School B
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id, name="2025/2026", start_date=date(2025, 9, 1), end_date=date(2026, 7, 31), is_active=True
        )
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id, name="2025/2026", start_date=date(2025, 9, 1), end_date=date(2026, 7, 31), is_active=True
        )
        db.session.add_all([cls.session_a, cls.session_b])
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.term_b])
        db.session.flush()

        cls.class_a = SchoolClass(
            school_id=cls.school_a.id, academic_session_id=cls.session_a.id, level="SS1", arm="A"
        )
        cls.class_b = SchoolClass(
            school_id=cls.school_b.id, academic_session_id=cls.session_b.id, level="SS1", arm="A"
        )
        db.session.add_all([cls.class_a, cls.class_b])
        db.session.flush()

        cls.subj_math_a = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH", is_active=True)
        cls.subj_math_b = Subject(school_id=cls.school_b.id, name="Mathematics", code="MTH", is_active=True)
        db.session.add_all([cls.subj_math_a, cls.subj_math_b])
        db.session.flush()

        cls.offering_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subj_math_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_b = ClassSubjectOffering(
            school_class_id=cls.class_b.id,
            subject_id=cls.subj_math_b.id,
            academic_term_id=cls.term_b.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([cls.offering_a, cls.offering_b])
        db.session.flush()

        db.session.add_all([
            SubjectTeacherAssignment(
                teacher_id=cls.user_teacher_a.id,
                school_class_id=cls.class_a.id,
                subject_id=cls.subj_math_a.id,
                academic_term_id=cls.term_a.id,
                is_active=True,
            ),
            SubjectTeacherAssignment(
                teacher_id=cls.user_teacher_b.id,
                school_class_id=cls.class_b.id,
                subject_id=cls.subj_math_b.id,
                academic_term_id=cls.term_b.id,
                is_active=True,
            ),
        ])
        db.session.flush()

        cls.student_a1 = Student(
            school_id=cls.school_a.id,
            registration_number="CFG/A/001",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 5, 1),
            is_active=True,
        )
        cls.student_a2 = Student(
            school_id=cls.school_a.id,
            registration_number="CFG/A/002",
            surname="Musa",
            first_name="Zainab",
            gender="Female",
            date_of_birth=date(2011, 6, 1),
            is_active=True,
        )
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="CFG/B/001",
            surname="Adeyemi",
            first_name="Tunde",
            gender="Male",
            date_of_birth=date(2011, 7, 1),
            is_active=True,
        )
        db.session.add_all([cls.student_a1, cls.student_a2, cls.student_b1])
        db.session.flush()

        enr_a1 = StudentEnrollment(
            student_id=cls.student_a1.id, academic_session_id=cls.session_a.id, enrollment_date=date(2025, 9, 1), status="active"
        )
        enr_a2 = StudentEnrollment(
            student_id=cls.student_a2.id, academic_session_id=cls.session_a.id, enrollment_date=date(2025, 9, 1), status="active"
        )
        enr_b1 = StudentEnrollment(
            student_id=cls.student_b1.id, academic_session_id=cls.session_b.id, enrollment_date=date(2025, 9, 1), status="active"
        )
        db.session.add_all([enr_a1, enr_a2, enr_b1])
        db.session.flush()

        db.session.add_all([
            StudentTermPlacement(
                student_enrollment_id=enr_a1.id, school_class_id=cls.class_a.id, academic_term_id=cls.term_a.id, placement_date=date(2025, 9, 1), is_current=True
            ),
            StudentTermPlacement(
                student_enrollment_id=enr_a2.id, school_class_id=cls.class_a.id, academic_term_id=cls.term_a.id, placement_date=date(2025, 9, 1), is_current=True
            ),
            StudentTermPlacement(
                student_enrollment_id=enr_b1.id, school_class_id=cls.class_b.id, academic_term_id=cls.term_b.id, placement_date=date(2025, 9, 1), is_current=True
            ),
        ])
        db.session.commit()

        cls.client = cls.app.test_client()
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
        cls.token_teacher_b = AuthService.create_access_token(user=cls.user_teacher_b)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        self._reset_assessment_state()

    def tearDown(self):
        db.session.rollback()

    def _reset_assessment_state(self):
        from app.models.result_computation_run import ResultComputationRun
        from app.models.result_grading_band import ResultGradingBand

        ScratchCard.query.delete(synchronize_session=False)
        StudentSubjectResult.query.delete(synchronize_session=False)
        StudentTermResult.query.delete(synchronize_session=False)
        ResultComputationRun.query.delete(synchronize_session=False)
        StudentSubjectScoreAudit.query.delete(synchronize_session=False)
        StudentSubjectScore.query.delete(synchronize_session=False)
        ResultGradingBand.query.delete(synchronize_session=False)
        SchoolResultConfiguration.query.delete(synchronize_session=False)
        db.session.commit()

    def _headers(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. System default fallback (40/60) without saved school configuration
    # =========================================================================

    def test_01_system_default_weights_when_school_has_no_configuration(self):
        """Unconfigured schools automatically use CA=40, Exam=60 across GET, score entry, and computation."""
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (40, 60))

        # GET /api/academic/result-configuration returns 40/60 system defaults
        res_get = self.client.get(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_get.status_code, 200)
        cfg_data = res_get.get_json()
        self.assertFalse(cfg_data["is_configured"])
        self.assertEqual(cfg_data["ca_weight"], 40)
        self.assertEqual(cfg_data["exam_weight"], 60)
        self.assertEqual(cfg_data["total_weight"], 100)
        self.assertEqual(cfg_data["weight_source"], "system_default")
        self.assertTrue(cfg_data["is_using_default_weights"])
        self.assertNotIn("test_weight", cfg_data)

        # Score entry respects default 40/60 caps even with no SchoolResultConfiguration row
        res_bad_ca = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 41,
                "exam_score": 50,
            },
        )
        self.assertEqual(res_bad_ca.status_code, 400)
        self.assertIn("ca_score must be between 0 and 40", res_bad_ca.get_json()["error"])

        res_bad_exam = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 30,
                "exam_score": 61,
            },
        )
        self.assertEqual(res_bad_exam.status_code, 400)
        self.assertIn("exam_score must be between 0 and 60", res_bad_exam.get_json()["error"])

        res_ok = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 40,
                "exam_score": 60,
            },
        )
        self.assertEqual(res_ok.status_code, 201)
        self.assertEqual(res_ok.get_json()["total"], 100)

        # Grading bands seeded without SchoolResultConfiguration computes with 40/60 defaults
        from app.models.result_grading_band import ResultGradingBand

        for band_payload in STANDARD_BANDS:
            db.session.add(ResultGradingBand(school_id=self.school_a.id, **band_payload))
        db.session.commit()

        self.assertIsNone(SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id).first())
        comp_res = self.client.post(
            "/api/results/compute",
            headers=self._headers(self.token_principal_a),
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a.id,
                "school_class_id": self.class_a.id,
            },
        )
        self.assertEqual(comp_res.status_code, 201)
        run_id = comp_res.get_json()["id"]
        sr = StudentSubjectResult.query.filter_by(computation_run_id=run_id, student_id=self.student_a1.id).first()
        self.assertEqual(sr.ca_weight, 40)
        self.assertEqual(sr.exam_weight, 60)
        self.assertEqual(sr.total_score, 100)

    def test_02_initial_configuration_without_weights_uses_40_60_default(self):
        """POST /api/academic/result-configuration without explicit weights saves 40/60."""
        res = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"bands": STANDARD_BANDS},
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertTrue(data["is_configured"])
        self.assertEqual(data["ca_weight"], 40)
        self.assertEqual(data["exam_weight"], 60)
        self.assertEqual(data["weight_source"], "school")
        self.assertFalse(data["is_using_default_weights"])

    # =========================================================================
    # 2. Custom school-specific valid weight splits
    # =========================================================================

    def test_03_custom_valid_ca_exam_configurations(self):
        """Valid school configurations (80/20, 30/70, 50/50, 40/60, 1/99, 99/1) persist accurately."""
        res_init = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 80, "exam_weight": 20, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_init.status_code, 201)
        self.assertEqual(res_init.get_json()["ca_weight"], 80)
        self.assertEqual(res_init.get_json()["exam_weight"], 20)

        for ca_w, exam_w in [(30, 70), (50, 50), (40, 60), (1, 99), (99, 1)]:
            res_sync = self.client.post(
                "/api/academic/result-configuration/sync",
                headers=self._headers(self.token_principal_a),
                json={"ca_weight": ca_w, "exam_weight": exam_w, "bands": STANDARD_BANDS},
            )
            self.assertEqual(res_sync.status_code, 200, f"Failed for {ca_w}/{exam_w}: {res_sync.get_json()}")
            payload = res_sync.get_json()
            self.assertEqual(payload["ca_weight"], ca_w)
            self.assertEqual(payload["exam_weight"], exam_w)
            self.assertEqual(payload["total_weight"], 100)
            self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (ca_w, exam_w))

    # =========================================================================
    # 3. Invalid configurations rejected
    # =========================================================================

    def test_04_invalid_weight_configurations_rejected(self):
        """Rejects sums != 100, <=0, >=100, missing pair, booleans, floats, strings, and test_weight."""
        invalid_payloads = [
            {"ca_weight": 60, "exam_weight": 60, "bands": STANDARD_BANDS},
            {"ca_weight": 30, "exam_weight": 60, "bands": STANDARD_BANDS},
            {"ca_weight": 0, "exam_weight": 100, "bands": STANDARD_BANDS},
            {"ca_weight": 100, "exam_weight": 0, "bands": STANDARD_BANDS},
            {"ca_weight": -10, "exam_weight": 110, "bands": STANDARD_BANDS},
            {"ca_weight": 40, "bands": STANDARD_BANDS},
            {"exam_weight": 60, "bands": STANDARD_BANDS},
            {"ca_weight": 40.5, "exam_weight": 59.5, "bands": STANDARD_BANDS},
            {"ca_weight": True, "exam_weight": 99, "bands": STANDARD_BANDS},
            {"ca_weight": "40", "exam_weight": "60", "bands": STANDARD_BANDS},
            {"ca_weight": None, "exam_weight": None, "bands": STANDARD_BANDS},
            {"ca_weight": 30, "test_weight": 20, "exam_weight": 50, "bands": STANDARD_BANDS},
        ]
        for bad in invalid_payloads:
            res = self.client.post(
                "/api/academic/result-configuration",
                headers=self._headers(self.token_principal_a),
                json=bad,
            )
            self.assertEqual(res.status_code, 400, f"Expected 400 for {bad}, got {res.status_code}")

        # Sync rejects the same invalid shapes after configuration exists
        res_ok = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 40, "exam_weight": 60, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_ok.status_code, 201)

        for bad in invalid_payloads:
            res_sync = self.client.post(
                "/api/academic/result-configuration/sync",
                headers=self._headers(self.token_principal_a),
                json=bad,
            )
            self.assertEqual(res_sync.status_code, 400, f"Sync expected 400 for {bad}")

    # =========================================================================
    # 4. Score entry validation, rejection of test_score, multi-tenant caps & bulk atomicity
    # =========================================================================

    def test_05_score_entry_enforces_school_weights_rejects_test_score_and_rolls_back_bulk(self):
        """Each school enforces its own CA/Exam limits; test_score rejected; bulk invalid rolls back cleanly."""
        self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 80, "exam_weight": 20, "bands": STANDARD_BANDS},
        )
        self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 30, "exam_weight": 70, "bands": STANDARD_BANDS},
        )

        # test_score rejected on create, update, bulk
        res_test_create = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 50,
                "test_score": 10,
                "exam_score": 20,
            },
        )
        self.assertEqual(res_test_create.status_code, 400)
        self.assertIn("test_score", res_test_create.get_json()["error"])

        # School A accepts 75 CA / 20 Exam
        res_a_ok = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 75,
                "exam_score": 20,
            },
        )
        self.assertEqual(res_a_ok.status_code, 201)
        score_a_id = res_a_ok.get_json()["id"]
        self.assertEqual(res_a_ok.get_json()["total"], 95)
        self.assertNotIn("test_score", res_a_ok.get_json())

        # School A rejects exam > 20 on update and test_score on update
        res_test_upd = self.client.patch(
            f"/api/student-subject-scores/{score_a_id}",
            headers=self._headers(self.token_teacher_a),
            json={"test_score": 5},
        )
        self.assertEqual(res_test_upd.status_code, 400)

        res_cap_upd = self.client.patch(
            f"/api/student-subject-scores/{score_a_id}",
            headers=self._headers(self.token_teacher_a),
            json={"exam_score": 21},
        )
        self.assertEqual(res_cap_upd.status_code, 400)

        # School B (30/70) rejects ca_score=35 while School A allows 75
        res_b_bad = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_b),
            json={
                "student_id": self.student_b1.id,
                "class_subject_offering_id": self.offering_b.id,
                "ca_score": 35,
                "exam_score": 60,
            },
        )
        self.assertEqual(res_b_bad.status_code, 400)
        self.assertIn("ca_score must be between 0 and 30", res_b_bad.get_json()["error"])

        # Atomic bulk failure when one row exceeds 80/20
        audit_count_before = StudentSubjectScoreAudit.query.count()
        res_bulk_fail = self.client.post(
            "/api/student-subject-scores/bulk",
            headers=self._headers(self.token_teacher_a),
            json={
                "class_subject_offering_id": self.offering_a.id,
                "scores": [
                    {"student_id": self.student_a1.id, "ca_score": 60, "exam_score": 15},
                    {"student_id": self.student_a2.id, "ca_score": 81, "exam_score": 10},
                ],
            },
        )
        self.assertEqual(res_bulk_fail.status_code, 400)
        self.assertEqual(db.session.get(StudentSubjectScore, score_a_id).ca_score, 75)
        self.assertIsNone(
            StudentSubjectScore.query.filter_by(student_id=self.student_a2.id).first()
        )
        self.assertEqual(StudentSubjectScoreAudit.query.count(), audit_count_before)

        # Audit history omits test_score fields
        hist_res = self.client.get(
            f"/api/student-subject-score-history/{score_a_id}",
            headers=self._headers(self.token_teacher_a),
        )
        self.assertEqual(hist_res.status_code, 200)
        hist_item = hist_res.get_json()["history"][0]
        self.assertNotIn("old_test_score", hist_item)
        self.assertNotIn("new_test_score", hist_item)

    # =========================================================================
    # 5. Weight-reduction protection & Historical computation snapshot preservation
    # =========================================================================

    def test_06_weight_reduction_blocked_for_unfinalized_scores_and_historical_snapshots_preserved(self):
        """Lowering weights rejects conflicting unfinalized scores; changing weights after computation preserves past run weights."""
        self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 80, "exam_weight": 20, "bands": STANDARD_BANDS},
        )
        self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 72,
                "exam_score": 18,
            },
        )

        # Reducing ca_weight from 80 to 40 while unfinalized raw score has ca=72 is rejected
        res_conflict = self.client.post(
            "/api/academic/result-configuration/sync",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 40, "exam_weight": 60, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_conflict.status_code, 400)
        self.assertIn("exceed these limits", res_conflict.get_json()["error"].lower())

        # Compute & publish run (now raw score is finalized by active COMPUTED/PUBLISHED run)
        res_comp = self.client.post(
            "/api/results/compute",
            headers=self._headers(self.token_principal_a),
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a.id,
                "school_class_id": self.class_a.id,
            },
        )
        self.assertEqual(res_comp.status_code, 201)
        run_id = res_comp.get_json()["id"]
        res_pub = self.client.post(
            f"/api/results/runs/{run_id}/publish",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_pub.status_code, 200)

        # Now changing school configuration to 30/70 succeeds AND preserves published run snapshot (80/20)
        res_sync_ok = self.client.post(
            "/api/academic/result-configuration/sync",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 30, "exam_weight": 70, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_sync_ok.status_code, 200)
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (30, 70))

        sr = StudentSubjectResult.query.filter_by(computation_run_id=run_id, student_id=self.student_a1.id).first()
        self.assertEqual(sr.ca_score, 72)
        self.assertEqual(sr.exam_score, 18)
        self.assertEqual(sr.total_score, 90)
        self.assertEqual(sr.ca_weight, 80)
        self.assertEqual(sr.exam_weight, 20)

    # =========================================================================
    # 6. Reports, Exports, PDF, and Public Scratch-Card Verification
    # =========================================================================

    def test_07_reports_exports_pdf_and_public_result_reflect_configured_weights(self):
        """MasterSheet, Broadsheet, CSV, XLSX, PDF, and PublicResult omit Test and display exact weights."""
        self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 50, "exam_weight": 50, "bands": STANDARD_BANDS},
        )
        self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_a),
            json={
                "student_id": self.student_a1.id,
                "class_subject_offering_id": self.offering_a.id,
                "ca_score": 45,
                "exam_score": 42,
            },
        )
        res_comp = self.client.post(
            "/api/results/compute",
            headers=self._headers(self.token_principal_a),
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a.id,
                "school_class_id": self.class_a.id,
            },
        )
        self.assertEqual(res_comp.status_code, 201)
        run_id = res_comp.get_json()["id"]
        res_pub = self.client.post(
            f"/api/results/runs/{run_id}/publish",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_pub.status_code, 200)

        # Complete Scratch Card coverage required for reports, exports, and public redemption
        raw_pin = "998877665544"
        other_pin = ScratchCardService.generate_pin()
        for stu_id, stu_pin in (
            (self.student_a1.id, raw_pin),
            (self.student_a2.id, other_pin),
        ):
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=stu_id,
                school_class_id=self.class_a.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a.id,
                pin=stu_pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(stu_pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))
        db.session.commit()

        # Master sheet JSON
        ms_res = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a.id}&academic_term_id={self.term_a.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(ms_res.status_code, 200)
        ms_json = ms_res.get_json()
        self.assertEqual(ms_json["run"]["ca_weight"], 50)
        self.assertEqual(ms_json["run"]["exam_weight"], 50)
        stu_res = next(s for s in ms_json["students"] if s["student_id"] == self.student_a1.id)
        subj_entry = stu_res["subject_results"][0]
        self.assertEqual(subj_entry["ca_score"], 45)
        self.assertEqual(subj_entry["exam_score"], 42)
        self.assertEqual(subj_entry["total_score"], 87)
        self.assertEqual(subj_entry["ca_weight"], 50)
        self.assertEqual(subj_entry["exam_weight"], 50)
        self.assertNotIn("test_score", subj_entry)

        # Master sheet CSV & XLSX exports
        csv_text = ReportExportService.generate_master_sheet_csv(ms_json).decode("utf-8-sig")
        csv_rows = [r for r in csv.reader(io.StringIO(csv_text)) if r and not r[0].startswith("#")]
        self.assertIn("Mathematics (MTH) CA (50)", csv_rows[0])
        self.assertIn("Mathematics (MTH) Exam (50)", csv_rows[0])
        self.assertNotIn("Mathematics (MTH) Test", csv_rows[0])

        xlsx_bytes = ReportExportService.generate_master_sheet_xlsx(ms_json)
        wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
        ws = wb["Master Sheet"]
        self.assertEqual(ws.cell(row=7, column=5).value, "CA (50)")
        self.assertEqual(ws.cell(row=7, column=6).value, "Exam (50)")
        self.assertEqual(ws.cell(row=7, column=7).value, "Total (100)")

        # Broadsheet full JSON
        bs_res = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a.id}&academic_term_id={self.term_a.id}&detail_level=full",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(bs_res.status_code, 200)
        bs_json = bs_res.get_json()
        self.assertEqual(bs_json["run"]["ca_weight"], 50)
        self.assertEqual(bs_json["run"]["exam_weight"], 50)
        bs_row = next(r for r in bs_json["rows"] if r["student_id"] == self.student_a1.id)
        bs_subj = bs_row["scores"][str(self.subj_math_a.id)]
        self.assertNotIn("test_score", bs_subj)
        self.assertEqual(bs_subj["ca_weight"], 50)

        # Public scratch-card check & PDF report card
        pub_res = self.client.post(
            "/api/public/results/redeem",
            json={
                "school_id": self.school_a.id,
                "academic_term_id": self.term_a.id,
                "school_class_id": self.class_a.id,
                "registration_number": self.student_a1.registration_number,
                "pin": raw_pin,
            },
        )
        self.assertEqual(pub_res.status_code, 200)
        pub_data = pub_res.get_json()
        report_card = pub_data["report_card"]
        pub_subj = report_card["subjects"][0]
        self.assertEqual(pub_subj["ca_score"], 45)
        self.assertEqual(pub_subj["exam_score"], 42)
        self.assertEqual(pub_subj["ca_weight"], 50)
        self.assertEqual(pub_subj["exam_weight"], 50)
        self.assertNotIn("test_score", pub_subj)
        self.assertNotIn("test_weight", pub_subj)

        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(report_card)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        dl_res = self.client.get(
            "/api/public/results/report-cards/download",
            headers=self._headers(pub_data["download_token"]),
        )
        self.assertEqual(dl_res.status_code, 200)
        self.assertTrue(dl_res.data.startswith(b"%PDF-"))

    # =========================================================================
    # 7. Authorization, cross-school isolation & concurrency
    # =========================================================================

    def test_08_configuration_authorization_and_concurrent_score_vs_weight_change(self):
        """Teachers denied config routes; cross-school access denied; SUPER_ADMIN explicit scope works; lock serializes config change."""
        res_teacher = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_teacher_a),
            json={"ca_weight": 40, "exam_weight": 60, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_teacher.status_code, 403)

        res_cross = self.client.get(
            f"/api/academic/result-configuration?school_id={self.school_b.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_cross.status_code, 403)

        res_super_no_school = self.client.get(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_super_no_school.status_code, 400)

        res_super_ok = self.client.post(
            f"/api/academic/result-configuration?school_id={self.school_a.id}",
            headers=self._headers(self.token_super_admin),
            json={"ca_weight": 30, "exam_weight": 70, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_super_ok.status_code, 201)

        # Concurrent config change (80/20 -> error if score inserted first, OR score rejected if 30/70 holds)
        # Hold exclusive school lock to update weights to 20/80 while concurrent teacher submits ca=25
        lock_acquired = threading.Event()
        release_commit = threading.Event()
        errors = []
        score_rejected = []

        def config_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a.id)
                    cfg = SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id).first()
                    cfg.ca_weight = 20
                    cfg.exam_weight = 80
                    lock_acquired.set()
                    if not release_commit.wait(timeout=5):
                        errors.append("Timeout waiting for release_commit")
                        return
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    errors.append(str(exc))

        def score_worker():
            if not lock_acquired.wait(timeout=5):
                errors.append("Timeout waiting for lock_acquired")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a,
                        student_id=self.student_a2.id,
                        class_subject_offering_id=self.offering_a.id,
                        ca_score=25,
                        exam_score=50,
                    )
                except ValueError as exc:
                    if "between 0 and 20" in str(exc):
                        score_rejected.append(True)
                    else:
                        errors.append(f"Unexpected ValueError: {exc}")
                except Exception as exc:
                    errors.append(f"Unexpected Exception: {exc}")

        t1 = threading.Thread(target=config_worker)
        t2 = threading.Thread(target=score_worker)
        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5))
        t2.start()
        release_commit.set()
        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertTrue(score_rejected)
        self.assertIsNone(
            StudentSubjectScore.query.filter_by(student_id=self.student_a2.id).first()
        )

    # =========================================================================
    # 8. Decoupled Grading Bands Management, Locking & Raw-Score Lifecycle
    # =========================================================================

    def test_09_unconfigured_school_can_manage_grading_bands_with_default_40_60_weights(self):
        """Schools without SchoolResultConfiguration can create, update, reorder, and remove grading bands without creating a config row."""
        from app.models.result_grading_band import ResultGradingBand

        self.assertIsNone(SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id).first())

        # Create grading bands via API without SchoolResultConfiguration
        res_a = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "A", "min_score": 70, "max_score": 100, "remark": "Excellent", "display_order": 1},
        )
        self.assertEqual(res_a.status_code, 201)
        band_a_id = res_a.get_json()["id"]

        res_c = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "C", "min_score": 50, "max_score": 69, "remark": "Good", "display_order": 2},
        )
        self.assertEqual(res_c.status_code, 201)
        band_c_id = res_c.get_json()["id"]

        # Insert B at display_order=2 -> shifts C to display_order=3
        res_b = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "B", "min_score": 60, "max_score": 69, "remark": "Very Good", "display_order": 2},
        )
        self.assertEqual(res_b.status_code, 400)  # overlaps C (50-69)

        # Update C to 50-59 first, then insert B (60-69) at position 2
        res_c_upd = self.client.patch(
            f"/api/academic/result-grading-bands/{band_c_id}",
            headers=self._headers(self.token_principal_a),
            json={"max_score": 59},
        )
        self.assertEqual(res_c_upd.status_code, 200)

        res_b_ok = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "B", "min_score": 60, "max_score": 69, "remark": "Very Good", "display_order": 2},
        )
        self.assertEqual(res_b_ok.status_code, 201)
        band_b_id = res_b_ok.get_json()["id"]

        # Duplicate grade check preserved
        res_dup = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "a", "min_score": 0, "max_score": 49, "remark": "Fail", "display_order": 4},
        )
        self.assertEqual(res_dup.status_code, 400)

        # Update grading band reorder (move C from 3 -> 1)
        res_reorder = self.client.patch(
            f"/api/academic/result-grading-bands/{band_c_id}",
            headers=self._headers(self.token_principal_a),
            json={"display_order": 1, "remark": "Credit"},
        )
        self.assertEqual(res_reorder.status_code, 200)

        bands_ordered = (
            ResultGradingBand.query.filter_by(school_id=self.school_a.id)
            .order_by(ResultGradingBand.display_order.asc())
            .all()
        )
        self.assertEqual([(b.id, b.display_order) for b in bands_ordered], [
            (band_c_id, 1),
            (band_a_id, 2),
            (band_b_id, 3),
        ])

        # Remove C and B, then verify minimum 1-band requirement blocks removing the last band (A)
        self.assertEqual(
            self.client.delete(
                f"/api/academic/result-grading-bands/{band_c_id}",
                headers=self._headers(self.token_principal_a),
            ).status_code,
            204,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/academic/result-grading-bands/{band_b_id}",
                headers=self._headers(self.token_principal_a),
            ).status_code,
            204,
        )
        res_last = self.client.delete(
            f"/api/academic/result-grading-bands/{band_a_id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_last.status_code, 400)

        # Still NO SchoolResultConfiguration row created, and effective weights stay 40/60
        self.assertIsNone(SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id).first())
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (40, 60))

    def test_10_grading_band_authorization_and_school_locking_strategy(self):
        """Unauthorized/cross-school users are denied; configuration mutations acquire exclusive school locks while reads do not."""
        from unittest.mock import patch

        # Teacher denied grading band read & mutations
        self.assertEqual(
            self.client.get(
                "/api/academic/result-grading-bands",
                headers=self._headers(self.token_teacher_a),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/academic/result-grading-bands",
                headers=self._headers(self.token_teacher_a),
                json={"grade": "A", "min_score": 70, "max_score": 100, "remark": "Excellent", "display_order": 1},
            ).status_code,
            403,
        )

        # Principal A creates a band in School A; Principal B cannot list/modify/delete School A bands
        band_a = ResultConfigurationService.create_grading_band(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        band_a2 = ResultConfigurationService.create_grading_band(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            grade="F",
            min_score=0,
            max_score=49,
            remark="Fail",
            display_order=2,
        )
        self.assertEqual(
            self.client.get(
                f"/api/academic/result-grading-bands?school_id={self.school_a.id}",
                headers=self._headers(self.token_principal_b),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/academic/result-grading-bands/{band_a.id}",
                headers=self._headers(self.token_principal_b),
                json={"remark": "Tamper"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/academic/result-grading-bands/{band_a2.id}",
                headers=self._headers(self.token_principal_b),
            ).status_code,
            403,
        )

        # Verify exclusive locking on every mutation and zero locking on reads
        with patch.object(
            ScoreEntryControlLockService,
            "lock_school_exclusive",
            wraps=ScoreEntryControlLockService.lock_school_exclusive,
        ) as lock_spy:
            ResultConfigurationService.get_effective_weights(self.school_a.id)
            ResultConfigurationService.get_result_configuration(self.user_principal_a, self.school_a.id)
            ResultConfigurationService.list_grading_bands(self.user_principal_a, self.school_a.id)
            self.assertEqual(lock_spy.call_count, 0)

            band_b = ResultConfigurationService.create_grading_band(
                calling_user=self.user_principal_a,
                school_id=self.school_a.id,
                grade="B",
                min_score=60,
                max_score=69,
                remark="Very Good",
                display_order=2,
            )
            self.assertEqual(lock_spy.call_count, 1)

            ResultConfigurationService.update_grading_band(
                calling_user=self.user_principal_a,
                band_id=band_b.id,
                min_score=55,
            )
            self.assertEqual(lock_spy.call_count, 2)

            ResultConfigurationService.remove_grading_band(
                calling_user=self.user_principal_a,
                band_id=band_b.id,
            )
            self.assertEqual(lock_spy.call_count, 3)

            ResultConfigurationService.create_initial_configuration(
                calling_user=self.user_principal_b,
                school_id=self.school_b.id,
                bands=STANDARD_BANDS,
                ca_weight=40,
                exam_weight=60,
            )
            self.assertEqual(lock_spy.call_count, 4)

            ResultConfigurationService.sync_result_configuration(
                calling_user=self.user_principal_b,
                school_id=self.school_b.id,
                bands=STANDARD_BANDS,
                ca_weight=50,
                exam_weight=50,
            )
            self.assertEqual(lock_spy.call_count, 5)
            lock_spy.assert_any_call(self.school_a.id)
            lock_spy.assert_any_call(self.school_b.id)

    def test_11_unlocked_run_raw_score_conflict_and_concurrent_band_locking(self):
        """Unlocked computation runs keep raw scores unfinalized; concurrent grading-band mutations serialize cleanly."""
        from app.models.result_grading_band import ResultGradingBand

        # Setup School A with 80/20 weights, raw score ca=72/exam=18, compute + unlock
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=80,
            exam_weight=20,
        )
        StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a,
            student_id=self.student_a1.id,
            class_subject_offering_id=self.offering_a.id,
            ca_score=72,
            exam_score=18,
        )
        run = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )
        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=run.id,
            unlock_reason="Reopening for score adjustment",
        )

        # UNLOCKED active run means raw score is unfinalized -> reducing ca_weight to 40 MUST fail
        with self.assertRaises(ValueError) as ctx_unlocked:
            ResultConfigurationService.sync_result_configuration(
                calling_user=self.user_principal_a,
                school_id=self.school_a.id,
                bands=STANDARD_BANDS,
                ca_weight=40,
                exam_weight=60,
            )
        self.assertIn("exceed these limits", str(ctx_unlocked.exception).lower())

        # Recompute to supersede unlocked run and restore active COMPUTED lock -> weight change succeeds
        ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )
        ResultConfigurationService.sync_result_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=40,
            exam_weight=60,
        )

        # Concurrent grading-band creation on School B without config row serializes cleanly under lock
        self._reset_assessment_state()
        lock_acquired = threading.Event()
        release_commit = threading.Event()
        thread_errors = []

        def worker_hold_and_insert():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_b.id)
                    db.session.add(
                        ResultGradingBand(
                            school_id=self.school_b.id,
                            grade="A",
                            min_score=70,
                            max_score=100,
                            remark="Excellent",
                            display_order=1,
                        )
                    )
                    lock_acquired.set()
                    if not release_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for release_commit")
                        return
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    thread_errors.append(str(exc))

        def worker_create_band():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired")
                return
            with self.app.app_context():
                try:
                    ResultConfigurationService.create_grading_band(
                        calling_user=self.user_principal_b,
                        school_id=self.school_b.id,
                        grade="B",
                        min_score=60,
                        max_score=69,
                        remark="Very Good",
                        display_order=2,
                    )
                except Exception as exc:
                    thread_errors.append(f"create_grading_band error: {exc}")

        t1 = threading.Thread(target=worker_hold_and_insert)
        t2 = threading.Thread(target=worker_create_band)
        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5))
        t2.start()
        release_commit.set()
        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [])
        bands_b = (
            ResultGradingBand.query.filter_by(school_id=self.school_b.id)
            .order_by(ResultGradingBand.display_order.asc())
            .all()
        )
        self.assertEqual([(b.grade, b.display_order) for b in bands_b], [("A", 1), ("B", 2)])

    # =========================================================================
    # 9. PostgreSQL Concurrency & Lock-Order Verification
    # =========================================================================

    def test_12_postgresql_shared_vs_exclusive_school_lock_and_compute_config_serialization(self):
        """PostgreSQL FOR SHARE / FOR UPDATE locks serialize config updates and result computation with consistent weights."""
        import time
        from sqlalchemy.dialects import postgresql

        self.assertEqual(db.engine.dialect.name, "postgresql")

        # 1. Verify exact PostgreSQL SQL clauses generated by ScoreEntryControlLockService queries
        q_share = str(
            db.session.query(School)
            .filter(School.id == self.school_a.id)
            .with_for_update(read=True)
            .statement.compile(dialect=postgresql.dialect())
        ).upper()
        q_excl = str(
            db.session.query(School)
            .filter(School.id == self.school_a.id)
            .with_for_update()
            .statement.compile(dialect=postgresql.dialect())
        ).upper()
        self.assertIn("FOR SHARE", q_share)
        self.assertIn("FOR UPDATE", q_excl)
        self.assertNotIn("FOR SHARE", q_excl)

        # Seed 40/60 config + valid scores for both students (ca <= 40, exam <= 60)
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=40,
            exam_weight=60,
        )
        StudentSubjectScoreService.bulk_save_scores(
            calling_user=self.user_teacher_a,
            class_subject_offering_id=self.offering_a.id,
            scores=[
                {"student_id": self.student_a1.id, "ca_score": 30, "exam_score": 50},
                {"student_id": self.student_a2.id, "ca_score": 25, "exam_score": 45},
            ],
        )

        # Scenario A: Config update holds School FOR UPDATE while compute_results blocks until commit -> sees new 50/50 weights
        lock_acquired = threading.Event()
        release_commit = threading.Event()
        events = []
        errors = []
        computed_run_ids = []

        def config_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a.id)
                    cfg = (
                        SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id)
                        .populate_existing()
                        .first()
                    )
                    cfg.ca_weight = 50
                    cfg.exam_weight = 50
                    lock_acquired.set()
                    if not release_commit.wait(timeout=5):
                        errors.append("Timeout waiting for release_commit in Scenario A")
                        return
                    events.append("config_commit")
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    errors.append(f"config_worker error: {exc}")

        def compute_worker():
            if not lock_acquired.wait(timeout=5):
                errors.append("Timeout waiting for lock_acquired in Scenario A")
                return
            with self.app.app_context():
                try:
                    run = ResultComputationService.compute_results(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        academic_session_id=self.session_a.id,
                        academic_term_id=self.term_a.id,
                        school_class_id=self.class_a.id,
                    )
                    events.append("compute_done")
                    computed_run_ids.append(run.id)
                except Exception as exc:
                    errors.append(f"compute_worker error: {exc}")

        t1 = threading.Thread(target=config_worker)
        t2 = threading.Thread(target=compute_worker)
        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5))
        t2.start()
        time.sleep(0.2)  # Give compute_worker time to reach lock_school_shared and block on PostgreSQL
        self.assertEqual(computed_run_ids, [], "compute_results should block while config holds FOR UPDATE")
        release_commit.set()
        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(events, ["config_commit", "compute_done"])
        self.assertEqual(len(computed_run_ids), 1)
        srs = StudentSubjectResult.query.filter_by(computation_run_id=computed_run_ids[0]).all()
        self.assertEqual(len(srs), 2)
        self.assertTrue(all(sr.ca_weight == 50 and sr.exam_weight == 50 for sr in srs))

        # Scenario B: Compute holds School FOR SHARE while sync_result_configuration blocks until compute commits
        self._reset_assessment_state()
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=40,
            exam_weight=60,
        )
        StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a,
            student_id=self.student_a1.id,
            class_subject_offering_id=self.offering_a.id,
            ca_score=35,
            exam_score=45,
        )

        shared_acquired = threading.Event()
        release_compute = threading.Event()
        seq_events = []
        seq_errors = []
        seq_run_ids = []

        orig_get_weights = ResultConfigurationService.get_effective_weights

        def paused_get_weights(school_id):
            weights = orig_get_weights(school_id)
            if school_id == self.school_a.id and not shared_acquired.is_set():
                shared_acquired.set()
                if not release_compute.wait(timeout=5):
                    raise TimeoutError("Timed out waiting for release_compute in Scenario B")
            return weights

        def shared_compute_worker():
            with self.app.app_context():
                try:
                    run = ResultComputationService.compute_results(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        academic_session_id=self.session_a.id,
                        academic_term_id=self.term_a.id,
                        school_class_id=self.class_a.id,
                    )
                    seq_events.append(f"compute_commit_run_{run.id}")
                    seq_run_ids.append(run.id)
                except Exception as exc:
                    db.session.rollback()
                    seq_errors.append(f"shared_compute_worker error: {exc}")

        def exclusive_sync_worker():
            if not shared_acquired.wait(timeout=5):
                seq_errors.append("Timeout waiting for shared_acquired in Scenario B")
                return
            with self.app.app_context():
                try:
                    cfg, _ = ResultConfigurationService.sync_result_configuration(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        bands=STANDARD_BANDS,
                        ca_weight=30,
                        exam_weight=70,
                    )
                    seq_events.append(f"sync_commit_{cfg.ca_weight}_{cfg.exam_weight}")
                except Exception as exc:
                    seq_errors.append(f"exclusive_sync_worker error: {exc}")

        from unittest.mock import patch

        with patch.object(ResultConfigurationService, "get_effective_weights", side_effect=paused_get_weights):
            tb1 = threading.Thread(target=shared_compute_worker)
            tb2 = threading.Thread(target=exclusive_sync_worker)
            tb1.start()
            self.assertTrue(shared_acquired.wait(timeout=5))
            tb2.start()
            time.sleep(0.2)  # Give sync worker time to block on PostgreSQL lock_school_exclusive
            self.assertEqual(seq_events, [], "sync_result_configuration must wait while compute_results holds School FOR SHARE")
            release_compute.set()
            tb1.join(timeout=5)
            tb2.join(timeout=5)

        self.assertEqual(seq_errors, [])
        self.assertEqual(len(seq_run_ids), 1)
        self.assertEqual(seq_events, [f"compute_commit_run_{seq_run_ids[0]}", "sync_commit_30_70"])
        computed_sr = StudentSubjectResult.query.filter_by(computation_run_id=seq_run_ids[0]).first()
        self.assertEqual((computed_sr.ca_weight, computed_sr.exam_weight), (40, 60))
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (30, 70))

    def test_13_concurrent_config_computation_score_and_unlock_no_deadlock_or_unlock_race(self):
        """unlock_run acquires School FOR SHARE -> SchoolClass FOR UPDATE so concurrent sync_result_configuration cannot miss REOPENED scores or deadlock."""
        import time
        from app.models.result_computation_run import ResultComputationRun

        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=80,
            exam_weight=20,
        )
        StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a,
            student_id=self.student_a1.id,
            class_subject_offering_id=self.offering_a.id,
            ca_score=72,
            exam_score=18,
        )
        run = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )
        run_id = run.id

        # Hold School FOR SHARE -> SchoolClass FOR UPDATE -> Run FOR UPDATE (exact unlock_run sequence),
        # mark UNLOCKED before commit while sync_result_configuration(40, 60) waits on School FOR UPDATE.
        unlock_locked = threading.Event()
        release_unlock = threading.Event()
        sync_outcomes = []
        errors = []

        def unlock_holder_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_shared(self.school_a.id)
                    ScoreEntryControlLockService.lock_school_and_class(self.school_a.id, self.class_a.id)
                    locked_run = (
                        db.session.query(ResultComputationRun)
                        .filter(ResultComputationRun.id == run_id)
                        .populate_existing()
                        .with_for_update()
                        .first()
                    )
                    locked_run.status = ResultComputationRun.STATUS_UNLOCKED
                    unlock_locked.set()
                    if not release_unlock.wait(timeout=5):
                        errors.append("Timeout waiting for release_unlock")
                        return
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    errors.append(f"unlock_holder_worker error: {exc}")

        def sync_worker():
            if not unlock_locked.wait(timeout=5):
                errors.append("Timeout waiting for unlock_locked")
                return
            with self.app.app_context():
                try:
                    ResultConfigurationService.sync_result_configuration(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        bands=STANDARD_BANDS,
                        ca_weight=40,
                        exam_weight=60,
                    )
                    sync_outcomes.append("unexpected_success")
                except ValueError as exc:
                    sync_outcomes.append(str(exc))
                except Exception as exc:
                    errors.append(f"sync_worker error: {exc}")

        u1 = threading.Thread(target=unlock_holder_worker)
        s1 = threading.Thread(target=sync_worker)
        u1.start()
        self.assertTrue(unlock_locked.wait(timeout=5))
        s1.start()
        time.sleep(0.2)
        self.assertEqual(sync_outcomes, [], "sync_result_configuration must wait for unlock holder's FOR SHARE lock")
        release_unlock.set()
        u1.join(timeout=5)
        s1.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(len(sync_outcomes), 1)
        self.assertIn("exceed these limits", sync_outcomes[0].lower())
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (80, 20))

        # Recompute under 80/20 to verify unlock + actual unlock_run() + score + compute + sync contention never deadlocks
        run2 = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )
        run2_id = run2.id

        # Parallel mixed operations across 4 threads (unlock_run, create_score, sync_result_configuration, compute_results)
        barrier = threading.Barrier(4)
        mixed_errors = []

        def t_unlock():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ResultConfigurationService.get_effective_weights(self.school_a.id)
                    ResultComputationService.unlock_run(
                        calling_user=self.user_principal_a,
                        run_id=run2_id,
                        unlock_reason="Mixed lock test",
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    mixed_errors.append(f"t_unlock: {exc}")

        def t_score():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a,
                        student_id=self.student_a2.id,
                        class_subject_offering_id=self.offering_a.id,
                        ca_score=30,
                        exam_score=15,
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    mixed_errors.append(f"t_score: {exc}")

        def t_sync():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ResultConfigurationService.sync_result_configuration(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        bands=STANDARD_BANDS,
                        ca_weight=85,
                        exam_weight=15,
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    mixed_errors.append(f"t_sync: {exc}")

        def t_compute():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ResultComputationService.compute_results(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        academic_session_id=self.session_a.id,
                        academic_term_id=self.term_a.id,
                        school_class_id=self.class_a.id,
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    mixed_errors.append(f"t_compute: {exc}")

        threads = [
            threading.Thread(target=t_unlock),
            threading.Thread(target=t_score),
            threading.Thread(target=t_sync),
            threading.Thread(target=t_compute),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(mixed_errors, [], f"Unexpected deadlock or runtime errors: {mixed_errors}")

    def test_14_weight_initialization_without_bands_and_with_preexisting_bands(self):
        """Assessment-weight initialization works without bands (Scenario A), with pre-existing bands (Scenario B), and syncs afterward (Scenario C)."""
        from app.models.result_grading_band import ResultGradingBand

        # Explicit invalid supplied "bands" key ([] or null) rejected
        for bad_bands in [[], None]:
            res_bad = self.client.post(
                "/api/academic/result-configuration",
                headers=self._headers(self.token_principal_a),
                json={"ca_weight": 30, "exam_weight": 70, "bands": bad_bands},
            )
            self.assertEqual(res_bad.status_code, 400)

        # Scenario A: Initialize weights alone when school has neither config nor bands
        res_a = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 30, "exam_weight": 70},
        )
        self.assertEqual(res_a.status_code, 201)
        data_a = res_a.get_json()
        self.assertEqual(data_a["ca_weight"], 30)
        self.assertEqual(data_a["exam_weight"], 70)
        self.assertEqual(data_a["weight_source"], "school")
        self.assertFalse(data_a["is_using_default_weights"])
        self.assertEqual(data_a["grading_bands"], [])
        self.assertFalse(data_a["is_configured"])

        # Add grading bands independently afterward
        res_band = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_a),
            json={"grade": "P", "min_score": 0, "max_score": 100, "remark": "Pass", "display_order": 1},
        )
        self.assertEqual(res_band.status_code, 201)
        res_a_get = self.client.get(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
        )
        self.assertTrue(res_a_get.get_json()["is_configured"])

        # Scenario B: School B creates grading bands independently first (no config row yet)
        b1 = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_b),
            json={"grade": "A", "min_score": 70, "max_score": 100, "remark": "Excellent", "display_order": 1},
        )
        b2 = self.client.post(
            "/api/academic/result-grading-bands",
            headers=self._headers(self.token_principal_b),
            json={"grade": "F", "min_score": 0, "max_score": 69, "remark": "Fail", "display_order": 2},
        )
        self.assertEqual(b1.status_code, 201)
        self.assertEqual(b2.status_code, 201)
        b1_id = b1.get_json()["id"]
        b2_id = b2.get_json()["id"]
        self.assertIsNone(SchoolResultConfiguration.query.filter_by(school_id=self.school_b.id).first())

        # Submitting duplicate new bands while bands already exist is rejected cleanly (no duplicate bands created)
        res_dup_bands = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 80, "exam_weight": 20, "bands": STANDARD_BANDS},
        )
        self.assertEqual(res_dup_bands.status_code, 400)
        self.assertEqual(ResultGradingBand.query.filter_by(school_id=self.school_b.id).count(), 2)
        self.assertIsNone(SchoolResultConfiguration.query.filter_by(school_id=self.school_b.id).first())

        # Initializing weights without recreating bands succeeds and preserves existing bands intact
        res_b_init = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 80, "exam_weight": 20},
        )
        self.assertEqual(res_b_init.status_code, 201)
        data_b = res_b_init.get_json()
        self.assertTrue(data_b["is_configured"])
        self.assertEqual(data_b["ca_weight"], 80)
        self.assertEqual(data_b["exam_weight"], 20)
        self.assertEqual(data_b["weight_source"], "school")
        self.assertEqual([(x["id"], x["grade"]) for x in data_b["grading_bands"]], [(b1_id, "A"), (b2_id, "F")])
        self.assertEqual(ResultGradingBand.query.filter_by(school_id=self.school_b.id).count(), 2)

        # Scenario C: Subsequent sync updates both weights and existing bands using their IDs
        res_b_sync = self.client.post(
            "/api/academic/result-configuration/sync",
            headers=self._headers(self.token_principal_b),
            json={
                "ca_weight": 50,
                "exam_weight": 50,
                "bands": [
                    {"id": b1_id, "grade": "A", "min_score": 70, "max_score": 100, "remark": "Distinction", "display_order": 1},
                    {"id": b2_id, "grade": "F", "min_score": 0, "max_score": 69, "remark": "Needs Improvement", "display_order": 2},
                ],
            },
        )
        self.assertEqual(res_b_sync.status_code, 200)
        sync_data = res_b_sync.get_json()
        self.assertEqual((sync_data["ca_weight"], sync_data["exam_weight"]), (50, 50))
        self.assertEqual(sync_data["grading_bands"][0]["remark"], "Distinction")

        # Empty body {} on unconfigured school persists 40/60 defaults without bands
        self._reset_assessment_state()
        res_default_init = self.client.post(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={},
        )
        self.assertEqual(res_default_init.status_code, 201)
        def_data = res_default_init.get_json()
        self.assertEqual((def_data["ca_weight"], def_data["exam_weight"]), (40, 60))
        self.assertEqual(def_data["weight_source"], "school")
        self.assertFalse(def_data["is_using_default_weights"])

    def test_15_score_mutation_locking_coordination_and_rollback(self):
        """check_score_mutation_lock coordinates School (SHARE) -> SchoolClass (UPDATE) across scores, configs, computation, and rollback."""
        import time
        from unittest.mock import patch

        # 0. Verify check_score_mutation_lock itself acquires School (SHARE) BEFORE SchoolClass (UPDATE)
        lock_sequence = []
        orig_share = ScoreEntryControlLockService.lock_school_shared
        orig_cls_lock = ResultComputationService._lock_school_class

        def track_share(school_id):
            lock_sequence.append(("school_shared", school_id))
            return orig_share(school_id)

        def track_cls(school_class_id):
            lock_sequence.append(("class_exclusive", school_class_id))
            return orig_cls_lock(school_class_id)

        with (
            patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=track_share),
            patch.object(ResultComputationService, "_lock_school_class", side_effect=track_cls),
        ):
            ResultComputationService.check_score_mutation_lock(
                school_id=self.school_a.id,
                school_class_id=self.class_a.id,
                academic_term_id=self.term_a.id,
            )
            db.session.rollback()

        self.assertEqual(
            lock_sequence,
            [("school_shared", self.school_a.id), ("class_exclusive", self.class_a.id)],
        )

        # A. Score mutation vs assessment-weight config update serialization
        # A1: Config sync holds School FOR UPDATE (40/60 -> 80/20); concurrent bulk_save (ca=75, exam=20)
        # waits on lock_school_shared inside check_score_mutation_lock and then succeeds under 80/20.
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=40,
            exam_weight=60,
        )

        sync_locked = threading.Event()
        release_sync = threading.Event()
        events_a = []
        errors_a = []

        orig_validate_bands = ResultConfigurationService._validate_bands_configuration

        def sync_worker():
            with self.app.app_context():
                try:
                    # Pause after lock_school_exclusive by hooking _validate_no_conflicting_raw_scores_for_weights?
                    # Lock manually via exclusive sync hook on ResultGradingBand flush:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a.id)
                    cfg = (
                        SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id)
                        .populate_existing()
                        .first()
                    )
                    cfg.ca_weight = 80
                    cfg.exam_weight = 20
                    sync_locked.set()
                    if not release_sync.wait(timeout=5):
                        errors_a.append("Timeout waiting for release_sync")
                        return
                    events_a.append("sync_commit_80_20")
                    db.session.commit()
                except Exception as exc:
                    db.session.rollback()
                    errors_a.append(f"sync_worker error: {exc}")

        def bulk_after_sync_worker():
            if not sync_locked.wait(timeout=5):
                errors_a.append("Timeout waiting for sync_locked")
                return
            with self.app.app_context():
                try:
                    saved = StudentSubjectScoreService.bulk_save_scores(
                        calling_user=self.user_teacher_a,
                        class_subject_offering_id=self.offering_a.id,
                        scores=[{"student_id": self.student_a1.id, "ca_score": 75, "exam_score": 20}],
                    )
                    events_a.append(f"bulk_saved_{saved[0].ca_score}_{saved[0].exam_score}")
                except Exception as exc:
                    errors_a.append(f"bulk_after_sync_worker error: {exc}")

        ts1 = threading.Thread(target=sync_worker)
        ts2 = threading.Thread(target=bulk_after_sync_worker)
        ts1.start()
        self.assertTrue(sync_locked.wait(timeout=5))
        ts2.start()
        time.sleep(0.2)
        self.assertEqual(events_a, [], "bulk_save_scores must wait while config update holds School FOR UPDATE")
        release_sync.set()
        ts1.join(timeout=5)
        ts2.join(timeout=5)

        self.assertEqual(errors_a, [])
        self.assertEqual(events_a, ["sync_commit_80_20", "bulk_saved_75_20"])

        # A2: Reverse order — score update holds School FOR SHARE mid-transaction while sync_result_configuration
        # (trying 40/60) blocks on School FOR UPDATE and then sees ca=75 and rejects!
        score_a1 = StudentSubjectScore.query.filter_by(student_id=self.student_a1.id).first()
        score_held = threading.Event()
        release_score = threading.Event()
        events_a2 = []
        errors_a2 = []

        orig_get_w = ResultConfigurationService.get_effective_weights

        def pause_during_score_update(school_id):
            res = orig_get_w(school_id)
            if school_id == self.school_a.id and not score_held.is_set():
                score_held.set()
                if not release_score.wait(timeout=5):
                    raise TimeoutError("Timed out waiting for release_score")
            return res

        def update_score_worker():
            with self.app.app_context():
                try:
                    updated = StudentSubjectScoreService.update_score(
                        calling_user=self.user_teacher_a,
                        score_id=score_a1.id,
                        ca_score=76,
                    )
                    events_a2.append(f"score_updated_{updated.ca_score}")
                except Exception as exc:
                    db.session.rollback()
                    errors_a2.append(f"update_score_worker error: {exc}")

        def conflicting_sync_worker():
            if not score_held.wait(timeout=5):
                errors_a2.append("Timeout waiting for score_held")
                return
            with self.app.app_context():
                try:
                    ResultConfigurationService.sync_result_configuration(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        bands=STANDARD_BANDS,
                        ca_weight=40,
                        exam_weight=60,
                    )
                    events_a2.append("sync_unexpected_ok")
                except ValueError as exc:
                    events_a2.append(f"sync_rejected:{exc}")
                except Exception as exc:
                    errors_a2.append(f"conflicting_sync_worker error: {exc}")

        with patch.object(ResultConfigurationService, "get_effective_weights", side_effect=pause_during_score_update):
            tu = threading.Thread(target=update_score_worker)
            tc = threading.Thread(target=conflicting_sync_worker)
            tu.start()
            self.assertTrue(score_held.wait(timeout=5))
            tc.start()
            time.sleep(0.2)
            self.assertEqual(events_a2, [], "sync_result_configuration must wait for score mutation's School FOR SHARE")
            release_score.set()
            tu.join(timeout=5)
            tc.join(timeout=5)

        self.assertEqual(errors_a2, [])
        self.assertEqual(len(events_a2), 2)
        self.assertEqual(events_a2[0], "score_updated_76")
        self.assertIn("sync_rejected:", events_a2[1])
        self.assertIn("ca=76", events_a2[1].lower())

        # B. Score mutation and result computation serialize cleanly (computation commits first -> score update rejected)
        comp_held = threading.Event()
        release_comp = threading.Event()
        events_b = []
        errors_b = []

        def pause_during_compute(school_id):
            res = orig_get_w(school_id)
            if school_id == self.school_a.id and not comp_held.is_set():
                comp_held.set()
                if not release_comp.wait(timeout=5):
                    raise TimeoutError("Timed out waiting for release_comp")
            return res

        def compute_worker():
            with self.app.app_context():
                try:
                    run = ResultComputationService.compute_results(
                        calling_user=self.user_principal_a,
                        school_id=self.school_a.id,
                        academic_session_id=self.session_a.id,
                        academic_term_id=self.term_a.id,
                        school_class_id=self.class_a.id,
                    )
                    events_b.append(f"computed_run_{run.id}")
                except Exception as exc:
                    db.session.rollback()
                    errors_b.append(f"compute_worker error: {exc}")

        def score_during_compute_worker():
            if not comp_held.wait(timeout=5):
                errors_b.append("Timeout waiting for comp_held")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a,
                        student_id=self.student_a2.id,
                        class_subject_offering_id=self.offering_a.id,
                        ca_score=60,
                        exam_score=15,
                    )
                    events_b.append("score_unexpected_ok")
                except ValueError as exc:
                    events_b.append(f"score_rejected:{exc}")
                except Exception as exc:
                    errors_b.append(f"score_during_compute_worker error: {exc}")

        with patch.object(ResultConfigurationService, "get_effective_weights", side_effect=pause_during_compute):
            tb_comp = threading.Thread(target=compute_worker)
            tb_score = threading.Thread(target=score_during_compute_worker)
            tb_comp.start()
            self.assertTrue(comp_held.wait(timeout=5))
            tb_score.start()
            time.sleep(0.2)
            self.assertEqual(events_b, [], "create_score must wait while compute_results holds SchoolClass FOR UPDATE")
            release_comp.set()
            tb_comp.join(timeout=5)
            tb_score.join(timeout=5)

        self.assertEqual(errors_b, [])
        self.assertTrue(events_b[0].startswith("computed_run_"))
        self.assertIn("locked", events_b[1].lower())

        # Unlock run so concurrent score mutations can run for C and E
        active_run_id = int(events_b[0].split("_")[-1])
        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=active_run_id,
            unlock_reason="Testing concurrent score serialization and rollback",
        )

        # C. Concurrent score mutations for same class & term serialize through SchoolClass lock
        bulk_held = threading.Event()
        release_bulk = threading.Event()
        events_c = []
        errors_c = []

        def pause_during_bulk(school_id):
            res = orig_get_w(school_id)
            if school_id == self.school_a.id and not bulk_held.is_set():
                bulk_held.set()
                if not release_bulk.wait(timeout=5):
                    raise TimeoutError("Timed out waiting for release_bulk")
            return res

        def bulk_worker_c():
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.bulk_save_scores(
                        calling_user=self.user_teacher_a,
                        class_subject_offering_id=self.offering_a.id,
                        scores=[
                            {"student_id": self.student_a1.id, "ca_score": 70, "exam_score": 18},
                            {"student_id": self.student_a2.id, "ca_score": 55, "exam_score": 15},
                        ],
                    )
                    events_c.append("bulk_committed")
                except Exception as exc:
                    db.session.rollback()
                    errors_c.append(f"bulk_worker_c error: {exc}")

        def concurrent_create_worker_c():
            if not bulk_held.wait(timeout=5):
                errors_c.append("Timeout waiting for bulk_held")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a,
                        student_id=self.student_a2.id,
                        class_subject_offering_id=self.offering_a.id,
                        ca_score=40,
                        exam_score=10,
                    )
                    events_c.append("create_unexpected_ok")
                except ValueError as exc:
                    events_c.append(f"create_rejected:{exc}")
                except Exception as exc:
                    errors_c.append(f"concurrent_create_worker_c error: {exc}")

        with patch.object(ResultConfigurationService, "get_effective_weights", side_effect=pause_during_bulk):
            tc1 = threading.Thread(target=bulk_worker_c)
            tc2 = threading.Thread(target=concurrent_create_worker_c)
            tc1.start()
            self.assertTrue(bulk_held.wait(timeout=5))
            tc2.start()
            time.sleep(0.2)
            self.assertEqual(events_c, [], "concurrent create_score must serialize behind bulk_save_scores on SchoolClass")
            release_bulk.set()
            tc1.join(timeout=5)
            tc2.join(timeout=5)

        self.assertEqual(errors_c, [])
        self.assertEqual(events_c[0], "bulk_committed")
        self.assertIn("already exists", events_c[1].lower())

        # E. Failed score mutation rolls back and immediately releases School (SHARE) and SchoolClass (UPDATE) locks
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a,
                score_id=score_a1.id,
                ca_score=85,  # exceeds 80 -> fails AFTER locks are acquired
            )

        # Verify exclusive School lock and subsequent score update both succeed without blocking/deadlock
        ResultConfigurationService.sync_result_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            bands=STANDARD_BANDS,
            ca_weight=78,
            exam_weight=22,
        )
        updated_after_rollback = StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a,
            score_id=score_a1.id,
            ca_score=77,
        )
        self.assertEqual(updated_after_rollback.ca_score, 77)

    def test_16_postgresql_concurrent_computation_and_grading_band_mutation_serialization(self):
        """
        PostgreSQL concurrency test: concurrent compute_results() (School FOR SHARE)
        and update_grading_band() / remove_grading_band() / sync_result_configuration()
        (School FOR UPDATE) serialize cleanly without deadlocks, producing a complete,
        consistent historical grading-scale snapshot per computation run.
        """
        import time
        from app.models.result_computation_run_grading_band import (
            ResultComputationRunGradingBand,
        )
        from app.models.result_grading_band import ResultGradingBand

        self.assertEqual(db.engine.dialect.name, "postgresql")

        school = create_test_school(
            owner_id=self.user_super_admin.id,
            name="PG Snapshot Concurrency Academy",
            email="pg_snap_conc@academixhive.test",
            phone="08099900011",
            address="10 Lock Way",
        )

        hashed_pw = generate_password_hash("SnapshotConc123!")
        principal = User(
            full_name="PG Snapshot Principal",
            email="pg_snap_prin@academixhive.test",
            phone="08099900012",
            school_id=school.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        teacher = User(
            full_name="PG Snapshot Teacher",
            email="pg_snap_teach@academixhive.test",
            phone="08099900013",
            school_id=school.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([principal, teacher])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=principal.id, role_id=self.role_principal.id, school_id=school.id),
            UserRole(user_id=teacher.id, role_id=self.role_teacher.id, school_id=school.id),
        ])

        session = AcademicSession(
            school_id=school.id,
            name="2026/2027-CONC",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(session)
        db.session.flush()
        term = AcademicTerm(
            academic_session_id=session.id,
            name="Term 1",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        school_class = SchoolClass(school_id=school.id, academic_session_id=session.id, level="SSS 1", arm="A")
        subject = Subject(school_id=school.id, name="Physics", code="PHY-PG")
        db.session.add_all([term, school_class, subject])
        db.session.flush()

        offering = ClassSubjectOffering(
            school_class_id=school_class.id,
            subject_id=subject.id,
            academic_term_id=term.id,
            is_active=True,
            display_order=1,
        )
        db.session.add(offering)
        db.session.flush()
        db.session.add(
            SubjectTeacherAssignment(
                teacher_id=teacher.id,
                school_class_id=school_class.id,
                subject_id=subject.id,
                academic_term_id=term.id,
                is_active=True,
            )
        )
        student = Student(
            school_id=school.id,
            registration_number="PG-CONC-001",
            first_name="Kemi",
            surname="Balogun",
            date_of_birth=date(2010, 4, 4),
            gender="Female",
            is_active=True,
        )
        db.session.add(student)
        db.session.flush()
        enrollment = StudentEnrollment(
            student_id=student.id,
            academic_session_id=session.id,
            status="active",
            enrollment_date=date(2026, 9, 1),
        )
        db.session.add(enrollment)
        db.session.flush()
        db.session.add(
            StudentTermPlacement(
                student_enrollment_id=enrollment.id,
                academic_term_id=term.id,
                school_class_id=school_class.id,
                placement_date=date(2026, 9, 1),
                is_current=True,
            )
        )
        db.session.flush()

        _, bands = ResultConfigurationService.create_initial_configuration(
            calling_user=principal,
            school_id=school.id,
            bands=[
                {"grade": "A", "min_score": 70, "max_score": 100, "remark": "Distinction", "display_order": 1},
                {"grade": "B", "min_score": 60, "max_score": 69, "remark": "Credit", "display_order": 2},
                {"grade": "F", "min_score": 0, "max_score": 59, "remark": "Fail", "display_order": 3},
            ],
        )
        StudentSubjectScoreService.bulk_save_scores(
            calling_user=teacher,
            class_subject_offering_id=offering.id,
            scores=[{"student_id": student.id, "ca_score": 32, "exam_score": 45}],
        )

        school_id = school.id
        session_id = session.id
        term_id = term.id
        school_class_id = school_class.id
        principal_id = principal.id
        band0_id = bands[0].id
        band1_id = bands[1].id

        # Hold School FOR SHARE during compute_results() and verify update_grading_band() waits until commit
        compute_held = threading.Event()
        release_compute = threading.Event()
        events = []
        errors = []
        run_ids = []

        orig_get_weights = ResultConfigurationService.get_effective_weights

        def _pause_during_compute(sid: int):
            res = orig_get_weights(sid)
            if sid == school_id and not compute_held.is_set():
                compute_held.set()
                release_compute.wait(timeout=5)
            return res

        def _compute_worker():
            with self.app.app_context():
                try:
                    worker_principal = db.session.get(User, principal_id)
                    run = ResultComputationService.compute_results(
                        calling_user=worker_principal,
                        school_id=school_id,
                        academic_session_id=session_id,
                        academic_term_id=term_id,
                        school_class_id=school_class_id,
                    )
                    events.append("compute_committed")
                    run_ids.append(run.id)
                except Exception as exc:
                    db.session.rollback()
                    errors.append(f"compute_worker: {exc}")
                finally:
                    db.session.remove()

        def _band_update_worker():
            if not compute_held.wait(timeout=5):
                errors.append("Timed out waiting for compute_held")
                return
            with self.app.app_context():
                try:
                    worker_principal = db.session.get(User, principal_id)
                    ResultConfigurationService.update_grading_band(
                        calling_user=worker_principal,
                        band_id=band0_id,
                        grade="A+",
                        min_score=80,
                        remark="Updated Excellence",
                    )
                    events.append("band_updated")
                except Exception as exc:
                    db.session.rollback()
                    errors.append(f"band_update_worker: {exc}")
                finally:
                    db.session.remove()

        with patch.object(
            ResultConfigurationService, "get_effective_weights", side_effect=_pause_during_compute
        ):
            t_comp = threading.Thread(target=_compute_worker)
            t_upd = threading.Thread(target=_band_update_worker)
            t_comp.start()
            self.assertTrue(compute_held.wait(timeout=5))
            t_upd.start()
            time.sleep(0.2)
            self.assertEqual(
                events, [], "update_grading_band must wait behind compute_results School FOR SHARE lock"
            )
            release_compute.set()
            t_comp.join(timeout=5)
            t_upd.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(events, ["compute_committed", "band_updated"])

        snaps = (
            ResultComputationRunGradingBand.query.filter_by(computation_run_id=run_ids[0])
            .order_by(ResultComputationRunGradingBand.display_order.asc())
            .all()
        )
        self.assertEqual([(s.grade, s.min_score) for s in snaps], [("A", 70), ("B", 60), ("F", 0)])
        srs = StudentSubjectResult.query.filter_by(computation_run_id=run_ids[0]).all()
        self.assertEqual(srs[0].grade, "A")

        # Concurrent unlock + remove_grading_band / sync_result_configuration vs recompute: no deadlock
        ResultComputationService.unlock_run(
            db.session.get(User, principal_id), run_ids[0], unlock_reason="Recompute conc"
        )
        ResultConfigurationService.remove_grading_band(
            db.session.get(User, principal_id), band1_id
        )
        barrier = threading.Barrier(2)
        conc_errors = []

        def _sync_worker():
            with self.app.app_context():
                try:
                    worker_principal = db.session.get(User, principal_id)
                    barrier.wait(timeout=5)
                    ResultConfigurationService.sync_result_configuration(
                        calling_user=worker_principal,
                        school_id=school_id,
                        bands=STANDARD_BANDS,
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    db.session.rollback()
                    conc_errors.append(f"sync_worker: {exc}")
                finally:
                    db.session.remove()

        def _recompute_worker():
            with self.app.app_context():
                try:
                    worker_principal = db.session.get(User, principal_id)
                    barrier.wait(timeout=5)
                    ResultComputationService.compute_results(
                        calling_user=worker_principal,
                        school_id=school_id,
                        academic_session_id=session_id,
                        academic_term_id=term_id,
                        school_class_id=school_class_id,
                    )
                except (ValueError, PermissionError):
                    pass
                except Exception as exc:
                    db.session.rollback()
                    conc_errors.append(f"recompute_worker: {exc}")
                finally:
                    db.session.remove()

        ts = threading.Thread(target=_sync_worker)
        tr = threading.Thread(target=_recompute_worker)
        ts.start()
        tr.start()
        ts.join(timeout=10)
        tr.join(timeout=10)
        self.assertEqual(conc_errors, [])

    def test_17_score_sheet_endpoint_exposes_effective_ca_exam_weights_and_tenant_isolation(self):
        """GET /api/student-subject-scores/score-sheet exposes effective school CA/Exam weights to authorized callers and enforces tenant isolation."""
        # 1. Direct service contract & single-read query check for unconfigured school (40/60, system_default, True)
        from sqlalchemy import event

        self.assertEqual(
            ResultConfigurationService.get_effective_weight_metadata(self.school_a.id),
            {
                "ca_weight": 40,
                "exam_weight": 60,
                "weight_source": "system_default",
                "is_using_default_weights": True,
            },
        )
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (40, 60))

        # Unconfigured School A returns system default 40/60 metadata to its assigned Teacher
        # even though Teacher lacks manage_result_settings permission on /result-configuration
        res_cfg_forbidden = self.client.get(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_teacher_a),
        )
        self.assertEqual(res_cfg_forbidden.status_code, 403)

        config_queries = []

        def _count_cfg_queries(_conn, _cursor, statement, _params, _context, _exec):
            if "school_result_configurations" in statement.lower():
                config_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", _count_cfg_queries)
        try:
            res_default = self.client.get(
                f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_a.id}",
                headers=self._headers(self.token_teacher_a),
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", _count_cfg_queries)

        self.assertEqual(len(config_queries), 1, f"Expected single config read, saw {config_queries}")
        self.assertEqual(res_default.status_code, 200)
        default_data = res_default.get_json()
        self.assertEqual(default_data["class_subject_offering_id"], self.offering_a.id)
        self.assertEqual(default_data["ca_weight"], 40)
        self.assertEqual(default_data["exam_weight"], 60)
        self.assertEqual(default_data["total_weight"], 100)
        self.assertEqual(default_data["weight_source"], "system_default")
        self.assertTrue(default_data["is_using_default_weights"])
        self.assertEqual(len(default_data["students"]), 2)

        # 2. Configure School A with custom 30/70 weights and verify single-read metadata + get_effective_weights compatibility
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            ca_weight=30,
            exam_weight=70,
            bands=STANDARD_BANDS,
        )
        self.assertEqual(
            ResultConfigurationService.get_effective_weight_metadata(self.school_a.id),
            {
                "ca_weight": 30,
                "exam_weight": 70,
                "weight_source": "school",
                "is_using_default_weights": False,
            },
        )
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_a.id), (30, 70))

        config_queries.clear()
        event.listen(db.engine, "before_cursor_execute", _count_cfg_queries)
        try:
            res_custom_teacher = self.client.get(
                f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_a.id}",
                headers=self._headers(self.token_teacher_a),
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", _count_cfg_queries)

        self.assertEqual(len(config_queries), 1, f"Expected single config read, saw {config_queries}")
        self.assertEqual(res_custom_teacher.status_code, 200)
        custom_data = res_custom_teacher.get_json()
        self.assertEqual(custom_data["ca_weight"], 30)
        self.assertEqual(custom_data["exam_weight"], 70)
        self.assertEqual(custom_data["total_weight"], 100)
        self.assertEqual(custom_data["weight_source"], "school")
        self.assertFalse(custom_data["is_using_default_weights"])

        res_custom_principal = self.client.get(
            f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_a.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_custom_principal.status_code, 200)
        self.assertEqual(res_custom_principal.get_json()["ca_weight"], 30)
        self.assertEqual(res_custom_principal.get_json()["exam_weight"], 70)

        # 3. Tenant isolation: School B configured with 80/20 remains isolated from School A Teacher and Principal
        ResultConfigurationService.create_initial_configuration(
            calling_user=self.user_principal_b,
            school_id=self.school_b.id,
            ca_weight=80,
            exam_weight=20,
            bands=STANDARD_BANDS,
        )
        self.assertEqual(
            ResultConfigurationService.get_effective_weight_metadata(self.school_b.id),
            {
                "ca_weight": 80,
                "exam_weight": 20,
                "weight_source": "school",
                "is_using_default_weights": False,
            },
        )
        self.assertEqual(ResultConfigurationService.get_effective_weights(self.school_b.id), (80, 20))

        res_cross_teacher = self.client.get(
            f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_b.id}",
            headers=self._headers(self.token_teacher_a),
        )
        self.assertEqual(res_cross_teacher.status_code, 403)

        res_cross_principal = self.client.get(
            f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_b.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_cross_principal.status_code, 403)

        # 4. School B's own Teacher sees School B's 80/20 weights with total_weight=100
        res_school_b = self.client.get(
            f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.offering_b.id}",
            headers=self._headers(self.token_teacher_b),
        )
        self.assertEqual(res_school_b.status_code, 200)
        school_b_data = res_school_b.get_json()
        self.assertEqual(school_b_data["ca_weight"], 80)
        self.assertEqual(school_b_data["exam_weight"], 20)
        self.assertEqual(school_b_data["total_weight"], 100)
        self.assertEqual(school_b_data["weight_source"], "school")
        self.assertFalse(school_b_data["is_using_default_weights"])

    def test_18_patch_assessment_weights_independent_lifecycle_and_concurrency(self):
        """PATCH /api/academic/result-configuration updates or initializes CA/Exam weights independently without modifying grading bands."""
        import threading
        import time
        from unittest.mock import patch

        from app.models.result_grading_band import ResultGradingBand
        from app.services.academic.score_entry_control_lock_service import (
            ScoreEntryControlLockService,
        )

        # 1. School A has pre-existing grading bands ONLY (no SchoolResultConfiguration row)
        band_a1 = ResultGradingBand(
            school_id=self.school_a.id,
            grade="A",
            min_score=70,
            max_score=100,
            remark="Excellent",
            display_order=1,
        )
        band_a2 = ResultGradingBand(
            school_id=self.school_a.id,
            grade="F",
            min_score=0,
            max_score=69,
            remark="Fail",
            display_order=2,
        )
        db.session.add_all([band_a1, band_a2])
        db.session.commit()
        orig_band_ids = [band_a1.id, band_a2.id]

        # Empty PATCH {} must be rejected with HTTP 400 without creating a configuration row
        res_empty = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={},
        )
        self.assertEqual(res_empty.status_code, 400)
        self.assertEqual(
            res_empty.get_json()["error"],
            "At least one of ca_weight or exam_weight must be provided.",
        )
        self.assertIsNone(
            SchoolResultConfiguration.query.filter_by(school_id=self.school_a.id).first()
        )

        # Partial init with only exam_weight initializes default 40/60 without touching grading bands
        res_default = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"exam_weight": 60},
        )
        self.assertEqual(res_default.status_code, 200)
        d_data = res_default.get_json()
        self.assertEqual((d_data["ca_weight"], d_data["exam_weight"], d_data["total_weight"]), (40, 60, 100))
        self.assertEqual(d_data["weight_source"], "school")
        self.assertFalse(d_data["is_using_default_weights"])
        self.assertEqual([b["id"] for b in d_data["grading_bands"]], orig_band_ids)

        # 2. Update existing school weights to 30/70 without submitting grading bands
        res_upd = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 30, "exam_weight": 70},
        )
        self.assertEqual(res_upd.status_code, 200)
        u_data = res_upd.get_json()
        self.assertEqual((u_data["ca_weight"], u_data["exam_weight"], u_data["total_weight"]), (30, 70, 100))
        self.assertEqual([b["id"] for b in u_data["grading_bands"]], orig_band_ids)

        # 3. Partial update preserves omitted weight:
        #    omitting exam_weight keeps 70 (30 + 70 = 100 succeeds; 40 + 70 = 110 fails)
        res_partial_ok = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 30},
        )
        self.assertEqual(res_partial_ok.status_code, 200)
        self.assertEqual(
            (res_partial_ok.get_json()["ca_weight"], res_partial_ok.get_json()["exam_weight"]),
            (30, 70),
        )

        res_partial_bad_sum = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 40},
        )
        self.assertEqual(res_partial_bad_sum.status_code, 400)
        self.assertIn("add up to 100", res_partial_bad_sum.get_json()["error"])

        # 4. Weight-only creation on School B (0 grading bands): PATCH {50/50} succeeds and keeps 0 bands
        res_b_init = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 50, "exam_weight": 50},
        )
        self.assertEqual(res_b_init.status_code, 200)
        b_data = res_b_init.get_json()
        self.assertEqual((b_data["ca_weight"], b_data["exam_weight"], b_data["total_weight"]), (50, 50, 100))
        self.assertEqual(b_data["grading_bands"], [])
        self.assertEqual(ResultGradingBand.query.filter_by(school_id=self.school_b.id).count(), 0)

        # Partial init on unconfigured school uses 40/60 defaults for omitted component
        SchoolResultConfiguration.query.filter_by(school_id=self.school_b.id).delete()
        db.session.commit()
        res_b_partial_init = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 40},
        )
        self.assertEqual(res_b_partial_init.status_code, 200)
        self.assertEqual(
            (res_b_partial_init.get_json()["ca_weight"], res_b_partial_init.get_json()["exam_weight"]),
            (40, 60),
        )

        # 5. Reject invalid types, nulls, ranges, disallowed fields, and bad totals
        invalid_payloads = [
            {"ca_weight": None, "exam_weight": 60},
            {"ca_weight": True, "exam_weight": 99},
            {"ca_weight": "40", "exam_weight": 60},
            {"ca_weight": 40.5, "exam_weight": 59.5},
            {"ca_weight": 0, "exam_weight": 100},
            {"ca_weight": 100, "exam_weight": 0},
            {"ca_weight": 40, "exam_weight": 59},
            {"ca_weight": 40, "exam_weight": 60, "bands": []},
        ]
        for bad_payload in invalid_payloads:
            res_bad = self.client.patch(
                "/api/academic/result-configuration",
                headers=self._headers(self.token_principal_a),
                json=bad_payload,
            )
            self.assertEqual(res_bad.status_code, 400, f"Expected 400 for {bad_payload}, got {res_bad.status_code}")

        # 6. Permissions & tenant isolation
        res_teacher_forbidden = self.client.patch(
            "/api/academic/result-configuration",
            headers=self._headers(self.token_teacher_a),
            json={"ca_weight": 40, "exam_weight": 60},
        )
        self.assertEqual(res_teacher_forbidden.status_code, 403)

        res_cross_tenant = self.client.patch(
            f"/api/academic/result-configuration?school_id={self.school_b.id}",
            headers=self._headers(self.token_principal_a),
            json={"ca_weight": 60, "exam_weight": 40},
        )
        self.assertEqual(res_cross_tenant.status_code, 403)

        res_super_admin = self.client.patch(
            f"/api/academic/result-configuration?school_id={self.school_b.id}",
            headers=self._headers(self.token_super_admin),
            json={"ca_weight": 80, "exam_weight": 20},
        )
        self.assertEqual(res_super_admin.status_code, 200)
        self.assertEqual(
            (res_super_admin.get_json()["ca_weight"], res_super_admin.get_json()["exam_weight"]),
            (80, 20),
        )

        # 7. Existing unfinalized raw-score conflict protection
        score_res = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers(self.token_teacher_b),
            json={
                "student_id": self.student_b1.id,
                "class_subject_offering_id": self.offering_b.id,
                "ca_score": 75,
                "exam_score": 15,
            },
        )
        self.assertEqual(score_res.status_code, 201)

        res_conflict = self.client.patch(
            f"/api/academic/result-configuration?school_id={self.school_b.id}",
            headers=self._headers(self.token_principal_b),
            json={"ca_weight": 40, "exam_weight": 60},
        )
        self.assertEqual(res_conflict.status_code, 400)
        self.assertIn("exceed these limits", res_conflict.get_json()["error"])

        # 8. School exclusive locking serializes concurrent score mutation behind weight update
        lock_held = threading.Event()
        release_lock = threading.Event()
        events = []
        conc_errors = []
        principal_a_id = self.user_principal_a.id
        teacher_a_id = self.user_teacher_a.id
        school_a_id = self.school_a.id
        offering_a_id = self.offering_a.id
        student_a1_id = self.student_a1.id
        orig_lock_exclusive = ScoreEntryControlLockService.lock_school_exclusive

        def _paused_exclusive(sid: int):
            locked_school = orig_lock_exclusive(sid)
            if sid == school_a_id and not lock_held.is_set():
                lock_held.set()
                release_lock.wait(timeout=5)
            return locked_school

        def _weight_worker():
            with self.app.app_context():
                try:
                    caller = db.session.get(User, principal_a_id)
                    ResultConfigurationService.update_assessment_weights(
                        calling_user=caller,
                        school_id=school_a_id,
                        ca_weight=80,
                        exam_weight=20,
                    )
                    events.append("weight_committed")
                except Exception as exc:
                    db.session.rollback()
                    conc_errors.append(f"weight_worker: {exc}")
                finally:
                    db.session.remove()

        def _score_worker():
            if not lock_held.wait(timeout=5):
                conc_errors.append("Timed out waiting for lock_held")
                return
            with self.app.app_context():
                try:
                    caller = db.session.get(User, teacher_a_id)
                    StudentSubjectScoreService.create_score(
                        calling_user=caller,
                        student_id=student_a1_id,
                        class_subject_offering_id=offering_a_id,
                        ca_score=75,
                        exam_score=15,
                    )
                    events.append("score_committed")
                except Exception as exc:
                    db.session.rollback()
                    conc_errors.append(f"score_worker: {exc}")
                finally:
                    db.session.remove()

        with patch.object(
            ScoreEntryControlLockService,
            "lock_school_exclusive",
            side_effect=_paused_exclusive,
        ):
            tw = threading.Thread(target=_weight_worker)
            ts = threading.Thread(target=_score_worker)
            tw.start()
            self.assertTrue(lock_held.wait(timeout=5))
            ts.start()
            time.sleep(0.2)
            self.assertEqual(events, [], "Score creation must wait behind School FOR UPDATE lock")
            release_lock.set()
            tw.join(timeout=5)
            ts.join(timeout=5)

        self.assertEqual(conc_errors, [])
        self.assertEqual(events, ["weight_committed", "score_committed"])
        self.assertEqual(ResultConfigurationService.get_effective_weights(school_a_id), (80, 20))
        self.assertEqual(
            [b.id for b in ResultGradingBand.query.filter_by(school_id=school_a_id).order_by(ResultGradingBand.display_order.asc()).all()],
            orig_band_ids,
        )


if __name__ == "__main__":
    unittest.main()
