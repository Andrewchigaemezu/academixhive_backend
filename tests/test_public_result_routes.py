from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import io
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.routes.public_result_routes import GENERIC_DOWNLOAD_ERROR
from app.services.auth.auth_service import AuthService
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_pdf_service import ReportCardPdfService
from app.services.result.report_card_token_service import ReportCardTokenService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestPublicResultRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_pub_res_rt")

        cls.test_hmac_secret = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "PublicRoutePass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure permissions exist
        cls.created_rp_ids = []
        cls.created_perm_ids = []
        required_perms = [
            (ScratchCardService.PERMISSION_NAME, [cls.role_principal, cls.role_ict_admin]),
            ("manage_result_computation", [cls.role_principal, cls.role_ict_admin]),
            ("publish_results", [cls.role_principal, cls.role_ict_admin]),
            ("unpublish_results", [cls.role_principal, cls.role_ict_admin]),
            ("block_result_access", [cls.role_principal, cls.role_ict_admin]),
            ("view_results", [cls.role_principal, cls.role_ict_admin]),
            ("manage_schools", [cls.role_super_admin]),
        ]
        for perm_name, roles in required_perms:
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=f"Test permission {perm_name}")
                db.session.add(perm)
                db.session.flush()
                cls.created_perm_ids.append(perm.id)
            for r in roles:
                rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first()
                if not rp:
                    new_rp = RolePermission(role_id=r.id, permission_id=perm.id)
                    db.session.add(new_rp)
                    db.session.flush()
                    cls.created_rp_ids.append(new_rp.id)

        # Pre-cleanup before inserting fixtures
        cls._cleanup_database_by_emails(
            ["public_routes_school@test.com", "public_routes_other@test.com"],
            ["principal_public_route@test.com"]
        )

        # 2. Platform SUPER_ADMIN owner and Test Schools
        cls.user_super_admin = User(
            full_name="Public Route Super Admin",
            email="superadmin_public_route@test.com",
            phone="08082223330",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        cls.school = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Alpha Public High School",
            email="public_routes_school@test.com",
            phone="08082223333",
            address="200 Public Avenue, Lagos",
        )
        cls.school_other = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Beta Secondary School",
            email="public_routes_other@test.com",
            phone="08082223334",
            address="201 Public Avenue, Lagos",
        )
        cls.created_school_ids = [cls.school.id, cls.school_other.id]

        # 3. Staff User
        cls.user_principal = User(
            full_name="Public Route Principal",
            email="principal_public_route@test.com",
            phone="08082223335",
            school_id=cls.school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal)
        db.session.flush()
        cls.created_user_ids = [cls.user_principal.id]

        ur = UserRole(user_id=cls.user_principal.id, role_id=cls.role_principal.id, school_id=cls.school.id)
        db.session.add(ur)
        db.session.flush()

        # 4. Session & Term
        cls.session = AcademicSession(
            school_id=cls.school.id,
            name="2025/2026 Academic Session",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session)
        db.session.flush()
        cls.created_session_ids = [cls.session.id]

        cls.term = AcademicTerm(
            academic_session_id=cls.session.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term)
        db.session.flush()
        cls.created_term_ids = [cls.term.id]

        # 5. Class
        cls.school_class = SchoolClass(
            school_id=cls.school.id,
            academic_session_id=cls.session.id,
            level="SS1",
            arm="A",
        )
        db.session.add(cls.school_class)
        db.session.flush()
        cls.created_class_ids = [cls.school_class.id]

        # 6. Result Configuration & Grading Bands
        result_config = SchoolResultConfiguration(
            school_id=cls.school.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add(result_config)

        bands = [
            ResultGradingBand(school_id=cls.school.id, min_score=75, max_score=100, grade="A1", remark="Excellent", display_order=1),
            ResultGradingBand(school_id=cls.school.id, min_score=60, max_score=74, grade="B2", remark="Good", display_order=2),
            ResultGradingBand(school_id=cls.school.id, min_score=50, max_score=59, grade="C4", remark="Credit", display_order=3),
            ResultGradingBand(school_id=cls.school.id, min_score=0, max_score=49, grade="F9", remark="Fail", display_order=4),
        ]
        db.session.add_all(bands)
        db.session.flush()

        # 7. Subjects & Offerings
        cls.subject_math = Subject(school_id=cls.school.id, name="Mathematics", code="MTH", is_active=True)
        cls.subject_eng = Subject(school_id=cls.school.id, name="English Language", code="ENG", is_active=True)
        db.session.add_all([cls.subject_math, cls.subject_eng])
        db.session.flush()

        cls.offering_math = ClassSubjectOffering(
            school_class_id=cls.school_class.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_eng = ClassSubjectOffering(
            school_class_id=cls.school_class.id,
            subject_id=cls.subject_eng.id,
            academic_term_id=cls.term.id,
            display_order=2,
            is_active=True,
        )
        db.session.add_all([cls.offering_math, cls.offering_eng])
        db.session.flush()

        # 8. Students
        cls.student_active = Student(
            school_id=cls.school.id,
            registration_number="REG/PUB/001",
            first_name="Emeka",
            surname="Okonkwo",
            gender="Male",
            date_of_birth=date(2010, 1, 1),
            is_active=True,
        )
        cls.student_blocked = Student(
            school_id=cls.school.id,
            registration_number="REG/PUB/002",
            first_name="Zainab",
            surname="Bello",
            gender="Female",
            date_of_birth=date(2010, 2, 2),
            is_active=True,
        )
        db.session.add_all([cls.student_active, cls.student_blocked])
        db.session.flush()
        cls.created_student_ids = [cls.student_active.id, cls.student_blocked.id]

        # 9. Enrollments & Placements
        enr_1 = StudentEnrollment(student_id=cls.student_active.id, academic_session_id=cls.session.id, enrollment_date=date(2025, 9, 1), status="active")
        enr_2 = StudentEnrollment(student_id=cls.student_blocked.id, academic_session_id=cls.session.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([enr_1, enr_2])
        db.session.flush()
        cls.created_enr_ids = [enr_1.id, enr_2.id]

        place_1 = StudentTermPlacement(
            student_enrollment_id=enr_1.id,
            academic_term_id=cls.term.id,
            school_class_id=cls.school_class.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        place_2 = StudentTermPlacement(
            student_enrollment_id=enr_2.id,
            academic_term_id=cls.term.id,
            school_class_id=cls.school_class.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([place_1, place_2])
        db.session.flush()
        cls.created_placement_ids = [place_1.id, place_2.id]

        # 10. Raw Scores
        scores = [
            StudentSubjectScore(class_subject_offering_id=cls.offering_math.id, student_id=cls.student_active.id, ca_score=40, exam_score=48, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_eng.id, student_id=cls.student_active.id, ca_score=37, exam_score=40, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_math.id, student_id=cls.student_blocked.id, ca_score=35, exam_score=40, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_eng.id, student_id=cls.student_blocked.id, ca_score=34, exam_score=38, entered_by=cls.user_principal.id),
        ]
        db.session.add_all(scores)
        db.session.flush()

        # 11. Psychomotor Skills
        skill_1 = PsychomotorSkill(school_id=cls.school.id, name="Punctuality", is_active=True)
        db.session.add(skill_1)
        db.session.flush()

        psycho_eval = StudentPsychomotorEvaluation(
            student_id=cls.student_active.id,
            academic_term_id=cls.term.id,
            school_class_id=cls.school_class.id,
            school_id=cls.school.id,
            psychomotor_skill_id=skill_1.id,
            rating=4,
            entered_by=cls.user_principal.id,
        )
        db.session.add(psycho_eval)
        db.session.flush()

        # 12. Compute & Publish Results
        cls.computation_run = ResultComputationService.compute_results(
            calling_user=cls.user_principal,
            school_id=cls.school.id,
            academic_session_id=cls.session.id,
            academic_term_id=cls.term.id,
            school_class_id=cls.school_class.id,
        )
        cls.computation_run = ResultComputationService.publish_run(
            calling_user=cls.user_principal,
            run_id=cls.computation_run.id,
        )

        cls.term_result_active = StudentTermResult.query.filter_by(
            computation_run_id=cls.computation_run.id, student_id=cls.student_active.id
        ).first()

        cls.term_result_blocked = StudentTermResult.query.filter_by(
            computation_run_id=cls.computation_run.id, student_id=cls.student_blocked.id
        ).first()

        cls.term_result_blocked = ResultComputationService.set_term_result_access_block(
            calling_user=cls.user_principal,
            term_result_id=cls.term_result_blocked.id,
            is_access_blocked=True,
            school_id=cls.school.id,
        )

        db.session.commit()

    @classmethod
    def _cleanup_database_by_emails(cls, school_emails, user_emails):
        try:
            db.session.rollback()
        except Exception:
            pass

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        db.session.rollback()
        ScratchCard.query.filter_by(school_id=self.school.id).delete(synchronize_session=False)
        db.session.commit()

    def _create_active_card_for_student(self, student_id: int) -> tuple[ScratchCard, str]:
        pin = ScratchCardService.generate_pin()
        fp = ScratchCardService.generate_pin_fingerprint(pin)
        card = ScratchCard(
            school_id=self.school.id,
            student_id=student_id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            pin=pin,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_super_admin.id,
            created_at=datetime.now(timezone.utc),
        )
        db.session.add(card)
        db.session.commit()
        return card, pin

    # =========================================================================
    # 1. School Discovery Endpoint Tests: GET /api/public/schools
    # =========================================================================

    def test_list_public_schools_success(self):
        resp = self.client.get("/api/public/schools")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIsInstance(data, list)
        school_ids = [s["id"] for s in data]
        self.assertIn(self.school.id, school_ids)
        self.assertIn(self.school_other.id, school_ids)
        
        # Verify safe public fields (only id and name, no email/phone/address leak)
        target = next(s for s in data if s["id"] == self.school.id)
        self.assertEqual(set(target.keys()), {"id", "name"})
        self.assertEqual(target["name"], self.school.name)

    def test_list_public_schools_search_filter(self):
        resp = self.client.get("/api/public/schools?search=Alpha")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        names = [s["name"] for s in data]
        self.assertIn(self.school.name, names)
        self.assertNotIn(self.school_other.name, names)

    def test_list_public_schools_search_wildcard_escaping(self):
        resp = self.client.get("/api/public/schools?search=%")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        # Since no school has literal '%', result should not match everything blindly
        matching = [s for s in data if "%" in s["name"]]
        self.assertEqual(len(data), len(matching))

    def test_list_public_schools_rejects_invalid_query_params(self):
        resp = self.client.get("/api/public/schools?invalid_param=123")
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Invalid query parameters", data["error"])

    def test_list_public_schools_rejects_repeated_query_params(self):
        resp = self.client.get("/api/public/schools?search=alpha&search=beta")
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Repeated query parameters", data["error"])

    def test_list_public_schools_rejects_long_search_query(self):
        long_query = "a" * 101
        resp = self.client.get(f"/api/public/schools?search={long_query}")
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Search query must not exceed", data["error"])

    # =========================================================================
    # 2. Public Redemption Endpoint Tests: POST /api/public/results/redeem
    # =========================================================================

    def test_redeem_result_success(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": pin,
        }
        resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.headers.get("Cache-Control"),
            "no-store, no-cache, must-revalidate, max-age=0",
        )
        self.assertEqual(resp.headers.get("Pragma"), "no-cache")
        data = resp.get_json()

        self.assertIn("report_card", data)
        self.assertIn("download_token", data)
        self.assertEqual(data["download_url"], "/api/public/results/report-cards/download")

        # Verify download token can be validated with full scope including school_class_id
        token_claims = ReportCardTokenService.verify_download_token(data["download_token"])
        self.assertEqual(token_claims["student_id"], self.student_active.id)
        self.assertEqual(token_claims["school_class_id"], self.school_class.id)
        self.assertEqual(token_claims["scratch_card_id"], card.id)

        # Verify card remains ACTIVE and increments usage telemetry
        db.session.expire_all()
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 1)
        self.assertIsNotNone(db_card.first_used_at)
        self.assertIsNotNone(db_card.last_used_at)

    def test_redeem_result_is_reusable_across_multiple_checks(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": pin,
        }
        # First verification succeeds
        resp1 = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp1.status_code, 200)

        # Second verification succeeds
        resp2 = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp2.status_code, 200)

        # Third verification succeeds
        resp3 = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp3.status_code, 200)

        db.session.expire_all()
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 3)

    def test_redeem_result_fails_after_card_revoked(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)
        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": pin,
        }
        resp1 = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp1.status_code, 200)
        download_token = resp1.get_json()["download_token"]

        ScratchCardService.revoke_scratch_card(self.user_super_admin, card.id)

        resp2 = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp2.status_code, 400)
        self.assertEqual(resp2.get_json()["error"], PublicResultService.GENERIC_REDEMPTION_ERROR)

        # Previously issued download token also fails once card is revoked
        dl_resp = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {download_token}"},
        )
        self.assertEqual(dl_resp.status_code, 400)
        self.assertEqual(dl_resp.get_json()["error"], GENERIC_DOWNLOAD_ERROR)

    def test_redeem_result_invalid_pin_format(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        bad_pins = ["12345", "123456789012345", "abcdef123456", ""]
        for bad_pin in bad_pins:
            with self.subTest(bad_pin=bad_pin):
                payload = {
                    "school_id": self.school.id,
                    "academic_term_id": self.term.id,
                    "school_class_id": self.school_class.id,
                    "registration_number": self.student_active.registration_number,
                    "pin": bad_pin,
                }
                resp = self.client.post("/api/public/results/redeem", json=payload)
                self.assertEqual(resp.status_code, 400)
                data = resp.get_json()
                self.assertIn("pin", data["error"])

        # Confirm card remains active
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_redeem_result_generic_rejection_for_invalid_pin_does_not_consume_card(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        wrong_pin = "999999999999"
        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": wrong_pin,
        }
        resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertEqual(data["error"], PublicResultService.GENERIC_REDEMPTION_ERROR)

        # Confirm card remains active
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_redeem_result_generic_rejection_for_incorrect_student(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": "REG/NONEXISTENT",
            "pin": pin,
        }
        resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertEqual(data["error"], PublicResultService.GENERIC_REDEMPTION_ERROR)

        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_redeem_result_generic_rejection_for_blocked_result(self):
        card, pin = self._create_active_card_for_student(self.student_blocked.id)

        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_blocked.registration_number,
            "pin": pin,
        }
        resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        # Route enforces generic anti-enumeration error
        self.assertEqual(data["error"], PublicResultService.GENERIC_REDEMPTION_ERROR)

        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_redeem_result_missing_and_disallowed_fields(self):
        # Missing required field
        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            # pin is missing
        }
        resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("pin is required", resp.get_json()["error"])

        # Disallowed extra field
        payload_extra = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": "123456789012",
            "extra_field": "disallowed",
        }
        resp_extra = self.client.post("/api/public/results/redeem", json=payload_extra)
        self.assertEqual(resp_extra.status_code, 400)
        self.assertIn("Fields not allowed", resp_extra.get_json()["error"])

    def test_redeem_result_rejects_query_parameters(self):
        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": "123456789012",
        }
        resp = self.client.post("/api/public/results/redeem?foo=bar", json=payload)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid query parameters", resp.get_json()["error"])

    def test_redeem_result_rejects_non_json(self):
        resp = self.client.post(
            "/api/public/results/redeem",
            data="not a json",
            content_type="text/plain",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Content-Type must be application/json", resp.get_json()["error"])

    def test_redeem_result_post_commit_token_failure_does_not_reactivate_card(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": pin,
        }

        with patch.object(ReportCardTokenService, "create_download_token", side_effect=RuntimeError("Token generation failed")):
            resp = self.client.post("/api/public/results/redeem", json=payload)
            self.assertEqual(resp.status_code, 500)

        # Card remains ACTIVE even if token creation fails post-commit
        db.session.expire_all()
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 1)

    # =========================================================================
    # 3. Public Download Endpoint Tests: GET /api/public/results/report-cards/download
    # =========================================================================

    def test_download_report_card_pdf_success(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        # Redeem to get download token
        payload = {
            "school_id": self.school.id,
            "academic_term_id": self.term.id,
            "school_class_id": self.school_class.id,
            "registration_number": self.student_active.registration_number,
            "pin": pin,
        }
        redeem_resp = self.client.post("/api/public/results/redeem", json=payload)
        self.assertEqual(redeem_resp.status_code, 200)
        download_token = redeem_resp.get_json()["download_token"]

        # Call download endpoint
        headers = {"Authorization": f"Bearer {download_token}"}
        resp = self.client.get("/api/public/results/report-cards/download", headers=headers)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/pdf")
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store, no-cache, must-revalidate, max-age=0")
        self.assertEqual(resp.headers.get("Pragma"), "no-cache")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

        content_disp = resp.headers.get("Content-Disposition", "")
        self.assertIn("attachment", content_disp)
        self.assertIn("report_card_REG_PUB_001_First_Term.pdf", content_disp)

        # Verify PDF bytes
        pdf_bytes = resp.data
        self.assertTrue(len(pdf_bytes) > 100)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertTrue(pdf_bytes.rstrip().endswith(b"%%EOF") or b"%EOF" in pdf_bytes[-100:])

    def test_download_report_card_pdf_missing_or_malformed_auth_header(self):
        # Missing header
        resp1 = self.client.get("/api/public/results/report-cards/download")
        self.assertEqual(resp1.status_code, 401)
        self.assertIn("Authorization header is required", resp1.get_json()["error"])

        # Non-Bearer scheme
        resp2 = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": "Basic dXNlcjpwYXNz"},
        )
        self.assertEqual(resp2.status_code, 401)
        self.assertIn("Bearer scheme", resp2.get_json()["error"])

        # Empty token
        resp3 = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": "Bearer  "},
        )
        self.assertEqual(resp3.status_code, 401)

    def test_download_report_card_pdf_invalid_or_expired_token(self):
        # Malformed JWT
        resp1 = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        self.assertEqual(resp1.status_code, 401)
        self.assertIn("Invalid or expired download token", resp1.get_json()["error"])

        # Wrong signature / secret
        import jwt
        wrong_token = jwt.encode(
            {
                "sub": str(self.student_active.id),
                "token_type": "report_card_download",
                "school_id": self.school.id,
                "student_id": self.student_active.id,
                "school_class_id": self.school_class.id,
                "academic_session_id": self.session.id,
                "academic_term_id": self.term.id,
                "student_term_result_id": self.term_result_active.id,
                "scratch_card_id": 1,
                "exp": datetime.now(timezone.utc).timestamp() + 3600,
            },
            "wrong_secret_key_32_bytes_long_min!!",
            algorithm="HS256",
        )
        resp2 = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {wrong_token}"},
        )
        self.assertEqual(resp2.status_code, 401)

        # Expired token
        from datetime import timedelta
        from flask_jwt_extended import create_access_token
        expired_token = create_access_token(
            identity=f"report_card_download:1:{self.term_result_active.id}",
            expires_delta=timedelta(seconds=-10),
            additional_claims={
                "token_type": "report_card_download",
                "school_id": self.school.id,
                "student_id": self.student_active.id,
                "school_class_id": self.school_class.id,
                "academic_session_id": self.session.id,
                "academic_term_id": self.term.id,
                "student_term_result_id": self.term_result_active.id,
                "scratch_card_id": 1,
            },
        )
        resp3 = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        self.assertEqual(resp3.status_code, 401)

    def test_download_report_card_pdf_rejects_query_parameters(self):
        resp = self.client.get("/api/public/results/report-cards/download?page=1")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Query parameters are not permitted", resp.get_json()["error"])

    def test_download_report_card_pdf_eligibility_rejection_for_blocked_result(self):
        # Create an active card for student_blocked (reusable model allows download lookup on ACTIVE cards, but blocked result rejects)
        card, pin = self._create_active_card_for_student(self.student_blocked.id)

        token = ReportCardTokenService.create_download_token(
            school_id=self.school.id,
            student_id=self.student_blocked.id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            student_term_result_id=self.term_result_blocked.id,
            scratch_card_id=card.id,
        )

        resp = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["error"], GENERIC_DOWNLOAD_ERROR)

    def test_download_report_card_pdf_eligibility_rejection_for_revoked_card(self):
        # Token pointing to a REVOKED scratch card
        card, pin = self._create_active_card_for_student(self.student_active.id)
        card.revoke()
        db.session.commit()

        token = ReportCardTokenService.create_download_token(
            school_id=self.school.id,
            student_id=self.student_active.id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            student_term_result_id=self.term_result_active.id,
            scratch_card_id=card.id,
        )

        resp = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["error"], GENERIC_DOWNLOAD_ERROR)

    def test_download_report_card_pdf_generator_empty_output_handling(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        token = ReportCardTokenService.create_download_token(
            school_id=self.school.id,
            student_id=self.student_active.id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            student_term_result_id=self.term_result_active.id,
            scratch_card_id=card.id,
        )

        with patch.object(ReportCardPdfService, "generate_report_card_pdf", return_value=b""):
            resp = self.client.get(
                "/api/public/results/report-cards/download",
                headers={"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(resp.status_code, 500)
            data = resp.get_json()
            self.assertIn("An unexpected error occurred while generating the report card PDF", data["error"])

    def test_download_report_card_pdf_filename_fallback_when_metadata_missing(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        token = ReportCardTokenService.create_download_token(
            school_id=self.school.id,
            student_id=self.student_active.id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            student_term_result_id=self.term_result_active.id,
            scratch_card_id=card.id,
        )

        # Mock service to return payload without student registration_number and term name
        with patch.object(
            PublicResultService,
            "get_report_card_for_download",
            return_value={"student": {}, "academic_term": {}, "school": {}, "subjects": []},
        ):
            with patch.object(ReportCardPdfService, "generate_report_card_pdf", return_value=b"%PDF-1.4 test"):
                resp = self.client.get(
                    "/api/public/results/report-cards/download",
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(resp.status_code, 200)
                content_disp = resp.headers.get("Content-Disposition", "")
                self.assertIn("filename=report_card.pdf", content_disp)

    # =========================================================================
    # 4. Authentication Isolation Tests
    # =========================================================================

    def test_download_token_rejected_by_staff_endpoints(self):
        """A report card download token cannot authenticate ordinary protected staff routes."""
        card, pin = self._create_active_card_for_student(self.student_active.id)

        download_token = ReportCardTokenService.create_download_token(
            school_id=self.school.id,
            student_id=self.student_active.id,
            school_class_id=self.school_class.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            student_term_result_id=self.term_result_active.id,
            scratch_card_id=card.id,
        )

        headers = {"Authorization": f"Bearer {download_token}"}

        # Try accessing staff routes
        resp_schools = self.client.get("/api/schools", headers=headers)
        self.assertIn(resp_schools.status_code, [401, 403, 422])

        resp_me = self.client.get("/api/auth/me", headers=headers)
        self.assertIn(resp_me.status_code, [401, 403, 422])

        resp_compute = self.client.post("/api/results/compute", json={}, headers=headers)
        self.assertIn(resp_compute.status_code, [401, 403, 422])

    def test_staff_token_rejected_by_download_endpoint(self):
        """An ordinary staff user JWT access token cannot authorize PDF downloads."""
        staff_token = AuthService.create_access_token(user=self.user_principal)

        headers = {"Authorization": f"Bearer {staff_token}"}
        resp = self.client.get("/api/public/results/report-cards/download", headers=headers)

        self.assertEqual(resp.status_code, 401)
        self.assertIn("Invalid or expired download token", resp.get_json()["error"])


if __name__ == "__main__":
    unittest.main()
