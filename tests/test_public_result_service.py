import hashlib
import threading
from sqlalchemy import text
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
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
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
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
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.result.public_result_service import PublicResultService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestPublicResultService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_pub_res_svc")

        cls.test_hmac_secret = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "PublicServicePass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin]):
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

        # Pre-cleanup in case previous test run left records
        cls._cleanup_database_by_emails(["public_service@test.com"], ["principal_pub@test.com"])

        # 2. Platform owner & SchoolAccessCode for Test School
        cls.user_super_admin = User(
            full_name="Public Service Super Admin",
            email="superadmin_pub@test.com",
            phone="08081112200",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        pub_code = SchoolAccessCode(
            code_prefix="ACX-PUBS",
            code_hash=hashlib.sha256(b"PUBLIC_TEST_SCHOOL_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(pub_code)
        db.session.flush()

        # 2b. Test School
        cls.school = School(
            name="Public Result Test School",
            email="public_service@test.com",
            phone="08081112222",
            address="100 Result Way, Lagos",
            owner_id=cls.user_super_admin.id,
            access_code_id=pub_code.id,
            is_active=True,
        )
        db.session.add(cls.school)
        db.session.flush()
        cls.created_school_ids = [cls.school.id]

        # 3. Staff User
        cls.user_principal = User(
            full_name="Public Service Principal",
            email="principal_pub@test.com",
            phone="08081112223",
            school_id=cls.school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal)
        db.session.flush()
        cls.created_user_ids = [cls.user_super_admin.id, cls.user_principal.id]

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
        cls.student_inactive = Student(
            school_id=cls.school.id,
            registration_number="REG/PUB/003",
            first_name="Tunde",
            surname="Adeyemi",
            gender="Male",
            date_of_birth=date(2010, 3, 3),
            is_active=False,
        )
        db.session.add_all([cls.student_active, cls.student_blocked, cls.student_inactive])
        db.session.flush()
        cls.created_student_ids = [cls.student_active.id, cls.student_blocked.id, cls.student_inactive.id]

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

        # 12. Compute & Publish Results via ResultComputationService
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

        # Retrieve StudentTermResults
        cls.term_result_active = StudentTermResult.query.filter_by(
            computation_run_id=cls.computation_run.id, student_id=cls.student_active.id
        ).first()

        cls.term_result_blocked = StudentTermResult.query.filter_by(
            computation_run_id=cls.computation_run.id, student_id=cls.student_blocked.id
        ).first()

        # Access-block student_blocked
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

    def tearDown(self):
        db.session.rollback()

    def _create_active_card_for_student(
        self, student_id: int, school_class_id: int | None = None
    ) -> tuple[ScratchCard, str]:
        pin = ScratchCardService.generate_pin()
        fp = ScratchCardService.generate_pin_fingerprint(pin)
        card = ScratchCard(
            school_id=self.school.id,
            student_id=student_id,
            school_class_id=school_class_id or self.school_class.id,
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

    def _create_active_card_for_student_with_pin(
        self,
        student_id: int,
        pin: str,
        use_plaintext: bool = True,
        school_class_id: int | None = None,
    ) -> ScratchCard:
        del use_plaintext
        fp = ScratchCardService.generate_pin_fingerprint(pin)
        card = ScratchCard(
            school_id=self.school.id,
            student_id=student_id,
            school_class_id=school_class_id or self.school_class.id,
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
        return card

    # =========================================================================
    # Redemption Tests
    # =========================================================================

    def test_redeem_scratch_card_success(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )

        self.assertIn("report_card", res)
        self.assertIn("token_context", res)

        tc = res["token_context"]
        self.assertEqual(tc["school_id"], self.school.id)
        self.assertEqual(tc["student_id"], self.student_active.id)
        self.assertEqual(tc["school_class_id"], self.school_class.id)
        self.assertEqual(tc["academic_session_id"], self.session.id)
        self.assertEqual(tc["academic_term_id"], self.term.id)
        self.assertEqual(tc["student_term_result_id"], self.term_result_active.id)
        self.assertEqual(tc["scratch_card_id"], card.id)

        # Confirm card stays ACTIVE and records first use telemetry
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 1)
        self.assertIsNotNone(db_card.first_used_at)
        self.assertEqual(db_card.last_used_at, db_card.first_used_at)

        # Confirm payload structure
        rc = res["report_card"]
        self.assertEqual(rc["student"]["registration_number"], self.student_active.registration_number)
        self.assertEqual(rc["school"]["name"], self.school.name)
        self.assertEqual(rc["summary"]["total_score"], self.term_result_active.total_score)

    def test_redeem_scratch_card_reusable_and_revocation_stops_access(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        # First verification
        res1 = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        db.session.expire_all()
        c1 = db.session.get(ScratchCard, card.id)
        first_ts = c1.first_used_at
        self.assertEqual(c1.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(c1.usage_count, 1)

        # Second verification preserves first_used_at and updates last_used_at
        res2 = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        self.assertIn("report_card", res2)
        db.session.expire_all()
        c2 = db.session.get(ScratchCard, card.id)
        self.assertEqual(c2.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(c2.usage_count, 2)
        self.assertEqual(c2.first_used_at, first_ts)
        self.assertGreaterEqual(c2.last_used_at, first_ts)

        # Third verification
        PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        db.session.expire_all()
        c3 = db.session.get(ScratchCard, card.id)
        self.assertEqual(c3.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(c3.usage_count, 3)

        # Failed check does not increment usage_count
        with self.assertRaises(ValueError):
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_blocked.registration_number,
                pin=pin,
            )
        db.session.expire_all()
        self.assertEqual(db.session.get(ScratchCard, card.id).usage_count, 3)

        # SUPER_ADMIN revokes after repeated uses -> blocks subsequent verifications and downloads
        revoked = ScratchCardService.revoke_scratch_card(self.user_super_admin, card.id)
        self.assertEqual(revoked.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(revoked.usage_count, 3)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_active.registration_number,
                pin=pin,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

        with self.assertRaises(ValueError) as ctx_dl:
            PublicResultService.get_report_card_for_download(**res1["token_context"])
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx_dl.exception))

    def test_redeem_scratch_card_invalid_pin_does_not_increment_usage(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)
        wrong_pin = "999999999999"

        with self.assertRaises(ValueError):
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_active.registration_number,
                pin=wrong_pin,
            )

        # Confirm card remains ACTIVE with usage_count == 0
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 0)
        self.assertIsNone(db_card.first_used_at)
        self.assertIsNone(db_card.last_used_at)

    def test_redeem_scratch_card_blocked_result_rejection(self):
        card, pin = self._create_active_card_for_student(self.student_blocked.id)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_blocked.registration_number,
                pin=pin,
            )
        self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))

        # Confirm card remains ACTIVE
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_redeem_scratch_card_input_validation(self):
        bad_cases = [
            (None, 1, 1, "REG/001", "123456789012"),
            (1, None, 1, "REG/001", "123456789012"),
            (1, 1, None, "REG/001", "123456789012"),
            (1, 1, 1, "", "123456789012"),
            (1, 1, 1, "REG/001", "123"),  # invalid length
            (1, 1, 1, "REG/001", "abcdefghijkl"),  # non-digits
            (1, 1, 1, "REG/001", " 123456789012"),  # leading whitespace
            (1, 1, 1, "REG/001", "123456789012 "),  # trailing whitespace
            (1, 1, 1, "REG/001", "12345 678901"),  # internal whitespace
            (1, 1, 1, "REG/001", "١٢٣٤٥٦٧٨٩٠١٢"),  # non-ASCII unicode digits
            (1, 1, 1, "REG/001", True),  # boolean
            (1, 1, 1, "REG/001", False),  # boolean
            (1, 1, 1, "REG/001", None),  # None
            (1, 1, 1, "REG/001", 123456789012),  # non-string integer
        ]
        for sch_id, term_id, cls_id, reg_no, pin_val in bad_cases:
            with self.subTest(sch_id=sch_id, term_id=term_id, cls_id=cls_id, reg_no=reg_no, pin_val=pin_val):
                with self.assertRaises(ValueError):
                    PublicResultService.redeem_scratch_card(
                        school_id=sch_id,
                        academic_term_id=term_id,
                        school_class_id=cls_id,
                        registration_number=reg_no,
                        pin=pin_val,
                    )

    # =========================================================================
    # PIN Validation Unit Tests (_validate_pin)
    # =========================================================================

    def test_validate_pin_valid_accepted_unchanged(self):
        """Valid 12-digit ASCII PINs, including leading zeros, are accepted and returned unchanged."""
        valid_pins = [
            "123456789012",
            "012345678901",
            "000000000000",
            "001234567890",
            "000012345678",
            "099999999999",
            "987654321098",
        ]
        for p in valid_pins:
            with self.subTest(pin=p):
                result = PublicResultService._validate_pin(p)
                self.assertEqual(result, p)
                self.assertIsInstance(result, str)

    def test_validate_pin_rejects_whitespace(self):
        """PINs with leading, trailing, or internal whitespace are not normalized and raise ValueError."""
        whitespace_pins = [
            " 123456789012",     # Leading space
            "  012345678901",    # Multiple leading spaces
            "123456789012 ",     # Trailing space
            "012345678901  ",    # Multiple trailing spaces
            " 123456789012 ",    # Both leading and trailing
            " 012345678901 ",
            "12345 678901",      # Internal space
            "123456 789012",     # Internal space
            "0123 4567 8901",    # Internal spaces
            "\t123456789012",    # Tab
            "123456789012\n",    # Newline
            "\r\n123456789012",  # Carriage return
            "            ",      # 12 spaces
            " ",
        ]
        for wp in whitespace_pins:
            with self.subTest(whitespace_pin=repr(wp)):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService._validate_pin(wp)
                self.assertEqual(
                    str(ctx.exception),
                    f"Scratch card PIN must be exactly {PublicResultService.PIN_LENGTH} numeric digits.",
                )

    def test_validate_pin_rejects_letters_and_symbols(self):
        """PINs with letters, symbols, or punctuation raise ValueError."""
        non_numeric_pins = [
            "abcdefghijkl",
            "ABCDEFGHIJKL",
            "12345678901a",
            "A12345678901",
            "01234567890X",
            "01234567890!",
            "1234-5678-90",
            "+12345678901",
            "01234.678901",
            "12345#678901",
        ]
        for nnp in non_numeric_pins:
            with self.subTest(pin=nnp):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService._validate_pin(nnp)
                self.assertEqual(
                    str(ctx.exception),
                    f"Scratch card PIN must be exactly {PublicResultService.PIN_LENGTH} numeric digits.",
                )

    def test_validate_pin_rejects_incorrect_lengths(self):
        """PINs with length != 12 digits raise ValueError."""
        wrong_length_pins = [
            "",
            "0",
            "12",
            "123",
            "123456",
            "12345678901",      # 11 digits
            "1234567890123",    # 13 digits
            "1234567890123456", # 16 digits
        ]
        for wlp in wrong_length_pins:
            with self.subTest(pin=wlp):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService._validate_pin(wlp)
                self.assertEqual(
                    str(ctx.exception),
                    f"Scratch card PIN must be exactly {PublicResultService.PIN_LENGTH} numeric digits.",
                )

    def test_validate_pin_rejects_unicode_digits(self):
        """PINs containing non-ASCII Unicode digits raise ValueError."""
        unicode_pins = [
            "১২৩৪৫৬৭৮৯০১২",    # Bengali
            "١٢٣٤٥٦٧٨٩٠١٢",    # Arabic-Indic
            "१२३४५६७८९०१२",    # Devanagari
            "１２３４５６７８９０１２",  # Fullwidth
            "01234567890١",    # Mixed ASCII + Unicode
            "١23456789012",    # Leading Unicode digit
        ]
        for up in unicode_pins:
            with self.subTest(unicode_pin=up):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService._validate_pin(up)
                self.assertEqual(
                    str(ctx.exception),
                    f"Scratch card PIN must be exactly {PublicResultService.PIN_LENGTH} numeric digits.",
                )

    def test_validate_pin_rejects_booleans_and_non_string_inputs(self):
        """Booleans, None, and non-string inputs raise ValueError indicating PIN is required."""
        bad_types = [
            None,
            True,
            False,
            123456789012,
            12345678901.0,
            ["123456789012"],
            {"pin": "123456789012"},
            (123456789012,),
        ]
        for bt in bad_types:
            with self.subTest(bad_type=type(bt)):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService._validate_pin(bt)
                self.assertEqual(str(ctx.exception), "Scratch card PIN is required.")

    def test_redeem_scratch_card_success_with_leading_zero_pin(self):
        """A scratch card with a leading-zero PIN is redeemed successfully when submitted without normalization."""
        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )

        self.assertIn("report_card", res)
        self.assertIn("token_context", res)
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 1)
        self.assertIsNotNone(db_card.first_used_at)

    def test_redeem_scratch_card_rejects_whitespace_padded_pin_without_recording_use(self):
        """Submitting a whitespace-padded PIN is rejected at validation and does not record usage."""
        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        whitespace_variants = [
            f" {pin}",
            f"{pin} ",
            f" {pin} ",
            f"\t{pin}\n",
        ]
        for wp in whitespace_variants:
            with self.subTest(whitespace_pin=repr(wp)):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService.redeem_scratch_card(
                        school_id=self.school.id,
                        academic_term_id=self.term.id,
                        school_class_id=self.school_class.id,
                        registration_number=self.student_active.registration_number,
                        pin=wp,
                    )
                self.assertIn("Scratch card PIN must be exactly", str(ctx.exception))
                db_card = db.session.get(ScratchCard, card.id)
                self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
                self.assertEqual(db_card.usage_count, 0)

    # =========================================================================
    # Download Lookup Tests
    # =========================================================================

    def test_get_report_card_for_download_success(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)
        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        tc = res["token_context"]

        download_payload = PublicResultService.get_report_card_for_download(**tc)

        self.assertIsInstance(download_payload, dict)
        self.assertEqual(download_payload["student"]["registration_number"], self.student_active.registration_number)
        self.assertEqual(download_payload["school"]["name"], self.school.name)
        self.assertEqual(len(download_payload["subjects"]), 2)

    def test_get_report_card_for_download_rejects_revoked_card(self):
        card, _ = self._create_active_card_for_student(self.student_active.id)
        card.revoke()
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

    def test_get_report_card_for_download_rejects_blocked_result(self):
        card, _ = self._create_active_card_for_student(self.student_blocked.id)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_blocked.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_blocked.id,
                scratch_card_id=card.id,
            )
        self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))

    def test_get_report_card_for_download_rejects_claim_mismatch(self):
        card, _ = self._create_active_card_for_student(self.student_active.id)

        # Mismatched school_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=9999,
                student_id=self.student_active.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )

        # Mismatched school_class_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                school_class_id=9999,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )

        # Mismatched student_term_result_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=9999,
                scratch_card_id=card.id,
            )

        # Mismatched student_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_blocked.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )

        # Mismatched academic_session_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                school_class_id=self.school_class.id,
                academic_session_id=9999,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )

        # Mismatched academic_term_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                school_class_id=self.school_class.id,
                academic_session_id=self.session.id,
                academic_term_id=9999,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )

    def test_get_report_card_for_download_checks_live_database_state_after_redemption(self):
        """Verify that blocking a result AFTER redemption prevents subsequent downloads."""
        card, pin = self._create_active_card_for_student(self.student_active.id)
        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        tc = res["token_context"]

        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal,
            term_result_id=self.term_result_active.id,
            is_access_blocked=True,
            school_id=self.school.id,
        )

        try:
            with self.assertRaises(ValueError) as ctx:
                PublicResultService.get_report_card_for_download(**tc)
            self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))
        finally:
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal,
                term_result_id=self.term_result_active.id,
                is_access_blocked=False,
                school_id=self.school.id,
            )

    def test_get_report_card_for_download_allows_inactive_student(self):
        """Verify that an inactive student can download published report cards with an ACTIVE card."""
        card, pin = self._create_active_card_for_student(self.student_active.id)
        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        tc = res["token_context"]

        self.student_active.is_active = False
        db.session.commit()

        try:
            download_payload = PublicResultService.get_report_card_for_download(**tc)
            self.assertIsInstance(download_payload, dict)
            self.assertEqual(
                download_payload["student"]["registration_number"],
                self.student_active.registration_number,
            )
        finally:
            self.student_active.is_active = True
            db.session.commit()

    def test_redeem_scratch_card_card_assigned_to_other_student(self):
        """Card generated for student_active cannot be redeemed for student_blocked."""
        card, pin = self._create_active_card_for_student(self.student_active.id)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_blocked.registration_number,
                pin=pin,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 0)

    def test_redeem_scratch_card_inactive_student(self):
        card, pin = self._create_active_card_for_student(self.student_inactive.id)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_inactive.registration_number,
                pin=pin,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

    def test_redeem_scratch_card_success_for_deactivated_student_with_published_result(self):
        """Inactive student with active enrollment/placement accesses published results repeatedly."""
        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        self.student_active.is_active = False
        db.session.commit()

        try:
            res = PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_active.registration_number,
                pin=pin,
            )
            self.assertIn("report_card", res)
            self.assertIn("token_context", res)
            self.assertEqual(
                res["report_card"]["student"]["registration_number"],
                self.student_active.registration_number,
            )
            db_card = db.session.get(ScratchCard, card.id)
            self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(db_card.usage_count, 1)
        finally:
            self.student_active.is_active = True
            db.session.commit()

    def test_redeem_scratch_card_concurrent_reuses_preserve_atomic_usage_count(self):
        """Concurrent verification requests for the same reusable card both succeed and increment usage_count cleanly."""
        import threading

        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        results = []
        errors = []
        barrier = threading.Barrier(3)

        school_id = self.school.id
        term_id = self.term.id
        class_id = self.school_class.id
        reg_number = self.student_active.registration_number

        def worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = PublicResultService.redeem_scratch_card(
                        school_id=school_id,
                        academic_term_id=term_id,
                        school_class_id=class_id,
                        registration_number=reg_number,
                        pin=pin,
                    )
                    results.append(res)
                except Exception as e:
                    errors.append(e)
                finally:
                    db.session.remove()

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 3)

        db.session.expire_all()
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(db_card.usage_count, 3)
        self.assertIsNotNone(db_card.first_used_at)
        self.assertIsNotNone(db_card.last_used_at)

    def test_class_transfer_cannot_expand_card_scope(self):
        """Card issued for Class A cannot access Class B results even after student transfer."""
        other_class = SchoolClass(
            school_id=self.school.id,
            academic_session_id=self.session.id,
            level="SS1",
            arm="B",
        )
        db.session.add(other_class)
        db.session.commit()

        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(
            self.student_active.id,
            pin,
            use_plaintext=True,
            school_class_id=self.school_class.id,
        )

        # Simulate same-term placement switch in DB to Class B
        orig_placement = StudentTermPlacement.query.filter_by(
            student_enrollment_id=self.created_enr_ids[0],
            academic_term_id=self.term.id,
            is_current=True,
        ).first()
        orig_placement.is_current = False
        new_placement = StudentTermPlacement(
            student_enrollment_id=self.created_enr_ids[0],
            academic_term_id=self.term.id,
            school_class_id=other_class.id,
            placement_date=date(2025, 10, 1),
            is_current=True,
        )
        db.session.add(new_placement)
        db.session.commit()

        try:
            # 1. Card A cannot access Class B
            with self.assertRaises(ValueError) as ctx_b:
                PublicResultService.redeem_scratch_card(
                    self.school.id,
                    self.term.id,
                    other_class.id,
                    self.student_active.registration_number,
                    pin,
                )
            self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx_b.exception))

            # 2. Card A STILL verifies Class A's published result (referencing StudentTermResult.student_term_placement_id)
            res_a = PublicResultService.redeem_scratch_card(
                self.school.id,
                self.term.id,
                self.school_class.id,
                self.student_active.registration_number,
                pin,
            )
            self.assertEqual(res_a["token_context"]["school_class_id"], self.school_class.id)
        finally:
            StudentTermPlacement.query.filter_by(id=new_placement.id).delete(synchronize_session=False)
            orig_placement.is_current = True
            SchoolClass.query.filter_by(id=other_class.id).delete(synchronize_session=False)
            db.session.commit()

    # =========================================================================
    # Concurrency, Locking Order, Identity-Map Refresh & Discovery Tests
    # =========================================================================

    def test_redeem_wrong_school_student_session_term_class_or_pin(self):
        """Mismatched school, student, session, term, class, or PIN rejects without consuming card."""
        other_class = SchoolClass(
            school_id=self.school.id,
            academic_session_id=self.session.id,
            level="SS1",
            arm="B",
        )
        other_term = AcademicTerm(
            academic_session_id=self.session.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 1),
            is_active=False,
        )
        other_session = AcademicSession(
            school_id=self.school.id,
            name="2024/2025 Academic Session",
            start_date=date(2024, 9, 1),
            end_date=date(2025, 7, 31),
            is_active=False,
        )
        db.session.add_all([other_class, other_term, other_session])
        db.session.commit()

        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        bad_inputs = [
            (999999, self.term.id, self.school_class.id, self.student_active.registration_number, pin),
            (self.school.id, other_term.id, self.school_class.id, self.student_active.registration_number, pin),
            (self.school.id, self.term.id, other_class.id, self.student_active.registration_number, pin),
            (self.school.id, self.term.id, self.school_class.id, self.student_blocked.registration_number, pin),
            (self.school.id, self.term.id, self.school_class.id, self.student_active.registration_number, "000000000001"),
        ]
        for sid, tid, cid, reg, pval in bad_inputs:
            with self.subTest(sid=sid, tid=tid, cid=cid, reg=reg):
                with self.assertRaises(ValueError) as ctx:
                    PublicResultService.redeem_scratch_card(sid, tid, cid, reg, pval)
                self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

        # Session mismatch between term and card
        orig_term_session_id = card.academic_session_id
        card.academic_session_id = other_session.id
        db.session.commit()
        try:
            with self.assertRaises(ValueError) as ctx:
                PublicResultService.redeem_scratch_card(
                    self.school.id, self.term.id, self.school_class.id, self.student_active.registration_number, pin
                )
            self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))
        finally:
            card.academic_session_id = orig_term_session_id
            db.session.commit()
            db_card = db.session.get(ScratchCard, card.id)
            self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
            SchoolClass.query.filter_by(id=other_class.id).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=other_term.id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=other_session.id).delete(synchronize_session=False)
            db.session.commit()

    def test_placement_transfer_and_enrollment_change_races_abort_redemption(self):
        """
        - Concurrent student placement change (to another class or deactivated current placement)
          between School lock and placement lock rejects redemption cleanly without consuming card.
        - Concurrent StudentEnrollment deactivation rejects redemption cleanly without consuming card.
        """
        alt_class = SchoolClass(
            school_id=self.school.id,
            academic_session_id=self.session.id,
            level="SS1",
            arm="C",
        )
        db.session.add(alt_class)
        db.session.commit()

        pin_place = "0" + ScratchCardService.generate_pin(11)
        card_place = self._create_active_card_for_student_with_pin(self.student_active.id, pin_place, use_plaintext=True)
        pin_enr = "0" + ScratchCardService.generate_pin(11)
        # card_enr binds to student_blocked so active uniqueness (school, student, session, term) allows creating both cards cleanly
        card_enr = self._create_active_card_for_student_with_pin(self.student_blocked.id, pin_enr, use_plaintext=True)

        orig_lock = ScoreEntryControlLockService.lock_school_shared

        try:
            # Race A: placement moved to alt_class concurrently
            entered = threading.Event()
            moved = threading.Event()
            once_a = {"flag": False}

            def hook_place(school_id):
                res = orig_lock(school_id)
                if not once_a["flag"]:
                    once_a["flag"] = True
                    entered.set()
                    self.assertTrue(moved.wait(timeout=5))
                return res

            errs_a = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_place):
                def w_redeem():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id,
                                self.term.id,
                                self.school_class.id,
                                self.student_active.registration_number,
                                pin_place,
                            )
                        except Exception as exc:
                            errs_a.append(exc)
                        finally:
                            db.session.remove()

                def w_move_place():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.execute(
                            text(
                                "UPDATE student_term_placements SET school_class_id = :alt "
                                "WHERE student_enrollment_id = :eid AND academic_term_id = :tid AND is_current = TRUE"
                            ),
                            {"alt": alt_class.id, "eid": self.created_enr_ids[0], "tid": self.term.id},
                        )
                        db.session.commit()
                        moved.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_redeem)
                t2 = threading.Thread(target=w_move_place)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_a), 1)
            self.assertIsInstance(errs_a[0], ValueError)
            self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(errs_a[0]))
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_place.id).status, ScratchCard.STATUS_ACTIVE)

            # Restore placement
            db.session.execute(
                text(
                    "UPDATE student_term_placements SET school_class_id = :orig "
                    "WHERE student_enrollment_id = :eid AND academic_term_id = :tid AND is_current = TRUE"
                ),
                {"orig": self.school_class.id, "eid": self.created_enr_ids[0], "tid": self.term.id},
            )
            db.session.commit()

            # Race B: enrollment status flipped to inactive concurrently
            entered.clear()
            enr_changed = threading.Event()
            once_b = {"flag": False}

            def hook_enr(school_id):
                res = orig_lock(school_id)
                if not once_b["flag"]:
                    once_b["flag"] = True
                    entered.set()
                    self.assertTrue(enr_changed.wait(timeout=5))
                return res

            errs_b = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_enr):
                def w_redeem_enr():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id,
                                self.term.id,
                                self.school_class.id,
                                self.student_active.registration_number,
                                pin_enr,
                            )
                        except Exception as exc:
                            errs_b.append(exc)
                        finally:
                            db.session.remove()

                def w_deact_enr():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.execute(
                            text("UPDATE student_enrollments SET status = 'inactive' WHERE id = :eid"),
                            {"eid": self.created_enr_ids[1]},
                        )
                        db.session.commit()
                        enr_changed.set()
                        db.session.remove()

                def w_redeem_enr_fixed():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id,
                                self.term.id,
                                self.school_class.id,
                                self.student_blocked.registration_number,
                                pin_enr,
                            )
                        except Exception as exc:
                            errs_b.append(exc)
                        finally:
                            db.session.remove()

                t1 = threading.Thread(target=w_redeem_enr_fixed)
                t2 = threading.Thread(target=w_deact_enr)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_b), 1)
            self.assertIsInstance(errs_b[0], ValueError)
            self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(errs_b[0]))
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_enr.id).status, ScratchCard.STATUS_ACTIVE)
        finally:
            db.session.execute(
                text(
                    "UPDATE student_term_placements SET school_class_id = :orig "
                    "WHERE student_enrollment_id = :eid AND academic_term_id = :tid AND is_current = TRUE"
                ),
                {"orig": self.school_class.id, "eid": self.created_enr_ids[0], "tid": self.term.id},
            )
            db.session.execute(
                text("UPDATE student_enrollments SET status = 'active' WHERE id = :eid"),
                {"eid": self.created_enr_ids[1]},
            )
            SchoolClass.query.filter_by(id=alt_class.id).delete(synchronize_session=False)
            db.session.commit()

    def test_computation_run_unpublish_access_block_and_card_revocation_races(self):
        """
        - Concurrent unpublish_run during redemption/download rejects with UNPUBLISHED_RESULT_ERROR.
        - Concurrent set_term_result_access_block(True) rejects redemption with BLOCKED_RESULT_ERROR.
        - Concurrent ScratchCardService.revoke_scratch_card rejects redemption with GENERIC_REDEMPTION_ERROR.
        """
        other_student = Student(
            school_id=self.school.id,
            registration_number="REG/OTHER/99",
            surname="Other",
            first_name="Student",
            gender="Male",
            date_of_birth=date(2010, 3, 3),
            is_active=True,
        )
        db.session.add(other_student)
        db.session.flush()
        pin_unpub = "0" + ScratchCardService.generate_pin(11)
        card_unpub = self._create_active_card_for_student_with_pin(self.student_active.id, pin_unpub, use_plaintext=True)
        pin_blk = "0" + ScratchCardService.generate_pin(11)
        card_blk = self._create_active_card_for_student_with_pin(self.student_blocked.id, pin_blk, use_plaintext=True)
        pin_rev = "0" + ScratchCardService.generate_pin(11)
        card_rev = self._create_active_card_for_student_with_pin(other_student.id, pin_rev, use_plaintext=True)

        orig_lock = ScoreEntryControlLockService.lock_school_shared

        try:
            # Race 1: unpublish_run before redemption locks ResultComputationRun
            entered = threading.Event()
            done = threading.Event()
            once1 = {"flag": False}

            def hook_unpub(school_id):
                res = orig_lock(school_id)
                if not once1["flag"]:
                    once1["flag"] = True
                    entered.set()
                    self.assertTrue(done.wait(timeout=5))
                return res

            errs1 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_unpub):
                def w_red():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id, self.term.id, self.school_class.id,
                                self.student_active.registration_number, pin_unpub
                            )
                        except Exception as exc:
                            errs1.append(exc)
                        finally:
                            db.session.remove()

                def w_unpub():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        ResultComputationService.unpublish_run(self.user_principal.id, self.computation_run.id)
                        done.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_red)
                t2 = threading.Thread(target=w_unpub)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs1), 1)
            self.assertIn(PublicResultService.UNPUBLISHED_RESULT_ERROR, str(errs1[0]))
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_unpub.id).status, ScratchCard.STATUS_ACTIVE)
            ResultComputationService.publish_run(self.user_principal.id, self.computation_run.id)

            # Race 2: access block enabled concurrently during redemption
            entered.clear()
            done.clear()
            once2 = {"flag": False}

            def hook_blk(school_id):
                res = orig_lock(school_id)
                if not once2["flag"]:
                    once2["flag"] = True
                    entered.set()
                    self.assertTrue(done.wait(timeout=5))
                return res

            errs2 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_blk):
                def w_red2():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id, self.term.id, self.school_class.id,
                                self.student_blocked.registration_number, pin_blk
                            )
                        except Exception as exc:
                            errs2.append(exc)
                        finally:
                            db.session.remove()

                def w_blk():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        ResultComputationService.set_term_result_access_block(
                            self.user_principal.id, self.term_result_blocked.id, False, self.school.id
                        )
                        ResultComputationService.set_term_result_access_block(
                            self.user_principal.id, self.term_result_blocked.id, True, self.school.id
                        )
                        done.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_red2)
                t2 = threading.Thread(target=w_blk)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs2), 1)
            self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(errs2[0]))
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_blk.id).status, ScratchCard.STATUS_ACTIVE)
            ResultComputationService.set_term_result_access_block(
                self.user_principal.id, self.term_result_active.id, False, self.school.id
            )

            # Race 3: ScratchCard revoked concurrently before redemption locks ScratchCard
            entered.clear()
            done.clear()
            once3 = {"flag": False}

            def hook_rev(school_id):
                res = orig_lock(school_id)
                if not once3["flag"]:
                    once3["flag"] = True
                    entered.set()
                    self.assertTrue(done.wait(timeout=5))
                return res

            errs3 = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev):
                def w_red3():
                    with self.app.app_context():
                        try:
                            PublicResultService.redeem_scratch_card(
                                self.school.id, self.term.id, self.school_class.id,
                                self.student_active.registration_number, pin_rev
                            )
                        except Exception as exc:
                            errs3.append(exc)
                        finally:
                            db.session.remove()

                def w_rev():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        ScratchCardService.revoke_scratch_card(self.user_super_admin.id, card_rev.id)
                        done.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_red3)
                t2 = threading.Thread(target=w_rev)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs3), 1)
            self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(errs3[0]))
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_rev.id).status, ScratchCard.STATUS_REVOKED)
        finally:
            db.session.rollback()
            run_cur = db.session.get(ResultComputationRun, self.computation_run.id)
            if run_cur and run_cur.status != ResultComputationRun.STATUS_PUBLISHED:
                ResultComputationService.publish_run(self.user_principal.id, self.computation_run.id)
            ResultComputationService.set_term_result_access_block(
                self.user_principal.id, self.term_result_active.id, False, self.school.id
            )

    def test_download_school_lifecycle_concurrency_and_lock_order(self):
        """
        - get_report_card_for_download acquires School root lock BEFORE ScratchCard lock.
        - Concurrent download + SchoolService.deactivate_school/reactivate_school complete with zero deadlocks.
        """
        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)
        res = PublicResultService.redeem_scratch_card(
            self.school.id, self.term.id, self.school_class.id,
            self.student_active.registration_number, pin
        )
        tc = res["token_context"]

        # Verify School lock acquired first in download
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        events = []

        def track_school(sid):
            events.append("School")
            return orig_lock(sid)

        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=track_school):
            payload = PublicResultService.get_report_card_for_download(**tc)
        self.assertEqual(events, ["School"])
        self.assertEqual(payload["student"]["registration_number"], self.student_active.registration_number)

        # Concurrent download vs School deactivation (zero deadlocks, historical download remains valid)
        barrier = threading.Barrier(2)
        conc_errs = []

        def w_dl():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    dl = PublicResultService.get_report_card_for_download(**tc)
                    self.assertEqual(dl["student"]["registration_number"], self.student_active.registration_number)
                except Exception as exc:
                    conc_errs.append(("dl", exc))
                finally:
                    db.session.remove()

        def w_school():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    SchoolService.deactivate_school(self.user_super_admin.id, self.school.id)
                except Exception as exc:
                    conc_errs.append(("school", exc))
                finally:
                    db.session.remove()

        try:
            t1 = threading.Thread(target=w_dl)
            t2 = threading.Thread(target=w_school)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)
            self.assertEqual(conc_errs, [])
        finally:
            SchoolService.reactivate_school(self.user_super_admin.id, self.school.id)

    def test_stale_identity_map_state_refreshed_under_locks(self):
        """
        Pre-loading entities into SQLAlchemy identity map does not let stale cached status
        bypass row-level checks once populate_existing().with_for_update() runs in redemption or download.
        """
        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)
        res = PublicResultService.redeem_scratch_card(
            self.school.id, self.term.id, self.school_class.id,
            self.student_active.registration_number, pin
        )
        tc = res["token_context"]

        # Load stale objects into session identity map (card=ACTIVE, run=PUBLISHED, tr=unblocked)
        stale_card = db.session.get(ScratchCard, card.id)
        stale_run = db.session.get(ResultComputationRun, self.computation_run.id)
        stale_tr = db.session.get(StudentTermResult, self.term_result_active.id)
        self.assertEqual(stale_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(stale_run.status, ResultComputationRun.STATUS_PUBLISHED)
        self.assertFalse(stale_tr.is_access_blocked)

        # Mutate DB out-of-band on an independent connection so session identity map stays stale
        raw_conn_str = self.app.config["SQLALCHEMY_DATABASE_URI"].replace("postgresql+psycopg://", "postgresql://")
        import psycopg
        with psycopg.connect(raw_conn_str) as conn:
            with conn.cursor() as cur:
                cur.execute(f"SET search_path TO {self.schema_name}")
                cur.execute("UPDATE student_term_results SET is_access_blocked = TRUE WHERE id = %s", (stale_tr.id,))
            conn.commit()

        try:
            # Identity map still shows False BEFORE download lookup runs!
            self.assertFalse(stale_tr.is_access_blocked)
            with self.assertRaises(ValueError) as ctx:
                PublicResultService.get_report_card_for_download(**tc)
            self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))
        finally:
            db.session.rollback()
            ResultComputationService.set_term_result_access_block(
                self.user_principal.id, self.term_result_active.id, False, self.school.id
            )

    def test_historical_grading_snapshot_and_public_discovery(self):
        """
        - Report card uses persisted ResultComputationRunGradingBand snapshot even if live
          ResultGradingBand rows change later.
        - list_published_terms and list_published_classes return only published active runs.
        """
        # Mutate live ResultGradingBand remark
        live_band = ResultGradingBand.query.filter_by(school_id=self.school.id, grade="A1").first()
        orig_remark = live_band.remark
        live_band.remark = "MUTATED_LIVE_REMARK"
        db.session.commit()

        try:
            pin = "0" + ScratchCardService.generate_pin(11)
            card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)
            res = PublicResultService.redeem_scratch_card(
                self.school.id, self.term.id, self.school_class.id,
                self.student_active.registration_number, pin
            )
            scale_grades = {b["grade"]: b["remark"] for b in res["report_card"]["grading_scale"]}
            self.assertEqual(scale_grades["A1"], "Excellent")
        finally:
            live_band.remark = orig_remark
            db.session.commit()

        # Public discovery excludes unpublished terms/classes
        unpub_term = AcademicTerm(
            academic_session_id=self.session.id,
            name="Third Term",
            term_number=3,
            start_date=date(2026, 4, 20),
            end_date=date(2026, 7, 15),
            is_active=False,
        )
        unpub_class = SchoolClass(
            school_id=self.school.id,
            academic_session_id=self.session.id,
            level="SS1",
            arm="D",
        )
        db.session.add_all([unpub_term, unpub_class])
        db.session.commit()

        try:
            terms = PublicResultService.list_published_terms(self.school.id)
            self.assertEqual([t["id"] for t in terms], [self.term.id])

            classes = PublicResultService.list_published_classes(self.school.id, self.term.id)
            self.assertEqual([c["id"] for c in classes], [self.school_class.id])
        finally:
            AcademicTerm.query.filter_by(id=unpub_term.id).delete(synchronize_session=False)
            SchoolClass.query.filter_by(id=unpub_class.id).delete(synchronize_session=False)
            db.session.commit()

    def test_redemption_and_download_versus_revocation_both_orderings(self):
        """
        Verifies both transaction serialization orderings for redemption/download vs. revocation:
        1. Redemption acquires locks first -> increments usage_count=1 and commits ACTIVE ->
           concurrent revocation completes right after preserving usage_count=1 -> subsequent
           redemption and download with the issued token both reject.
        2. Revocation commits/locks first -> concurrent redemption rejects with
           GENERIC_REDEMPTION_ERROR without incrementing usage_count (remains 0).
        3. Download acquires locks first -> completes and returns payload -> concurrent
           revocation then commits -> subsequent download with same token rejects.
        4. Revocation locks/commits first -> concurrent download with previously issued token rejects.
        """
        orig_lock_school = ScoreEntryControlLockService.lock_school_shared
        orig_assemble = PublicResultService._assemble_report_card_payload

        school_id = self.school.id
        term_id = self.term.id
        class_id = self.school_class.id
        reg_no = self.student_active.registration_number
        sa_id = self.user_super_admin.id

        # 1. Redemption acquires locks first, then revocation proceeds after commit
        pin_1 = "0" + ScratchCardService.generate_pin(11)
        card_1 = self._create_active_card_for_student_with_pin(
            self.student_active.id, pin_1, use_plaintext=True
        )
        card_1_id = card_1.id
        red_locked = threading.Event()
        red_out = []
        rev_done = []
        errs_1 = []

        def hook_assemble_red(*args, **kwargs):
            if threading.current_thread().name == "red_first":
                red_locked.set()
            return orig_assemble(*args, **kwargs)

        with patch.object(PublicResultService, "_assemble_report_card_payload", side_effect=hook_assemble_red):
            def w_red_first():
                with self.app.app_context():
                    try:
                        res = PublicResultService.redeem_scratch_card(
                            school_id, term_id, class_id, reg_no, pin_1
                        )
                        red_out.append(res["token_context"])
                    except Exception as exc:
                        errs_1.append(("red_first", exc))
                    finally:
                        db.session.remove()

            def w_rev_second():
                with self.app.app_context():
                    try:
                        self.assertTrue(red_locked.wait(timeout=5))
                        rev = ScratchCardService.revoke_scratch_card(sa_id, card_1_id)
                        rev_done.append(rev.status)
                    except Exception as exc:
                        errs_1.append(("rev_second", exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_red_first, name="red_first")
            t2 = threading.Thread(target=w_rev_second, name="rev_second")
            t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)

        self.assertEqual(errs_1, [])
        self.assertEqual(len(red_out), 1)
        self.assertEqual(rev_done, [ScratchCard.STATUS_REVOKED])
        db.session.expire_all()
        ref_1 = db.session.get(ScratchCard, card_1_id)
        self.assertEqual(ref_1.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(ref_1.usage_count, 1)
        self.assertIsNotNone(ref_1.first_used_at)
        self.assertGreaterEqual(ref_1.revoked_at, ref_1.last_used_at)

        with self.assertRaises(ValueError):
            PublicResultService.redeem_scratch_card(school_id, term_id, class_id, reg_no, pin_1)
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(**red_out[0])

        # 2. Revocation commits before redemption locks -> redemption rejects with usage_count == 0
        pin_2 = "0" + ScratchCardService.generate_pin(11)
        card_2 = self._create_active_card_for_student_with_pin(
            self.student_active.id, pin_2, use_plaintext=True
        )
        card_2_id = card_2.id
        red_before_locks = threading.Event()
        rev_committed = threading.Event()
        red_errs_2 = []
        unexp_2 = []

        def hook_rev_before_red(sid):
            if threading.current_thread().name == "red_second" and not red_before_locks.is_set():
                red_before_locks.set()
                self.assertTrue(rev_committed.wait(timeout=5))
            return orig_lock_school(sid)

        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev_before_red):
            def w_red_second():
                with self.app.app_context():
                    try:
                        PublicResultService.redeem_scratch_card(
                            school_id, term_id, class_id, reg_no, pin_2
                        )
                    except ValueError as ve:
                        red_errs_2.append(ve)
                    except Exception as exc:
                        unexp_2.append(("red_second", exc))
                    finally:
                        db.session.remove()

            def w_rev_first():
                with self.app.app_context():
                    try:
                        self.assertTrue(red_before_locks.wait(timeout=5))
                        ScratchCardService.revoke_scratch_card(sa_id, card_2_id)
                        rev_committed.set()
                    except Exception as exc:
                        unexp_2.append(("rev_first", exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_red_second, name="red_second")
            t2 = threading.Thread(target=w_rev_first, name="rev_first")
            t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)

        self.assertEqual(unexp_2, [])
        self.assertEqual(len(red_errs_2), 1)
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(red_errs_2[0]))
        db.session.expire_all()
        ref_2 = db.session.get(ScratchCard, card_2_id)
        self.assertEqual(ref_2.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(ref_2.usage_count, 0)
        self.assertIsNone(ref_2.first_used_at)
        self.assertIsNone(ref_2.last_used_at)

        # 3 & 4. Download vs revocation (both orderings) using previously issued token_context
        pin_3 = "0" + ScratchCardService.generate_pin(11)
        card_3 = self._create_active_card_for_student_with_pin(
            self.student_active.id, pin_3, use_plaintext=True
        )
        card_3_id = card_3.id
        tc_3 = PublicResultService.redeem_scratch_card(
            school_id, term_id, class_id, reg_no, pin_3
        )["token_context"]

        dl_locked = threading.Event()
        dl_payloads = []
        dl_rev_done = []
        errs_3 = []

        def hook_assemble_dl(*args, **kwargs):
            if threading.current_thread().name == "dl_first":
                dl_locked.set()
            return orig_assemble(*args, **kwargs)

        with patch.object(PublicResultService, "_assemble_report_card_payload", side_effect=hook_assemble_dl):
            def w_dl_first():
                with self.app.app_context():
                    try:
                        dl_payloads.append(PublicResultService.get_report_card_for_download(**tc_3))
                    except Exception as exc:
                        errs_3.append(("dl_first", exc))
                    finally:
                        db.session.remove()

            def w_rev_after_dl():
                with self.app.app_context():
                    try:
                        self.assertTrue(dl_locked.wait(timeout=5))
                        dl_rev_done.append(ScratchCardService.revoke_scratch_card(sa_id, card_3_id).status)
                    except Exception as exc:
                        errs_3.append(("rev_after_dl", exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_dl_first, name="dl_first")
            t2 = threading.Thread(target=w_rev_after_dl, name="rev_after_dl")
            t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)

        self.assertEqual(errs_3, [])
        self.assertEqual(len(dl_payloads), 1)
        self.assertEqual(dl_payloads[0]["student"]["registration_number"], reg_no)
        self.assertEqual(dl_rev_done, [ScratchCard.STATUS_REVOKED])

        # Previously issued token can no longer download after revocation commits
        with self.assertRaises(ValueError) as post_rev_dl:
            PublicResultService.get_report_card_for_download(**tc_3)
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(post_rev_dl.exception))

        # Ordering 4: Revocation completes before concurrent download acquires locks -> download rejects
        pin_4 = "0" + ScratchCardService.generate_pin(11)
        card_4 = self._create_active_card_for_student_with_pin(
            self.student_active.id, pin_4, use_plaintext=True
        )
        card_4_id = card_4.id
        tc_4 = PublicResultService.redeem_scratch_card(
            school_id, term_id, class_id, reg_no, pin_4
        )["token_context"]

        dl_before_locks = threading.Event()
        rev4_committed = threading.Event()
        dl_errs_4 = []
        unexp_4 = []

        def hook_rev_before_dl(sid):
            if threading.current_thread().name == "dl_second" and not dl_before_locks.is_set():
                dl_before_locks.set()
                self.assertTrue(rev4_committed.wait(timeout=5))
            return orig_lock_school(sid)

        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev_before_dl):
            def w_dl_second():
                with self.app.app_context():
                    try:
                        PublicResultService.get_report_card_for_download(**tc_4)
                    except ValueError as ve:
                        dl_errs_4.append(ve)
                    except Exception as exc:
                        unexp_4.append(("dl_second", exc))
                    finally:
                        db.session.remove()

            def w_rev4_first():
                with self.app.app_context():
                    try:
                        self.assertTrue(dl_before_locks.wait(timeout=5))
                        ScratchCardService.revoke_scratch_card(sa_id, card_4_id)
                        rev4_committed.set()
                    except Exception as exc:
                        unexp_4.append(("rev4_first", exc))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=w_dl_second, name="dl_second")
            t2 = threading.Thread(target=w_rev4_first, name="rev4_first")
            t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)

        self.assertEqual(unexp_4, [])
        self.assertEqual(len(dl_errs_4), 1)
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(dl_errs_4[0]))


if __name__ == "__main__":
    unittest.main()
