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

        # 2. Test School
        cls.school = School(
            name="Public Result Test School",
            email="public_service@test.com",
            phone="08081112222",
            address="100 Result Way, Lagos",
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
            ca_weight=30,
            test_weight=20,
            exam_weight=50,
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
            StudentSubjectScore(class_subject_offering_id=cls.offering_math.id, student_id=cls.student_active.id, ca_score=25, test_score=18, exam_score=45, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_eng.id, student_id=cls.student_active.id, ca_score=22, test_score=15, exam_score=40, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_math.id, student_id=cls.student_blocked.id, ca_score=20, test_score=15, exam_score=40, entered_by=cls.user_principal.id),
            StudentSubjectScore(class_subject_offering_id=cls.offering_eng.id, student_id=cls.student_blocked.id, ca_score=20, test_score=14, exam_score=38, entered_by=cls.user_principal.id),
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

    def tearDown(self):
        db.session.rollback()

    def _create_active_card_for_student(self, student_id: int) -> tuple[ScratchCard, str]:
        pin = ScratchCardService.generate_pin()
        fp = ScratchCardService.generate_pin_fingerprint(pin)
        pin_hash = ScratchCardService.hash_pin(pin)
        card = ScratchCard(
            school_id=self.school.id,
            student_id=student_id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            pin_hash=pin_hash,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal.id,
            created_at=datetime.now(timezone.utc),
        )
        db.session.add(card)
        db.session.commit()
        return card, pin

    def _create_active_card_for_student_with_pin(
        self, student_id: int, pin: str, use_plaintext: bool = True
    ) -> ScratchCard:
        fp = ScratchCardService.generate_pin_fingerprint(pin)
        pin_hash = None if use_plaintext else ScratchCardService.hash_pin(pin)
        stored_pin = pin if use_plaintext else None
        card = ScratchCard(
            school_id=self.school.id,
            student_id=student_id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            pin=stored_pin,
            pin_hash=pin_hash,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal.id,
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
        self.assertEqual(tc["academic_session_id"], self.session.id)
        self.assertEqual(tc["academic_term_id"], self.term.id)
        self.assertEqual(tc["student_term_result_id"], self.term_result_active.id)
        self.assertEqual(tc["scratch_card_id"], card.id)

        # Confirm card is now USED in DB
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_USED)
        self.assertIsNotNone(db_card.used_at)

        # Confirm payload structure
        rc = res["report_card"]
        self.assertEqual(rc["student"]["registration_number"], self.student_active.registration_number)
        self.assertEqual(rc["school"]["name"], self.school.name)
        self.assertEqual(rc["summary"]["total_score"], self.term_result_active.total_score)

    def test_redeem_scratch_card_cannot_redeem_twice(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)

        # First redemption succeeds
        PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )

        # Second redemption fails with generic error
        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_active.registration_number,
                pin=pin,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

    def test_redeem_scratch_card_invalid_pin_does_not_consume_card(self):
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

        # Confirm card remains ACTIVE
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertIsNone(db_card.used_at)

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
        self.assertEqual(db_card.status, ScratchCard.STATUS_USED)
        self.assertIsNotNone(db_card.used_at)

    def test_redeem_scratch_card_rejects_whitespace_padded_pin_without_consuming_card(self):
        """Submitting a whitespace-padded PIN is rejected at validation and does not mark the card USED."""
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
                self.assertIsNone(db_card.used_at)

    def test_redeem_scratch_card_no_hash_fallback_when_stored_pin_mismatches(self):
        """
        Confirms that when stored plaintext PIN is populated on a card, verification never
        falls back to pin_hash even if pin_hash matches the submitted PIN.
        """
        submitted_pin = "0" + ScratchCardService.generate_pin(11)
        stored_pin = "1" + ScratchCardService.generate_pin(11)
        # Create hash that matches submitted_pin
        matching_hash = ScratchCardService.hash_pin(submitted_pin)
        fp = ScratchCardService.generate_pin_fingerprint(submitted_pin)

        card = ScratchCard(
            school_id=self.school.id,
            student_id=self.student_active.id,
            academic_session_id=self.session.id,
            academic_term_id=self.term.id,
            pin=stored_pin,
            pin_hash=matching_hash,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal.id,
            created_at=datetime.now(timezone.utc),
        )
        db.session.add(card)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.redeem_scratch_card(
                school_id=self.school.id,
                academic_term_id=self.term.id,
                school_class_id=self.school_class.id,
                registration_number=self.student_active.registration_number,
                pin=submitted_pin,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

        # Confirm card was not consumed
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertIsNone(db_card.used_at)

    # =========================================================================
    # Download Lookup Tests
    # =========================================================================

    def test_get_report_card_for_download_success(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)
        # Redeem first to get USED status
        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        tc = res["token_context"]

        # Call get_report_card_for_download
        download_payload = PublicResultService.get_report_card_for_download(
            school_id=tc["school_id"],
            student_id=tc["student_id"],
            academic_session_id=tc["academic_session_id"],
            academic_term_id=tc["academic_term_id"],
            student_term_result_id=tc["student_term_result_id"],
            scratch_card_id=tc["scratch_card_id"],
        )

        self.assertIsInstance(download_payload, dict)
        self.assertEqual(download_payload["student"]["registration_number"], self.student_active.registration_number)
        self.assertEqual(download_payload["school"]["name"], self.school.name)
        self.assertEqual(len(download_payload["subjects"]), 2)

    def test_get_report_card_for_download_rejects_active_card(self):
        # Card is ACTIVE, not USED
        card, pin = self._create_active_card_for_student(self.student_active.id)

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_active.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_active.id,
                scratch_card_id=card.id,
            )
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

    def test_get_report_card_for_download_rejects_blocked_result(self):
        card, pin = self._create_active_card_for_student(self.student_blocked.id)
        # Manually set card to USED to test blocked check in download lookup
        card.status = ScratchCard.STATUS_USED
        card.used_at = datetime.now(timezone.utc)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            PublicResultService.get_report_card_for_download(
                school_id=self.school.id,
                student_id=self.student_blocked.id,
                academic_session_id=self.session.id,
                academic_term_id=self.term.id,
                student_term_result_id=self.term_result_blocked.id,
                scratch_card_id=card.id,
            )
        self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))

    def test_get_report_card_for_download_rejects_claim_mismatch(self):
        card, pin = self._create_active_card_for_student(self.student_active.id)
        card.status = ScratchCard.STATUS_USED
        card.used_at = datetime.now(timezone.utc)
        db.session.commit()

        # Mismatched school_id
        with self.assertRaises(ValueError):
            PublicResultService.get_report_card_for_download(
                school_id=9999,
                student_id=self.student_active.id,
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

        # Now block the result
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal,
            term_result_id=self.term_result_active.id,
            is_access_blocked=True,
            school_id=self.school.id,
        )

        try:
            with self.assertRaises(ValueError) as ctx:
                PublicResultService.get_report_card_for_download(
                    school_id=tc["school_id"],
                    student_id=tc["student_id"],
                    academic_session_id=tc["academic_session_id"],
                    academic_term_id=tc["academic_term_id"],
                    student_term_result_id=tc["student_term_result_id"],
                    scratch_card_id=tc["scratch_card_id"],
                )
            self.assertIn(PublicResultService.BLOCKED_RESULT_ERROR, str(ctx.exception))
        finally:
            # Unblock to restore state for other tests
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal,
                term_result_id=self.term_result_active.id,
                is_access_blocked=False,
                school_id=self.school.id,
            )

    def test_get_report_card_for_download_allows_inactive_student(self):
        """Verify that an inactive student can download previously redeemed/published report cards."""
        card, pin = self._create_active_card_for_student(self.student_active.id)
        res = PublicResultService.redeem_scratch_card(
            school_id=self.school.id,
            academic_term_id=self.term.id,
            school_class_id=self.school_class.id,
            registration_number=self.student_active.registration_number,
            pin=pin,
        )
        tc = res["token_context"]

        # Deactivate student to simulate inactive lifecycle state
        self.student_active.is_active = False
        db.session.commit()

        try:
            download_payload = PublicResultService.get_report_card_for_download(
                school_id=tc["school_id"],
                student_id=tc["student_id"],
                academic_session_id=tc["academic_session_id"],
                academic_term_id=tc["academic_term_id"],
                student_term_result_id=tc["student_term_result_id"],
                scratch_card_id=tc["scratch_card_id"],
            )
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
        # Should raise generic redemption error without revealing mismatch
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(ctx.exception))

        # Card remains active
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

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
        """Inactive student with an active historical enrollment/placement can redeem a card for published results."""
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
            self.assertEqual(db_card.status, ScratchCard.STATUS_USED)
        finally:
            self.student_active.is_active = True
            db.session.commit()

    def test_redeem_scratch_card_concurrent_redemption_serialized_and_single_use(self):
        """Concurrent redemption requests for the same scratch card result in exactly one success."""
        import threading

        pin = "0" + ScratchCardService.generate_pin(11)
        card = self._create_active_card_for_student_with_pin(self.student_active.id, pin, use_plaintext=True)

        results = []
        errors = []
        barrier = threading.Barrier(2)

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

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        # Invariant: exactly 1 redemption succeeded and 1 failed
        self.assertEqual(len(results), 1, f"Expected exactly 1 success, got {len(results)}. Errors: {errors}")
        self.assertEqual(len(errors), 1, f"Expected exactly 1 failure, got {len(errors)}: {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn(PublicResultService.GENERIC_REDEMPTION_ERROR, str(errors[0]))

        # Invariant: card is marked USED in database
        db_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(db_card.status, ScratchCard.STATUS_USED)
        self.assertIsNotNone(db_card.used_at)


if __name__ == "__main__":
    unittest.main()
