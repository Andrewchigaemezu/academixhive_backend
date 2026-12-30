import hashlib
import threading
import time
from datetime import date, datetime, timedelta, timezone
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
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
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.result.public_result_service import PublicResultService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestScratchCardService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_svc")

        cls.test_hmac_secret = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "SecureTestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all(
            [
                cls.role_super_admin,
                cls.role_principal,
                cls.role_ict_admin,
                cls.role_teacher,
            ]
        ):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure print_scratch_cards permission exists and is restricted to SUPER_ADMIN only
        cls.created_rp_ids = []
        perm = Permission.query.filter_by(name=ScratchCardService.PERMISSION_NAME).first()
        if not perm:
            perm = Permission(
                name=ScratchCardService.PERMISSION_NAME,
                description="Generate or print scratch-card result PINs.",
            )
            db.session.add(perm)
            db.session.flush()

        for non_sa_role in [cls.role_principal, cls.role_ict_admin, cls.role_teacher]:
            RolePermission.query.filter_by(
                role_id=non_sa_role.id,
                permission_id=perm.id,
            ).delete(synchronize_session=False)

        sa_rp = RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id,
            permission_id=perm.id,
        ).first()
        if not sa_rp:
            sa_rp = RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id)
            db.session.add(sa_rp)
            db.session.flush()
            cls.created_rp_ids.append(sa_rp.id)

        # Pre-clean stale test data if a previous test run was interrupted
        cls._cleanup_stale_data()

        # 2. Create platform owner user + access codes before schools
        cls.user_super_admin = User(
            full_name="SC Super Admin",
            email="superadmin_sc@test.com",
            phone="08089999101",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None)
        )

        now = datetime.now(timezone.utc)
        code_alpha = SchoolAccessCode(
            code_prefix="ACX-SCA1",
            code_hash=hashlib.sha256(b"SC_TEST_ALPHA").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_beta = SchoolAccessCode(
            code_prefix="ACX-SCB1",
            code_hash=hashlib.sha256(b"SC_TEST_BETA").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_gamma = SchoolAccessCode(
            code_prefix="ACX-SCG1",
            code_hash=hashlib.sha256(b"SC_TEST_GAMMA").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_alpha, code_beta, code_gamma])
        db.session.flush()

        # 2b. Create isolated test schools
        cls.school_alpha = School(
            name="ScratchCard Test Alpha School",
            email="sc_alpha@test.com",
            phone="08080000001",
            address="1 Alpha Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_alpha.id,
            is_active=True,
        )
        cls.school_beta = School(
            name="ScratchCard Test Beta School",
            email="sc_beta@test.com",
            phone="08080000002",
            address="2 Beta Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_beta.id,
            is_active=True,
        )
        cls.school_gamma = School(
            name="ScratchCard Test Gamma School",
            email="sc_gamma@test.com",
            phone="08080000003",
            address="3 Gamma Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_gamma.id,
            is_active=True,
        )
        db.session.add_all([cls.school_alpha, cls.school_beta, cls.school_gamma])
        db.session.flush()
        cls.created_school_ids = [cls.school_alpha.id, cls.school_beta.id, cls.school_gamma.id]

        # 3. Create school test users
        cls.user_principal_alpha = User(
            full_name="SC Principal Alpha",
            email="principal_alpha_sc@test.com",
            phone="08089999102",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_alpha = User(
            full_name="SC ICT Admin Alpha",
            email="ict_admin_alpha_sc@test.com",
            phone="08089999103",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_alpha = User(
            full_name="SC Teacher Alpha",
            email="teacher_alpha_sc@test.com",
            phone="08089999104",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_beta = User(
            full_name="SC Principal Beta",
            email="principal_beta_sc@test.com",
            phone="08089999105",
            school_id=cls.school_beta.id,
            password_hash=hashed_password,
            is_active=True,
        )

        cls.user_other_super_admin = User(
            full_name="SC Other Super Admin",
            email="other_superadmin_sc@test.com",
            phone="08089999106",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_malformed_sa_alpha = User(
            full_name="SC Malformed School SA",
            email="malformed_sa_sc@test.com",
            phone="08089999107",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )

        all_school_users = [
            cls.user_principal_alpha,
            cls.user_ict_admin_alpha,
            cls.user_teacher_alpha,
            cls.user_principal_beta,
            cls.user_other_super_admin,
            cls.user_malformed_sa_alpha,
        ]
        db.session.add_all(all_school_users)
        db.session.flush()
        cls.created_user_ids = [cls.user_super_admin.id] + [u.id for u in all_school_users]

        # Assign remaining user roles
        user_roles = [
            UserRole(user_id=cls.user_principal_alpha.id, role_id=cls.role_principal.id, school_id=cls.school_alpha.id),
            UserRole(user_id=cls.user_ict_admin_alpha.id, role_id=cls.role_ict_admin.id, school_id=cls.school_alpha.id),
            UserRole(user_id=cls.user_teacher_alpha.id, role_id=cls.role_teacher.id, school_id=cls.school_alpha.id),
            UserRole(user_id=cls.user_principal_beta.id, role_id=cls.role_principal.id, school_id=cls.school_beta.id),
            UserRole(user_id=cls.user_other_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_malformed_sa_alpha.id, role_id=cls.role_super_admin.id, school_id=cls.school_alpha.id),
        ]
        db.session.add_all(user_roles)
        db.session.flush()

        # 4. Academic Sessions
        cls.session_alpha = AcademicSession(
            school_id=cls.school_alpha.id,
            name="2025/2026 Session Alpha",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_beta = AcademicSession(
            school_id=cls.school_beta.id,
            name="2025/2026 Session Beta",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_inactive = AcademicSession(
            school_id=cls.school_alpha.id,
            name="2024/2025 Session Inactive",
            start_date=date(2024, 9, 1),
            end_date=date(2025, 7, 31),
            is_active=False,
        )
        db.session.add_all([cls.session_alpha, cls.session_beta, cls.session_inactive])
        db.session.flush()
        cls.created_session_ids = [cls.session_alpha.id, cls.session_beta.id, cls.session_inactive.id]

        # 5. Academic Terms
        cls.term_alpha = AcademicTerm(
            academic_session_id=cls.session_alpha.id,
            name="First Term Alpha",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_alpha_2 = AcademicTerm(
            academic_session_id=cls.session_alpha.id,
            name="Second Term Alpha",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 10),
            is_active=False,
        )
        cls.term_alpha_3 = AcademicTerm(
            academic_session_id=cls.session_alpha.id,
            name="Third Term Alpha",
            term_number=3,
            start_date=date(2026, 4, 25),
            end_date=date(2026, 7, 25),
            is_active=False,
        )
        cls.term_alpha_prev = AcademicTerm(
            academic_session_id=cls.session_inactive.id,
            name="Third Term Prev",
            term_number=3,
            start_date=date(2025, 4, 25),
            end_date=date(2025, 7, 25),
            is_active=False,
        )
        cls.term_beta = AcademicTerm(
            academic_session_id=cls.session_beta.id,
            name="First Term Beta",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_alpha, cls.term_alpha_2, cls.term_alpha_3, cls.term_alpha_prev, cls.term_beta])
        db.session.flush()
        cls.created_term_ids = [
            cls.term_alpha.id,
            cls.term_alpha_2.id,
            cls.term_alpha_3.id,
            cls.term_alpha_prev.id,
            cls.term_beta.id,
        ]

        # 6. Students
        cls.student_alpha = Student(
            school_id=cls.school_alpha.id,
            registration_number="REG/SC/001",
            surname="Okonkwo",
            first_name="Emeka",
            gender="Male",
            date_of_birth=date(2010, 1, 1),
            is_active=True,
        )
        cls.student_alpha_inactive = Student(
            school_id=cls.school_alpha.id,
            registration_number="REG/SC/002",
            surname="Bello",
            first_name="Zainab",
            gender="Female",
            date_of_birth=date(2010, 2, 2),
            is_active=False,
        )
        cls.student_beta = Student(
            school_id=cls.school_beta.id,
            registration_number="REG/SC/003",
            surname="Adeyemi",
            first_name="Tunde",
            gender="Male",
            date_of_birth=date(2010, 3, 3),
            is_active=True,
        )
        cls.student_alpha_2 = Student(
            school_id=cls.school_alpha.id,
            registration_number="REG/SC/004",
            surname="Chukwu",
            first_name="Ada",
            gender="Female",
            date_of_birth=date(2010, 4, 4),
            is_active=True,
        )
        cls.student_alpha_3 = Student(
            school_id=cls.school_alpha.id,
            registration_number="REG/SC/099",
            surname="Danjuma",
            first_name="Ibrahim",
            gender="Male",
            date_of_birth=date(2010, 5, 5),
            is_active=True,
        )
        db.session.add_all([
            cls.student_alpha,
            cls.student_alpha_inactive,
            cls.student_beta,
            cls.student_alpha_2,
            cls.student_alpha_3,
        ])
        db.session.flush()
        cls.created_student_ids = [
            cls.student_alpha.id,
            cls.student_alpha_inactive.id,
            cls.student_beta.id,
            cls.student_alpha_2.id,
            cls.student_alpha_3.id,
        ]

        # 7. School Classes, Enrollments, Placements
        cls.class_alpha = SchoolClass(
            school_id=cls.school_alpha.id,
            academic_session_id=cls.session_alpha.id,
            level="SS1",
            arm="A",
        )
        cls.class_alpha_ss2 = SchoolClass(
            school_id=cls.school_alpha.id,
            academic_session_id=cls.session_alpha.id,
            level="SS2",
            arm="A",
        )
        cls.class_alpha_empty = SchoolClass(
            school_id=cls.school_alpha.id,
            academic_session_id=cls.session_alpha.id,
            level="SS2",
            arm="B",
        )
        cls.class_beta = SchoolClass(
            school_id=cls.school_beta.id,
            academic_session_id=cls.session_beta.id,
            level="JSS1",
            arm="A",
        )
        db.session.add_all([cls.class_alpha, cls.class_alpha_ss2, cls.class_alpha_empty, cls.class_beta])
        db.session.flush()
        cls.created_class_ids = [
            cls.class_alpha.id,
            cls.class_alpha_ss2.id,
            cls.class_alpha_empty.id,
            cls.class_beta.id,
        ]

        cls.enr_alpha_1 = StudentEnrollment(
            student_id=cls.student_alpha.id,
            academic_session_id=cls.session_alpha.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_alpha_2 = StudentEnrollment(
            student_id=cls.student_alpha_2.id,
            academic_session_id=cls.session_alpha.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_alpha_3 = StudentEnrollment(
            student_id=cls.student_alpha_3.id,
            academic_session_id=cls.session_alpha.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_beta = StudentEnrollment(
            student_id=cls.student_beta.id,
            academic_session_id=cls.session_beta.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([cls.enr_alpha_1, cls.enr_alpha_2, cls.enr_alpha_3, cls.enr_beta])
        db.session.flush()
        cls.created_enr_ids = [cls.enr_alpha_1.id, cls.enr_alpha_2.id, cls.enr_alpha_3.id, cls.enr_beta.id]

        cls.place_alpha_1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_alpha_1.id,
            academic_term_id=cls.term_alpha.id,
            school_class_id=cls.class_alpha.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_alpha_2 = StudentTermPlacement(
            student_enrollment_id=cls.enr_alpha_2.id,
            academic_term_id=cls.term_alpha.id,
            school_class_id=cls.class_alpha.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_alpha_3 = StudentTermPlacement(
            student_enrollment_id=cls.enr_alpha_3.id,
            academic_term_id=cls.term_alpha.id,
            school_class_id=cls.class_alpha_ss2.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_beta = StudentTermPlacement(
            student_enrollment_id=cls.enr_beta.id,
            academic_term_id=cls.term_beta.id,
            school_class_id=cls.class_beta.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.place_alpha_1, cls.place_alpha_2, cls.place_alpha_3, cls.place_beta])
        db.session.flush()
        cls.created_placement_ids = [
            cls.place_alpha_1.id,
            cls.place_alpha_2.id,
            cls.place_alpha_3.id,
            cls.place_beta.id,
        ]

        db.session.commit()

    @classmethod
    def _cleanup_stale_data(cls):
        try:
            db.session.rollback()
        except Exception:
            pass

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        ScratchCard.query.filter(
            ScratchCard.school_id.in_(self.created_school_ids)
        ).delete(synchronize_session=False)
        db.session.commit()

    # =========================================================================
    # 1. PIN Generation Tests
    # =========================================================================

    def test_generate_pin_length_and_numeric_format(self):
        """PINs must be exactly 12 digits, all numeric, and preserve leading zeros."""
        for _ in range(50):
            pin = ScratchCardService.generate_pin()
            self.assertEqual(len(pin), 12)
            self.assertTrue(pin.isdigit())
            self.assertIsInstance(pin, str)

    def test_generate_pin_custom_length(self):
        """PIN generator supports positive custom lengths."""
        pin_16 = ScratchCardService.generate_pin(length=16)
        self.assertEqual(len(pin_16), 16)
        self.assertTrue(pin_16.isdigit())

    def test_generate_pin_invalid_length(self):
        """Non-positive or non-integer lengths must be rejected."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_pin(0)
        with self.assertRaises(ValueError):
            ScratchCardService.generate_pin(-5)
        with self.assertRaises(ValueError):
            ScratchCardService.generate_pin(True)

    # =========================================================================
    # 2. HMAC Fingerprinting Tests
    # =========================================================================

    def test_fingerprint_determinism(self):
        """The same PIN with the same secret must produce identical 64-char hex fingerprints."""
        pin = "001234567890"
        fp1 = ScratchCardService.generate_pin_fingerprint(pin)
        fp2 = ScratchCardService.generate_pin_fingerprint(pin)
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in fp1))

    def test_fingerprint_different_pins_produce_different_fingerprints(self):
        """Different PINs must produce distinct fingerprints."""
        fp1 = ScratchCardService.generate_pin_fingerprint("001234567890")
        fp2 = ScratchCardService.generate_pin_fingerprint("001234567891")
        self.assertNotEqual(fp1, fp2)

    def test_fingerprint_missing_and_too_short_secret(self):
        """HMAC generation must fail if secret is missing or under 32 bytes."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_pin_fingerprint("123456789012", secret="")

        with self.assertRaises(ValueError):
            ScratchCardService.generate_pin_fingerprint(
                "123456789012", secret="too_short_secret_20b!"
            )

    def test_fingerprint_rejects_malformed_pins(self):
        """generate_pin_fingerprint rejects malformed PINs without normalization or stripping."""
        invalid_pins = [
            " 012345678901",    # leading space
            "012345678901 ",    # trailing space
            "01234 5678901",    # internal space
            "01234567890",      # 11 digits
            "0123456789012",    # 13 digits
            "01234567890a",      # alpha character
            "abcdefghijkl",     # all alpha
            "01234567890\n",    # newline
            "01234567890\t",    # tab
            "",                 # empty string
            True,               # boolean
            False,              # boolean
            None,               # None
            123456789012,       # integer
        ]
        for inv in invalid_pins:
            with self.subTest(invalid_pin=repr(inv)):
                with self.assertRaises(ValueError):
                    ScratchCardService.generate_pin_fingerprint(inv)

    # =========================================================================
    # 3. Plaintext PIN Verification Tests
    # =========================================================================

    def test_verify_pin_success_and_failures(self):
        """Plaintext PIN verifies strictly against stored_pin without normalization."""
        pin = "012345678901"
        wrong_pin = "012345678902"
        self.assertTrue(ScratchCardService.verify_pin(pin, pin))
        self.assertFalse(ScratchCardService.verify_pin(wrong_pin, pin))
        self.assertFalse(ScratchCardService.verify_pin("", pin))
        self.assertFalse(ScratchCardService.verify_pin(None, pin))
        self.assertFalse(ScratchCardService.verify_pin(pin, ""))
        self.assertFalse(ScratchCardService.verify_pin(pin, None))

    # =========================================================================
    # 4. Single Scratch Card Generation Tests
    # =========================================================================

    def test_generate_scratch_card_success_super_admin(self):
        """An owning platform SUPER_ADMIN can generate an ACTIVE reusable scratch card bound to placement class."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        self.assertIsInstance(card, ScratchCard)
        self.assertIsNotNone(card.id)
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.school_id, self.school_alpha.id)
        self.assertEqual(card.school_class_id, self.class_alpha.id)
        self.assertEqual(card.student_id, self.student_alpha.id)
        self.assertEqual(card.academic_session_id, self.session_alpha.id)
        self.assertEqual(card.academic_term_id, self.term_alpha.id)
        self.assertEqual(card.created_by, self.user_super_admin.id)
        self.assertEqual(card.usage_count, 0)
        self.assertIsNone(card.first_used_at)
        self.assertIsNone(card.last_used_at)
        self.assertIsNone(card.revoked_at)
        self.assertIsNotNone(card.created_at)

        # Plaintext PIN verification
        self.assertEqual(len(pin), 12)
        self.assertEqual(card.pin, pin)
        self.assertFalse(hasattr(card, "pin_hash"))
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=card.pin,
            )
        )
        self.assertEqual(
            ScratchCardService.generate_pin_fingerprint(pin),
            card.pin_fingerprint,
        )

    def test_non_super_admin_roles_denied_across_all_scratch_card_operations(self):
        """PRINCIPAL, ICT_ADMIN, and TEACHER are denied access across all scratch-card operations."""
        existing_card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        for non_sa_user in (
            self.user_principal_alpha,
            self.user_ict_admin_alpha,
            self.user_teacher_alpha,
        ):
            with self.subTest(user=non_sa_user.email):
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_card(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha_2.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_cards_bulk(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                        student_ids=[self.student_alpha_2.id],
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_cards_for_class_roster(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        school_class_id=self.class_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_cards_for_school(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.list_scratch_cards(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.get_scratch_card(
                        calling_user=non_sa_user,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.replace_scratch_card(
                        calling_user=non_sa_user,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.revoke_scratch_card(
                        calling_user=non_sa_user,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.reprint_scratch_cards(
                        calling_user=non_sa_user,
                        school_id=self.school_alpha.id,
                        card_ids=[existing_card.id],
                    )

    def test_non_owner_and_malformed_super_admin_denied(self):
        """Non-owning platform SUPER_ADMIN and school-scoped SUPER_ADMIN are rejected."""
        existing_card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        for bad_sa in (self.user_other_super_admin, self.user_malformed_sa_alpha):
            with self.subTest(user=bad_sa.email):
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_card(
                        calling_user=bad_sa,
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha_2.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_cards_for_school(
                        calling_user=bad_sa,
                        school_id=self.school_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.list_scratch_cards(
                        calling_user=bad_sa,
                        school_id=self.school_alpha.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.get_scratch_card(
                        calling_user=bad_sa,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.replace_scratch_card(
                        calling_user=bad_sa,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.revoke_scratch_card(
                        calling_user=bad_sa,
                        card_id=existing_card.id,
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.reprint_scratch_cards(
                        calling_user=bad_sa,
                        school_id=self.school_alpha.id,
                        card_ids=[existing_card.id],
                    )

    # =========================================================================
    # 5. Authorization & Cross-School Isolation Tests
    # =========================================================================

    def test_teacher_lacking_permission_denied(self):
        """A user without print_scratch_cards permission must be rejected."""
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_teacher_alpha,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_cross_school_isolation_denied(self):
        """Non-owning Super Admin and school-bound staff cannot generate cards for another school."""
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_other_super_admin,
                school_id=self.school_beta.id,
                student_id=self.student_beta.id,
                academic_session_id=self.session_beta.id,
                academic_term_id=self.term_beta.id,
            )
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_beta.id,
                student_id=self.student_beta.id,
                academic_session_id=self.session_beta.id,
                academic_term_id=self.term_beta.id,
            )

    def test_super_admin_missing_school_id_denied(self):
        """SUPER_ADMIN must explicitly supply target school_id."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=None,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    # =========================================================================
    # 6. Invalid Relationships & Validation Tests
    # =========================================================================

    def test_reject_boolean_and_invalid_ids(self):
        """Boolean and non-positive values must be rejected as IDs."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=True,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=-1,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_student_from_different_school_rejected(self):
        """Student belonging to School Beta cannot be issued a card under School Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_beta.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_session_from_different_school_rejected(self):
        """AcademicSession belonging to School Beta cannot be used under School Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_beta.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_term_from_different_session_rejected(self):
        """AcademicTerm belonging to Session Beta cannot be used under Session Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_beta.id,
            )

    def test_inactive_student_rejected(self):
        """Scratch cards cannot be generated for inactive students."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha_inactive.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_nonexistent_entity_ids_rejected(self):
        """Non-existent student/session/term IDs must raise ValueError."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=999999,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_unenrolled_student_rejected(self):
        """Scratch cards cannot be generated for active students not enrolled in the academic session."""
        unenrolled_student = Student(
            school_id=self.school_alpha.id,
            registration_number="REG/SC/UNENROLLED",
            surname="Unenrolled",
            first_name="Student",
            gender="Male",
            date_of_birth=date(2011, 1, 1),
            is_active=True,
        )
        db.session.add(unenrolled_student)
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_id=unenrolled_student.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("is not enrolled in academic session", str(ctx.exception))
        finally:
            db.session.delete(unenrolled_student)
            db.session.commit()

    def test_inactive_enrollment_rejected(self):
        """Scratch cards cannot be generated for students with inactive session enrollment."""
        enr = StudentEnrollment.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
        ).first()
        orig_status = enr.status
        try:
            enr.status = "inactive"
            db.session.commit()

            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("has an inactive enrollment", str(ctx.exception))
        finally:
            enr.status = orig_status
            db.session.commit()

    # =========================================================================
    # 7. Collision Handling Tests
    # =========================================================================

    def test_collision_retry_succeeds(self):
        """When a generated PIN collides with an existing card, the service retries and succeeds."""
        # Create an initial card
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        unique_pin = "999888777666"
        # Simulate collision on first call, unique on second
        with patch.object(
            ScratchCardService, "generate_pin", side_effect=[pin1, unique_pin]
        ):
            card2, pin2 = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha_2.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

            self.assertNotEqual(card1.id, card2.id)
            self.assertEqual(pin2, unique_pin)
            self.assertNotEqual(card1.pin_fingerprint, card2.pin_fingerprint)

    def test_collision_exhaustion_raises_runtime_error(self):
        """If all retry attempts collide, RuntimeError is raised."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        with patch.object(ScratchCardService, "generate_pin", return_value=pin1):
            with self.assertRaises(RuntimeError):
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha_2.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )

    def test_is_fingerprint_collision_detection(self):
        """_is_fingerprint_collision accurately detects uq_scratch_cards_pin_fingerprint via structured info."""
        from sqlalchemy.exc import IntegrityError

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        # 1. Exact matching error (SQLSTATE 23505 and uq_scratch_cards_pin_fingerprint)
        err_matching = IntegrityError("statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505"))
        self.assertTrue(ScratchCardService._is_fingerprint_collision(err_matching))

        # 2. Different constraint name
        err_other_constraint = IntegrityError("statement", [], MockOrig("uq_other_constraint", "23505"))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_other_constraint))

        # 3. Different SQLSTATE (e.g. foreign key 23503 or check 23514)
        err_other_sqlstate = IntegrityError("statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23503"))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_other_sqlstate))
        err_check_sqlstate = IntegrityError("statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23514"))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_check_sqlstate))

        # 4. Missing diagnostic information
        # Case A: orig is None
        err_no_orig = IntegrityError("statement", [], None)
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_no_orig))

        # Case B: orig has no diag and no attributes
        err_bare_orig = IntegrityError("statement", [], Exception("generic error"))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_bare_orig))

        # Case C: SQLSTATE is missing (None)
        err_missing_sqlstate = IntegrityError("statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", None))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_missing_sqlstate))

        # Case D: constraint_name is missing (None)
        err_missing_constraint = IntegrityError("statement", [], MockOrig(None, "23505"))
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_missing_constraint))

        # Case E: Arbitrary error string without structured info
        err_str = IntegrityError("duplicate key value violates unique constraint \"uq_scratch_cards_pin_fingerprint\"", [], None)
        self.assertFalse(ScratchCardService._is_fingerprint_collision(err_str))

    def test_database_fingerprint_collision_retries(self):
        """IntegrityError on uq_scratch_cards_pin_fingerprint triggers a rollback and retry."""
        from sqlalchemy.exc import IntegrityError

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        real_commit = db.session.commit
        call_count = {"count": 0}

        def mock_commit():
            call_count["count"] += 1
            if call_count["count"] == 1:
                raise collision_err
            return real_commit()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            card, pin = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
            # Confirms first attempt failed with collision and second attempt succeeded
            self.assertEqual(call_count["count"], 2)
            self.assertIsNotNone(card.id)

    def test_non_fingerprint_integrity_error_propagates_without_retry(self):
        """IntegrityError not on uq_scratch_cards_pin_fingerprint rolls back and does NOT retry."""
        from sqlalchemy.exc import IntegrityError

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23503"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23503"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        fk_err = IntegrityError("statement", [], MockOrig("fk_scratch_cards_student_id", "23503"))

        commit_count = {"count": 0}

        def mock_commit():
            commit_count["count"] += 1
            raise fk_err

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(IntegrityError):
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            # Critical: must not retry
            self.assertEqual(commit_count["count"], 1)

    def test_transaction_rollback_prevents_partial_writes(self):
        """When card generation fails, transaction rolls back and no card is persisted."""
        initial_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()

        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_beta.id,  # Invalid term for session
            )

        final_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(initial_count, final_count)

    # =========================================================================
    # 8. Plaintext PIN Never Persisted
    # =========================================================================

    def test_plaintext_pin_persisted_and_fingerprint_differs(self):
        """The database record stores plaintext pin and distinct HMAC pin_fingerprint without pin_hash."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        db_card = db.session.get(ScratchCard, card.id)
        self.assertIsNotNone(db_card)
        self.assertTrue(hasattr(db_card, "pin"))
        self.assertEqual(db_card.pin, pin)
        self.assertFalse(hasattr(db_card, "pin_hash"))
        self.assertNotEqual(db_card.pin_fingerprint, pin)
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=db_card.pin,
            )
        )

    # =========================================================================
    # 9. Bulk Generation for Selected Students
    # =========================================================================

    def test_bulk_generation_success(self):
        """Bulk generation creates cards for all selected students in an atomic batch."""
        student_ids = [self.student_alpha.id, self.student_alpha_2.id]
        results = ScratchCardService.generate_scratch_cards_bulk(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_ids=student_ids,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(len(results), 2)
        cards = [r[0] for r in results]
        pins = [r[1] for r in results]

        self.assertNotEqual(pins[0], pins[1])
        self.assertNotEqual(cards[0].pin_fingerprint, cards[1].pin_fingerprint)
        for card, pin in results:
            self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(card.school_id, self.school_alpha.id)
            self.assertEqual(card.pin, pin)
            self.assertFalse(hasattr(card, "pin_hash"))
            self.assertTrue(
                ScratchCardService.verify_pin(
                    pin=pin,
                    stored_pin=card.pin,
                )
            )

    def test_bulk_generation_rejects_empty_list(self):
        """Bulk generation rejects empty student list."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        self.assertIn("non-empty list", str(ctx.exception).lower())

    def test_bulk_generation_rejects_duplicates(self):
        """Bulk generation rejects duplicate student IDs in the same request."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_alpha.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        self.assertIn("duplicate student id", str(ctx.exception).lower())

    def test_bulk_generation_rejects_inactive_student(self):
        """Bulk generation rejects batch containing inactive student."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_alpha_inactive.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        self.assertIn("inactive student", str(ctx.exception).lower())

    def test_bulk_generation_rejects_cross_school_student(self):
        """Bulk generation rejects batch containing student from another school."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_beta.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        self.assertIn("does not belong to the specified school", str(ctx.exception).lower())

    def test_bulk_generation_all_or_nothing_rollback(self):
        """When any student validation fails, no cards are persisted."""
        initial_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, 999999],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        final_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(initial_count, final_count)

    def test_bulk_generation_rejects_unenrolled_student_with_atomic_rollback(self):
        """Bulk generation rejects batch containing an unenrolled student and rolls back all cards."""
        unenrolled_student = Student(
            school_id=self.school_alpha.id,
            registration_number="REG/SC/BULK_UNENR",
            surname="BulkUnenrolled",
            first_name="Test",
            gender="Female",
            date_of_birth=date(2011, 2, 2),
            is_active=True,
        )
        db.session.add(unenrolled_student)
        db.session.commit()

        initial_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        try:
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_cards_bulk(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_ids=[self.student_alpha.id, unenrolled_student.id],
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("is not enrolled in academic session", str(ctx.exception))
            final_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
            self.assertEqual(initial_count, final_count)
        finally:
            db.session.delete(unenrolled_student)
            db.session.commit()

    def test_bulk_generation_rejects_inactive_enrollment_with_atomic_rollback(self):
        """Bulk generation rejects batch containing a student with inactive enrollment and rolls back all cards."""
        enr = StudentEnrollment.query.filter_by(
            student_id=self.student_alpha_2.id,
            academic_session_id=self.session_alpha.id,
        ).first()
        orig_status = enr.status
        initial_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        try:
            enr.status = "inactive"
            db.session.commit()

            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_cards_bulk(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_ids=[self.student_alpha.id, self.student_alpha_2.id],
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("has an inactive enrollment", str(ctx.exception))
            final_count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
            self.assertEqual(initial_count, final_count)
        finally:
            enr.status = orig_status
            db.session.commit()

    def test_bulk_generation_collision_retry(self):
        """Bulk generation retries on fingerprint collision."""
        from sqlalchemy.exc import IntegrityError

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        real_commit = db.session.commit
        call_count = {"count": 0}

        def mock_commit():
            call_count["count"] += 1
            if call_count["count"] == 1:
                raise collision_err
            return real_commit()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            results = ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_alpha_2.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
            self.assertEqual(call_count["count"], 2)
            self.assertEqual(len(results), 2)

    # =========================================================================
    # 10. Class-Roster Generation
    # =========================================================================

    def test_roster_generation_by_school_class_id(self):
        """Generates cards for all active students placed in the class for the term."""
        results = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
        )
        self.assertEqual(len(results), 2)
        student_ids = {r[0].student_id for r in results}
        self.assertEqual(student_ids, {self.student_alpha.id, self.student_alpha_2.id})

    def test_roster_generation_by_level_and_arm(self):
        """Generates cards for class roster specified by level and arm."""
        results = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            level="ss1",
            arm="a",
        )
        self.assertEqual(len(results), 2)

    def test_roster_generation_empty_roster_rejected(self):
        """Roster generation rejects class with no placed students."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha_empty.id,
            )
        self.assertIn("no eligible students found", str(ctx.exception).lower())

    def test_roster_generation_class_wrong_school(self):
        """Rejects class belonging to another school or non-existent class."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=999999,
            )

    def test_roster_generation_rejects_when_student_has_active_card(self):
        """Roster generation rejects entire batch when any student already has an ACTIVE card."""
        # 1. Generate an initial card for student_alpha
        initial_card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(initial_card.status, ScratchCard.STATUS_ACTIVE)

        # 2. Attempt roster generation for class_alpha containing student_alpha and student_alpha_2
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha.id,
            )

        err_msg = str(ctx.exception)
        self.assertIn("already have an active scratch card for this academic session and term", err_msg)
        self.assertIn(str(self.student_alpha.id), err_msg)
        # Verify no credential leaks in error message
        self.assertNotIn(initial_card.pin, err_msg)

        # 3. Assert zero new cards were inserted (total count remains 1)
        total_cards = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(total_cards, 1)

    def test_roster_generation_repeated_submission_rejected(self):
        """Submitting class roster generation twice rejected on second attempt without creating duplicates."""
        # First submission succeeds
        first_batch = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
        )
        self.assertEqual(len(first_batch), 2)

        # Second submission rejected immediately
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha.id,
            )

        self.assertIn("already have an active scratch card", str(ctx.exception))
        # Total cards in database remains exactly 2
        total_cards = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(total_cards, 2)

    def test_roster_generation_succeeds_after_all_existing_cards_revoked(self):
        """When existing cards are revoked, roster generation succeeds to provision new cards."""
        first_batch = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
        )
        # Revoke all existing cards
        for card, _ in first_batch:
            card.revoke()
        db.session.commit()

        # Re-generation now succeeds
        second_batch = ScratchCardService.generate_scratch_cards_for_class_roster(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
        )
        self.assertEqual(len(second_batch), 2)
        active_cards = ScratchCard.query.filter_by(
            school_id=self.school_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).all()
        self.assertEqual(len(active_cards), 2)

    def test_bulk_generation_rejects_when_student_has_active_card(self):
        """Bulk generation rejects entire batch if any student already has an ACTIVE card."""
        initial_card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_alpha_2.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

        self.assertIn("already have an active scratch card", str(ctx.exception))
        # Total cards remains 1: no partial insert for student_alpha_2
        total_cards = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(total_cards, 1)

    # =========================================================================
    # 11. Safe Listing and Detail Retrieval
    # =========================================================================

    def test_get_scratch_card_success(self):
        """Retrieves card by ID safely."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        retrieved = ScratchCardService.get_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card.id,
        )
        self.assertEqual(retrieved.id, card.id)
        self.assertEqual(retrieved.student_id, self.student_alpha.id)

    def test_get_scratch_card_cross_school_denied(self):
        """Non-owning SUPER_ADMIN and school-bound users cannot get School Alpha's scratch card."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        with self.assertRaises(PermissionError):
            ScratchCardService.get_scratch_card(
                calling_user=self.user_other_super_admin,
                card_id=card.id,
            )
        with self.assertRaises(PermissionError):
            ScratchCardService.get_scratch_card(
                calling_user=self.user_principal_beta,
                card_id=card.id,
            )

    def test_get_scratch_card_unauthorized_role_denied(self):
        """Teacher without print_scratch_cards cannot retrieve card."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        with self.assertRaises(PermissionError):
            ScratchCardService.get_scratch_card(
                calling_user=self.user_teacher_alpha,
                card_id=card.id,
            )

    def test_list_scratch_cards_filters_and_school_isolation(self):
        """Listing applies school isolation and school_class_id/status filters."""
        card_a, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card_a3, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha_3.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card_b, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_beta.id,
            student_id=self.student_beta.id,
            academic_session_id=self.session_beta.id,
            academic_term_id=self.term_beta.id,
        )

        cards = ScratchCardService.list_scratch_cards(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            status="ACTIVE",
        )
        card_ids = [c.id for c in cards]
        self.assertIn(card_a.id, card_ids)
        self.assertNotIn(card_a3.id, card_ids)
        self.assertNotIn(card_b.id, card_ids)

        ss2_cards = ScratchCardService.list_scratch_cards(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            school_class_id=self.class_alpha_ss2.id,
        )
        self.assertEqual([c.id for c in ss2_cards], [card_a3.id])

        with self.assertRaises(PermissionError):
            ScratchCardService.list_scratch_cards(
                calling_user=self.user_other_super_admin,
                school_id=self.school_alpha.id,
            )

    def test_list_scratch_cards_pagination(self):
        """Pagination respects page and per_page bounds."""
        for s in [self.student_alpha, self.student_alpha_2, self.student_alpha_3]:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=s.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

        page1 = ScratchCardService.list_scratch_cards(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            page=1,
            per_page=2,
        )
        self.assertEqual(len(page1), 2)

        page2 = ScratchCardService.list_scratch_cards(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            page=2,
            per_page=2,
        )
        self.assertEqual(len(page2), 1)

    def test_serialize_card_metadata_excludes_secrets_and_hashes(self):
        """Safe serialization includes class/usage metadata and excludes secrets/hashes."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        data = ScratchCardService.serialize_card_metadata(card)
        self.assertIsInstance(data, dict)
        self.assertEqual(data["id"], card.id)
        self.assertEqual(data["status"], ScratchCard.STATUS_ACTIVE)
        self.assertEqual(data["school_class_id"], self.class_alpha.id)
        self.assertEqual(data["usage_count"], 0)
        self.assertIsNone(data["first_used_at"])
        self.assertIsNone(data["last_used_at"])
        self.assertNotIn("used_at", data)
        self.assertNotIn("pin", data)
        self.assertNotIn("pin_fingerprint", data)
        self.assertNotIn("hmac_secret", data)
        self.assertNotIn("secret", data)

    # =========================================================================
    # 12. Replacement
    # =========================================================================

    def test_replace_scratch_card_active(self):
        """Replacing an ACTIVE card revokes the old card and creates a new ACTIVE card with new PIN."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        new_card, new_pin = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        self.assertNotEqual(card1.id, new_card.id)
        self.assertNotEqual(pin1, new_pin)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(new_card.student_id, card1.student_id)
        self.assertEqual(new_card.school_id, card1.school_id)

        # Refresh old card
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(card1.revoked_at)

    def test_replace_scratch_card_after_reuses_revokes_and_preserves_usage_history(self):
        """Replacing an ACTIVE card with prior uses revokes it and preserves usage timestamps/counts."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.record_use()
        card1.record_use()
        db.session.commit()
        first_used = card1.first_used_at
        last_used = card1.last_used_at

        new_card, _new_pin = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card1.usage_count, 2)
        self.assertEqual(card1.first_used_at, first_used)
        self.assertEqual(card1.last_used_at, last_used)
        self.assertIsNotNone(card1.revoked_at)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(new_card.school_class_id, self.class_alpha.id)
        self.assertEqual(new_card.usage_count, 0)

    def test_replace_scratch_card_already_revoked_preserves_status(self):
        """Replacing an already REVOKED card leaves its original revoked_at timestamp intact."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()
        revoked_at_timestamp = card1.revoked_at

        new_card, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card1.revoked_at, revoked_at_timestamp)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)

    def test_replace_scratch_card_cross_school_denied(self):
        """User from School Beta cannot replace School Alpha's card."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        with self.assertRaises(PermissionError):
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_beta,
                card_id=card1.id,
            )

    def test_replace_scratch_card_rollback_on_failure(self):
        """When replacement fails during persistence, transaction rolls back and old card remains ACTIVE."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        def mock_commit():
            raise RuntimeError("Database connection lost during replacement")

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(RuntimeError):
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=card1.id,
                )

        # After rollback, old card must still be ACTIVE and no new card persisted
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_ACTIVE)
        self.assertIsNone(card1.revoked_at)
        count = ScratchCard.query.filter_by(school_id=self.school_alpha.id).count()
        self.assertEqual(count, 1)

    # =========================================================================
    # 13. Revocation
    # =========================================================================

    def test_revoke_scratch_card_active(self):
        """Revoking an ACTIVE card transitions status to REVOKED and sets timestamp."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        revoked = ScratchCardService.revoke_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        self.assertEqual(revoked.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(revoked.revoked_at)
        self.assertEqual(revoked.usage_count, 0)
        self.assertIsNone(revoked.first_used_at)
        self.assertIsNone(revoked.last_used_at)

    def test_revoke_scratch_card_already_revoked_rejected(self):
        """Attempting to revoke an already REVOKED card raises ValueError."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        ScratchCardService.revoke_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        with self.assertRaises(ValueError):
            ScratchCardService.revoke_scratch_card(
                calling_user=self.user_super_admin,
                card_id=card1.id,
            )

    def test_revoke_scratch_card_with_usage_history_succeeds(self):
        """Revoking a reusable ACTIVE card that already has usage history succeeds cleanly."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.record_use()
        db.session.commit()
        first_used = card1.first_used_at

        revoked = ScratchCardService.revoke_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        db.session.refresh(card1)
        self.assertEqual(revoked.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card1.usage_count, 1)
        self.assertEqual(card1.first_used_at, first_used)
        self.assertIsNotNone(card1.revoked_at)

    def test_revoke_scratch_card_cross_school_denied(self):
        """User from School Beta cannot revoke School Alpha's card."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        with self.assertRaises(PermissionError):
            ScratchCardService.revoke_scratch_card(
                calling_user=self.user_principal_beta,
                card_id=card1.id,
            )

    # =========================================================================
    # 14. Focused Review & Edge-Case Verification Tests
    # =========================================================================

    def test_roster_generation_unauthorized_user_denied_before_roster_query(self):
        """Unauthorized teacher is denied before SchoolClass or roster data is queried."""
        with patch.object(SchoolClass.query, "filter") as mock_filter:
            with self.assertRaises(PermissionError):
                ScratchCardService.generate_scratch_cards_for_class_roster(
                    calling_user=self.user_teacher_alpha,
                    school_id=self.school_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                    school_class_id=self.class_alpha.id,
                )
            mock_filter.assert_not_called()

    def test_roster_generation_cross_school_denied_before_roster_query(self):
        """Principal of School Beta is rejected for School Alpha before roster data is queried."""
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_principal_beta,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=999999,  # Would fail with ValueError if class was queried first
            )

    def test_roster_generation_super_admin_requires_explicit_school_id(self):
        """Super Admin must provide explicit school_id for class roster generation."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=None,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha.id,
            )

    def test_roster_generation_session_wrong_school(self):
        """Rejects academic session that does not belong to target school."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_beta.id,
                academic_term_id=self.term_beta.id,
                school_class_id=self.class_alpha.id,
            )
        self.assertIn("academic session does not belong to the specified school", str(ctx.exception).lower())

    def test_roster_generation_term_wrong_session(self):
        """Rejects academic term that does not belong to academic session."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_beta.id,
                school_class_id=self.class_alpha.id,
            )
        self.assertIn("academic term does not belong to the specified academic session", str(ctx.exception).lower())

    def test_roster_generation_class_wrong_session(self):
        """Rejects school class that belongs to a different academic session."""
        class_beta = SchoolClass(
            school_id=self.school_alpha.id,
            academic_session_id=self.session_beta.id,
            level="SS3",
            arm="C",
        )
        db.session.add(class_beta)
        db.session.flush()

        try:
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_cards_for_class_roster(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                    school_class_id=class_beta.id,
                )
            self.assertIn("school class does not belong to the specified academic session", str(ctx.exception).lower())
        finally:
            db.session.rollback()

    def test_transaction_cleanup_on_authorization_failure_in_replace(self):
        """When replace_scratch_card fails authorization, transaction rolls back and releases locks."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(PermissionError):
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_principal_beta,
                    card_id=card1.id,
                )
            mock_rollback.assert_called()

    def test_transaction_cleanup_on_invalid_status_in_revoke(self):
        """When revoke_scratch_card fails on an already REVOKED card, transaction rolls back and releases locks."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()

        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.revoke_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=card1.id,
                )
            mock_rollback.assert_called()

    def test_roster_excludes_students_with_is_current_false(self):
        """Students with is_current=False for the term are excluded from the roster."""
        student_3 = Student(
            school_id=self.school_alpha.id,
            registration_number="REG/SC/005",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2010, 5, 5),
            is_active=True,
        )
        db.session.add(student_3)
        db.session.flush()

        enr_3 = StudentEnrollment(
            student_id=student_3.id,
            academic_session_id=self.session_alpha.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(enr_3)
        db.session.flush()

        place_3 = StudentTermPlacement(
            student_enrollment_id=enr_3.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
            placement_date=date(2025, 9, 1),
            is_current=False,
        )
        db.session.add(place_3)
        db.session.commit()

        try:
            results = ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha.id,
            )
            student_ids = {r[0].student_id for r in results}
            self.assertIn(self.student_alpha.id, student_ids)
            self.assertIn(self.student_alpha_2.id, student_ids)
            self.assertNotIn(student_3.id, student_ids)
        finally:
            db.session.delete(place_3)
            db.session.delete(enr_3)
            db.session.delete(student_3)
            db.session.commit()

    def test_roster_excludes_students_placed_in_other_terms(self):
        """Students placed in a different academic term are not included in the requested term's roster."""
        student_other_term = Student(
            school_id=self.school_alpha.id,
            registration_number="REG/SC/006",
            surname="Danjuma",
            first_name="Sani",
            gender="Male",
            date_of_birth=date(2010, 6, 6),
            is_active=True,
        )
        db.session.add(student_other_term)
        db.session.flush()

        enr_other = StudentEnrollment(
            student_id=student_other_term.id,
            academic_session_id=self.session_alpha.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(enr_other)
        db.session.flush()

        # Placed in term_beta (different term), not term_alpha
        place_other = StudentTermPlacement(
            student_enrollment_id=enr_other.id,
            academic_term_id=self.term_beta.id,
            school_class_id=self.class_alpha.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(place_other)
        db.session.commit()

        try:
            results = ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=self.class_alpha.id,
            )
            student_ids = {r[0].student_id for r in results}
            self.assertNotIn(student_other_term.id, student_ids)
        finally:
            db.session.delete(place_other)
            db.session.delete(enr_other)
            db.session.delete(student_other_term)
            db.session.commit()

    def test_rollback_after_failed_generation(self):
        """generate_scratch_card explicitly calls rollback on validation error."""
        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha_inactive.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            mock_rollback.assert_called()

    def test_rollback_after_failed_bulk_generation(self):
        """generate_scratch_cards_bulk explicitly calls rollback on validation error."""
        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.generate_scratch_cards_bulk(
                    calling_user=self.user_super_admin,
                    school_id=self.school_alpha.id,
                    student_ids=[self.student_alpha.id, self.student_alpha_inactive.id],
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            mock_rollback.assert_called()

    def test_rollback_after_failed_replacement_nonexistent_card(self):
        """replace_scratch_card explicitly calls rollback on nonexistent card ID."""
        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=999999,
                )
            mock_rollback.assert_called()

    def test_rollback_after_failed_revocation_nonexistent_card(self):
        """revoke_scratch_card explicitly calls rollback on nonexistent card ID."""
        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.revoke_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=999999,
                )
            mock_rollback.assert_called()

    # =========================================================================
    # 13. One Active Card Invariant & Replacement Concurrency Tests
    # =========================================================================

    def test_generate_scratch_card_rejects_duplicate_active_card(self):
        """Single-card generation rejects if student already holds an ACTIVE card for session and term."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertIsNotNone(card1.id)
        self.assertEqual(card1.status, ScratchCard.STATUS_ACTIVE)

        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        self.assertIn("already exists", str(ctx.exception))

        # Total cards for student remains 1
        active_count = ScratchCard.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).count()
        self.assertEqual(active_count, 1)

    def test_replace_scratch_card_rejects_when_another_active_card_already_exists(self):
        """Cannot replace a card if another card is currently ACTIVE for that student, session, and term."""
        # 1. Generate card 1
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        # 2. Replace card 1 -> card 1 is REVOKED, card 2 is ACTIVE
        card2, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)

        # 3. Attempting to replace card 1 again while card 2 is ACTIVE must be rejected
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

    def test_replace_scratch_card_revoked_rejects_when_another_active_card_exists(self):
        """Replacing a REVOKED card is rejected if another card is already ACTIVE for the student and term."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()

        # Create a second card as ACTIVE
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        # Now attempt to replace card1 (which is REVOKED) while card2 is ACTIVE
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

    def test_replace_scratch_card_inactive_student_rejected(self):
        """Replacing a card for a student who is now inactive must be rejected."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        # Deactivate student
        self.student_alpha.is_active = False
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=card1.id,
                )
            self.assertIn("inactive student", str(ctx.exception))
        finally:
            self.student_alpha.is_active = True
            db.session.commit()

    def test_replace_scratch_card_inactive_enrollment_rejected(self):
        """Replacing a scratch card fails if the student enrollment has been deactivated."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        enr = StudentEnrollment.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
        ).first()
        orig_status = enr.status
        try:
            enr.status = "inactive"
            db.session.commit()

            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin,
                    card_id=card.id,
                )
            self.assertIn("has an inactive enrollment", str(ctx.exception))
        finally:
            enr.status = orig_status
            db.session.commit()

    def test_concurrent_single_card_generation_serialized_by_student_lock(self):
        """Concurrent single-card generation requests for the same student/session/term are serialized by the student row lock and one is rejected."""
        import threading

        user_id = self.user_super_admin.id
        school_id = self.school_alpha.id
        student_id = self.student_alpha.id
        session_id = self.session_alpha.id
        term_id = self.term_alpha.id

        success_count = []
        rejected_count = []
        thread_errors = []

        def worker():
            with self.app.app_context():
                try:
                    card, pin = ScratchCardService.generate_scratch_card(
                        calling_user=user_id,
                        school_id=school_id,
                        student_id=student_id,
                        academic_session_id=session_id,
                        academic_term_id=term_id,
                    )
                    success_count.append(card.id)
                except ValueError as e:
                    if "already exists" in str(e):
                        rejected_count.append(str(e))
                    else:
                        thread_errors.append(f"Unexpected ValueError: {e}")
                except Exception as e:
                    thread_errors.append(f"Unexpected exception: {e}")
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertEqual(len(success_count), 1, "Exactly one card should have been successfully generated")
        self.assertEqual(len(rejected_count), 1, "Exactly one request should have been rejected as duplicate")

        # Verify only 1 card exists in DB
        cards = ScratchCard.query.filter_by(
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).all()
        self.assertEqual(len(cards), 1)

    def test_concurrent_replacement_racing_with_generation(self):
        """Concurrent card replacement and card generation for the same student serialize on Student row lock and preserve invariant."""
        import threading

        # Provision initial active card
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        results = {"replacement": None, "generation": None, "generation_error": None, "thread_errors": []}

        user_id = self.user_super_admin.id
        card1_id = card1.id
        school_id = self.school_alpha.id
        student_id = self.student_alpha.id
        session_id = self.session_alpha.id
        term_id = self.term_alpha.id

        def replace_worker():
            with self.app.app_context():
                try:
                    new_card, pin = ScratchCardService.replace_scratch_card(
                        calling_user=user_id,
                        card_id=card1_id,
                    )
                    results["replacement"] = new_card.id
                except Exception as e:
                    results["thread_errors"].append(f"replace_worker error: {e}")
                finally:
                    db.session.remove()

        def generate_worker():
            with self.app.app_context():
                try:
                    card, pin = ScratchCardService.generate_scratch_card(
                        calling_user=user_id,
                        school_id=school_id,
                        student_id=student_id,
                        academic_session_id=session_id,
                        academic_term_id=term_id,
                    )
                    results["generation"] = card.id
                except ValueError as e:
                    results["generation_error"] = str(e)
                except Exception as e:
                    results["thread_errors"].append(f"generate_worker error: {e}")
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=replace_worker)
        t2 = threading.Thread(target=generate_worker)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(results["thread_errors"], [])
        self.assertIsNotNone(results["replacement"], "Replacement should succeed")
        self.assertIsNotNone(results["generation_error"], "Generation should be rejected because an active card exists")
        self.assertIn("already exists", results["generation_error"])

        # DB State: Exactly 1 ACTIVE card (the replacement card), card1 is REVOKED
        active_cards = ScratchCard.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).all()
        self.assertEqual(len(active_cards), 1)
        self.assertEqual(active_cards[0].id, results["replacement"])

        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)

    def test_retry_after_collision_reacquires_locks_and_revalidates_invariant(self):
        """When fingerprint collision triggers a rollback, subsequent retry re-evaluates active cards and rejects if an active card was committed."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError
        from sqlalchemy.orm import sessionmaker

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}
        rollback_calls = {"count": 0}
        orig_rollback = db.session.rollback

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        def mock_rollback():
            orig_rollback()
            rollback_calls["count"] += 1
            if rollback_calls["count"] == 1:
                # Simulate a concurrent transaction that commits an active card during the rollback window
                Session = sessionmaker(bind=db.engine)
                s2 = Session()
                try:
                    pin = "999888777666"
                    fp = ScratchCardService.generate_pin_fingerprint(pin)
                    c = ScratchCard(
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha.id,
                        school_class_id=self.class_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_super_admin.id,
                    )
                    s2.add(c)
                    s2.commit()
                finally:
                    s2.close()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with patch.object(db.session, "rollback", side_effect=mock_rollback):
                # Attempting to generate should fail on attempt 1 because attempt 1 re-checks active cards!
                with self.assertRaises(ValueError) as ctx:
                    ScratchCardService.generate_scratch_card(
                        calling_user=self.user_super_admin.id,
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                self.assertIn("already exists", str(ctx.exception))

        # DB has exactly 1 active card
        active_count = ScratchCard.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).count()
        self.assertEqual(active_count, 1)

    def test_retry_after_collision_succeeds_on_next_attempt(self):
        """When fingerprint collision triggers a rollback and no concurrent card is committed, subsequent retry generates a fresh PIN and commits successfully."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        with patch.object(db.session, "commit", side_effect=mock_commit):
            card, pin = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin.id,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

        self.assertIsNotNone(card.id)
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(len(pin), 12)
        self.assertEqual(commit_calls["count"], 2)

        # Verify DB state: exactly 1 active card
        db_card = db.session.get(ScratchCard, card.id)
        self.assertIsNotNone(db_card)
        self.assertEqual(db_card.status, ScratchCard.STATUS_ACTIVE)

    def test_generate_scratch_card_reloads_fresh_session_and_term_despite_identity_map(self):
        """db.session.get with populate_existing=True refreshes stale identity-map attributes and enforces hierarchy."""
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy import text
        # 1. Warm up identity map in current session
        session_obj = db.session.get(AcademicSession, self.session_alpha.id)
        term_obj = db.session.get(AcademicTerm, self.term_alpha.id)
        self.assertIsNotNone(session_obj)
        self.assertIsNotNone(term_obj)

        # 2. In a separate connection, modify term's session_id to session_inactive
        Session = sessionmaker(bind=db.engine)
        s2 = Session()
        try:
            s2.execute(
                text("UPDATE academic_terms SET academic_session_id = :sid WHERE id = :tid"),
                {"sid": self.session_inactive.id, "tid": self.term_alpha.id},
            )
            s2.commit()

            # 3. Calling generate_scratch_card must reload term and detect mismatch
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin.id,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("Academic term does not belong to the specified academic session", str(ctx.exception))
        finally:
            # Restore term's session_id
            s2.execute(
                text("UPDATE academic_terms SET academic_session_id = :sid WHERE id = :tid"),
                {"sid": self.session_alpha.id, "tid": self.term_alpha.id},
            )
            s2.commit()
            s2.close()
            db.session.rollback()

    def test_bulk_generation_reloads_fresh_session_state_despite_identity_map(self):
        """generate_scratch_cards_bulk reloads fresh session attributes from DB despite identity map."""
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy import text
        # Warm up identity map
        session_obj = db.session.get(AcademicSession, self.session_alpha.id)
        self.assertIsNotNone(session_obj)

        Session = sessionmaker(bind=db.engine)
        s2 = Session()
        try:
            # Change session's school_id to school_gamma (which has no sessions)
            s2.execute(
                text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                {"scid": self.school_gamma.id, "sid": self.session_alpha.id},
            )
            s2.commit()

            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.generate_scratch_cards_bulk(
                    calling_user=self.user_super_admin.id,
                    school_id=self.school_alpha.id,
                    student_ids=[self.student_alpha.id],
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("Academic session does not belong to the specified school", str(ctx.exception))
        finally:
            s2.execute(
                text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                {"scid": self.school_alpha.id, "sid": self.session_alpha.id},
            )
            s2.commit()
            s2.close()
            db.session.rollback()

    def test_replace_scratch_card_reloads_fresh_session_and_term_state(self):
        """replace_scratch_card reloads fresh session and term state using populate_existing=True."""
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy import text
        # 1. Create initial active card
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        Session = sessionmaker(bind=db.engine)
        s2 = Session()
        try:
            # Modify session's school in DB to school_gamma
            s2.execute(
                text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                {"scid": self.school_gamma.id, "sid": self.session_alpha.id},
            )
            s2.commit()

            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin.id,
                    card_id=card.id,
                )
            self.assertIn("Academic session does not belong to the specified school", str(ctx.exception))
        finally:
            s2.execute(
                text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                {"scid": self.school_alpha.id, "sid": self.session_alpha.id},
            )
            s2.commit()
            s2.close()
            db.session.rollback()

    def test_retry_after_collision_reloads_fresh_session_state_and_rejects_tampered_school(self):
        """When retry occurs after rollback, populate_existing reloads session state and catches external changes."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy import text

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}
        orig_rollback = db.session.rollback

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        def mock_rollback():
            orig_rollback()
            if commit_calls["count"] == 1:
                # Change session's school during rollback window in external connection to school_gamma
                Session = sessionmaker(bind=db.engine)
                s2 = Session()
                try:
                    s2.execute(
                        text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                        {"scid": self.school_gamma.id, "sid": self.session_alpha.id},
                    )
                    s2.commit()
                finally:
                    s2.close()

        try:
            with patch.object(db.session, "commit", side_effect=mock_commit):
                with patch.object(db.session, "rollback", side_effect=mock_rollback):
                    with self.assertRaises(ValueError) as ctx:
                        ScratchCardService.generate_scratch_card(
                            calling_user=self.user_super_admin.id,
                            school_id=self.school_alpha.id,
                            student_id=self.student_alpha.id,
                            academic_session_id=self.session_alpha.id,
                            academic_term_id=self.term_alpha.id,
                        )
                    self.assertIn("Academic session does not belong to the specified school", str(ctx.exception))
        finally:
            Session = sessionmaker(bind=db.engine)
            s2 = Session()
            s2.execute(
                text("UPDATE academic_sessions SET school_id = :scid WHERE id = :sid"),
                {"scid": self.school_alpha.id, "sid": self.session_alpha.id},
            )
            s2.commit()
            s2.close()
            db.session.rollback()

    def test_concurrent_bulk_generation_duplicate_rejection(self):
        """Concurrent bulk requests overlapping on the same students serialize via row locks; one succeeds and one is rejected."""
        import threading

        results = {"success": [], "rejected": [], "thread_errors": []}
        target_ids = [self.student_alpha.id, self.student_alpha_2.id]

        def worker():
            with self.app.app_context():
                try:
                    res = ScratchCardService.generate_scratch_cards_bulk(
                        calling_user=self.user_super_admin.id,
                        school_id=self.school_alpha.id,
                        student_ids=target_ids,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                    results["success"].append(len(res))
                except ValueError as e:
                    if "already have an active scratch card" in str(e):
                        results["rejected"].append(str(e))
                    else:
                        results["thread_errors"].append(f"Unexpected ValueError: {e}")
                except Exception as e:
                    results["thread_errors"].append(f"Unexpected exception: {e}")

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(results["thread_errors"], [])
        self.assertEqual(len(results["success"]), 1)
        self.assertEqual(results["success"][0], 2)
        self.assertEqual(len(results["rejected"]), 1)

        # Verify DB invariant: exactly 1 active card per student
        for s_id in target_ids:
            cards = ScratchCard.query.filter_by(
                school_id=self.school_alpha.id,
                student_id=s_id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                status=ScratchCard.STATUS_ACTIVE,
            ).all()
            self.assertEqual(len(cards), 1)

    def test_concurrent_roster_generation_duplicate_rejection(self):
        """Concurrent class roster generation requests for the same class serialize via row locks; one succeeds and one is rejected."""
        import threading

        user_id = self.user_super_admin.id
        school_id = self.school_alpha.id
        session_id = self.session_alpha.id
        term_id = self.term_alpha.id
        class_id = self.class_alpha.id

        results = {"success": [], "rejected": [], "thread_errors": []}

        def worker():
            with self.app.app_context():
                try:
                    res = ScratchCardService.generate_scratch_cards_for_class_roster(
                        calling_user=user_id,
                        school_id=school_id,
                        academic_session_id=session_id,
                        academic_term_id=term_id,
                        school_class_id=class_id,
                    )
                    results["success"].append(len(res))
                except ValueError as e:
                    if "already have an active scratch card" in str(e):
                        results["rejected"].append(str(e))
                    else:
                        results["thread_errors"].append(f"Unexpected ValueError: {e}")
                except Exception as e:
                    results["thread_errors"].append(f"Unexpected exception: {e}")
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(results["thread_errors"], [])
        self.assertEqual(len(results["success"]), 1)
        self.assertEqual(len(results["rejected"]), 1)

        # Invariant: exactly 1 active card per student in roster
        active_count = ScratchCard.query.filter_by(
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            status=ScratchCard.STATUS_ACTIVE,
        ).count()
        self.assertEqual(active_count, 2)

    def test_bulk_retry_after_collision_reacquires_locks_and_revalidates_invariant(self):
        """When bulk generation experiences a collision, subsequent retry reacquires locks and rejects if another active card was committed."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError
        from sqlalchemy.orm import sessionmaker

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}
        rollback_calls = {"count": 0}
        orig_rollback = db.session.rollback

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        def mock_rollback():
            orig_rollback()
            rollback_calls["count"] += 1
            if rollback_calls["count"] == 1:
                Session = sessionmaker(bind=db.engine)
                s2 = Session()
                try:
                    pin = "888777666555"
                    fp = ScratchCardService.generate_pin_fingerprint(pin)
                    c = ScratchCard(
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha_2.id,
                        school_class_id=self.class_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_super_admin.id,
                    )
                    s2.add(c)
                    s2.commit()
                finally:
                    s2.close()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with patch.object(db.session, "rollback", side_effect=mock_rollback):
                with self.assertRaises(ValueError) as ctx:
                    ScratchCardService.generate_scratch_cards_bulk(
                        calling_user=self.user_super_admin.id,
                        school_id=self.school_alpha.id,
                        student_ids=[self.student_alpha.id, self.student_alpha_2.id],
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                    )
                self.assertIn("already have an active scratch card", str(ctx.exception))

        # Whole batch was aborted, student_alpha has no active card, student_alpha_2 has 1
        self.assertEqual(
            ScratchCard.query.filter_by(student_id=self.student_alpha.id, status=ScratchCard.STATUS_ACTIVE).count(),
            0
        )
        self.assertEqual(
            ScratchCard.query.filter_by(student_id=self.student_alpha_2.id, status=ScratchCard.STATUS_ACTIVE).count(),
            1
        )

    def test_replace_retry_after_collision_succeeds_atomically(self):
        """When card replacement suffers a fingerprint collision on commit, retry reacquires locks and commits atomically."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError

        # Generate initial active card
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        with patch.object(db.session, "commit", side_effect=mock_commit):
            new_card, new_pin = ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=card1.id,
            )

        self.assertIsNotNone(new_card.id)
        self.assertNotEqual(card1.id, new_card.id)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)

        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)

        # Database state: exactly 1 ACTIVE card, 1 REVOKED card
        cards = ScratchCard.query.filter_by(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        ).all()
        self.assertEqual(len(cards), 2)
        active_cards = [c for c in cards if c.status == ScratchCard.STATUS_ACTIVE]
        revoked_cards = [c for c in cards if c.status == ScratchCard.STATUS_REVOKED]
        self.assertEqual(len(active_cards), 1)
        self.assertEqual(len(revoked_cards), 1)

    def test_replace_retry_after_collision_rejects_if_another_active_card_committed(self):
        """When card replacement suffers a collision and rolls back, if another active card is committed, attempt 1 rejects."""
        from unittest.mock import patch
        from sqlalchemy.exc import IntegrityError
        from sqlalchemy.orm import sessionmaker

        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()

        class MockDiag:
            def __init__(self, constraint_name, sqlstate="23505"):
                self.constraint_name = constraint_name
                self.sqlstate = sqlstate

        class MockOrig(Exception):
            def __init__(self, constraint_name, pgcode="23505"):
                self.diag = MockDiag(constraint_name, pgcode)
                self.constraint_name = constraint_name
                self.pgcode = pgcode

        collision_err = IntegrityError(
            "statement", [], MockOrig("uq_scratch_cards_pin_fingerprint", "23505")
        )

        commit_calls = {"count": 0}
        rollback_calls = {"count": 0}
        orig_rollback = db.session.rollback

        def mock_commit():
            commit_calls["count"] += 1
            if commit_calls["count"] == 1:
                raise collision_err
            return db.session.__class__.commit(db.session)

        def mock_rollback():
            orig_rollback()
            rollback_calls["count"] += 1
            if rollback_calls["count"] == 1:
                Session = sessionmaker(bind=db.engine)
                s2 = Session()
                try:
                    pin = "111222333444"
                    fp = ScratchCardService.generate_pin_fingerprint(pin)
                    c = ScratchCard(
                        school_id=self.school_alpha.id,
                        student_id=self.student_alpha.id,
                        school_class_id=self.class_alpha.id,
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_super_admin.id,
                    )
                    s2.add(c)
                    s2.commit()
                finally:
                    s2.close()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with patch.object(db.session, "rollback", side_effect=mock_rollback):
                with self.assertRaises(ValueError) as ctx:
                    ScratchCardService.replace_scratch_card(
                        calling_user=self.user_super_admin.id,
                        card_id=card1.id,
                    )
                self.assertIn("another active scratch card", str(ctx.exception))

        # card1 was not replaced; old card remains REVOKED
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)

    def test_replace_revoked_preserves_usage_history_and_rejects_if_active_exists(self):
        """Replacing ACTIVE (with reuse history) or REVOKED cards preserves history and rejects if another ACTIVE card exists."""
        # 1. Generate card1 and record multiple uses
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.record_use()
        card1.record_use()
        db.session.commit()
        first_used = card1.first_used_at
        last_used = card1.last_used_at

        # 2. Replacing card1 revokes card1 cleanly while preserving usage history and creates card2
        card2, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin.id,
            card_id=card1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card2.usage_count, 0)
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card1.usage_count, 2)
        self.assertEqual(card1.first_used_at, first_used)
        self.assertEqual(card1.last_used_at, last_used)
        self.assertIsNotNone(card1.revoked_at)

        # 3. Attempting to replace revoked card1 while card2 is ACTIVE must fail
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

        # 4. Revoke card2
        ScratchCardService.revoke_scratch_card(
            calling_user=self.user_super_admin.id,
            card_id=card2.id,
        )
        db.session.refresh(card2)
        revoked_timestamp = card2.revoked_at
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)

        # 5. Now replace REVOKED card2 when NO active card exists -> succeeds
        card3, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_admin.id,
            card_id=card2.id,
        )
        self.assertEqual(card3.status, ScratchCard.STATUS_ACTIVE)
        db.session.refresh(card2)
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card2.revoked_at, revoked_timestamp)
        self.assertEqual(card2.usage_count, 0)

        # 6. Attempting to replace REVOKED card2 while card3 is ACTIVE must fail
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=card2.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))
        db.session.refresh(card2)
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card2.revoked_at, revoked_timestamp)

    def test_replace_card_rejects_when_student_belongs_to_different_school(self):
        """replace_scratch_card rejects if the student row does not match the target school."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        # Temporarily change student's school
        self.student_alpha.school_id = self.school_beta.id
        db.session.commit()

        try:
            with self.assertRaises(ValueError) as ctx:
                ScratchCardService.replace_scratch_card(
                    calling_user=self.user_super_admin.id,
                    card_id=card1.id,
                )
            self.assertIn("does not belong to the specified school", str(ctx.exception).lower())
        finally:
            self.student_alpha.school_id = self.school_alpha.id
            db.session.commit()

    def test_replace_card_rejects_when_old_card_class_missing_or_mismatched(self):
        """
        replace_scratch_card validates old_card.school_class_id against the locked
        school classes (existence, school match, session match) without modifying old_card.
        """
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        orig_pin = card1.pin
        orig_class_id = card1.school_class_id
        orig_lock_classes = ScratchCardService._lock_school_classes_for_session

        other_class = SchoolClass(
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            level="SS1",
            arm="ALT",
        )
        db.session.add(other_class)
        db.session.commit()
        current_pl = StudentTermPlacement.query.filter_by(
            student_enrollment_id=self.enr_alpha_1.id,
            academic_term_id=self.term_alpha.id,
            is_current=True,
        ).one()

        try:
            # 1. Mock locked_classes where student's current placement points to other_class
            #    while old_card.school_class_id (orig_class_id) is missing from locked_classes.
            current_pl.school_class_id = other_class.id
            db.session.commit()

            with patch.object(
                ScratchCardService,
                "_lock_school_classes_for_session",
                side_effect=lambda **kw: {
                    k: v for k, v in orig_lock_classes(**kw).items() if k != orig_class_id
                },
            ):
                with self.assertRaises(ValueError) as missing_ctx:
                    ScratchCardService.replace_scratch_card(
                        calling_user=self.user_super_admin.id,
                        card_id=card1.id,
                    )
                self.assertIn("not found", str(missing_ctx.exception).lower())

            # 2. Original class present in map with mismatched school_id or academic_session_id
            class _MismatchedClass:
                id = orig_class_id
                school_id = self.school_beta.id
                academic_session_id = self.session_alpha.id

            with patch.object(
                ScratchCardService,
                "_lock_school_classes_for_session",
                side_effect=lambda **kw: {
                    **orig_lock_classes(**kw),
                    orig_class_id: _MismatchedClass(),
                },
            ):
                with self.assertRaises(ValueError) as mismatch_ctx:
                    ScratchCardService.replace_scratch_card(
                        calling_user=self.user_super_admin.id,
                        card_id=card1.id,
                    )
                self.assertIn("inconsistent", str(mismatch_ctx.exception).lower())

            # Verify card1 was untouched and no replacement was persisted
            db.session.expire_all()
            refreshed = db.session.get(ScratchCard, card1.id)
            self.assertEqual(refreshed.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(refreshed.pin, orig_pin)
            self.assertEqual(refreshed.school_class_id, orig_class_id)
            self.assertEqual(ScratchCard.query.filter_by(student_id=self.student_alpha.id).count(), 1)
        finally:
            pl_restore = db.session.get(StudentTermPlacement, current_pl.id)
            if pl_restore:
                pl_restore.school_class_id = orig_class_id
                db.session.commit()
            SchoolClass.query.filter_by(id=other_class.id).delete(synchronize_session=False)
            db.session.commit()

    # =========================================================================
    # 14. Placement Binding, Whole-School Generation & Class Immutability Tests
    # =========================================================================

    def test_single_and_bulk_generation_reject_unplaced_student_and_bind_mixed_classes(self):
        """
        - Single and bulk generation reject students without a current term placement.
        - Bulk generation across students placed in different classes binds each card to its student's class.
        """
        with self.assertRaises(ValueError) as single_ctx:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha_2.id,
            )
        self.assertIn("placement", str(single_ctx.exception).lower())

        with self.assertRaises(ValueError) as bulk_ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_ids=[self.student_alpha.id, self.student_alpha_3.id],
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha_2.id,
            )
        self.assertIn("placement", str(bulk_ctx.exception).lower())

        # Mixed-class bulk generation for term_alpha (student_alpha -> SS1 A, student_alpha_3 -> SS2 A)
        pairs = ScratchCardService.generate_scratch_cards_bulk(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_ids=[self.student_alpha.id, self.student_alpha_3.id],
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        by_student = {card.student_id: card for card, _pin in pairs}
        self.assertEqual(by_student[self.student_alpha.id].school_class_id, self.class_alpha.id)
        self.assertEqual(by_student[self.student_alpha_3.id].school_class_id, self.class_alpha_ss2.id)

    def test_generate_scratch_cards_for_school_multi_class_skip_and_term_scoping(self):
        """
        - Whole-school generation binds each card to the student's own placement class across SS1 A and SS2 A.
        - Reports ineligible students (student_alpha_inactive) without aborting eligible students.
        - Re-running skips existing ACTIVE cards for the exact term and generates remaining ones cleanly.
        - Cards from First Term or a previous session do NOT block Second/Third Term generation.
        - Running again when all eligible students already hold ACTIVE cards returns generated_count == 0.
        """
        existing_t1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        summary1 = ScratchCardService.generate_scratch_cards_for_school(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(summary1["generated_count"], 2)
        self.assertEqual(summary1["skipped_existing_count"], 1)
        self.assertEqual(summary1["skipped_existing"][0]["student_id"], self.student_alpha.id)
        self.assertEqual(summary1["skipped_existing"][0]["existing_card_id"], existing_t1.id)
        self.assertNotIn(existing_t1.pin, str(summary1["skipped_existing"]))
        self.assertEqual(summary1["skipped_ineligible_count"], 1)
        self.assertEqual(summary1["skipped_ineligible"][0]["student_id"], self.student_alpha_inactive.id)

        generated_by_sid = {card.student_id: card for card, _pin in summary1["items"]}
        self.assertEqual(set(generated_by_sid.keys()), {self.student_alpha_2.id, self.student_alpha_3.id})
        self.assertEqual(generated_by_sid[self.student_alpha_2.id].school_class_id, self.class_alpha.id)
        self.assertEqual(generated_by_sid[self.student_alpha_3.id].school_class_id, self.class_alpha_ss2.id)

        # Running again returns generated_count == 0 without error
        summary_repeat = ScratchCardService.generate_scratch_cards_for_school(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(summary_repeat["generated_count"], 0)
        self.assertEqual(summary_repeat["skipped_existing_count"], 3)
        self.assertEqual(summary_repeat["items"], [])

        # Previous session card + Second Term card do NOT block Third Term generation
        p_t2 = StudentTermPlacement(
            student_enrollment_id=self.enr_alpha_1.id,
            academic_term_id=self.term_alpha_2.id,
            school_class_id=self.class_alpha.id,
            placement_date=date(2026, 1, 10),
            is_current=True,
        )
        p_t3 = StudentTermPlacement(
            student_enrollment_id=self.enr_alpha_1.id,
            academic_term_id=self.term_alpha_3.id,
            school_class_id=self.class_alpha_ss2.id,
            placement_date=date(2026, 4, 25),
            is_current=True,
        )
        class_prev = SchoolClass(
            school_id=self.school_alpha.id,
            academic_session_id=self.session_inactive.id,
            level="JSS3",
            arm="A",
        )
        enr_prev = StudentEnrollment(
            student_id=self.student_alpha.id,
            academic_session_id=self.session_inactive.id,
            enrollment_date=date(2024, 9, 1),
            status="active",
        )
        db.session.add_all([p_t2, p_t3, class_prev, enr_prev])
        db.session.flush()
        p_prev = StudentTermPlacement(
            student_enrollment_id=enr_prev.id,
            academic_term_id=self.term_alpha_prev.id,
            school_class_id=class_prev.id,
            placement_date=date(2025, 4, 25),
            is_current=True,
        )
        db.session.add(p_prev)
        db.session.commit()
        try:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_inactive.id,
                academic_term_id=self.term_alpha_prev.id,
            )
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha_2.id,
            )
            t3_summary = ScratchCardService.generate_scratch_cards_for_school(
                calling_user=self.user_super_admin,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha_3.id,
            )
            self.assertEqual(t3_summary["generated_count"], 1)
            t3_card, _ = t3_summary["items"][0]
            self.assertEqual(t3_card.school_class_id, self.class_alpha_ss2.id)
        finally:
            ScratchCard.query.filter(ScratchCard.school_id == self.school_alpha.id).delete(synchronize_session=False)
            db.session.delete(p_prev)
            db.session.delete(enr_prev)
            db.session.delete(class_prev)
            db.session.delete(p_t3)
            db.session.delete(p_t2)
            db.session.commit()

    def test_replacement_after_revoked_card_transfer_uses_updated_placement_class(self):
        """
        If an ACTIVE card is revoked, student moves class within the same term, and replacement
        runs from the revoked card, the new card binds to the student's updated placement class
        while the old revoked card preserves its original historical school_class_id.
        """
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(card1.school_class_id, self.class_alpha.id)

        ScratchCardService.revoke_scratch_card(
            calling_user=self.user_super_admin,
            card_id=card1.id,
        )
        self.place_alpha_1.school_class_id = self.class_alpha_ss2.id
        db.session.commit()
        try:
            card2, _ = ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin,
                card_id=card1.id,
            )
            db.session.refresh(card1)
            self.assertEqual(card1.school_class_id, self.class_alpha.id)
            self.assertEqual(card2.school_class_id, self.class_alpha_ss2.id)
        finally:
            ScratchCard.query.filter(ScratchCard.school_id == self.school_alpha.id).delete(synchronize_session=False)
            self.place_alpha_1.school_class_id = self.class_alpha.id
            db.session.commit()

    def test_complete_same_term_class_a_to_class_b_transfer_and_resolution_workflow(self):
        """
        Complete Class A -> Class B same-term transfer safeguard workflow:
        1. Active card generated for student in Class A tracks reuse telemetry.
        2. Same-term transfer Class A -> Class B is rejected while active card exists, leaving
           card class_a and usage history intact.
        3. Second generation / replacement is governed properly; duplicate generation fails while unresolved.
        4. Explicit revocation resolves Class A card while preserving Class A scope and usage telemetry.
        5. Same-term transfer Class A -> Class B via StudentPlacementService succeeds without altering
           historical revoked card's Class A binding or usage stats, and revoked card remains non-printable.
        6. Generation and replacement after transfer bind new ACTIVE card permanently to Class B,
           while any further duplicate generation is rejected.
        """
        from app.services.academic.student_placement_service import StudentPlacementService

        move_perm = Permission.query.filter_by(name=StudentPlacementService.MOVE_PERMISSION).first()
        if not move_perm:
            move_perm = Permission(
                name=StudentPlacementService.MOVE_PERMISSION,
                description="Move students between classes.",
            )
            db.session.add(move_perm)
            db.session.flush()

        sa_move_rp = RolePermission.query.filter_by(
            role_id=self.role_super_admin.id,
            permission_id=move_perm.id,
        ).first()
        created_move_rp = False
        if not sa_move_rp:
            sa_move_rp = RolePermission(
                role_id=self.role_super_admin.id,
                permission_id=move_perm.id,
            )
            db.session.add(sa_move_rp)
            created_move_rp = True
        db.session.commit()

        try:
            # 1. Generate card in Class A and record reuse telemetry
            card_a, _pin_a = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin.id,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
            self.assertEqual(card_a.school_class_id, self.class_alpha.id)

            t_use_1 = card_a.created_at + timedelta(microseconds=1)
            t_use_2 = card_a.created_at + timedelta(microseconds=2)
            card_a.record_use(used_at=t_use_1)
            card_a.record_use(used_at=t_use_2)
            db.session.commit()
            time.sleep(0.01)

            # 2. Same-term transfer blocked while active card is unresolved
            with self.assertRaises(ValueError) as transfer_blocked:
                StudentPlacementService.bulk_transfer_students(
                    calling_user=self.user_super_admin.id,
                    source_academic_session_id=self.session_alpha.id,
                    source_academic_term_id=self.term_alpha.id,
                    source_school_class_id=self.class_alpha.id,
                    destination_academic_session_id=self.session_alpha.id,
                    destination_academic_term_id=self.term_alpha.id,
                    destination_school_class_id=self.class_alpha_ss2.id,
                    student_ids=[self.student_alpha.id],
                )
            self.assertIn("active scratch card", str(transfer_blocked.exception).lower())

            # 3. Duplicate generation before resolution is rejected; card_a retains Class A & stats
            with self.assertRaises(ValueError) as dup_before:
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin.id,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("already exists", str(dup_before.exception).lower())

            db.session.expire_all()
            refreshed_a = db.session.get(ScratchCard, card_a.id)
            self.assertEqual(refreshed_a.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(refreshed_a.school_class_id, self.class_alpha.id)
            self.assertEqual(refreshed_a.usage_count, 2)
            self.assertEqual(refreshed_a.first_used_at, t_use_1)
            self.assertEqual(refreshed_a.last_used_at, t_use_2)

            # 4. Explicit revocation resolves card_a while preserving historical class & telemetry
            revoked_a = ScratchCardService.revoke_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=card_a.id,
            )
            self.assertEqual(revoked_a.status, ScratchCard.STATUS_REVOKED)
            self.assertEqual(revoked_a.school_class_id, self.class_alpha.id)
            self.assertEqual(revoked_a.usage_count, 2)
            self.assertEqual(revoked_a.first_used_at, t_use_1)
            self.assertEqual(revoked_a.last_used_at, t_use_2)

            # 5. Same-term transfer Class A -> Class B now succeeds without mutating card_a
            transfer_res = StudentPlacementService.bulk_transfer_students(
                calling_user=self.user_super_admin.id,
                source_academic_session_id=self.session_alpha.id,
                source_academic_term_id=self.term_alpha.id,
                source_school_class_id=self.class_alpha.id,
                destination_academic_session_id=self.session_alpha.id,
                destination_academic_term_id=self.term_alpha.id,
                destination_school_class_id=self.class_alpha_ss2.id,
                student_ids=[self.student_alpha.id],
            )
            self.assertEqual(transfer_res["students_processed"], 1)

            db.session.expire_all()
            persisted_a = db.session.get(ScratchCard, card_a.id)
            self.assertEqual(persisted_a.status, ScratchCard.STATUS_REVOKED)
            self.assertEqual(persisted_a.school_class_id, self.class_alpha.id)
            self.assertEqual(persisted_a.usage_count, 2)

            with self.assertRaises(ValueError):
                ScratchCardService.reprint_scratch_cards(
                    calling_user=self.user_super_admin.id,
                    school_id=self.school_alpha.id,
                    card_ids=[card_a.id],
                )

            # 6. Replacement from resolved card_a binds to updated placement Class B
            card_b, _pin_b = ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=card_a.id,
            )
            self.assertEqual(card_b.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(card_b.school_class_id, self.class_alpha_ss2.id)
            self.assertEqual(card_b.usage_count, 0)

            # Duplicate generation after replacement is rejected
            with self.assertRaises(ValueError) as dup_after_rep:
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin.id,
                    school_id=self.school_alpha.id,
                    student_id=self.student_alpha.id,
                    academic_session_id=self.session_alpha.id,
                    academic_term_id=self.term_alpha.id,
                )
            self.assertIn("already exists", str(dup_after_rep.exception).lower())

            # Fresh generation after revoking card_b also binds to Class B
            ScratchCardService.revoke_scratch_card(self.user_super_admin.id, card_b.id)
            card_b2, _ = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin.id,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
            self.assertEqual(card_b2.status, ScratchCard.STATUS_ACTIVE)
            self.assertEqual(card_b2.school_class_id, self.class_alpha_ss2.id)

            # Historical revoked cards remain untouched
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, card_a.id).school_class_id, self.class_alpha.id)
            self.assertEqual(db.session.get(ScratchCard, card_b.id).school_class_id, self.class_alpha_ss2.id)
        finally:
            ScratchCard.query.filter(ScratchCard.school_id == self.school_alpha.id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter(
                StudentTermPlacement.student_enrollment_id == self.enr_alpha_1.id,
                StudentTermPlacement.academic_term_id == self.term_alpha.id,
                StudentTermPlacement.id != self.place_alpha_1.id,
            ).delete(synchronize_session=False)
            orig_pl = db.session.get(StudentTermPlacement, self.place_alpha_1.id)
            if orig_pl:
                orig_pl.school_class_id = self.class_alpha.id
                orig_pl.is_current = True
            self.place_alpha_1.school_class_id = self.class_alpha.id
            self.place_alpha_1.is_current = True
            if created_move_rp:
                RolePermission.query.filter_by(id=sa_move_rp.id).delete(synchronize_session=False)
            db.session.commit()


class TestScratchCardVerifyPin(unittest.TestCase):
    """
    Focused unit tests for ScratchCardService.verify_pin().
    Validates plaintext PIN verification, leading zero preservation, strict 12 ASCII
    digits enforcement, and strict no-normalization policy.
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    # =========================================================================
    # 1. Plaintext PIN Verification: Correct Matches & Leading Zeros
    # =========================================================================

    def test_plaintext_pin_correct_match(self):
        """Valid 12-digit ASCII PIN matches identical stored_pin."""
        pin = "123456789012"
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=pin,
            )
        )

    def test_plaintext_pin_leading_zeros_accepted_and_matched(self):
        """PINs with single or multiple leading zeros are accepted and strictly matched."""
        leading_zero_pins = [
            "012345678901",
            "000000000000",
            "001234567890",
            "000012345678",
            "099999999999",
        ]
        for p in leading_zero_pins:
            with self.subTest(pin=p):
                self.assertTrue(
                    ScratchCardService.verify_pin(
                        pin=p,
                        stored_pin=p,
                    )
                )

    def test_plaintext_pin_mismatch_returns_false(self):
        """Mismatch between submitted pin and stored_pin returns False."""
        pin = "012345678901"
        mismatched_pins = [
            "012345678902",  # Last digit differs
            "112345678901",  # First digit differs
            "012349978901",  # Middle digits differ
            "999999999999",
            "000000000000",
        ]
        for bad_p in mismatched_pins:
            with self.subTest(bad_p=bad_p):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=pin,
                        stored_pin=bad_p,
                    )
                )

    # =========================================================================
    # 2. Strict No-Normalization & Whitespace Rejection
    # =========================================================================

    def test_rejection_of_whitespace_in_submitted_pin(self):
        """Submitted PIN with leading, trailing, or internal whitespace is NOT normalized and returns False."""
        valid_pin = "012345678901"
        whitespace_pins = [
            " 012345678901",   # Leading space
            "012345678901 ",   # Trailing space
            " 012345678901 ",  # Both
            "01234 5678901",   # Internal space
            "\t012345678901",  # Tab
            "012345678901\n",  # Newline
            "            ",    # 12 spaces
            "",                # Empty string
        ]
        for wp in whitespace_pins:
            with self.subTest(whitespace_pin=repr(wp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=wp,
                        stored_pin=valid_pin,
                    )
                )

    def test_rejection_of_whitespace_in_stored_pin(self):
        """If stored_pin contains whitespace, verification fails without fallback."""
        valid_pin = "012345678901"
        invalid_stored_pins = [
            " 012345678901",
            "012345678901 ",
            "01234 5678901",
            "            ",
        ]
        for sp in invalid_stored_pins:
            with self.subTest(stored_pin=repr(sp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=valid_pin,
                        stored_pin=sp,
                    )
                )

    # =========================================================================
    # 3. Wrong Lengths & Non-ASCII Digits
    # =========================================================================

    def test_rejection_of_wrong_length_pins(self):
        """PINs with length != 12 digits are rejected."""
        valid_pin = "012345678901"
        wrong_length_pins = [
            "0",
            "123",
            "12345678901",    # 11 digits (too short)
            "1234567890123",  # 13 digits (too long)
            "1234567890123456",
        ]
        for wlp in wrong_length_pins:
            with self.subTest(wrong_length=wlp):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=wlp,
                        stored_pin=valid_pin,
                    )
                )

    def test_rejection_of_non_ascii_digits(self):
        """PINs containing non-ASCII Unicode digits or alphabetic characters are rejected."""
        valid_pin = "012345678901"
        non_ascii_pins = [
            "১২৩৪৫৬৭৮৯০১২",    # Bengali digits
            "١٢٣٤٥٦٧٨٩٠١٢",    # Arabic-Indic digits
            "१२३४५६७८९०१२",    # Devanagari digits
            "01234567890a",    # Hex / alphanumeric
            "01234567890A",
            "01234567890!",    # Special character
            "abcdefghijkl",
        ]
        for nap in non_ascii_pins:
            with self.subTest(non_ascii_pin=nap):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=nap,
                        stored_pin=valid_pin,
                    )
                )

    # =========================================================================
    # 4. Malformed Input & Non-String Types
    # =========================================================================

    def test_rejection_of_non_string_and_boolean_types(self):
        """Non-string types (booleans, integers, floats, None, objects) return False."""
        valid_pin = "012345678901"
        bad_types = [
            True,
            False,
            123456789012,
            12.34,
            None,
            [],
            {},
        ]
        for bt in bad_types:
            with self.subTest(bad_type=type(bt)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=bt,
                        stored_pin=valid_pin,
                    )
                )
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=valid_pin,
                        stored_pin=bt,
                    )
                )

    # =========================================================================
    # 5. Missing or Malformed Stored PIN Returns False
    # =========================================================================

    def test_rejection_of_malformed_or_missing_stored_pin(self):
        """When stored_pin is missing or malformed, verify_pin strictly returns False."""
        submitted_pin = "012345678901"
        malformed_stored_pins = [
            None,
            "bad_pin",
            "123",
            "12345678901",    # 11 digits
            "1234567890123",  # 13 digits
            True,
            False,
            123456789012,
            "01234567890a",
        ]
        for msp in malformed_stored_pins:
            with self.subTest(malformed_stored_pin=repr(msp)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=submitted_pin,
                        stored_pin=msp,
                    )
                )


class TestScratchCardServiceConcurrencyAndSecurity(unittest.TestCase):
    """
    PostgreSQL-backed concurrency, lock-ordering, and authorization-revalidation suite
    for ScratchCardService.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_conc")
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        hashed_pw = generate_password_hash("SecureSCConcPass123!")

        cls.role_sa = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_p = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_t = Role.query.filter_by(name="TEACHER").first()

        for perm_name, roles in (
            ("print_scratch_cards", [cls.role_sa]),
            ("manage_result_computation", [cls.role_p]),
            ("publish_results", [cls.role_p]),
        ):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=perm_name)
                db.session.add(perm)
                db.session.flush()
            if perm_name == "print_scratch_cards":
                for non_sa in (cls.role_p, cls.role_ict, cls.role_t):
                    RolePermission.query.filter_by(
                        role_id=non_sa.id, permission_id=perm.id
                    ).delete(synchronize_session=False)
            for r in roles:
                if not RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first():
                    db.session.add(RolePermission(role_id=r.id, permission_id=perm.id))
        db.session.flush()

        cls.sa_owner = User(
            full_name="SC Conc SA Owner", email="sa_owner_scc@test.com",
            phone="08041000001", school_id=None, password_hash=hashed_pw, is_active=True,
        )
        cls.sa_other = User(
            full_name="SC Conc SA Other", email="sa_other_scc@test.com",
            phone="08041000002", school_id=None, password_hash=hashed_pw, is_active=True,
        )
        cls.sa_temp = User(
            full_name="SC Conc SA Temp", email="sa_temp_scc@test.com",
            phone="08041000003", school_id=None, password_hash=hashed_pw, is_active=True,
        )
        db.session.add_all([cls.sa_owner, cls.sa_other, cls.sa_temp])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.sa_owner.id, role_id=cls.role_sa.id, school_id=None),
            UserRole(user_id=cls.sa_other.id, role_id=cls.role_sa.id, school_id=None),
            UserRole(user_id=cls.sa_temp.id, role_id=cls.role_sa.id, school_id=None),
        ])

        now = datetime.now(timezone.utc)
        code = SchoolAccessCode(
            code_prefix="ACX-SCCC",
            code_hash=hashlib.sha256(b"SC_CONC_SCHOOL").hexdigest(),
            issuer_id=cls.sa_owner.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add(code)
        db.session.flush()

        cls.school = School(
            name="SC Conc School", email="school_scc@test.com",
            phone="08042000001", address="1 Conc Way",
            owner_id=cls.sa_owner.id, access_code_id=code.id, is_active=True,
        )
        db.session.add(cls.school)
        db.session.flush()

        cls.principal = User(
            full_name="SC Conc Principal", email="principal_scc@test.com",
            phone="08043000001", school_id=cls.school.id, password_hash=hashed_pw, is_active=True,
        )
        cls.ict = User(
            full_name="SC Conc ICT", email="ict_scc@test.com",
            phone="08043000002", school_id=cls.school.id, password_hash=hashed_pw, is_active=True,
        )
        cls.sa_malformed = User(
            full_name="SC Conc Malformed SA", email="sa_malformed_scc@test.com",
            phone="08043000003", school_id=cls.school.id, password_hash=hashed_pw, is_active=True,
        )
        db.session.add_all([cls.principal, cls.ict, cls.sa_malformed])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.principal.id, role_id=cls.role_p.id, school_id=cls.school.id),
            UserRole(user_id=cls.ict.id, role_id=cls.role_ict.id, school_id=cls.school.id),
            UserRole(user_id=cls.sa_malformed.id, role_id=cls.role_sa.id, school_id=cls.school.id),
        ])

        cls.session = AcademicSession(
            school_id=cls.school.id, name="2025/2026 Conc",
            start_date=date(2025, 9, 1), end_date=date(2026, 7, 31), is_active=True,
        )
        cls.other_session = AcademicSession(
            school_id=cls.school.id, name="2024/2025 Conc",
            start_date=date(2024, 9, 1), end_date=date(2025, 7, 31), is_active=False,
        )
        db.session.add_all([cls.session, cls.other_session])
        db.session.flush()

        cls.term = AcademicTerm(
            academic_session_id=cls.session.id, name="First Term Conc",
            term_number=1, start_date=date(2025, 9, 1), end_date=date(2025, 12, 15), is_active=True,
        )
        db.session.add(cls.term)
        db.session.flush()

        cls.class_a = SchoolClass(
            school_id=cls.school.id, academic_session_id=cls.session.id, level="JSS1", arm="A",
        )
        cls.class_b = SchoolClass(
            school_id=cls.school.id, academic_session_id=cls.session.id, level="JSS1", arm="B",
        )
        db.session.add_all([cls.class_a, cls.class_b])
        db.session.flush()

        db.session.add(SchoolResultConfiguration(school_id=cls.school.id, ca_weight=40, exam_weight=60))
        db.session.add(ResultGradingBand(school_id=cls.school.id, min_score=0, max_score=100, grade="A1", remark="Pass", display_order=1))
        subj = Subject(school_id=cls.school.id, name="English", code="ENG", is_active=True)
        db.session.add(subj)
        db.session.flush()
        offering = ClassSubjectOffering(
            school_class_id=cls.class_a.id, subject_id=subj.id, academic_term_id=cls.term.id,
            display_order=1, is_active=True,
        )
        db.session.add(offering)
        db.session.flush()

        cls.s1 = Student(
            school_id=cls.school.id, registration_number="SCC/001",
            surname="Adebayo", first_name="Bola", gender="Female", date_of_birth=date(2012, 1, 1), is_active=True,
        )
        cls.s2 = Student(
            school_id=cls.school.id, registration_number="SCC/002",
            surname="Chidi", first_name="Kelechi", gender="Male", date_of_birth=date(2012, 2, 2), is_active=True,
        )
        db.session.add_all([cls.s1, cls.s2])
        db.session.flush()

        cls.e1 = StudentEnrollment(student_id=cls.s1.id, academic_session_id=cls.session.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.e2 = StudentEnrollment(student_id=cls.s2.id, academic_session_id=cls.session.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([cls.e1, cls.e2])
        db.session.flush()

        cls.p1 = StudentTermPlacement(student_enrollment_id=cls.e1.id, academic_term_id=cls.term.id, school_class_id=cls.class_a.id, placement_date=date(2025, 9, 1), is_current=True)
        cls.p2 = StudentTermPlacement(student_enrollment_id=cls.e2.id, academic_term_id=cls.term.id, school_class_id=cls.class_a.id, placement_date=date(2025, 9, 1), is_current=True)
        db.session.add_all([cls.p1, cls.p2])
        db.session.flush()

        db.session.add_all([
            StudentSubjectScore(class_subject_offering_id=offering.id, student_id=cls.s1.id, ca_score=35, exam_score=50, entered_by=cls.principal.id),
            StudentSubjectScore(class_subject_offering_id=offering.id, student_id=cls.s2.id, ca_score=30, exam_score=45, entered_by=cls.principal.id),
        ])
        db.session.flush()

        cls.computation_run = ResultComputationService.compute_results(
            cls.principal.id, cls.school.id, cls.session.id, cls.term.id, cls.class_a.id
        )
        cls.computation_run = ResultComputationService.publish_run(cls.principal.id, cls.computation_run.id)
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        ScratchCard.query.filter_by(school_id=self.school.id).delete(synchronize_session=False)
        for uid in (self.principal.id, self.ict.id, self.sa_owner.id, self.sa_other.id, self.sa_temp.id, self.sa_malformed.id):
            u = db.session.get(User, uid)
            if u:
                u.is_active = True
        if not UserRole.query.filter_by(user_id=self.sa_temp.id, role_id=self.role_sa.id, school_id=None).first():
            db.session.add(UserRole(user_id=self.sa_temp.id, role_id=self.role_sa.id, school_id=None))
        sc = db.session.get(School, self.school.id)
        if sc:
            sc.is_active = True
            sc.owner_id = self.sa_owner.id
        for eid in (self.e1.id, self.e2.id):
            enr = db.session.get(StudentEnrollment, eid)
            if enr:
                enr.status = "active"
        for pid in (self.p1.id, self.p2.id):
            pl = db.session.get(StudentTermPlacement, pid)
            if pl:
                pl.school_class_id = self.class_a.id
                pl.is_current = True
        tm = db.session.get(AcademicTerm, self.term.id)
        if tm:
            tm.academic_session_id = self.session.id
        db.session.commit()

    def test_01_role_revocation_races_across_generation_lifecycle_and_reprint(self):
        """
        Concurrent role revocation (platform SA UserRole DELETE after pre-lock check, before lock acquisition)
        aborts individual, bulk, whole-school generation, replacement, revocation, and plaintext PIN reprinting.
        """
        now_utc = datetime.now(timezone.utc)
        code_temp = SchoolAccessCode(
            code_prefix="ACX-TMP1",
            code_hash=hashlib.sha256(b"SC_CONC_TEMP_CODE").hexdigest(),
            issuer_id=self.sa_temp.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now_utc,
        )
        db.session.add(code_temp)
        db.session.flush()

        school_temp = School(
            name="SC Conc Temp School", email="temp_school_scc@test.com",
            phone="08042000099", address="99 Temp Way",
            owner_id=self.sa_temp.id, access_code_id=code_temp.id, is_active=True,
        )
        db.session.add(school_temp)
        db.session.flush()

        sess_t = AcademicSession(
            school_id=school_temp.id, name="2025/2026 Temp",
            start_date=date(2025, 9, 1), end_date=date(2026, 7, 31), is_active=True,
        )
        db.session.add(sess_t)
        db.session.flush()

        term_t = AcademicTerm(
            academic_session_id=sess_t.id, name="First Term Temp",
            term_number=1, start_date=date(2025, 9, 1), end_date=date(2025, 12, 15), is_active=True,
        )
        class_t = SchoolClass(
            school_id=school_temp.id, academic_session_id=sess_t.id, level="JSS1", arm="T",
        )
        s_t1 = Student(
            school_id=school_temp.id, registration_number="TMP/001",
            surname="Temp", first_name="One", gender="Female", date_of_birth=date(2012, 1, 1), is_active=True,
        )
        s_t2 = Student(
            school_id=school_temp.id, registration_number="TMP/002",
            surname="Temp", first_name="Two", gender="Male", date_of_birth=date(2012, 2, 2), is_active=True,
        )
        db.session.add_all([term_t, class_t, s_t1, s_t2])
        db.session.flush()

        enr_t1 = StudentEnrollment(student_id=s_t1.id, academic_session_id=sess_t.id, enrollment_date=date(2025, 9, 1), status="active")
        enr_t2 = StudentEnrollment(student_id=s_t2.id, academic_session_id=sess_t.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([enr_t1, enr_t2])
        db.session.flush()

        pl_t1 = StudentTermPlacement(student_enrollment_id=enr_t1.id, academic_term_id=term_t.id, school_class_id=class_t.id, placement_date=date(2025, 9, 1), is_current=True)
        pl_t2 = StudentTermPlacement(student_enrollment_id=enr_t2.id, academic_term_id=term_t.id, school_class_id=class_t.id, placement_date=date(2025, 9, 1), is_current=True)
        db.session.add_all([pl_t1, pl_t2])
        db.session.commit()

        sa_temp_id = self.sa_temp.id
        role_sa_id = self.role_sa.id
        school_t_id = school_temp.id
        sess_t_id = sess_t.id
        term_t_id = term_t.id
        s_t1_id = s_t1.id
        s_t2_id = s_t2.id

        try:
            existing_card, _ = ScratchCardService.generate_scratch_card(
                sa_temp_id, school_t_id, s_t1_id, sess_t_id, term_t_id
            )
            existing_card_id = existing_card.id
            orig_lock = ScoreEntryControlLockService.lock_school_shared

            ops = [
                ("generate", lambda: ScratchCardService.generate_scratch_card(
                    sa_temp_id, school_t_id, s_t2_id, sess_t_id, term_t_id
                )),
                ("bulk", lambda: ScratchCardService.generate_scratch_cards_bulk(
                    sa_temp_id, school_t_id, [s_t2_id], sess_t_id, term_t_id
                )),
                ("school", lambda: ScratchCardService.generate_scratch_cards_for_school(
                    sa_temp_id, school_t_id, sess_t_id, term_t_id
                )),
                ("replace", lambda: ScratchCardService.replace_scratch_card(sa_temp_id, existing_card_id)),
                ("revoke", lambda: ScratchCardService.revoke_scratch_card(sa_temp_id, existing_card_id)),
                ("reprint", lambda: ScratchCardService.reprint_scratch_cards(
                    sa_temp_id, school_t_id, card_ids=[existing_card_id]
                )),
            ]

            for op_name, fn in ops:
                entered = threading.Event()
                revoked = threading.Event()
                once = {"flag": False}

                def hook_lock(school_id):
                    if not once["flag"]:
                        once["flag"] = True
                        entered.set()
                        self.assertTrue(revoked.wait(timeout=5))
                    return orig_lock(school_id)

                errs = []
                with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
                    def w_op():
                        with self.app.app_context():
                            try:
                                fn()
                            except Exception as exc:
                                errs.append(exc)
                            finally:
                                db.session.remove()

                    def w_rev():
                        with self.app.app_context():
                            self.assertTrue(entered.wait(timeout=5))
                            UserRole.query.filter_by(
                                user_id=sa_temp_id, role_id=role_sa_id, school_id=None
                            ).delete(synchronize_session=False)
                            db.session.commit()
                            revoked.set()
                            db.session.remove()

                    t1 = threading.Thread(target=w_op)
                    t2 = threading.Thread(target=w_rev)
                    t1.start()
                    t2.start()
                    t1.join(timeout=10)
                    t2.join(timeout=10)

                self.assertEqual(len(errs), 1, f"Expected PermissionError for {op_name}")
                self.assertIsInstance(errs[0], PermissionError)
                # Restore platform SA role for next sub-test
                db.session.add(UserRole(user_id=sa_temp_id, role_id=role_sa_id, school_id=None))
                db.session.commit()

            self.assertEqual(db.session.get(ScratchCard, existing_card_id).status, ScratchCard.STATUS_ACTIVE)
            self.assertIsNone(ScratchCard.query.filter_by(student_id=s_t2_id).first())
        finally:
            ScratchCard.query.filter_by(school_id=school_t_id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter(StudentTermPlacement.id.in_([pl_t1.id, pl_t2.id])).delete(synchronize_session=False)
            StudentEnrollment.query.filter(StudentEnrollment.id.in_([enr_t1.id, enr_t2.id])).delete(synchronize_session=False)
            Student.query.filter(Student.id.in_([s_t1_id, s_t2_id])).delete(synchronize_session=False)
            SchoolClass.query.filter_by(id=class_t.id).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=term_t_id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=sess_t_id).delete(synchronize_session=False)
            School.query.filter_by(id=school_t_id).delete(synchronize_session=False)
            SchoolAccessCode.query.filter_by(id=code_temp.id).delete(synchronize_session=False)
            db.session.commit()

    def test_02_school_deactivation_and_sa_ownership_enforcement(self):
        """
        - PRINCIPAL, ICT_ADMIN, non-owner SA, and malformed school-scoped SA are always denied
          whether the school is active or deactivated.
        - Owning platform SUPER_ADMIN retains generation and reprint access even when school is inactive.
        """
        card, _ = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )

        # Even when school is active, school-bound staff & non-owner/malformed SA are denied
        for actor in (self.principal, self.ict, self.sa_other, self.sa_malformed):
            with self.subTest(actor=actor.email):
                with self.assertRaises(PermissionError):
                    ScratchCardService.generate_scratch_card(
                        actor.id, self.school.id, self.s2.id, self.session.id, self.term.id
                    )
                with self.assertRaises(PermissionError):
                    ScratchCardService.reprint_scratch_cards(
                        actor.id, self.school.id, card_ids=[card.id]
                    )

        # Deactivate school: concurrent ownership transfer away from sa_owner rejects sa_owner;
        # owning SA retains access while school is inactive.
        SchoolService.deactivate_school(self.sa_owner.id, self.school.id)

        sa_reprinted = ScratchCardService.reprint_scratch_cards(
            self.sa_owner.id, self.school.id, card_ids=[card.id]
        )
        self.assertEqual(len(sa_reprinted), 1)

        card2, _ = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s2.id, self.session.id, self.term.id
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        for actor in (self.principal, self.ict, self.sa_other, self.sa_malformed):
            with self.subTest(inactive_actor=actor.email):
                with self.assertRaises(PermissionError):
                    ScratchCardService.reprint_scratch_cards(
                        actor.id, self.school.id, card_ids=[card.id]
                    )

    def test_03_roster_transfer_enrollment_deactivation_and_term_mutation_races(self):
        """
        - Transferring s2 out of class_a between roster selection and Student lock skips s2 (only s1 gets card).
        - Deactivating s1's enrollment during roster generation aborts empty revalidated roster.
        - Mutating AcademicTerm.academic_session_id before AcademicTerm lock rejects card generation.
        """
        orig_lock_enroll = ScratchCardService._lock_and_validate_enrollments
        # Transfer s2 out of class_a AFTER candidate roster query finds [s1, s2], BEFORE _lock_and_validate_enrollments
        # Note: in PostgreSQL READ COMMITTED, hook right after Student FOR UPDATE (which is before _lock_and_validate_enrollments)
        entered = threading.Event()
        moved = threading.Event()
        once = {"flag": False}

        def hook_enr(sorted_student_ids, session_id):
            if not once["flag"]:
                once["flag"] = True
                entered.set()
                self.assertTrue(moved.wait(timeout=5))
            return orig_lock_enroll(sorted_student_ids, session_id)

        res_box = []
        with patch.object(ScratchCardService, "_lock_and_validate_enrollments", side_effect=hook_enr):
            def w_roster():
                with self.app.app_context():
                    res = ScratchCardService.generate_scratch_cards_for_class_roster(
                        self.sa_owner.id, self.school.id, self.session.id, self.term.id,
                        school_class_id=self.class_a.id,
                    )
                    res_box.extend([c.student_id for c, _ in res])
                    db.session.remove()

            def w_move():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE student_term_placements SET school_class_id = :cb WHERE id = :pid"),
                        {"cb": self.class_b.id, "pid": self.p2.id},
                    )
                    db.session.commit()
                    moved.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_roster)
            t2 = threading.Thread(target=w_move)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(res_box, [self.s1.id])
        self.assertIsNone(ScratchCard.query.filter_by(student_id=self.s2.id).first())

        # Deactivating s2's enrollment when s2 is the sole student remaining without a card
        ScratchCard.query.filter_by(school_id=self.school.id).delete(synchronize_session=False)
        db.session.execute(
            text("UPDATE student_term_placements SET is_current = FALSE WHERE id = :pid"),
            {"pid": self.p1.id},
        )
        db.session.execute(
            text("UPDATE student_term_placements SET school_class_id = :ca WHERE id = :pid"),
            {"ca": self.class_a.id, "pid": self.p2.id},
        )
        db.session.commit()

        entered.clear()
        moved.clear()
        once2 = {"flag": False}

        def hook_enr2(sorted_student_ids, session_id):
            if not once2["flag"]:
                once2["flag"] = True
                entered.set()
                self.assertTrue(moved.wait(timeout=5))
            return orig_lock_enroll(sorted_student_ids, session_id)

        errs_enr = []
        with patch.object(ScratchCardService, "_lock_and_validate_enrollments", side_effect=hook_enr2):
            def w_roster2():
                with self.app.app_context():
                    try:
                        ScratchCardService.generate_scratch_cards_for_class_roster(
                            self.sa_owner.id, self.school.id, self.session.id, self.term.id,
                            school_class_id=self.class_a.id,
                        )
                    except Exception as exc:
                        errs_enr.append(exc)
                    finally:
                        db.session.remove()

            def w_deact_enr():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE student_enrollments SET status = 'inactive' WHERE id = :eid"),
                        {"eid": self.e2.id},
                    )
                    db.session.commit()
                    moved.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_roster2)
            t2 = threading.Thread(target=w_deact_enr)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_enr), 1)
        self.assertIsInstance(errs_enr[0], ValueError)
        self.assertIsNone(ScratchCard.query.filter_by(school_id=self.school.id).first())

        # AcademicTerm reassigned to other_session before term lock aborts generation
        orig_sess_term = ScratchCardService._lock_and_validate_session_term
        entered.clear()
        moved.clear()
        once3 = {"flag": False}

        def hook_st(school_id, academic_session_id, academic_term_id):
            if not once3["flag"]:
                once3["flag"] = True
                entered.set()
                self.assertTrue(moved.wait(timeout=5))
            return orig_sess_term(school_id, academic_session_id, academic_term_id)

        errs_term = []
        with patch.object(ScratchCardService, "_lock_and_validate_session_term", side_effect=hook_st):
            def w_gen():
                with self.app.app_context():
                    try:
                        ScratchCardService.generate_scratch_card(
                            self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
                        )
                    except Exception as exc:
                        errs_term.append(exc)
                    finally:
                        db.session.remove()

            def w_mut_term():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE academic_terms SET academic_session_id = :os WHERE id = :tid"),
                        {"os": self.other_session.id, "tid": self.term.id},
                    )
                    db.session.commit()
                    moved.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_gen)
            t2 = threading.Thread(target=w_mut_term)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_term), 1)
        self.assertIn("does not belong to the specified academic session", str(errs_term[0]))

    def test_04_concurrent_generation_replacement_redemption_and_revocation(self):
        """
        - Concurrent generate_scratch_card for the same student commits exactly 1 ACTIVE card.
        - Concurrent replace_scratch_card + generate_scratch_card leaves at most 1 ACTIVE card.
        - Concurrent replace_scratch_card + redeem_scratch_card preserves card integrity without deadlocks.
        - Concurrent revoke_scratch_card + redeem_scratch_card serializes cleanly (at most one succeeds).
        """
        sa_owner_id = self.sa_owner.id
        school_id = self.school.id
        session_id = self.session.id
        term_id = self.term.id
        class_a_id = self.class_a.id
        s1_id = self.s1.id
        s1_reg = self.s1.registration_number
        s2_id = self.s2.id
        s2_reg = self.s2.registration_number

        # A. Concurrent duplicate generation
        b1 = threading.Barrier(2)
        ok_gen, err_gen = [], []

        def w_gen():
            with self.app.app_context():
                try:
                    b1.wait(timeout=5)
                    c, _ = ScratchCardService.generate_scratch_card(
                        sa_owner_id, school_id, s1_id, session_id, term_id
                    )
                    ok_gen.append(c.id)
                except Exception as exc:
                    err_gen.append(exc)
                finally:
                    db.session.remove()

        t1, t2 = threading.Thread(target=w_gen), threading.Thread(target=w_gen)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(len(ok_gen), 1)
        self.assertEqual(len(err_gen), 1)
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # B. Concurrent replace + generate on s1
        card_id = ok_gen[0]
        b2 = threading.Barrier(2)
        rg_errs = []

        def w_rep():
            with self.app.app_context():
                try:
                    b2.wait(timeout=5)
                    ScratchCardService.replace_scratch_card(sa_owner_id, card_id)
                except Exception as exc:
                    rg_errs.append(("rep", exc))
                finally:
                    db.session.remove()

        def w_gen2():
            with self.app.app_context():
                try:
                    b2.wait(timeout=5)
                    ScratchCardService.generate_scratch_card(
                        sa_owner_id, school_id, s1_id, session_id, term_id
                    )
                except ValueError:
                    pass
                except Exception as exc:
                    rg_errs.append(("gen", exc))
                finally:
                    db.session.remove()

        t1, t2 = threading.Thread(target=w_rep), threading.Thread(target=w_gen2)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(rg_errs, [])
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # C. Concurrent replace + redeem on active card for s1
        active_card = ScratchCard.query.filter_by(
            student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
        ).first()
        active_card_id = active_card.id
        active_pin = active_card.pin
        b3 = threading.Barrier(2)
        rr_unexpected = []

        def w_rep2():
            with self.app.app_context():
                try:
                    b3.wait(timeout=5)
                    ScratchCardService.replace_scratch_card(sa_owner_id, active_card_id)
                except Exception as exc:
                    rr_unexpected.append(("rep2", exc))
                finally:
                    db.session.remove()

        def w_red():
            with self.app.app_context():
                try:
                    b3.wait(timeout=5)
                    PublicResultService.redeem_scratch_card(
                        school_id, term_id, class_a_id, s1_reg, active_pin
                    )
                except ValueError:
                    pass
                except Exception as exc:
                    rr_unexpected.append(("red", exc))
                finally:
                    db.session.remove()

        t1, t2 = threading.Thread(target=w_rep2), threading.Thread(target=w_red)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(rr_unexpected, [])
        db.session.expire_all()
        refreshed_old = db.session.get(ScratchCard, active_card_id)
        self.assertEqual(refreshed_old.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # D. Concurrent revoke + redeem on s2 card
        c2, p2 = ScratchCardService.generate_scratch_card(
            sa_owner_id, school_id, s2_id, session_id, term_id
        )
        c2_id = c2.id
        b4 = threading.Barrier(2)
        rev_red_ok, rev_red_err, rev_red_unexp = [], [], []

        def w_revoke():
            with self.app.app_context():
                try:
                    b4.wait(timeout=5)
                    ScratchCardService.revoke_scratch_card(sa_owner_id, c2_id)
                    rev_red_ok.append("revoked")
                except ValueError as ve:
                    rev_red_err.append(("rev", ve))
                except Exception as exc:
                    rev_red_unexp.append(("rev", exc))
                finally:
                    db.session.remove()

        def w_redeem2():
            with self.app.app_context():
                try:
                    b4.wait(timeout=5)
                    PublicResultService.redeem_scratch_card(
                        school_id, term_id, class_a_id, s2_reg, p2
                    )
                    rev_red_ok.append("redeemed")
                except ValueError as ve:
                    rev_red_err.append(("red", ve))
                except Exception as exc:
                    rev_red_unexp.append(("red", exc))
                finally:
                    db.session.remove()

        t1, t2 = threading.Thread(target=w_revoke), threading.Thread(target=w_redeem2)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(rev_red_unexp, [])
        db.session.expire_all()
        refreshed_c2 = db.session.get(ScratchCard, c2_id)
        self.assertEqual(refreshed_c2.status, ScratchCard.STATUS_REVOKED)
        self.assertIn("revoked", rev_red_ok)
        if "redeemed" in rev_red_ok:
            self.assertEqual(rev_red_err, [])
            self.assertEqual(refreshed_c2.usage_count, 1)
        else:
            self.assertEqual(len(rev_red_err), 1)
            self.assertEqual(refreshed_c2.usage_count, 0)

        # E. Concurrent whole-school generation + single generation on clean school leaves == 1 ACTIVE card per student
        ScratchCard.query.filter_by(school_id=school_id).delete(synchronize_session=False)
        db.session.commit()
        b5 = threading.Barrier(2)
        ws_results = []
        single_results = []
        single_rejected = []
        ws_errs = []

        def w_school_gen():
            with self.app.app_context():
                try:
                    b5.wait(timeout=5)
                    res = ScratchCardService.generate_scratch_cards_for_school(
                        sa_owner_id, school_id, session_id, term_id
                    )
                    ws_results.append({
                        "generated_count": res["generated_count"],
                        "generated_sids": sorted(c.student_id for c, _p in res["items"]),
                        "skipped_sids": sorted(item["student_id"] for item in res["skipped_existing"]),
                    })
                except Exception as exc:
                    ws_errs.append(("school", exc))
                finally:
                    db.session.remove()

        def w_single_s1():
            with self.app.app_context():
                try:
                    b5.wait(timeout=5)
                    c, _ = ScratchCardService.generate_scratch_card(
                        sa_owner_id, school_id, s1_id, session_id, term_id
                    )
                    single_results.append(c.id)
                except ValueError as ve:
                    single_rejected.append(ve)
                except Exception as exc:
                    ws_errs.append(("single", exc))
                finally:
                    db.session.remove()

        t1, t2 = threading.Thread(target=w_school_gen), threading.Thread(target=w_single_s1)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(ws_errs, [])
        self.assertEqual(len(ws_results), 1)
        self.assertEqual(len(single_results) + len(single_rejected), 1)
        if single_results:
            # Single generation serialized first -> whole-school skipped s1 and generated s2
            self.assertEqual(ws_results[0]["generated_count"], 1)
            self.assertEqual(ws_results[0]["generated_sids"], [s2_id])
            self.assertEqual(ws_results[0]["skipped_sids"], [s1_id])
        else:
            # Whole-school serialized first -> generated s1 and s2; single rejected with ValueError
            self.assertEqual(ws_results[0]["generated_count"], 2)
            self.assertEqual(ws_results[0]["generated_sids"], sorted([s1_id, s2_id]))
            self.assertEqual(ws_results[0]["skipped_sids"], [])
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s2_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

    def test_05_concurrent_revocation_and_explicit_or_criteria_reprinting(self):
        """
        - Explicit-ID reprinting preserves caller order [c2.id, c1.id] while locking deterministically.
        - If card is revoked before explicit-ID reprint locks cards, reprint rejects cleanly with ValueError.
        - Criteria-based reprinting excludes any card concurrently revoked before card lock acquisition.
        - Revoked card never exposes plaintext PIN via reprinting.
        """
        c1, p1 = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )
        c2, p2 = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s2.id, self.session.id, self.term.id
        )

        # Preserve caller's reverse order [c2.id, c1.id]
        reprinted = ScratchCardService.reprint_scratch_cards(
            self.sa_owner.id, self.school.id, card_ids=[c2.id, c1.id]
        )
        self.assertEqual([item["card"]["id"] for item in reprinted], [c2.id, c1.id])
        self.assertEqual([item["pin"] for item in reprinted], [p2, p1])

        # Revoke c2 concurrently before reprint locks cards -> explicit fails; criteria excludes c2
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        entered = threading.Event()
        revoked = threading.Event()
        once = {"flag": False}

        def hook_rev(school_id):
            if not once["flag"]:
                once["flag"] = True
                entered.set()
                self.assertTrue(revoked.wait(timeout=5))
            return orig_lock(school_id)

        exp_errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev):
            def w_reprint_exp():
                with self.app.app_context():
                    try:
                        ScratchCardService.reprint_scratch_cards(
                            self.sa_owner.id, self.school.id, card_ids=[c1.id, c2.id]
                        )
                    except Exception as exc:
                        exp_errs.append(exc)
                    finally:
                        db.session.remove()

            def w_rev_c2():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    ScratchCardService.revoke_scratch_card(self.sa_owner.id, c2.id)
                    revoked.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_reprint_exp)
            t2 = threading.Thread(target=w_rev_c2)
            t1.start(); t2.start(); t1.join(timeout=10); t2.join(timeout=10)

        self.assertEqual(len(exp_errs), 1)
        self.assertIsInstance(exp_errs[0], ValueError)
        self.assertIn("not active", str(exp_errs[0]).lower())

        # Criteria-based reprint never returns c2
        crit = ScratchCardService.reprint_scratch_cards(
            self.sa_owner.id, self.school.id,
            academic_session_id=self.session.id, academic_term_id=self.term.id,
            school_class_id=self.class_a.id,
        )
        self.assertEqual([item["card"]["id"] for item in crit], [c1.id])
        self.assertEqual(crit[0]["pin"], p1)

        # Explicitly reject direct reprint of revoked c2
        with self.assertRaises(ValueError):
            ScratchCardService.reprint_scratch_cards(self.sa_owner.id, self.school.id, card_ids=[c2.id])

    def test_06_explicit_id_reprint_hierarchy_locks_order_and_concurrent_mutation(self):
        """
        - Explicit-ID reprint without hierarchy filters locks referenced AcademicSession rows
          (id ASC) -> AcademicTerm rows (id ASC) using FOR SHARE and reuses them for metadata.
        - Explicit-ID reprint with only academic_term_id still locks AcademicSession before AcademicTerm.
        - Explicit-ID reprint with both academic_session_id and academic_term_id succeeds.
        - Multiple cards whose session_id / term_id ordering opposes card_id ordering lock deterministically
          while preserving the caller's requested card_ids order in the returned payload.
        - Concurrent AcademicSession/AcademicTerm mutation either blocks while reprint holds FOR SHARE
          or is observed cleanly via populate_existing() / raises inconsistency if term moved sessions.
        """
        term_other_sess = AcademicTerm(
            academic_session_id=self.other_session.id,
            name="Other Session Term",
            term_number=1,
            start_date=date(2024, 9, 1),
            end_date=date(2024, 12, 15),
            is_active=False,
        )
        class_other_sess = SchoolClass(
            school_id=self.school.id,
            academic_session_id=self.other_session.id,
            level="JSS1",
            arm="A",
        )
        enr_other_sess = StudentEnrollment(
            student_id=self.s2.id,
            academic_session_id=self.other_session.id,
            enrollment_date=date(2024, 9, 1),
            status="active",
        )
        db.session.add_all([term_other_sess, class_other_sess, enr_other_sess])
        db.session.flush()
        place_other_sess = StudentTermPlacement(
            student_enrollment_id=enr_other_sess.id,
            academic_term_id=term_other_sess.id,
            school_class_id=class_other_sess.id,
            placement_date=date(2024, 9, 1),
            is_current=True,
        )
        db.session.add(place_other_sess)
        db.session.commit()

        try:
            # Card 1 (lower card_id): references self.other_session (id=2 > 1) and term_other_sess (id=2 > 1)
            c_lower, p_lower = ScratchCardService.generate_scratch_card(
                self.sa_owner.id, self.school.id, self.s2.id, self.other_session.id, term_other_sess.id
            )
            # Card 2 (higher card_id): references self.session (id=1) and self.term (id=1)
            c_higher, p_higher = ScratchCardService.generate_scratch_card(
                self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
            )
            self.assertLess(c_lower.id, c_higher.id)
            self.assertGreater(self.other_session.id, self.session.id)
            self.assertGreater(term_other_sess.id, self.term.id)

            school_id = self.school.id
            sa_owner_id = self.sa_owner.id
            session_id = self.session.id
            other_session_id = self.other_session.id
            term_id = self.term.id
            term_other_id = term_other_sess.id
            c_low_id, c_high_id = c_lower.id, c_higher.id

            # 1. Track exact SQL FOR SHARE statements across mixed-order cards without filters
            from sqlalchemy import event
            captured_sql = []

            def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
                if "FOR SHARE" in statement and (
                    "academic_sessions" in statement
                    or "academic_terms" in statement
                    or "school_classes" in statement
                    or "students" in statement
                    or "scratch_cards" in statement
                ):
                    captured_sql.append(statement)

            event.listen(db.engine, "before_cursor_execute", before_cursor_execute)
            try:
                # Request in [c_high_id, c_low_id] order
                res_no_filters = ScratchCardService.reprint_scratch_cards(
                    sa_owner_id, school_id, card_ids=[c_high_id, c_low_id]
                )
                self.assertEqual([r["card"]["id"] for r in res_no_filters], [c_high_id, c_low_id])
                self.assertEqual([r["pin"] for r in res_no_filters], [p_higher, p_lower])
                self.assertEqual(res_no_filters[0]["card"]["session_name"], "2025/2026 Conc")
                self.assertEqual(res_no_filters[1]["card"]["session_name"], "2024/2025 Conc")

                # Verify canonical order: academic_sessions -> academic_terms -> school_classes -> students -> scratch_cards
                tables = []
                for stmt in captured_sql:
                    if "FROM academic_sessions" in stmt:
                        self.assertIn("ORDER BY academic_sessions.id ASC", stmt)
                        tables.append("academic_sessions")
                    elif "FROM academic_terms" in stmt:
                        self.assertIn("ORDER BY academic_terms.id ASC", stmt)
                        tables.append("academic_terms")
                    elif "FROM school_classes" in stmt:
                        self.assertIn("ORDER BY school_classes.id ASC", stmt)
                        tables.append("school_classes")
                    elif "FROM students" in stmt:
                        self.assertIn("ORDER BY students.id ASC", stmt)
                        tables.append("students")
                    elif "FROM scratch_cards" in stmt:
                        self.assertIn("ORDER BY scratch_cards.id ASC", stmt)
                        tables.append("scratch_cards")
                self.assertEqual(
                    tables,
                    ["academic_sessions", "academic_terms", "school_classes", "students", "scratch_cards"],
                )

                # 2. Explicit-ID reprint with ONLY academic_term_id supplied -> still locks Session BEFORE Term -> Class -> Student -> ScratchCard
                captured_sql.clear()
                res_term_only = ScratchCardService.reprint_scratch_cards(
                    sa_owner_id, school_id, card_ids=[c_high_id], academic_term_id=term_id
                )
                self.assertEqual([r["card"]["id"] for r in res_term_only], [c_high_id])
                term_only_tables = []
                for stmt in captured_sql:
                    if "FROM academic_sessions" in stmt:
                        term_only_tables.append("academic_sessions")
                    elif "FROM academic_terms" in stmt:
                        term_only_tables.append("academic_terms")
                    elif "FROM school_classes" in stmt:
                        term_only_tables.append("school_classes")
                    elif "FROM students" in stmt:
                        term_only_tables.append("students")
                    elif "FROM scratch_cards" in stmt:
                        term_only_tables.append("scratch_cards")
                self.assertEqual(
                    term_only_tables,
                    ["academic_sessions", "academic_terms", "school_classes", "students", "scratch_cards"],
                )

                # 3. Explicit-ID reprint with BOTH academic_session_id and academic_term_id
                captured_sql.clear()
                res_both = ScratchCardService.reprint_scratch_cards(
                    sa_owner_id, school_id,
                    card_ids=[c_low_id],
                    academic_session_id=other_session_id,
                    academic_term_id=term_other_id,
                )
                self.assertEqual([r["card"]["id"] for r in res_both], [c_low_id])
                self.assertEqual(res_both[0]["card"]["term_name"], "Other Session Term")
            finally:
                event.remove(db.engine, "before_cursor_execute", before_cursor_execute)

            # 4. Concurrent AcademicSession/AcademicTerm mutation while explicit-ID reprint holds locks
            #    and concurrent reassignment before locks
            entered = threading.Event()
            release_reprint = threading.Event()
            orig_serialize = ScratchCardService.serialize_card_for_printing
            once_hold = {"flag": False}

            def hook_hold_sess(card):
                if not once_hold["flag"]:
                    once_hold["flag"] = True
                    entered.set()
                    self.assertTrue(release_reprint.wait(timeout=5))
                return orig_serialize(card)

            mut_finished = threading.Event()
            mut_errs = []
            with patch.object(ScratchCardService, "serialize_card_for_printing", side_effect=hook_hold_sess):
                def w_reprint_hold():
                    with self.app.app_context():
                        ScratchCardService.reprint_scratch_cards(
                            sa_owner_id, school_id, card_ids=[c_high_id]
                        )
                        db.session.remove()

                def w_rename_session():
                    with self.app.app_context():
                        try:
                            self.assertTrue(entered.wait(timeout=5))
                            db.session.execute(
                                text("UPDATE academic_sessions SET name = 'Mutated Concurrent' WHERE id = :sid"),
                                {"sid": session_id},
                            )
                            db.session.commit()
                            mut_finished.set()
                        except Exception as exc:
                            mut_errs.append(exc)
                        finally:
                            db.session.remove()

                p = threading.Thread(target=w_reprint_hold)
                m = threading.Thread(target=w_rename_session)
                p.start()
                self.assertTrue(entered.wait(timeout=5))
                m.start()
                # UPDATE academic_sessions must block until explicit reprint commits and releases FOR SHARE
                self.assertFalse(mut_finished.wait(timeout=0.15))
                release_reprint.set()
                p.join(timeout=10)
                m.join(timeout=10)

            self.assertEqual(mut_errs, [])
            self.assertTrue(mut_finished.is_set())

            # Next reprint observes the updated session name cleanly via populate_existing()
            refreshed = ScratchCardService.reprint_scratch_cards(
                sa_owner_id, school_id, card_ids=[c_high_id]
            )
            self.assertEqual(refreshed[0]["card"]["session_name"], "Mutated Concurrent")
        finally:
            db.session.execute(
                text("UPDATE academic_sessions SET name = '2025/2026 Conc' WHERE id = :sid"),
                {"sid": self.session.id},
            )
            ScratchCard.query.filter_by(school_id=self.school.id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter_by(id=place_other_sess.id).delete(synchronize_session=False)
            StudentEnrollment.query.filter_by(
                student_id=self.s2.id, academic_session_id=self.other_session.id
            ).delete(synchronize_session=False)
            SchoolClass.query.filter_by(id=class_other_sess.id).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=term_other_sess.id).delete(synchronize_session=False)
            db.session.commit()

    def test_07_canonical_locking_races_transfer_revocation_and_ambiguity_guards(self):
        """
        - Verifies canonical SQL lock order in replace_scratch_card() and revoke_scratch_card().
        - Concurrent generation vs revocation for the same student serializes cleanly with zero deadlocks.
        - Whole-school generation racing with revocation never skips a concurrently revoked card.
        - Concurrent replacement vs revocation serializes cleanly without deadlocks.
        - Concurrent replacement (from revoked card) vs class transfer preserves old class and keeps placement consistent.
        - Ambiguous level/arm class resolution raises explicit ambiguity ValueError.
        """
        from sqlalchemy import event
        from app.services.academic.student_placement_service import StudentPlacementService

        # 1. Verify exact SQL lock ordering on revoke_scratch_card() and replace_scratch_card()
        c_order, _ = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )
        lock_tables = []

        def track_locks(conn, cursor, statement, parameters, context, executemany):
            if "FOR UPDATE" in statement or "FOR SHARE" in statement:
                for tbl in (
                    "academic_sessions",
                    "academic_terms",
                    "school_classes",
                    "students",
                    "student_enrollments",
                    "student_term_placements",
                    "scratch_cards",
                ):
                    if f"FROM {tbl}" in statement:
                        lock_tables.append(tbl)
                        break

        event.listen(db.engine, "before_cursor_execute", track_locks)
        try:
            ScratchCardService.revoke_scratch_card(self.sa_owner.id, c_order.id)
            revoke_seq = list(lock_tables)
            lock_tables.clear()
            c_rep, _ = ScratchCardService.replace_scratch_card(self.sa_owner.id, c_order.id)
            replace_seq = list(lock_tables)
        finally:
            event.remove(db.engine, "before_cursor_execute", track_locks)

        expected_seq = [
            "academic_sessions",
            "academic_terms",
            "school_classes",
            "students",
            "student_enrollments",
            "student_term_placements",
            "scratch_cards",
        ]
        self.assertEqual(revoke_seq, expected_seq)
        self.assertEqual(replace_seq, expected_seq)

        sa_owner_id = self.sa_owner.id
        school_id = self.school.id
        session_id = self.session.id
        term_id = self.term.id
        s1_id = self.s1.id
        s2_id = self.s2.id
        c_rep_id = c_rep.id

        # 2. Concurrent generation and revocation for the same student (s1)
        b_gr = threading.Barrier(2)
        gr_unexpected = []

        def w_revoke_s1():
            with self.app.app_context():
                try:
                    b_gr.wait(timeout=5)
                    ScratchCardService.revoke_scratch_card(sa_owner_id, c_rep_id)
                except ValueError:
                    pass
                except Exception as exc:
                    gr_unexpected.append(("rev", exc))
                finally:
                    db.session.remove()

        def w_gen_s1():
            with self.app.app_context():
                try:
                    b_gr.wait(timeout=5)
                    ScratchCardService.generate_scratch_card(
                        sa_owner_id, school_id, s1_id, session_id, term_id
                    )
                except ValueError:
                    pass
                except Exception as exc:
                    gr_unexpected.append(("gen", exc))
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_revoke_s1)
        t2 = threading.Thread(target=w_gen_s1)
        t1.start(); t2.start(); t1.join(timeout=15); t2.join(timeout=15)
        self.assertEqual(gr_unexpected, [])
        self.assertLessEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # 3. Whole-school generation racing with revocation:
        #    When revoke commits right before whole-school acquires Student lock, whole-school must NOT skip s1.
        ScratchCard.query.filter_by(school_id=school_id).delete(synchronize_session=False)
        db.session.commit()
        c_ws1, _ = ScratchCardService.generate_scratch_card(
            sa_owner_id, school_id, s1_id, session_id, term_id
        )
        c_ws2, _ = ScratchCardService.generate_scratch_card(
            sa_owner_id, school_id, s2_id, session_id, term_id
        )
        c_ws1_id = c_ws1.id

        from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService

        orig_lock_school = ScoreEntryControlLockService.lock_school_shared
        entered_ws = threading.Event()
        revoked_ws = threading.Event()
        ws_errors = []

        def hook_school_for_ws(*args, **kwargs):
            if threading.current_thread().name == "w_school" and not entered_ws.is_set():
                entered_ws.set()
                self.assertTrue(revoked_ws.wait(timeout=5))
            return orig_lock_school(*args, **kwargs)

        ws_summary_box = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_school_for_ws):
            def w_school():
                with self.app.app_context():
                    try:
                        res = ScratchCardService.generate_scratch_cards_for_school(
                            sa_owner_id, school_id, session_id, term_id
                        )
                        ws_summary_box.append({
                            "generated_count": res["generated_count"],
                            "generated_student_ids": [c.student_id for c, _p in res["items"]],
                            "skipped_existing_count": res["skipped_existing_count"],
                            "skipped_existing_student_ids": [item["student_id"] for item in res["skipped_existing"]],
                        })
                    except Exception as exc:
                        ws_errors.append(("w_school", exc))
                    finally:
                        db.session.remove()

            def w_rev_ws():
                with self.app.app_context():
                    try:
                        self.assertTrue(entered_ws.wait(timeout=5))
                        ScratchCardService.revoke_scratch_card(sa_owner_id, c_ws1_id)
                        revoked_ws.set()
                    except Exception as exc:
                        ws_errors.append(("w_rev_ws", exc))
                    finally:
                        db.session.remove()

            ts1 = threading.Thread(target=w_school, name="w_school")
            ts2 = threading.Thread(target=w_rev_ws, name="w_rev_ws")
            ts1.start(); ts2.start(); ts1.join(timeout=15); ts2.join(timeout=15)

        self.assertEqual(ws_errors, [])
        self.assertEqual(len(ws_summary_box), 1)
        self.assertEqual(ws_summary_box[0]["generated_count"], 1)
        self.assertEqual(ws_summary_box[0]["generated_student_ids"], [s1_id])
        self.assertEqual(ws_summary_box[0]["skipped_existing_count"], 1)
        self.assertEqual(ws_summary_box[0]["skipped_existing_student_ids"], [s2_id])
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s2_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # 4. Concurrent replacement vs revocation on the same card
        active_s1 = ScratchCard.query.filter_by(
            student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
        ).first()
        active_s1_id = active_s1.id
        b_rr = threading.Barrier(2)
        rr_ok = []
        rr_rejected = []
        rr_unexp = []

        def w_rep_only():
            with self.app.app_context():
                try:
                    b_rr.wait(timeout=5)
                    new_c, _ = ScratchCardService.replace_scratch_card(sa_owner_id, active_s1_id)
                    rr_ok.append(("rep", new_c.id))
                except ValueError as ve:
                    rr_rejected.append(("rep", ve))
                except Exception as exc:
                    rr_unexp.append(("rep", exc))
                finally:
                    db.session.remove()

        def w_rev_only():
            with self.app.app_context():
                try:
                    b_rr.wait(timeout=5)
                    ScratchCardService.revoke_scratch_card(sa_owner_id, active_s1_id)
                    rr_ok.append(("rev", active_s1_id))
                except ValueError as ve:
                    rr_rejected.append(("rev", ve))
                except Exception as exc:
                    rr_unexp.append(("rev", exc))
                finally:
                    db.session.remove()

        tr1 = threading.Thread(target=w_rep_only)
        tr2 = threading.Thread(target=w_rev_only)
        tr1.start(); tr2.start(); tr1.join(timeout=15); tr2.join(timeout=15)
        self.assertEqual(rr_unexp, [])
        db.session.expire_all()
        self.assertEqual(db.session.get(ScratchCard, active_s1_id).status, ScratchCard.STATUS_REVOKED)
        # Replace succeeds either before revoke (revoke rejects) or after revoke (from REVOKED card)
        self.assertIn("rep", [op for op, _ in rr_ok])
        self.assertEqual(len(rr_ok) + len(rr_rejected), 2)
        self.assertEqual(
            ScratchCard.query.filter_by(
                student_id=s1_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).count(),
            1,
        )

        # 5. Concurrent replacement (from revoked card) + same-term class transfer (without computation run)
        #    Plus ambiguous level/arm lookup check
        move_perm = Permission.query.filter_by(name=StudentPlacementService.MOVE_PERMISSION).first()
        if not move_perm:
            move_perm = Permission(name=StudentPlacementService.MOVE_PERMISSION, description="Move students")
            db.session.add(move_perm)
            db.session.flush()
        if not RolePermission.query.filter_by(role_id=self.role_sa.id, permission_id=move_perm.id).first():
            db.session.add(RolePermission(role_id=self.role_sa.id, permission_id=move_perm.id))

        cls_src = SchoolClass(
            school_id=self.school.id, academic_session_id=self.session.id, level="JSS2", arm="X"
        )
        cls_dst = SchoolClass(
            school_id=self.school.id, academic_session_id=self.session.id, level="JSS2", arm="Y"
        )
        s_move = Student(
            school_id=self.school.id, registration_number="SCC/MOVE1",
            surname="Dapo", first_name="Kemi", gender="Female", date_of_birth=date(2012, 5, 5), is_active=True,
        )
        db.session.add_all([cls_src, cls_dst, s_move])
        db.session.flush()

        enr_move = StudentEnrollment(
            student_id=s_move.id, academic_session_id=self.session.id, enrollment_date=date(2025, 9, 1), status="active"
        )
        db.session.add(enr_move)
        db.session.flush()
        pl_move = StudentTermPlacement(
            student_enrollment_id=enr_move.id, academic_term_id=self.term.id,
            school_class_id=cls_src.id, placement_date=date(2025, 9, 1), is_current=True,
        )
        db.session.add(pl_move)
        db.session.commit()

        try:
            # Nonexistent (0-match) and ambiguous (>1-match) level/arm class resolution reject cleanly
            with self.assertRaises(ValueError) as nf_ctx:
                ScratchCardService.generate_scratch_cards_for_class_roster(
                    self.sa_owner.id, self.school.id, self.session.id, self.term.id,
                    level="SS3", arm="Z",
                )
            self.assertIn("not found", str(nf_ctx.exception))

            orig_query = db.session.query
            def query_with_ambiguous_classes(*entities, **kwargs):
                q = orig_query(*entities, **kwargs)
                if len(entities) == 1 and entities[0] is SchoolClass:
                    class _FakeAmbiguousQuery:
                        def populate_existing(self): return self
                        def filter(self, *a, **kw): return self
                        def order_by(self, *a, **kw): return self
                        def with_for_update(self, *a, **kw): return self
                        def all(self): return [cls_src, cls_dst]
                    return _FakeAmbiguousQuery()
                return q

            with patch.object(db.session, "query", side_effect=query_with_ambiguous_classes):
                with self.assertRaises(ValueError) as amb_ctx:
                    ScratchCardService.generate_scratch_cards_for_class_roster(
                        self.sa_owner.id, self.school.id, self.session.id, self.term.id,
                        level="JSS2", arm="X",
                    )
                self.assertIn("Multiple school classes match", str(amb_ctx.exception))

            orig_move_card, _ = ScratchCardService.generate_scratch_card(
                self.sa_owner.id, self.school.id, s_move.id, self.session.id, self.term.id
            )
            self.assertEqual(orig_move_card.school_class_id, cls_src.id)
            ScratchCardService.revoke_scratch_card(self.sa_owner.id, orig_move_card.id)

            orig_move_card_id = orig_move_card.id
            cls_src_id = cls_src.id
            cls_dst_id = cls_dst.id
            s_move_id = s_move.id
            enr_move_id = enr_move.id

            b_tr = threading.Barrier(2)
            rep_cards = []
            move_ok = []
            move_rejected = []
            tr_unexp = []

            def w_rep_move():
                with self.app.app_context():
                    try:
                        b_tr.wait(timeout=5)
                        nc, _ = ScratchCardService.replace_scratch_card(sa_owner_id, orig_move_card_id)
                        rep_cards.append(nc.school_class_id)
                    except ValueError:
                        pass
                    except Exception as exc:
                        tr_unexp.append(("rep", exc))
                    finally:
                        db.session.remove()

            def w_transfer():
                with self.app.app_context():
                    try:
                        b_tr.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            calling_user=sa_owner_id,
                            source_academic_session_id=session_id,
                            source_academic_term_id=term_id,
                            source_school_class_id=cls_src_id,
                            destination_academic_session_id=session_id,
                            destination_academic_term_id=term_id,
                            destination_school_class_id=cls_dst_id,
                            student_ids=[s_move_id],
                        )
                        move_ok.append(True)
                    except ValueError as ve:
                        move_rejected.append(ve)
                    except Exception as exc:
                        tr_unexp.append(("move", exc))
                    finally:
                        db.session.remove()

            tm1 = threading.Thread(target=w_rep_move)
            tm2 = threading.Thread(target=w_transfer)
            tm1.start(); tm2.start(); tm1.join(timeout=15); tm2.join(timeout=15)
            self.assertEqual(tr_unexp, [])
            db.session.expire_all()
            ref_old = db.session.get(ScratchCard, orig_move_card_id)
            self.assertEqual(ref_old.school_class_id, cls_src_id)
            cur_pl = StudentTermPlacement.query.filter_by(
                student_enrollment_id=enr_move_id, academic_term_id=term_id, is_current=True
            ).one()
            self.assertEqual(len(rep_cards), 1)
            self.assertEqual(len(move_ok) + len(move_rejected), 1)
            # Active replacement card class must strictly match the final current placement class:
            # - transfer first -> moved to cls_dst_id -> replacement in cls_dst_id
            # - replace first -> active card in cls_src_id -> transfer rejected with ValueError
            self.assertEqual(rep_cards[0], cur_pl.school_class_id)
            if move_ok:
                self.assertEqual(cur_pl.school_class_id, cls_dst_id)
            else:
                self.assertEqual(cur_pl.school_class_id, cls_src_id)

            # 6. Concurrent replacement attempts on the SAME card (both ACTIVE start and REVOKED start)
            active_for_dup_rep = ScratchCard.query.filter_by(
                student_id=s_move_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).one()
            dup_target_id = active_for_dup_rep.id
            b_dup_rep = threading.Barrier(2)
            dup_rep_ok, dup_rep_err, dup_rep_unexp = [], [], []

            def w_dup_replace():
                with self.app.app_context():
                    try:
                        b_dup_rep.wait(timeout=5)
                        nc, _ = ScratchCardService.replace_scratch_card(sa_owner_id, dup_target_id)
                        dup_rep_ok.append(nc.id)
                    except ValueError as ve:
                        dup_rep_err.append(ve)
                    except Exception as exc:
                        dup_rep_unexp.append(exc)
                    finally:
                        db.session.remove()

            td1 = threading.Thread(target=w_dup_replace)
            td2 = threading.Thread(target=w_dup_replace)
            td1.start(); td2.start(); td1.join(timeout=15); td2.join(timeout=15)
            self.assertEqual(dup_rep_unexp, [])
            self.assertEqual(len(dup_rep_ok), 1)
            self.assertEqual(len(dup_rep_err), 1)
            self.assertIn("another active scratch card", str(dup_rep_err[0]).lower())
            db.session.expire_all()
            self.assertEqual(db.session.get(ScratchCard, dup_target_id).status, ScratchCard.STATUS_REVOKED)
            final_active = ScratchCard.query.filter_by(
                student_id=s_move_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).all()
            self.assertEqual([c.id for c in final_active], dup_rep_ok)

            # Revoke the active card and race two concurrent replace attempts from REVOKED state
            ScratchCardService.revoke_scratch_card(sa_owner_id, final_active[0].id)
            rev_dup_id = final_active[0].id
            b_rev_dup = threading.Barrier(2)
            rev_dup_ok, rev_dup_err, rev_dup_unexp = [], [], []

            def w_rev_dup_replace():
                with self.app.app_context():
                    try:
                        b_rev_dup.wait(timeout=5)
                        nc, _ = ScratchCardService.replace_scratch_card(sa_owner_id, rev_dup_id)
                        rev_dup_ok.append(nc.id)
                    except ValueError as ve:
                        rev_dup_err.append(ve)
                    except Exception as exc:
                        rev_dup_unexp.append(exc)
                    finally:
                        db.session.remove()

            trd1 = threading.Thread(target=w_rev_dup_replace)
            trd2 = threading.Thread(target=w_rev_dup_replace)
            trd1.start(); trd2.start(); trd1.join(timeout=15); trd2.join(timeout=15)
            self.assertEqual(rev_dup_unexp, [])
            self.assertEqual(len(rev_dup_ok), 1)
            self.assertEqual(len(rev_dup_err), 1)
            final_rev_active = ScratchCard.query.filter_by(
                student_id=s_move_id, academic_term_id=term_id, status=ScratchCard.STATUS_ACTIVE
            ).all()
            self.assertEqual([c.id for c in final_rev_active], rev_dup_ok)

            # 7. Database-level partial unique index enforcement (uq_scratch_cards_active_student_scope)
            dup_pin = ScratchCardService.generate_pin()
            dup_fp = ScratchCardService.generate_pin_fingerprint(dup_pin)
            db_dup_card = ScratchCard(
                school_id=school_id,
                student_id=s_move_id,
                school_class_id=final_rev_active[0].school_class_id,
                academic_session_id=session_id,
                academic_term_id=term_id,
                pin=dup_pin,
                pin_fingerprint=dup_fp,
                status=ScratchCard.STATUS_ACTIVE,
                created_by=sa_owner_id,
            )
            db.session.add(db_dup_card)
            with self.assertRaises(IntegrityError) as uq_ctx:
                db.session.flush()
            self.assertTrue(ScratchCardService._is_active_scope_conflict(uq_ctx.exception))
            db.session.rollback()

            # Multiple REVOKED cards for the same (school, student, session, term) remain allowed
            rev_cnt = ScratchCard.query.filter_by(
                student_id=s_move_id, academic_term_id=term_id, status=ScratchCard.STATUS_REVOKED
            ).count()
            self.assertGreaterEqual(rev_cnt, 2)
        finally:
            ScratchCard.query.filter_by(school_id=school_id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter_by(student_enrollment_id=enr_move.id).delete(synchronize_session=False)
            StudentEnrollment.query.filter_by(id=enr_move.id).delete(synchronize_session=False)
            Student.query.filter_by(id=s_move.id).delete(synchronize_session=False)
            SchoolClass.query.filter(
                SchoolClass.id.in_([cls_src.id, cls_dst.id])
            ).delete(synchronize_session=False)
            db.session.commit()


if __name__ == "__main__":
    unittest.main()


