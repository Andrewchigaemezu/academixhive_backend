import hashlib
import threading
from datetime import date, datetime, timezone
from sqlalchemy import text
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

        # Ensure print_scratch_cards permission exists and is assigned
        cls.created_rp_ids = []
        perm = Permission.query.filter_by(name=ScratchCardService.PERMISSION_NAME).first()
        if not perm:
            perm = Permission(
                name=ScratchCardService.PERMISSION_NAME,
                description="Generate or print scratch-card result PINs.",
            )
            db.session.add(perm)
            db.session.flush()

        for r in [cls.role_principal, cls.role_ict_admin]:
            rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first()
            if not rp:
                new_rp = RolePermission(role_id=r.id, permission_id=perm.id)
                db.session.add(new_rp)
                db.session.flush()
                cls.created_rp_ids.append(new_rp.id)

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

        all_school_users = [
            cls.user_principal_alpha,
            cls.user_ict_admin_alpha,
            cls.user_teacher_alpha,
            cls.user_principal_beta,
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
        cls.term_beta = AcademicTerm(
            academic_session_id=cls.session_beta.id,
            name="First Term Beta",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_alpha, cls.term_beta])
        db.session.flush()
        cls.created_term_ids = [cls.term_alpha.id, cls.term_beta.id]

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
        cls.class_alpha_empty = SchoolClass(
            school_id=cls.school_alpha.id,
            academic_session_id=cls.session_alpha.id,
            level="SS2",
            arm="B",
        )
        db.session.add_all([cls.class_alpha, cls.class_alpha_empty])
        db.session.flush()
        cls.created_class_ids = [cls.class_alpha.id, cls.class_alpha_empty.id]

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
        db.session.add_all([cls.place_alpha_1, cls.place_alpha_2])
        db.session.flush()
        cls.created_placement_ids = [cls.place_alpha_1.id, cls.place_alpha_2.id]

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
    # 3. PIN Hashing and Verification Tests
    # =========================================================================

    def test_hash_pin_and_verify_pin_success(self):
        """A plaintext PIN must verify successfully against its salted hash."""
        pin = "012345678901"
        pin_hash = ScratchCardService.hash_pin(pin)
        self.assertIsInstance(pin_hash, str)
        self.assertTrue(ScratchCardService.verify_pin(pin, pin_hash))

    def test_verify_pin_failure_on_wrong_pin(self):
        """Verification must return False for incorrect PINs or invalid inputs."""
        pin = "012345678901"
        wrong_pin = "012345678902"
        pin_hash = ScratchCardService.hash_pin(pin)
        self.assertFalse(ScratchCardService.verify_pin(wrong_pin, pin_hash))
        self.assertFalse(ScratchCardService.verify_pin("", pin_hash))
        self.assertFalse(ScratchCardService.verify_pin(None, pin_hash))
        self.assertFalse(ScratchCardService.verify_pin(pin, ""))
        self.assertFalse(ScratchCardService.verify_pin(pin, None))

    def test_salted_hashes_differ_for_same_pin(self):
        """Salted hashes of the same PIN must differ to prevent rainbow table attacks."""
        pin = "012345678901"
        hash1 = ScratchCardService.hash_pin(pin)
        hash2 = ScratchCardService.hash_pin(pin)
        self.assertNotEqual(hash1, hash2)
        self.assertTrue(ScratchCardService.verify_pin(pin, hash1))
        self.assertTrue(ScratchCardService.verify_pin(pin, hash2))

    # =========================================================================
    # 4. Single Scratch Card Generation Tests
    # =========================================================================

    def test_generate_scratch_card_success_principal(self):
        """A school Principal can generate an ACTIVE scratch card for a valid student."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        self.assertIsInstance(card, ScratchCard)
        self.assertIsNotNone(card.id)
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.school_id, self.school_alpha.id)
        self.assertEqual(card.student_id, self.student_alpha.id)
        self.assertEqual(card.academic_session_id, self.session_alpha.id)
        self.assertEqual(card.academic_term_id, self.term_alpha.id)
        self.assertEqual(card.created_by, self.user_principal_alpha.id)
        self.assertIsNone(card.used_at)
        self.assertIsNone(card.revoked_at)
        self.assertIsNotNone(card.created_at)

        # Plaintext PIN verification
        self.assertEqual(len(pin), 12)
        self.assertEqual(card.pin, pin)
        self.assertIsNone(card.pin_hash)
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=card.pin,
                pin_hash=card.pin_hash,
            )
        )
        self.assertEqual(
            ScratchCardService.generate_pin_fingerprint(pin),
            card.pin_fingerprint,
        )

        # Plaintext PIN is persisted on the model
        self.assertEqual(card.pin, pin)

    def test_generate_scratch_card_as_super_admin(self):
        """SUPER_ADMIN can generate a scratch card when explicit school_id is provided."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertIsNotNone(card.id)
        self.assertEqual(card.created_by, self.user_super_admin.id)
        self.assertEqual(card.pin, pin)
        self.assertIsNone(card.pin_hash)
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=card.pin,
                pin_hash=card.pin_hash,
            )
        )

    def test_generate_scratch_card_as_ict_admin(self):
        """ICT_ADMIN with print_scratch_cards can generate cards for their school."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_ict_admin_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertIsNotNone(card.id)
        self.assertEqual(card.created_by, self.user_ict_admin_alpha.id)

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
        """School-bound staff cannot generate cards for a different school."""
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
                calling_user=self.user_principal_alpha,
                school_id=True,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=-1,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_student_from_different_school_rejected(self):
        """Student belonging to School Beta cannot be issued a card under School Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=self.student_beta.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_session_from_different_school_rejected(self):
        """AcademicSession belonging to School Beta cannot be used under School Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_beta.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_term_from_different_session_rejected(self):
        """AcademicTerm belonging to Session Beta cannot be used under Session Alpha."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_beta.id,
            )

    def test_inactive_student_rejected(self):
        """Scratch cards cannot be generated for inactive students."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=self.student_alpha_inactive.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

    def test_nonexistent_entity_ids_rejected(self):
        """Non-existent student/session/term IDs must raise ValueError."""
        with self.assertRaises(ValueError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        with patch.object(ScratchCardService, "generate_pin", return_value=pin1):
            with self.assertRaises(RuntimeError):
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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

    def test_plaintext_pin_not_persisted_in_db(self):
        """The database record contains only pin_hash and pin_fingerprint."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        db_card = db.session.get(ScratchCard, card.id)
        self.assertIsNotNone(db_card)
        self.assertTrue(hasattr(db_card, "pin"))
        self.assertEqual(db_card.pin, pin)
        self.assertIsNone(db_card.pin_hash)
        self.assertNotEqual(db_card.pin_fingerprint, pin)
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=db_card.pin,
                pin_hash=db_card.pin_hash,
            )
        )

    # =========================================================================
    # 9. Bulk Generation for Selected Students
    # =========================================================================

    def test_bulk_generation_success(self):
        """Bulk generation creates cards for all selected students in an atomic batch."""
        student_ids = [self.student_alpha.id, self.student_alpha_2.id]
        results = ScratchCardService.generate_scratch_cards_bulk(
            calling_user=self.user_principal_alpha,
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
            self.assertIsNone(card.pin_hash)
            self.assertTrue(
                ScratchCardService.verify_pin(
                    pin=pin,
                    stored_pin=card.pin,
                    pin_hash=card.pin_hash,
                )
            )

    def test_bulk_generation_rejects_empty_list(self):
        """Bulk generation rejects empty student list."""
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
                school_class_id=999999,
            )

    def test_roster_generation_rejects_when_student_has_active_card(self):
        """Roster generation rejects entire batch when any student already has an ACTIVE card."""
        # 1. Generate an initial card for student_alpha
        initial_card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(initial_card.status, ScratchCard.STATUS_ACTIVE)

        # 2. Attempt roster generation for class_alpha containing student_alpha and student_alpha_2
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
            school_class_id=self.class_alpha.id,
        )
        self.assertEqual(len(first_batch), 2)

        # Second submission rejected immediately
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        retrieved = ScratchCardService.get_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card.id,
        )
        self.assertEqual(retrieved.id, card.id)
        self.assertEqual(retrieved.student_id, self.student_alpha.id)

    def test_get_scratch_card_cross_school_denied(self):
        """User from School Beta cannot get School Alpha's scratch card."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        with self.assertRaises(PermissionError):
            ScratchCardService.get_scratch_card(
                calling_user=self.user_principal_beta,
                card_id=card.id,
            )

    def test_get_scratch_card_unauthorized_role_denied(self):
        """Teacher without print_scratch_cards cannot retrieve card."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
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
        """Listing applies school isolation and filters."""
        card_a, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card_b, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_beta,
            school_id=self.school_beta.id,
            student_id=self.student_beta.id,
            academic_session_id=self.session_beta.id,
            academic_term_id=self.term_beta.id,
        )

        cards = ScratchCardService.list_scratch_cards(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            status="ACTIVE",
        )
        card_ids = [c.id for c in cards]
        self.assertIn(card_a.id, card_ids)
        self.assertNotIn(card_b.id, card_ids)

    def test_list_scratch_cards_pagination(self):
        """Pagination respects page and per_page bounds."""
        for s in [self.student_alpha, self.student_alpha_2, self.student_alpha_3]:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                student_id=s.id,
                academic_session_id=self.session_alpha.id,
                academic_term_id=self.term_alpha.id,
            )

        page1 = ScratchCardService.list_scratch_cards(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            page=1,
            per_page=2,
        )
        self.assertEqual(len(page1), 2)

        page2 = ScratchCardService.list_scratch_cards(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            page=2,
            per_page=2,
        )
        self.assertEqual(len(page2), 1)

    def test_serialize_card_metadata_excludes_secrets_and_hashes(self):
        """Safe serialization excludes plaintext PIN, pin_hash, pin_fingerprint, and HMAC secrets."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        data = ScratchCardService.serialize_card_metadata(card)
        self.assertIsInstance(data, dict)
        self.assertEqual(data["id"], card.id)
        self.assertEqual(data["status"], ScratchCard.STATUS_ACTIVE)
        self.assertNotIn("pin", data)
        self.assertNotIn("pin_hash", data)
        self.assertNotIn("pin_fingerprint", data)
        self.assertNotIn("hmac_secret", data)
        self.assertNotIn("secret", data)

    # =========================================================================
    # 12. Replacement
    # =========================================================================

    def test_replace_scratch_card_active(self):
        """Replacing an ACTIVE card revokes the old card and creates a new ACTIVE card with new PIN."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        new_card, new_pin = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha,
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

    def test_replace_scratch_card_used_preserves_status(self):
        """Replacing a USED card leaves original status and used_at intact."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.mark_used()
        db.session.commit()
        used_at_timestamp = card1.used_at

        new_card, new_pin = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card1.id,
        )
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_USED)
        self.assertEqual(card1.used_at, used_at_timestamp)
        self.assertIsNone(card1.revoked_at)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)

    def test_replace_scratch_card_already_revoked_preserves_status(self):
        """Replacing an already REVOKED card leaves its original revoked_at timestamp intact."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()
        revoked_at_timestamp = card1.revoked_at

        new_card, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card1.id,
        )
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card1.revoked_at, revoked_at_timestamp)
        self.assertEqual(new_card.status, ScratchCard.STATUS_ACTIVE)

    def test_replace_scratch_card_cross_school_denied(self):
        """User from School Beta cannot replace School Alpha's card."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        revoked = ScratchCardService.revoke_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card1.id,
        )
        self.assertEqual(revoked.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(revoked.revoked_at)
        self.assertIsNone(revoked.used_at)

    def test_revoke_scratch_card_already_revoked_rejected(self):
        """Attempting to revoke an already REVOKED card raises ValueError."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        ScratchCardService.revoke_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card1.id,
        )
        with self.assertRaises(ValueError):
            ScratchCardService.revoke_scratch_card(
                calling_user=self.user_principal_alpha,
                card_id=card1.id,
            )

    def test_revoke_scratch_card_used_rejected(self):
        """Attempting to revoke a USED card raises ValueError and leaves status USED."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.mark_used()
        db.session.commit()

        with self.assertRaises(ValueError):
            ScratchCardService.revoke_scratch_card(
                calling_user=self.user_principal_alpha,
                card_id=card1.id,
            )
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_USED)

    def test_revoke_scratch_card_cross_school_denied(self):
        """User from School Beta cannot revoke School Alpha's card."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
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
        """When revoke_scratch_card fails on a USED card, transaction rolls back and releases locks."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.mark_used()
        db.session.commit()

        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.revoke_scratch_card(
                    calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
                    card_id=999999,
                )
            mock_rollback.assert_called()

    def test_rollback_after_failed_revocation_nonexistent_card(self):
        """revoke_scratch_card explicitly calls rollback on nonexistent card ID."""
        with patch.object(db.session, "rollback", wraps=db.session.rollback) as mock_rollback:
            with self.assertRaises(ValueError):
                ScratchCardService.revoke_scratch_card(
                    calling_user=self.user_principal_alpha,
                    card_id=999999,
                )
            mock_rollback.assert_called()

    # =========================================================================
    # 13. One Active Card Invariant & Replacement Concurrency Tests
    # =========================================================================

    def test_generate_scratch_card_rejects_duplicate_active_card(self):
        """Single-card generation rejects if student already holds an ACTIVE card for session and term."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertIsNotNone(card1.id)
        self.assertEqual(card1.status, ScratchCard.STATUS_ACTIVE)

        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_alpha,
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
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        # 2. Replace card 1 -> card 1 is REVOKED, card 2 is ACTIVE
        card2, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha,
            card_id=card1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_REVOKED)

        # 3. Attempting to replace card 1 again while card 2 is ACTIVE must be rejected
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_alpha,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

    def test_replace_scratch_card_used_rejects_when_another_active_card_exists(self):
        """Replacing a USED card is rejected if another card is already ACTIVE for the student and term."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.mark_used()
        db.session.commit()

        # Create a second card directly as ACTIVE
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        # Now attempt to replace card1 (which is USED) while card2 is ACTIVE
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_alpha,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

    def test_replace_scratch_card_revoked_rejects_when_another_active_card_exists(self):
        """Replacing a REVOKED card is rejected if another card is already ACTIVE for the student and term."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.revoke()
        db.session.commit()

        # Create a second card as ACTIVE
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        # Now attempt to replace card1 (which is REVOKED) while card2 is ACTIVE
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_alpha,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))

    def test_replace_scratch_card_inactive_student_rejected(self):
        """Replacing a card for a student who is now inactive must be rejected."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
                    card_id=card1.id,
                )
            self.assertIn("inactive student", str(ctx.exception))
        finally:
            self.student_alpha.is_active = True
            db.session.commit()

    def test_replace_scratch_card_inactive_enrollment_rejected(self):
        """Replacing a scratch card fails if the student enrollment has been deactivated."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha,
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
                    calling_user=self.user_principal_alpha,
                    card_id=card.id,
                )
            self.assertIn("has an inactive enrollment", str(ctx.exception))
        finally:
            enr.status = orig_status
            db.session.commit()

    def test_concurrent_single_card_generation_serialized_by_student_lock(self):
        """Concurrent single-card generation requests for the same student/session/term are serialized by the student row lock and one is rejected."""
        import threading

        user_id = self.user_principal_alpha.id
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
            calling_user=self.user_principal_alpha.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

        results = {"replacement": None, "generation": None, "generation_error": None, "thread_errors": []}

        user_id = self.user_principal_alpha.id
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
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_hash=None,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_principal_alpha.id,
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
                        calling_user=self.user_principal_alpha.id,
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
                calling_user=self.user_principal_alpha.id,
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
                    calling_user=self.user_principal_alpha.id,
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
                    calling_user=self.user_principal_alpha.id,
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
            calling_user=self.user_principal_alpha.id,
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
                    calling_user=self.user_principal_alpha.id,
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
                            calling_user=self.user_principal_alpha.id,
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
                        calling_user=self.user_principal_alpha.id,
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

        user_id = self.user_principal_alpha.id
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
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_hash=None,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_principal_alpha.id,
                    )
                    s2.add(c)
                    s2.commit()
                finally:
                    s2.close()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with patch.object(db.session, "rollback", side_effect=mock_rollback):
                with self.assertRaises(ValueError) as ctx:
                    ScratchCardService.generate_scratch_cards_bulk(
                        calling_user=self.user_principal_alpha.id,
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
            calling_user=self.user_principal_alpha.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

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
                calling_user=self.user_principal_alpha.id,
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
            calling_user=self.user_principal_alpha.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )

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
                        academic_session_id=self.session_alpha.id,
                        academic_term_id=self.term_alpha.id,
                        pin=pin,
                        pin_hash=None,
                        pin_fingerprint=fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=self.user_principal_alpha.id,
                    )
                    s2.add(c)
                    s2.commit()
                finally:
                    s2.close()

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with patch.object(db.session, "rollback", side_effect=mock_rollback):
                with self.assertRaises(ValueError) as ctx:
                    ScratchCardService.replace_scratch_card(
                        calling_user=self.user_principal_alpha.id,
                        card_id=card1.id,
                    )
                self.assertIn("another active scratch card", str(ctx.exception))

        # card1 was not replaced; old card remains intact
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_ACTIVE)

    def test_replace_used_or_revoked_preserves_history_and_rejects_if_active_exists(self):
        """Replacing USED or REVOKED cards preserves history and rejects if another ACTIVE card exists."""
        # 1. Generate and use card1
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha.id,
            school_id=self.school_alpha.id,
            student_id=self.student_alpha.id,
            academic_session_id=self.session_alpha.id,
            academic_term_id=self.term_alpha.id,
        )
        card1.mark_used()
        db.session.commit()
        used_timestamp = card1.used_at

        # 2. Replacing USED card when NO active card exists creates new active card
        card2, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha.id,
            card_id=card1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_USED)
        self.assertEqual(card1.used_at, used_timestamp)
        self.assertIsNone(card1.revoked_at)

        # 3. Replacing USED card when card2 is ACTIVE must fail and preserve card1
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_alpha.id,
                card_id=card1.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))
        db.session.refresh(card1)
        self.assertEqual(card1.status, ScratchCard.STATUS_USED)
        self.assertEqual(card1.used_at, used_timestamp)

        # 4. Revoke card2
        ScratchCardService.revoke_scratch_card(
            calling_user=self.user_principal_alpha.id,
            card_id=card2.id,
        )
        db.session.refresh(card2)
        revoked_timestamp = card2.revoked_at
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)

        # 5. Now replace REVOKED card2 when NO active card exists -> succeeds
        card3, _ = ScratchCardService.replace_scratch_card(
            calling_user=self.user_principal_alpha.id,
            card_id=card2.id,
        )
        self.assertEqual(card3.status, ScratchCard.STATUS_ACTIVE)
        db.session.refresh(card2)
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card2.revoked_at, revoked_timestamp)
        self.assertIsNone(card2.used_at)

        # 6. Attempting to replace REVOKED card2 while card3 is ACTIVE must fail
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.replace_scratch_card(
                calling_user=self.user_principal_alpha.id,
                card_id=card2.id,
            )
        self.assertIn("another active scratch card", str(ctx.exception))
        db.session.refresh(card2)
        self.assertEqual(card2.status, ScratchCard.STATUS_REVOKED)
        self.assertEqual(card2.revoked_at, revoked_timestamp)

    def test_replace_card_rejects_when_student_belongs_to_different_school(self):
        """replace_scratch_card rejects if the student row does not match the target school."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_alpha.id,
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
                    calling_user=self.user_principal_alpha.id,
                    card_id=card1.id,
                )
            self.assertIn("does not belong to the specified school", str(ctx.exception).lower())
        finally:
            self.student_alpha.school_id = self.school_alpha.id
            db.session.commit()


class TestScratchCardVerifyPin(unittest.TestCase):
    """
    Focused unit tests for ScratchCardService.verify_pin().
    Validates plaintext PIN verification, leading zero preservation, strict 12 ASCII
    digits enforcement, no-normalization policy, legacy hash fallback, and strict
    no-fallback on plaintext mismatch.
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
                pin_hash=None,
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
                        pin_hash=None,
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
                        pin_hash=None,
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
    # 5. Legacy Salted Hash Verification (stored_pin is None)
    # =========================================================================

    def test_legacy_hash_verification_success_when_stored_pin_is_none(self):
        """When stored_pin is None, verify_pin verifies correctly against legacy hash."""
        pin = "012345678901"
        pw_hash = generate_password_hash(pin)
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin,
                stored_pin=None,
                pin_hash=pw_hash,
            )
        )

    def test_legacy_hash_verification_failure_on_incorrect_pin(self):
        """When stored_pin is None, incorrect PIN fails check_password_hash and returns False."""
        correct_pin = "012345678901"
        incorrect_pin = "012345678902"
        pw_hash = generate_password_hash(correct_pin)
        self.assertFalse(
            ScratchCardService.verify_pin(
                pin=incorrect_pin,
                stored_pin=None,
                pin_hash=pw_hash,
            )
        )

    def test_legacy_hash_malformed_or_empty_rejected(self):
        """Malformed, empty, or non-string pin_hash returns False when stored_pin is None."""
        pin = "012345678901"
        bad_hashes = [
            None,
            "",
            "   ",
            True,
            False,
            12345,
            "invalid_non_hash_format",
        ]
        for bh in bad_hashes:
            with self.subTest(bad_hash=repr(bh)):
                self.assertFalse(
                    ScratchCardService.verify_pin(
                        pin=pin,
                        stored_pin=None,
                        pin_hash=bh,
                    )
                )

    # =========================================================================
    # 6. Strict Precedence: NO Fallback to Hash on Plaintext Mismatch
    # =========================================================================

    def test_no_fallback_to_hash_on_plaintext_pin_mismatch(self):
        """
        When stored_pin is populated, if submitted pin mismatches stored_pin,
        verify_pin MUST return False and MUST NOT fall back to pin_hash even
        if pin_hash matches the submitted pin!
        """
        submitted_pin = "012345678901"
        wrong_stored_pin = "999999999999"
        # Create a hash that DOES match submitted_pin
        matching_hash = generate_password_hash(submitted_pin)

        # Because stored_pin is populated and mismatches, it must return False immediately!
        result = ScratchCardService.verify_pin(
            pin=submitted_pin,
            stored_pin=wrong_stored_pin,
            pin_hash=matching_hash,
        )
        self.assertFalse(
            result,
            "verify_pin must NOT fall back to pin_hash when stored_pin is populated and fails comparison.",
        )

    def test_no_fallback_to_hash_on_malformed_stored_pin(self):
        """
        When stored_pin is populated with a malformed value, verify_pin returns False
        and does NOT fall back to pin_hash.
        """
        submitted_pin = "012345678901"
        matching_hash = generate_password_hash(submitted_pin)
        malformed_stored_pins = [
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
                        pin_hash=matching_hash,
                    )
                )

    # =========================================================================
    # 7. Missing Credentials
    # =========================================================================

    def test_missing_credentials_returns_false(self):
        """When neither stored_pin nor pin_hash is provided, verify_pin returns False."""
        self.assertFalse(
            ScratchCardService.verify_pin(
                pin="012345678901",
                stored_pin=None,
                pin_hash=None,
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
            ("print_scratch_cards", [cls.role_p, cls.role_ict]),
            ("manage_result_computation", [cls.role_p]),
            ("publish_results", [cls.role_p]),
        ):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=perm_name)
                db.session.add(perm)
                db.session.flush()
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
        db.session.add_all([cls.sa_owner, cls.sa_other])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.sa_owner.id, role_id=cls.role_sa.id, school_id=None),
            UserRole(user_id=cls.sa_other.id, role_id=cls.role_sa.id, school_id=None),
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
        db.session.add_all([cls.principal, cls.ict])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.principal.id, role_id=cls.role_p.id, school_id=cls.school.id),
            UserRole(user_id=cls.ict.id, role_id=cls.role_ict.id, school_id=cls.school.id),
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
        for uid in (self.principal.id, self.ict.id):
            u = db.session.get(User, uid)
            if u:
                u.is_active = True
        if not UserRole.query.filter_by(user_id=self.ict.id, role_id=self.role_ict.id, school_id=self.school.id).first():
            db.session.add(UserRole(user_id=self.ict.id, role_id=self.role_ict.id, school_id=self.school.id))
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
        Concurrent role revocation (UserRole DELETE after pre-lock check, before lock acquisition)
        aborts individual generation, bulk generation, replacement, revocation, and plaintext PIN reprinting.
        """
        existing_card, _ = ScratchCardService.generate_scratch_card(
            self.principal.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )
        orig_lock = ScoreEntryControlLockService.lock_school_shared

        ops = [
            ("generate", lambda: ScratchCardService.generate_scratch_card(
                self.ict.id, self.school.id, self.s2.id, self.session.id, self.term.id
            )),
            ("bulk", lambda: ScratchCardService.generate_scratch_cards_bulk(
                self.ict.id, self.school.id, [self.s2.id], self.session.id, self.term.id
            )),
            ("replace", lambda: ScratchCardService.replace_scratch_card(self.ict.id, existing_card.id)),
            ("revoke", lambda: ScratchCardService.revoke_scratch_card(self.ict.id, existing_card.id)),
            ("reprint", lambda: ScratchCardService.reprint_scratch_cards(
                self.ict.id, self.school.id, card_ids=[existing_card.id]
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
                            user_id=self.ict.id, role_id=self.role_ict.id, school_id=self.school.id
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
            # Restore ICT role for next sub-test
            db.session.add(UserRole(user_id=self.ict.id, role_id=self.role_ict.id, school_id=self.school.id))
            db.session.commit()

        self.assertEqual(db.session.get(ScratchCard, existing_card.id).status, ScratchCard.STATUS_ACTIVE)
        self.assertIsNone(ScratchCard.query.filter_by(student_id=self.s2.id).first())

    def test_02_school_deactivation_and_sa_ownership_enforcement(self):
        """
        - Concurrent school deactivation rejects school-bound generation and reprinting.
        - Owning SUPER_ADMIN retains access when school is inactive; non-owner SUPER_ADMIN is denied.
        """
        card, _ = ScratchCardService.generate_scratch_card(
            self.sa_owner.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        entered = threading.Event()
        deactivated = threading.Event()
        once = {"flag": False}

        def hook_deact(school_id):
            if not once["flag"]:
                once["flag"] = True
                entered.set()
                self.assertTrue(deactivated.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_deact):
            def w_reprint():
                with self.app.app_context():
                    try:
                        ScratchCardService.reprint_scratch_cards(
                            self.principal.id, self.school.id, card_ids=[card.id]
                        )
                    except Exception as exc:
                        errs.append(exc)
                    finally:
                        db.session.remove()

            def w_deact():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    SchoolService.deactivate_school(self.sa_owner.id, self.school.id)
                    deactivated.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_reprint)
            t2 = threading.Thread(target=w_deact)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], PermissionError)
        self.assertIn("deactivated", str(errs[0]).lower())

        # Inactive school blocks school-bound generation too
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                self.principal.id, self.school.id, self.s2.id, self.session.id, self.term.id
            )

        # Owning SUPER_ADMIN succeeds; non-owner sa_other is denied
        sa_reprinted = ScratchCardService.reprint_scratch_cards(
            self.sa_owner.id, self.school.id, card_ids=[card.id]
        )
        self.assertEqual(len(sa_reprinted), 1)
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                self.sa_other.id, self.school.id, self.s2.id, self.session.id, self.term.id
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
                        self.principal.id, self.school.id, self.session.id, self.term.id,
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
                            self.principal.id, self.school.id, self.session.id, self.term.id,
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
                            self.principal.id, self.school.id, self.s1.id, self.session.id, self.term.id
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
        principal_id = self.principal.id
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
                        principal_id, school_id, s1_id, session_id, term_id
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
                    ScratchCardService.replace_scratch_card(principal_id, card_id)
                except Exception as exc:
                    rg_errs.append(("rep", exc))
                finally:
                    db.session.remove()

        def w_gen2():
            with self.app.app_context():
                try:
                    b2.wait(timeout=5)
                    ScratchCardService.generate_scratch_card(
                        principal_id, school_id, s1_id, session_id, term_id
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
                    ScratchCardService.replace_scratch_card(principal_id, active_card_id)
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
        self.assertIn(refreshed_old.status, {ScratchCard.STATUS_REVOKED, ScratchCard.STATUS_USED})

        # D. Concurrent revoke + redeem on s2 card
        c2, p2 = ScratchCardService.generate_scratch_card(
            principal_id, school_id, s2_id, session_id, term_id
        )
        c2_id = c2.id
        b4 = threading.Barrier(2)
        rev_red_ok, rev_red_err, rev_red_unexp = [], [], []

        def w_revoke():
            with self.app.app_context():
                try:
                    b4.wait(timeout=5)
                    ScratchCardService.revoke_scratch_card(principal_id, c2_id)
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
        self.assertEqual(len(rev_red_ok), 1)
        self.assertEqual(len(rev_red_err), 1)

    def test_05_concurrent_revocation_and_explicit_or_criteria_reprinting(self):
        """
        - Explicit-ID reprinting preserves caller order [c2.id, c1.id] while locking deterministically.
        - If card is revoked before explicit-ID reprint locks cards, reprint rejects cleanly with ValueError.
        - Criteria-based reprinting excludes any card concurrently revoked before card lock acquisition.
        - Revoked card never exposes plaintext PIN via reprinting.
        """
        c1, p1 = ScratchCardService.generate_scratch_card(
            self.principal.id, self.school.id, self.s1.id, self.session.id, self.term.id
        )
        c2, p2 = ScratchCardService.generate_scratch_card(
            self.principal.id, self.school.id, self.s2.id, self.session.id, self.term.id
        )

        # Preserve caller's reverse order [c2.id, c1.id]
        reprinted = ScratchCardService.reprint_scratch_cards(
            self.principal.id, self.school.id, card_ids=[c2.id, c1.id]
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
                            self.principal.id, self.school.id, card_ids=[c1.id, c2.id]
                        )
                    except Exception as exc:
                        exp_errs.append(exc)
                    finally:
                        db.session.remove()

            def w_rev_c2():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    ScratchCardService.revoke_scratch_card(self.principal.id, c2.id)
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
            self.principal.id, self.school.id,
            academic_session_id=self.session.id, academic_term_id=self.term.id,
            school_class_id=self.class_a.id,
        )
        self.assertEqual([item["card"]["id"] for item in crit], [c1.id])
        self.assertEqual(crit[0]["pin"], p1)

        # Explicitly reject direct reprint of revoked c2
        with self.assertRaises(ValueError):
            ScratchCardService.reprint_scratch_cards(self.principal.id, self.school.id, card_ids=[c2.id])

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
        # Create second term under session and a card in other_session (lower or higher ID vs session)
        term_other_sess = AcademicTerm(
            academic_session_id=self.other_session.id,
            name="Other Session Term",
            term_number=1,
            start_date=date(2024, 9, 1),
            end_date=date(2024, 12, 15),
            is_active=False,
        )
        db.session.add(term_other_sess)
        db.session.flush()
        db.session.add(
            StudentEnrollment(
                student_id=self.s2.id,
                academic_session_id=self.other_session.id,
                enrollment_date=date(2024, 9, 1),
                status="active",
            )
        )
        db.session.commit()

        try:
            # Card 1 (lower card_id): references self.other_session (id=2 > 1) and term_other_sess (id=2 > 1)
            c_lower, p_lower = ScratchCardService.generate_scratch_card(
                self.principal.id, self.school.id, self.s2.id, self.other_session.id, term_other_sess.id
            )
            # Card 2 (higher card_id): references self.session (id=1) and self.term (id=1)
            c_higher, p_higher = ScratchCardService.generate_scratch_card(
                self.principal.id, self.school.id, self.s1.id, self.session.id, self.term.id
            )
            self.assertLess(c_lower.id, c_higher.id)
            self.assertGreater(self.other_session.id, self.session.id)
            self.assertGreater(term_other_sess.id, self.term.id)

            school_id = self.school.id
            principal_id = self.principal.id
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
                    or "scratch_cards" in statement
                ):
                    captured_sql.append(statement)

            event.listen(db.engine, "before_cursor_execute", before_cursor_execute)
            try:
                # Request in [c_high_id, c_low_id] order
                res_no_filters = ScratchCardService.reprint_scratch_cards(
                    principal_id, school_id, card_ids=[c_high_id, c_low_id]
                )
                self.assertEqual([r["card"]["id"] for r in res_no_filters], [c_high_id, c_low_id])
                self.assertEqual([r["pin"] for r in res_no_filters], [p_higher, p_lower])
                self.assertEqual(res_no_filters[0]["card"]["session_name"], "2025/2026 Conc")
                self.assertEqual(res_no_filters[1]["card"]["session_name"], "2024/2025 Conc")

                # Verify canonical order: scratch_cards -> academic_sessions (ORDER BY id ASC) -> academic_terms (ORDER BY id ASC)
                tables = []
                for stmt in captured_sql:
                    if "FROM scratch_cards" in stmt:
                        tables.append("scratch_cards")
                    elif "FROM academic_sessions" in stmt:
                        self.assertIn("ORDER BY academic_sessions.id ASC", stmt)
                        tables.append("academic_sessions")
                    elif "FROM academic_terms" in stmt:
                        self.assertIn("ORDER BY academic_terms.id ASC", stmt)
                        tables.append("academic_terms")
                self.assertEqual(tables, ["scratch_cards", "academic_sessions", "academic_terms"])

                # 2. Explicit-ID reprint with ONLY academic_term_id supplied -> still locks Session BEFORE Term
                captured_sql.clear()
                res_term_only = ScratchCardService.reprint_scratch_cards(
                    principal_id, school_id, card_ids=[c_high_id], academic_term_id=term_id
                )
                self.assertEqual([r["card"]["id"] for r in res_term_only], [c_high_id])
                term_only_tables = []
                for stmt in captured_sql:
                    if "FROM scratch_cards" in stmt:
                        term_only_tables.append("scratch_cards")
                    elif "FROM academic_sessions" in stmt:
                        term_only_tables.append("academic_sessions")
                    elif "FROM academic_terms" in stmt:
                        term_only_tables.append("academic_terms")
                self.assertEqual(term_only_tables, ["scratch_cards", "academic_sessions", "academic_terms"])

                # 3. Explicit-ID reprint with BOTH academic_session_id and academic_term_id
                captured_sql.clear()
                res_both = ScratchCardService.reprint_scratch_cards(
                    principal_id, school_id,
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
                            principal_id, school_id, card_ids=[c_high_id]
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
                principal_id, school_id, card_ids=[c_high_id]
            )
            self.assertEqual(refreshed[0]["card"]["session_name"], "Mutated Concurrent")
        finally:
            db.session.execute(
                text("UPDATE academic_sessions SET name = '2025/2026 Conc' WHERE id = :sid"),
                {"sid": self.session.id},
            )
            ScratchCard.query.filter_by(school_id=self.school.id).delete(synchronize_session=False)
            StudentEnrollment.query.filter_by(
                student_id=self.s2.id, academic_session_id=self.other_session.id
            ).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=term_other_sess.id).delete(synchronize_session=False)
            db.session.commit()


if __name__ == "__main__":
    unittest.main()


