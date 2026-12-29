import hashlib
import threading
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.registration_service import RegistrationService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestRegistrationService(unittest.TestCase):
    """
    PostgreSQL-backed tests for RegistrationService covering:
    - Inactive-school blocking in start_registration() and complete_registration()
      (including concurrent deactivation races)
    - Global email uniqueness enforcement, IntegrityError translation for users_email_key,
      and preservation of unrelated IntegrityErrors
    - Optional phone validation, trimming, empty-string normalization, and type rejection
    - Atomic bundling of VerificationCode consumption, User creation, and TEACHER UserRole assignment
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_reg_svc")

        hashed_pw = generate_password_hash("SecureRegPass123!")
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not cls.role_super_admin or not cls.role_teacher:
            raise RuntimeError("Required roles are missing from test schema.")

        cls.sa = User(
            full_name="Reg Super Admin",
            email="sa_reg_svc@test.com",
            phone="08071000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add(cls.sa)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.sa.id, role_id=cls.role_super_admin.id, school_id=None))

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-REGA",
            code_hash=hashlib.sha256(b"REG_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-REGB",
            code_hash=hashlib.sha256(b"REG_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Reg School Alpha",
            email="school_a_reg@test.com",
            phone="08072000001",
            address="1 Reg Road",
            owner_id=cls.sa.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Reg School Beta",
            email="school_b_reg@test.com",
            phone="08072000002",
            address="2 Reg Road",
            owner_id=cls.sa.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.commit()

        cls.sa_id = cls.sa.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(VerificationCode).delete(synchronize_session=False)
            db.session.query(UserRole).filter(UserRole.user_id != self.sa_id).delete(synchronize_session=False)
            db.session.query(User).filter(User.id != self.sa_id).delete(synchronize_session=False)
            for sid in (self.school_a_id, self.school_b_id):
                sc = db.session.get(School, sid)
                if sc and not sc.is_active:
                    sc.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def test_01_inactive_school_blocks_start_and_complete_registration_and_deactivation_race(self):
        """
        - Inactive school raises ValueError in both start_registration() and complete_registration().
        - Concurrent deactivation between pre-call and lock_school_shared aborts registration.
        """
        code = RegistrationService.start_registration(self.school_a_id, "Teacher1@Test.com")

        SchoolService.deactivate_school(self.sa_id, self.school_a_id)
        try:
            with self.assertRaises(ValueError) as ctx_start:
                RegistrationService.start_registration(self.school_a_id, "another@test.com")
            self.assertIn("inactive", str(ctx_start.exception).lower())

            with self.assertRaises(ValueError) as ctx_complete:
                RegistrationService.complete_registration(
                    school_id=self.school_a_id,
                    email="teacher1@test.com",
                    code=code,
                    password="ValidPassword123!",
                    full_name="Ada Obi",
                )
            self.assertIn("inactive", str(ctx_complete.exception).lower())
            # Verification code must remain unconsumed
            vc = VerificationCode.query.filter_by(email="teacher1@test.com").first()
            self.assertIsNotNone(vc)
            self.assertIsNone(vc.used_at)
        finally:
            SchoolService.reactivate_school(self.sa_id, self.school_a_id)

        # Concurrent deactivation race on complete_registration
        entered = threading.Event()
        deactivated = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag = {"once": False}

        def hook_lock(school_id):
            if not flag["once"]:
                flag["once"] = True
                entered.set()
                self.assertTrue(deactivated.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
            def w_reg():
                with self.app.app_context():
                    try:
                        RegistrationService.complete_registration(
                            school_id=self.school_a_id,
                            email="teacher1@test.com",
                            code=code,
                            password="ValidPassword123!",
                            full_name="Ada Obi",
                        )
                    except Exception as exc:
                        errs.append(exc)

            def w_deact():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    SchoolService.deactivate_school(self.sa_id, self.school_a_id)
                    deactivated.set()

            t1 = threading.Thread(target=w_reg)
            t2 = threading.Thread(target=w_deact)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], ValueError)
        self.assertIn("inactive", str(errs[0]).lower())
        self.assertIsNone(User.query.filter_by(email="teacher1@test.com").first())

    def test_02_phone_validation_and_atomic_completion(self):
        """
        - Phone supports None, whitespace trimming, and empty-string -> None normalization.
        - Unsupported phone types raise ValueError without consuming the verification code.
        - Complete registration creates User (TEACHER role, active, hashed password) and marks code used atomically.
        """
        code = RegistrationService.start_registration(self.school_a_id, "  Phone.User@Test.com ")

        for bad_phone in (12345, True, ["0801234"], {"phone": "0801234"}):
            with self.assertRaises(ValueError):
                RegistrationService.complete_registration(
                    school_id=self.school_a_id,
                    email="phone.user@test.com",
                    code=code,
                    password="Password123!",
                    full_name="Phone User",
                    phone=bad_phone,
                )

        # Verification code still unconsumed after input validation rejection
        vc = VerificationCode.query.filter_by(email="phone.user@test.com").first()
        self.assertIsNotNone(vc)
        self.assertIsNone(vc.used_at)

        user_empty_phone = RegistrationService.complete_registration(
            school_id=self.school_a_id,
            email="phone.user@test.com",
            code=code,
            password="Password123!",
            full_name="  Phone User  ",
            phone="   ",
        )
        self.assertIsNone(user_empty_phone.phone)
        self.assertEqual(user_empty_phone.email, "phone.user@test.com")
        self.assertEqual(user_empty_phone.full_name, "Phone User")
        self.assertTrue(user_empty_phone.is_active)
        self.assertTrue(check_password_hash(user_empty_phone.password_hash, "Password123!"))

        db.session.expire_all()
        vc_after = db.session.get(VerificationCode, vc.id)
        self.assertIsNotNone(vc_after.used_at)
        role_link = UserRole.query.filter_by(
            user_id=user_empty_phone.id, school_id=self.school_a_id
        ).first()
        self.assertIsNotNone(role_link)
        self.assertEqual(role_link.role.name, "TEACHER")

        # Valid string phone is trimmed
        code2 = RegistrationService.start_registration(self.school_a_id, "trimmed@test.com")
        user_trimmed = RegistrationService.complete_registration(
            school_id=self.school_a_id,
            email="trimmed@test.com",
            code=code2,
            password="Password123!",
            full_name="Trimmed Phone User",
            phone="  +234-800-111-2222  ",
        )
        self.assertEqual(user_trimmed.phone, "+234-800-111-2222")

    def test_03_global_email_uniqueness_and_integrity_error_translation_and_atomic_rollback(self):
        """
        - Concurrent complete_registration across School A and School B for the same email
          allows at most one user via PostgreSQL users_email_key constraint, translating the
          conflict to ValueError and rolling back code consumption on the failing request.
        - Unrelated IntegrityErrors are preserved and still roll back code consumption.
        """
        code_a = RegistrationService.start_registration(self.school_a_id, "shared.race@test.com")
        code_b = RegistrationService.start_registration(self.school_b_id, "SHARED.RACE@TEST.COM")

        barrier = threading.Barrier(2)
        created = []
        errors = []

        def w_complete(sid, code_val):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    u = RegistrationService.complete_registration(
                        school_id=sid,
                        email="shared.race@test.com",
                        code=code_val,
                        password="Password123!",
                        full_name="Shared Email",
                    )
                    created.append((sid, u.id))
                except Exception as exc:
                    errors.append((sid, exc))
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_complete, args=(self.school_a_id, code_a))
        t2 = threading.Thread(target=w_complete, args=(self.school_b_id, code_b))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(created), 1)
        self.assertEqual(len(errors), 1)
        failed_sid, failed_exc = errors[0]
        self.assertIsInstance(failed_exc, ValueError)
        self.assertIn("already exists", str(failed_exc))

        # Failing branch's verification code must NOT be consumed after rollback
        db.session.expire_all()
        failed_vc = VerificationCode.query.filter_by(
            email="shared.race@test.com",
            school_id=failed_sid,
            purpose=VerificationPurpose.REGISTRATION.value,
        ).first()
        self.assertIsNotNone(failed_vc)
        self.assertIsNone(failed_vc.used_at)

        # Unrelated IntegrityError must be re-raised unchanged AND roll back code consumption
        code_other = RegistrationService.start_registration(self.school_a_id, "unrelated.ie@test.com")

        class FakeDiag:
            sqlstate = "23503"
            constraint_name = "users_school_id_fkey"

        class FakeOrig:
            pgcode = "23503"
            diag = FakeDiag()

        fk_exc = IntegrityError("INSERT", {}, FakeOrig())
        with patch.object(db.session, "commit", side_effect=fk_exc):
            with self.assertRaises(IntegrityError):
                RegistrationService.complete_registration(
                    school_id=self.school_a_id,
                    email="unrelated.ie@test.com",
                    code=code_other,
                    password="Password123!",
                    full_name="Unrelated IE",
                )

        db.session.expire_all()
        vc_ie = VerificationCode.query.filter_by(email="unrelated.ie@test.com").first()
        self.assertIsNotNone(vc_ie)
        self.assertIsNone(vc_ie.used_at)
        self.assertIsNone(User.query.filter_by(email="unrelated.ie@test.com").first())
