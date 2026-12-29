from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import hashlib
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app
from app.extensions import db
from app.integrations.ses import EmailConfigurationError, EmailDeliveryError
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import (
    ConflictError,
    SchoolAccessCodeService,
)
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.verification_service import VerificationService


class TestSchoolRegistration(unittest.TestCase):
    """
    Dedicated automated test suite for the School Registration subsystem:
    1. Public verification code dispatch and application submission.
    2. Super Admin listing and application inspection with pagination and filters.
    3. Super Admin approval with atomic provisioning, email delivery, and post-rollback safety.
    4. Super Admin rejection with mandatory reason and silent rejection policy.
    5. Credential resend, post-rollback safety, and mandatory password change enforcement.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_school_reg")

        # Resolve required system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles missing from test database.")

        cls.default_password = "TestPassword123!"
        hashed_password = generate_password_hash(cls.default_password)

        cls.tracked_school_ids = []
        cls.tracked_user_ids = []
        cls.tracked_application_ids = []
        cls.tracked_verification_ids = []

        # 1. Create Super Admin user first (global user, school_id=None)
        cls.super_admin_user = User(
            full_name="Super Admin Reg Tester",
            email="superadmin_reg_test@test.com",
            phone="08011223355",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.super_admin_user)
        db.session.flush()
        cls.tracked_user_ids.append(cls.super_admin_user.id)
        db.session.add(
            UserRole(
                user_id=cls.super_admin_user.id,
                role_id=cls.role_super_admin.id,
                school_id=None,
            )
        )

        # 2. Create dummy school linked to redeemed fixture access code & Super Admin owner
        cls.dummy_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"SCHOOL_REG_DUMMY_CODE").hexdigest(),
            code_prefix="ACX-REG0",
            issuer_id=cls.super_admin_user.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.dummy_code)
        db.session.flush()

        cls.dummy_school = School(
            name="School Reg Fixture School",
            email="fixture_school_reg@test.com",
            phone="08011223344",
            address="100 Fixture Lane",
            owner_id=cls.super_admin_user.id,
            access_code_id=cls.dummy_code.id,
        )
        db.session.add(cls.dummy_school)
        db.session.flush()
        cls.tracked_school_ids.append(cls.dummy_school.id)

        # 3. Create non-Super-Admin user (Teacher)
        cls.teacher_user = User(
            full_name="Teacher Reg Tester",
            email="teacher_reg_test@test.com",
            phone="08011223366",
            school_id=cls.dummy_school.id,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.teacher_user)
        db.session.flush()
        cls.tracked_user_ids.append(cls.teacher_user.id)
        db.session.add(
            UserRole(
                user_id=cls.teacher_user.id,
                role_id=cls.role_teacher.id,
                school_id=cls.dummy_school.id,
            )
        )

        db.session.commit()

        cls.super_admin_token = AuthService.create_access_token(user=cls.super_admin_user)
        cls.teacher_token = AuthService.create_access_token(user=cls.teacher_user)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        self.created_app_ids = []
        self.created_user_ids = []
        self.created_school_ids = []
        self.created_vcode_ids = []
        self.created_code_ids = []

    def tearDown(self):
        try:
            db.session.rollback()

            if self.created_app_ids:
                db.session.query(SchoolAccessCodeRedemption).filter(
                    SchoolAccessCodeRedemption.application_id.in_(self.created_app_ids)
                ).delete(synchronize_session=False)
                db.session.query(SchoolAccessCodeReservation).filter(
                    SchoolAccessCodeReservation.application_id.in_(self.created_app_ids)
                ).delete(synchronize_session=False)

            if self.created_school_ids:
                db.session.query(SchoolAccessCodeRedemption).filter(
                    SchoolAccessCodeRedemption.school_id.in_(self.created_school_ids)
                ).delete(synchronize_session=False)

            if self.created_app_ids:
                db.session.query(SchoolRegistrationApplication).filter(
                    SchoolRegistrationApplication.id.in_(self.created_app_ids)
                ).delete(synchronize_session=False)

            if self.created_user_ids:
                db.session.query(UserRole).filter(
                    UserRole.user_id.in_(self.created_user_ids)
                ).delete(synchronize_session=False)
                db.session.query(VerificationCode).filter(
                    VerificationCode.user_id.in_(self.created_user_ids)
                ).delete(synchronize_session=False)
                db.session.query(User).filter(
                    User.id.in_(self.created_user_ids)
                ).delete(synchronize_session=False)

            if self.created_vcode_ids:
                db.session.query(VerificationCode).filter(
                    VerificationCode.id.in_(self.created_vcode_ids)
                ).delete(synchronize_session=False)

            if self.created_school_ids:
                db.session.query(School).filter(
                    School.id.in_(self.created_school_ids)
                ).delete(synchronize_session=False)

            if self.created_code_ids:
                db.session.query(SchoolAccessCodeReservation).filter(
                    SchoolAccessCodeReservation.access_code_id.in_(self.created_code_ids)
                ).delete(synchronize_session=False)
                db.session.query(SchoolAccessCode).filter(
                    SchoolAccessCode.id.in_(self.created_code_ids)
                ).delete(synchronize_session=False)

            db.session.commit()
        except Exception:
            db.session.rollback()

    # =========================================================================
    # Helpers
    # =========================================================================

    def _admin_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.super_admin_token}"}

    def _non_admin_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.teacher_token}"}

    def _create_and_track_access_code(self) -> dict:
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_user)
        self.created_code_ids.append(code_info["id"])
        return code_info

    def _create_and_track_verification_code(self, email: str) -> str:
        code, rec_id = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            exact_scope=True,
        )
        db.session.commit()
        self.created_vcode_ids.append(rec_id)
        return code

    def _create_and_get_verification_token(self, email: str, access_code: str) -> str:
        otp = self._create_and_track_verification_code(email)
        res = SchoolRegistrationService.verify_applicant_email(
            applicant_email=email,
            access_code=access_code,
            verification_code=otp,
        )
        return res["verification_token"]

    def _create_and_track_application(
        self,
        school_name: str = "Precreated Academy",
        school_email: str = "precreated@academy.test",
        applicant_name: str = "Applicant Precreated",
        applicant_email: str = "applicant_precreated@test.com",
        status: str = SchoolRegistrationApplication.STATUS_PENDING,
    ) -> SchoolRegistrationApplication:
        code_info = self._create_and_track_access_code()
        raw_vc = self._create_and_track_verification_code(applicant_email.strip().lower())
        consumed_vc = VerificationService.verify_code_and_get_record(
            email=applicant_email.strip().lower(),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            code=raw_vc,
        )
        now = datetime.now(timezone.utc)

        extra_app_fields = {}
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        if status == SchoolRegistrationApplication.STATUS_APPROVED:
            seeded_school = School(
                name=school_name,
                email=f"seeded_{school_email.strip().lower()}",
                phone="08022334455",
                address="45 Academy Blvd",
                owner_id=self.super_admin_user.id,
                access_code_id=ac.id,
            )
            db.session.add(seeded_school)
            db.session.flush()
            seeded_principal = User(
                school_id=seeded_school.id,
                full_name=applicant_name,
                email=f"seeded_{applicant_email.strip().lower()}",
                password_hash="seeded_pw_hash",
                is_active=True,
                must_change_password=True,
            )
            db.session.add(seeded_principal)
            db.session.flush()
            self.created_school_ids.append(seeded_school.id)
            self.created_user_ids.append(seeded_principal.id)
            extra_app_fields = {
                "created_school_id": seeded_school.id,
                "created_principal_id": seeded_principal.id,
                "reviewed_by_user_id": self.super_admin_user.id,
                "reviewed_at": now,
            }
        elif status == SchoolRegistrationApplication.STATUS_REJECTED:
            extra_app_fields = {
                "rejection_reason": "Seeded test rejection",
                "reviewed_by_user_id": self.super_admin_user.id,
                "reviewed_at": now,
            }

        app = SchoolRegistrationApplication(
            school_name=school_name,
            school_email=school_email.strip().lower(),
            school_phone="08022334455",
            school_address="45 Academy Blvd",
            applicant_name=applicant_name,
            applicant_email=applicant_email.strip().lower(),
            applicant_phone="08099887766",
            status=status,
            access_code_id=code_info["id"],
            verification_code_id=consumed_vc.id,
            principal_email_verified=True,
            principal_email_verified_at=now,
            **extra_app_fields,
        )
        db.session.add(app)
        db.session.flush()

        if status == SchoolRegistrationApplication.STATUS_PENDING:
            ac.status = SchoolAccessCode.STATUS_RESERVED
            ac.reserved_at = now
            db.session.add(
                SchoolAccessCodeReservation(
                    access_code_id=ac.id,
                    application_id=app.id,
                    applicant_email=app.applicant_email,
                    status=SchoolAccessCodeReservation.STATUS_ACTIVE,
                )
            )
        elif status == SchoolRegistrationApplication.STATUS_APPROVED:
            ac.status = SchoolAccessCode.STATUS_REDEEMED
            ac.redeemed_at = now

        db.session.commit()
        app._raw_access_code = code_info["code"]
        self.created_app_ids.append(app.id)
        return app

    # =========================================================================
    # 1. Public Verification and Application Submission
    # =========================================================================

    @patch("app.services.auth.verification_service.send_email")
    def test_01_send_verification_code_success(self, mock_send):
        """Valid verification code request with active access code succeeds and sends email."""
        mock_send.return_value = True
        applicant_email = "applicant_test01@donec.test"
        code_info = self._create_and_track_access_code()

        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": applicant_email, "access_code": code_info["code"]},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data.get("message"), "Verification code sent successfully.")

        self.assertTrue(mock_send.called)
        call_kwargs = mock_send.call_args[1]
        self.assertEqual(call_kwargs["to_email"], applicant_email)
        self.assertIn("AcademixHive School Registration", call_kwargs["subject"])

        # Check DB
        vcode = VerificationCode.query.filter_by(
            email=applicant_email,
            purpose="school_registration",
        ).first()
        self.assertIsNotNone(vcode)
        self.assertIsNone(vcode.used_at)
        self.assertIsNone(vcode.school_id)
        self.created_vcode_ids.append(vcode.id)

    def test_02_send_verification_code_validation_errors(self):
        """Validates query parameters, body requirements, access_code, and unexpected fields."""
        code_info = self._create_and_track_access_code()

        # Query parameters rejected
        res = self.client.post(
            "/api/school-registrations/send-verification-code?extra=1",
            json={"applicant_email": "test@donec.test", "access_code": code_info["code"]},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

        # Empty body
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            data="",
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)

        # Non-dict body
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json=["test@donec.test"],
        )
        self.assertEqual(res.status_code, 400)

        # Disallowed extra fields
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": "test@donec.test", "access_code": code_info["code"], "extra_field": 123},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed: extra_field", res.get_json()["error"])

        # Missing access_code
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": "test@donec.test"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("access_code is required", res.get_json()["error"])

        # Missing email
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"access_code": code_info["code"]},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("applicant_email is required", res.get_json()["error"])

        # Malformed email
        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": "not_an_email", "access_code": code_info["code"]},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Valid applicant email is required", res.get_json()["error"])

    @patch("app.services.auth.verification_service.send_email")
    def test_03_send_verification_code_ses_config_error(self, mock_send):
        """EmailConfigurationError returns HTTP 500 without diagnostic leakage."""
        mock_send.side_effect = EmailConfigurationError("SMTP credentials missing")
        applicant_email = "applicant_cfg_err@donec.test"
        code_info = self._create_and_track_access_code()

        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": applicant_email, "access_code": code_info["code"]},
        )
        # Track created verification code for cleanup before assertions
        vcode = VerificationCode.query.filter_by(
            email=applicant_email,
            purpose="school_registration",
        ).first()
        if vcode:
            self.created_vcode_ids.append(vcode.id)

        self.assertEqual(res.status_code, 500)
        data = res.get_json()
        self.assertEqual(
            data.get("error"),
            "Email service is currently unavailable. Please try again later.",
        )
        self.assertNotIn("SMTP", json.dumps(data))

    @patch("app.services.auth.verification_service.send_email")
    def test_04_send_verification_code_ses_delivery_error(self, mock_send):
        """EmailDeliveryError returns HTTP 502 without diagnostic leakage."""
        mock_send.side_effect = EmailDeliveryError("Connection refused by SMTP host")
        applicant_email = "applicant_deliv_err@donec.test"
        code_info = self._create_and_track_access_code()

        res = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": applicant_email, "access_code": code_info["code"]},
        )
        # Track created verification code for cleanup before assertions
        vcode = VerificationCode.query.filter_by(
            email=applicant_email,
            purpose="school_registration",
        ).first()
        if vcode:
            self.created_vcode_ids.append(vcode.id)

        self.assertEqual(res.status_code, 502)
        data = res.get_json()
        self.assertEqual(
            data.get("error"),
            "Failed to deliver verification email. Please try again later.",
        )
        self.assertNotIn("Connection refused", json.dumps(data))

    def test_05_submit_application_success(self):
        """Submitting a valid application returns HTTP 201 with strictly public fields."""
        applicant_email = "applicant_sub05@donec.test"
        code_info = self._create_and_track_access_code()
        token = self._create_and_get_verification_token(applicant_email, code_info["code"])

        payload = {
            "school_name": "Sunrise High School",
            "school_email": "sunrise@high.test",
            "school_phone": "08011223344",
            "school_address": "12 Sunrise Road",
            "applicant_name": "Amina Bello",
            "applicant_email": applicant_email,
            "applicant_phone": "08055667788",
            "verification_token": token,
            "access_code": code_info["code"],
        }

        res = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()

        # Public allowlist check
        expected_public_fields = {
            "id",
            "school_name",
            "school_email",
            "school_phone",
            "school_address",
            "applicant_name",
            "applicant_email",
            "applicant_phone",
            "status",
            "principal_email_verified",
            "principal_email_verified_at",
            "access_code_id",
            "access_code_prefix",
            "created_at",
        }
        self.assertEqual(set(data.keys()), expected_public_fields)
        self.assertEqual(data["status"], "PENDING")
        self.assertTrue(data["principal_email_verified"])
        self.assertEqual(data["access_code_id"], code_info["id"])
        self.assertEqual(data["school_name"], "Sunrise High School")
        self.created_app_ids.append(data["id"])

        # Administrative fields strictly omitted
        for admin_field in [
            "rejection_reason",
            "reviewed_by_user_id",
            "reviewed_at",
            "created_school_id",
            "created_principal_id",
            "credential_email_sent",
            "credential_email_error",
            "credential_email_sent_at",
            "updated_at",
        ]:
            self.assertNotIn(admin_field, data)

        # Check DB
        app_in_db = db.session.get(SchoolRegistrationApplication, data["id"])
        self.assertIsNotNone(app_in_db)
        self.assertEqual(app_in_db.status, SchoolRegistrationApplication.STATUS_PENDING)

    def test_06_submit_application_invalid_or_expired_code(self):
        """Rejects wrong/expired OTP at verify-email, raw OTP on apply, and invalid/expired verification tokens."""
        applicant_email = "applicant_bad_code@donec.test"
        code_info = self._create_and_track_access_code()
        raw_otp = self._create_and_track_verification_code(applicant_email)

        # Wrong OTP rejected at /verify-email
        res_verify_bad = self.client.post(
            "/api/school-registrations/verify-email",
            json={
                "applicant_email": applicant_email,
                "access_code": code_info["code"],
                "verification_code": "999999",
            },
        )
        self.assertEqual(res_verify_bad.status_code, 400)
        self.assertIn("Invalid or expired verification code", res_verify_bad.get_json()["error"])

        # Direct verification_code submission on /apply is strictly rejected
        payload = {
            "school_name": "Alpha School",
            "school_email": "alpha@school.test",
            "school_phone": "08011223344",
            "school_address": "1 Alpha Road",
            "applicant_name": "Chidi Okonkwo",
            "applicant_email": applicant_email,
            "applicant_phone": "08055667788",
            "verification_code": raw_otp,
            "access_code": code_info["code"],
        }
        res_raw_otp = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res_raw_otp.status_code, 400)

        # Expired OTP rejected at /verify-email
        expired_code, rec_id = VerificationService.generate_code(
            email="applicant_expired@donec.test",
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            exact_scope=True,
        )
        rec = db.session.get(VerificationCode, rec_id)
        rec.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.session.commit()
        self.created_vcode_ids.append(rec_id)

        res_verify_exp = self.client.post(
            "/api/school-registrations/verify-email",
            json={
                "applicant_email": "applicant_expired@donec.test",
                "access_code": code_info["code"],
                "verification_code": expired_code,
            },
        )
        self.assertEqual(res_verify_exp.status_code, 400)
        self.assertIn("Invalid or expired verification code", res_verify_exp.get_json()["error"])

        # Invalid verification_token rejected on /apply
        payload.pop("verification_code")
        payload["verification_token"] = "tampered.invalid.token"
        res_bad_tok = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res_bad_tok.status_code, 400)
        self.assertIn("Invalid verification token", res_bad_tok.get_json()["error"])

    def test_07_submit_application_duplicate_rejection(self):
        """Rejects submission if school email is pending/registered or user email exists."""
        # 1. Duplicate pending application for school email
        self._create_and_track_application(
            school_name="Unique School",
            school_email="unique_pending@school.test",
            applicant_name="Applicant One",
            applicant_email="app1@unique.test",
        )

        code_info = self._create_and_track_access_code()
        tok1 = self._create_and_get_verification_token("app2@unique.test", code_info["code"])
        payload = {
            "school_name": "Unique School Duplicate",
            "school_email": " UNIQUE_PENDING@school.test ",  # Case-insensitive
            "school_phone": "08011223344",
            "school_address": "1 Road",
            "applicant_name": "Applicant Two",
            "applicant_email": "app2@unique.test",
            "applicant_phone": "08055667788",
            "verification_token": tok1,
            "access_code": code_info["code"],
        }
        res = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res.status_code, 409)
        self.assertIn("already exists", res.get_json()["error"])

        # 2. Existing registered School email
        tok2 = self._create_and_get_verification_token("app3@unique.test", code_info["code"])
        payload["school_email"] = self.dummy_school.email.upper()
        payload["applicant_email"] = "app3@unique.test"
        payload["verification_token"] = tok2
        res = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res.status_code, 409)
        self.assertIn("already registered", res.get_json()["error"])

        # 3. Existing User email
        tok3 = self._create_and_get_verification_token(self.teacher_user.email, code_info["code"])
        payload["school_email"] = "new_school_diff@unique.test"
        payload["applicant_email"] = self.teacher_user.email
        payload["verification_token"] = tok3
        res = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res.status_code, 409)
        self.assertIn("already registered", res.get_json()["error"])

    def test_08_verification_code_consumed_atomically_single_use(self):
        """Ensures verification record/token and access code cannot be reused after submission."""
        applicant_email = "single_use@donec.test"
        code_info = self._create_and_track_access_code()
        code_info_2 = self._create_and_track_access_code()
        token = self._create_and_get_verification_token(applicant_email, code_info["code"])

        payload = {
            "school_name": "First Application",
            "school_email": "first_app@school.test",
            "school_phone": "08011223344",
            "school_address": "1 Road",
            "applicant_name": "Applicant Single",
            "applicant_email": applicant_email,
            "applicant_phone": "08055667788",
            "verification_token": token,
            "access_code": code_info["code"],
        }

        # First use succeeds
        res1 = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res1.status_code, 201)
        self.created_app_ids.append(res1.get_json()["id"])

        # Check code is marked used in DB
        vcode = VerificationCode.query.filter_by(
            email=applicant_email,
            purpose="school_registration",
        ).first()
        self.assertIsNotNone(vcode.used_at)

        # Second use fails because token is bound to code_info and verification record is already linked
        payload["school_email"] = "second_app@school.test"
        payload["access_code"] = code_info_2["code"]
        res2 = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res2.status_code, 400)

    # =========================================================================
    # 2. Super Admin Listing and Inspection
    # =========================================================================

    def test_09_admin_endpoints_authentication_and_authorization(self):
        """Unauthenticated requests return 401; non-Super-Admin requests return 403."""
        # Unauthenticated
        res = self.client.get("/api/admin/school-registrations")
        self.assertEqual(res.status_code, 401)

        res = self.client.get("/api/admin/school-registrations/1")
        self.assertEqual(res.status_code, 401)

        # Authenticated as non-Super-Admin (Teacher)
        res = self.client.get("/api/admin/school-registrations", headers=self._non_admin_headers())
        self.assertEqual(res.status_code, 403)

        res = self.client.get("/api/admin/school-registrations/1", headers=self._non_admin_headers())
        self.assertEqual(res.status_code, 403)

    def test_10_list_applications_ordering_and_pagination(self):
        """Lists applications ordered by created_at desc, id desc with pagination."""
        app1 = self._create_and_track_application(school_name="List App 1", school_email="app1@list.test")
        app2 = self._create_and_track_application(school_name="List App 2", school_email="app2@list.test")
        app3 = self._create_and_track_application(school_name="List App 3", school_email="app3@list.test")

        res = self.client.get(
            "/api/admin/school-registrations?page=1&per_page=10",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertIn("items", data)
        self.assertIn("pagination", data)
        self.assertGreaterEqual(data["total"], 3)

        # Verify items have admin representation
        item_ids = [item["id"] for item in data["items"]]
        self.assertIn(app3.id, item_ids)
        self.assertIn(app2.id, item_ids)
        self.assertIn(app1.id, item_ids)

        # Newest first
        idx3 = item_ids.index(app3.id)
        idx2 = item_ids.index(app2.id)
        idx1 = item_ids.index(app1.id)
        self.assertTrue(idx3 < idx2 < idx1)

        # Items contain admin review and delivery fields
        for field in ["rejection_reason", "reviewed_by_user_id", "credential_email_sent"]:
            self.assertIn(field, data["items"][0])

    def test_11_list_applications_status_filters(self):
        """Status filters for PENDING, APPROVED, and REJECTED."""
        app_pending = self._create_and_track_application(
            school_name="Filter Pending",
            school_email="f_pending@test.com",
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        app_approved = self._create_and_track_application(
            school_name="Filter Approved",
            school_email="f_approved@test.com",
            status=SchoolRegistrationApplication.STATUS_APPROVED,
        )
        app_rejected = self._create_and_track_application(
            school_name="Filter Rejected",
            school_email="f_rejected@test.com",
            status=SchoolRegistrationApplication.STATUS_REJECTED,
        )

        # Filter PENDING
        res_p = self.client.get(
            "/api/admin/school-registrations?status=PENDING",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_p.status_code, 200)
        ids_p = [item["id"] for item in res_p.get_json()["items"]]
        self.assertIn(app_pending.id, ids_p)
        self.assertNotIn(app_approved.id, ids_p)
        self.assertNotIn(app_rejected.id, ids_p)

        # Filter APPROVED
        res_a = self.client.get(
            "/api/admin/school-registrations?status=APPROVED",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_a.status_code, 200)
        ids_a = [item["id"] for item in res_a.get_json()["items"]]
        self.assertIn(app_approved.id, ids_a)
        self.assertNotIn(app_pending.id, ids_a)

        # Filter REJECTED
        res_r = self.client.get(
            "/api/admin/school-registrations?status=REJECTED",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_r.status_code, 200)
        ids_r = [item["id"] for item in res_r.get_json()["items"]]
        self.assertIn(app_rejected.id, ids_r)
        self.assertNotIn(app_pending.id, ids_r)

        # Invalid status
        res_invalid = self.client.get(
            "/api/admin/school-registrations?status=INVALID_STATUS",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_invalid.status_code, 400)

    def test_12_list_applications_query_param_validation(self):
        """Query parameter validation rejects out-of-bound, unknown, or repeated params."""
        # per_page > 100
        res = self.client.get(
            "/api/admin/school-registrations?per_page=101",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)

        # page < 1
        res = self.client.get(
            "/api/admin/school-registrations?page=0",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)

        # Non-integer
        res = self.client.get(
            "/api/admin/school-registrations?page=abc",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)

        # Unknown query parameter
        res = self.client.get(
            "/api/admin/school-registrations?unexpected=1",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

        # Repeated parameter
        res = self.client.get(
            "/api/admin/school-registrations?page=1&page=2",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Repeated query parameters are not allowed", res.get_json()["error"])

    def test_13_get_application_detail(self):
        """Detail response includes administrative fields but never credentials."""
        app = self._create_and_track_application(
            school_name="Detail App",
            school_email="detail@app.test",
        )

        res = self.client.get(
            f"/api/admin/school-registrations/{app.id}",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertEqual(data["id"], app.id)
        self.assertEqual(data["school_name"], "Detail App")
        self.assertIn("reviewed_by_user_id", data)
        self.assertIn("credential_email_sent", data)

        # Credentials never exposed
        for secret in ["password", "password_hash", "verification_code", "temporary_password"]:
            self.assertNotIn(secret, data)

        # Non-existent ID
        res_missing = self.client.get(
            "/api/admin/school-registrations/999999",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_missing.status_code, 400)

        # Query parameters rejected
        res_query = self.client.get(
            f"/api/admin/school-registrations/{app.id}?foo=bar",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_query.status_code, 400)

    # =========================================================================
    # 3. Super Admin Approval and Provisioning
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email")
    def test_14_approve_application_success(self, mock_send):
        """Approves application, provisioning School, Principal User, and UserRole."""
        mock_send.return_value = True
        app = self._create_and_track_application(
            school_name="Provisioned Academy",
            school_email="prov@academy.test",
            applicant_name="Grace Hopper",
            applicant_email="grace@academy.test",
        )

        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/approve",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertTrue(data["approval_committed"])
        self.assertTrue(data["email_sent"])
        self.assertTrue(data["metadata_persisted"])
        self.assertIsNone(data["email_error"])

        # Check returned entities
        school_data = data["school"]
        principal_data = data["principal"]
        self.assertEqual(school_data["name"], "Provisioned Academy")
        self.assertEqual(principal_data["full_name"], "Grace Hopper")
        self.assertTrue(principal_data["is_active"])

        # Track created entities for cleanup
        self.created_school_ids.append(school_data["id"])
        self.created_user_ids.append(principal_data["id"])

        # DB Assertions: Exactly one School
        school = db.session.get(School, school_data["id"])
        self.assertIsNotNone(school)
        self.assertEqual(school.name, "Provisioned Academy")

        # Exactly one Principal User
        principal = db.session.get(User, principal_data["id"])
        self.assertIsNotNone(principal)
        self.assertEqual(principal.school_id, school.id)
        self.assertTrue(principal.must_change_password)
        self.assertTrue(principal.is_active)

        # Appropriate UserRole
        role_entry = UserRole.query.filter_by(
            user_id=principal.id,
            role_id=self.role_principal.id,
            school_id=school.id,
        ).first()
        self.assertIsNotNone(role_entry)

        # Application state updated
        app_db = db.session.get(SchoolRegistrationApplication, app.id)
        self.assertEqual(app_db.status, SchoolRegistrationApplication.STATUS_APPROVED)
        self.assertEqual(app_db.created_school_id, school.id)
        self.assertEqual(app_db.created_principal_id, principal.id)
        self.assertEqual(app_db.reviewed_by_user_id, self.super_admin_user.id)
        self.assertTrue(app_db.credential_email_sent)

        serialized = SchoolRegistrationService.serialize_application(app_db, is_admin=True)
        self.assertEqual(serialized["created_school_id"], school.id)
        self.assertEqual(serialized["created_school_name"], school.name)
        self.assertEqual(serialized["created_principal_id"], principal.id)
        self.assertEqual(serialized["created_principal_name"], principal.full_name)

        # Approval does NOT create Result Configuration or grading bands
        config = SchoolResultConfiguration.query.filter_by(school_id=school.id).first()
        self.assertIsNone(config)
        bands = ResultGradingBand.query.filter_by(school_id=school.id).all()
        self.assertEqual(len(bands), 0)

        # Email content verification
        self.assertTrue(mock_send.called)
        call_kwargs = mock_send.call_args[1]
        self.assertEqual(call_kwargs["to_email"], "grace@academy.test")
        self.assertIsInstance(call_kwargs["text_body"], str)
        self.assertIsInstance(call_kwargs["html_body"], str)
        self.assertIn("Temporary Password", call_kwargs["text_body"])
        self.assertIn("AcademixHive Administration Team", call_kwargs["text_body"])

    def test_15_approve_application_transaction_ordering(self):
        """Verifies primary commit occurs strictly before email delivery attempt."""
        app = self._create_and_track_application(
            school_name="Ordering Academy",
            school_email="ordering@academy.test",
            applicant_name="Order Tester",
            applicant_email="order@academy.test",
        )

        call_order = []
        original_commit = db.session.commit

        def tracked_commit(*args, **kwargs):
            call_order.append("commit")
            return original_commit(*args, **kwargs)

        def tracked_send_email(*args, **kwargs):
            call_order.append("send_email")
            return True

        with patch("app.extensions.db.session.commit", side_effect=tracked_commit):
            with patch("app.services.auth.school_registration_service.send_email", side_effect=tracked_send_email):
                res = self.client.post(
                    f"/api/admin/school-registrations/{app.id}/approve",
                    headers=self._admin_headers(),
                )
                self.assertEqual(res.status_code, 200)

        # Track created entities
        data = res.get_json()
        self.created_school_ids.append(data["school"]["id"])
        self.created_user_ids.append(data["principal"]["id"])

        # Primary commit must occur before send_email
        self.assertIn("commit", call_order)
        self.assertIn("send_email", call_order)
        first_commit_idx = call_order.index("commit")
        send_email_idx = call_order.index("send_email")
        self.assertLess(first_commit_idx, send_email_idx)

    def test_16_approve_application_primary_failure_rolls_back(self):
        """Primary transaction failure rolls back cleanly without email delivery or partial entities."""
        app = self._create_and_track_application(
            school_name="Failing Academy",
            school_email="fail@academy.test",
            applicant_name="Fail Tester",
            applicant_email="fail@academy.test",
        )

        original_commit = db.session.commit

        def failing_commit(*args, **kwargs):
            raise Exception("Simulated primary provisioning failure")

        mock_send = MagicMock()

        with patch("app.extensions.db.session.commit", side_effect=failing_commit):
            with patch("app.services.auth.school_registration_service.send_email", mock_send):
                with self.assertRaises(Exception):
                    SchoolRegistrationService.approve_application(
                        calling_user=self.super_admin_user,
                        application_id=app.id,
                    )

        # Email must NOT have been called
        self.assertFalse(mock_send.called)

        # No School or User created
        school = School.query.filter_by(email="fail@academy.test").first()
        self.assertIsNone(school)
        user = User.query.filter_by(email="fail@academy.test").first()
        self.assertIsNone(user)

        # Application remains PENDING
        db.session.rollback()
        app_db = db.session.get(SchoolRegistrationApplication, app.id)
        self.assertEqual(app_db.status, SchoolRegistrationApplication.STATUS_PENDING)

    def test_17_approve_application_body_validation(self):
        """Validates body acceptance for empty/omitted and rejection for non-empty/malformed."""
        app1 = self._create_and_track_application(school_name="Body App 1", school_email="b1@app.test")
        app2 = self._create_and_track_application(school_name="Body App 2", school_email="b2@app.test")

        # Explicit empty JSON object accepted
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            res_empty = self.client.post(
                f"/api/admin/school-registrations/{app1.id}/approve",
                json={},
                headers=self._admin_headers(),
            )
            self.assertEqual(res_empty.status_code, 200)
            data1 = res_empty.get_json()
            self.created_school_ids.append(data1["school"]["id"])
            self.created_user_ids.append(data1["principal"]["id"])

        # Non-empty JSON object rejected
        res_nonempty = self.client.post(
            f"/api/admin/school-registrations/{app2.id}/approve",
            json={"disallowed_field": True},
            headers=self._admin_headers(),
        )
        self.assertEqual(res_nonempty.status_code, 400)
        self.assertIn("Fields not allowed", res_nonempty.get_json()["error"])

        # Malformed JSON rejected
        res_malformed = self.client.post(
            f"/api/admin/school-registrations/{app2.id}/approve",
            data="{malformed: json",
            content_type="application/json",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_malformed.status_code, 400)

    def test_18_approve_application_secondary_metadata_failure_safe_snapshot(self):
        """Secondary metadata failure returns snapshot data safely with metadata_persisted=False."""
        app = self._create_and_track_application(
            school_name="Meta Fail Academy",
            school_email="meta_fail@academy.test",
            applicant_name="Snapshot Tester",
            applicant_email="snap_test@academy.test",
        )

        commit_count = 0
        original_commit = db.session.commit

        def selective_commit(*args, **kwargs):
            nonlocal commit_count
            commit_count += 1
            if commit_count == 1:
                # 1st commit: primary approval transaction succeeds
                return original_commit(*args, **kwargs)
            elif commit_count == 2:
                # 2nd commit: secondary metadata persistence fails
                raise Exception("Simulated metadata persistence commit failure")
            return original_commit(*args, **kwargs)

        with patch("app.extensions.db.session.commit", side_effect=selective_commit):
            with patch("app.services.auth.school_registration_service.send_email", return_value=True):
                res = self.client.post(
                    f"/api/admin/school-registrations/{app.id}/approve",
                    headers=self._admin_headers(),
                )
                self.assertEqual(res.status_code, 200)
                data = res.get_json()

        # Approval committed, metadata persistence failed, snapshots returned safely
        self.assertTrue(data["approval_committed"])
        self.assertTrue(data["email_sent"])
        self.assertFalse(data["metadata_persisted"])
        self.assertIsNotNone(data["school"]["id"])
        self.assertIsNotNone(data["principal"]["id"])

        self.created_school_ids.append(data["school"]["id"])
        self.created_user_ids.append(data["principal"]["id"])

        # Verify DB: primary provisioning was successfully committed
        school = db.session.get(School, data["school"]["id"])
        self.assertIsNotNone(school)
        self.assertEqual(school.name, "Meta Fail Academy")

    # =========================================================================
    # 4. Super Admin Rejection
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email")
    def test_19_reject_application_success_silent(self, mock_send):
        """Rejection updates status and reason; strictly sends NO email (silent rejection)."""
        app = self._create_and_track_application(
            school_name="Reject Academy",
            school_email="reject@academy.test",
        )

        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/reject",
            json={"rejection_reason": "Incomplete registration documentation."},
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["message"], "Application rejected successfully.")
        self.assertEqual(data["application"]["status"], "REJECTED")
        self.assertEqual(data["application"]["rejection_reason"], "Incomplete registration documentation.")

        # Silent rejection policy
        self.assertFalse(mock_send.called)

        # Check DB
        app_db = db.session.get(SchoolRegistrationApplication, app.id)
        self.assertEqual(app_db.status, SchoolRegistrationApplication.STATUS_REJECTED)
        self.assertEqual(app_db.reviewed_by_user_id, self.super_admin_user.id)
        self.assertIsNotNone(app_db.reviewed_at)

    def test_20_reject_application_validation(self):
        """Rejection requires valid non-empty rejection_reason; rejects non-pending apps."""
        app = self._create_and_track_application(
            school_name="Reject Validation",
            school_email="reject_val@test.com",
        )

        # Missing reason
        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/reject",
            json={},
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("rejection_reason is required", res.get_json()["error"])

        # Empty reason
        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/reject",
            json={"rejection_reason": "   "},
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)

        # Disallowed extra fields
        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/reject",
            json={"rejection_reason": "Valid reason", "extra": 1},
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)

    def test_21_rejected_application_allows_new_registration(self):
        """After rejection, a new application may reuse the released access code and school email."""
        school_email = "reusable_after_reject@school.test"
        app = self._create_and_track_application(
            school_name="First School Attempt",
            school_email=school_email,
        )

        # Reject first application -> releases the single-use access code back to ACTIVE
        self.client.post(
            f"/api/admin/school-registrations/{app.id}/reject",
            json={"rejection_reason": "Initial rejection"},
            headers=self._admin_headers(),
        )

        # Submit new application with same school email and released access code
        applicant_email = "new_applicant@school.test"
        verification_token = self._create_and_get_verification_token(
            applicant_email, app._raw_access_code
        )

        payload = {
            "school_name": "Second School Attempt",
            "school_email": school_email,
            "school_phone": "08011223344",
            "school_address": "1 Road",
            "applicant_name": "New Applicant",
            "applicant_email": applicant_email,
            "applicant_phone": "08055667788",
            "verification_token": verification_token,
            "access_code": app._raw_access_code,
        }
        res = self.client.post("/api/school-registrations/apply", json=payload)
        self.assertEqual(res.status_code, 201)
        self.created_app_ids.append(res.get_json()["id"])

    # =========================================================================
    # 5. Credential Resend & Mandatory Password Change
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email")
    def test_22_resend_credentials_success(self, mock_send):
        """Resends credentials, rotates temporary password, and sends email post-commit."""
        mock_send.return_value = True
        app = self._create_and_track_application(
            school_name="Resend Academy",
            school_email="resend@academy.test",
            applicant_name="Resend Tester",
            applicant_email="resend_tester@academy.test",
        )

        # Approve first
        res_app = self.client.post(
            f"/api/admin/school-registrations/{app.id}/approve",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_app.status_code, 200)
        app_data = res_app.get_json()
        self.created_school_ids.append(app_data["school"]["id"])
        self.created_user_ids.append(app_data["principal"]["id"])

        principal = db.session.get(User, app_data["principal"]["id"])
        initial_hash = principal.password_hash

        mock_send.reset_mock()

        # Resend credentials
        res_resend = self.client.post(
            f"/api/admin/school-registrations/{app.id}/resend-credentials",
            headers=self._admin_headers(),
        )
        self.assertEqual(res_resend.status_code, 200)
        data = res_resend.get_json()

        self.assertTrue(data["password_updated"])
        self.assertTrue(data["email_sent"])
        self.assertTrue(data["metadata_persisted"])
        self.assertIsNone(data["email_error"])

        # Password was rotated
        db.session.refresh(principal)
        self.assertNotEqual(principal.password_hash, initial_hash)
        self.assertTrue(principal.must_change_password)

        # Email sent
        self.assertTrue(mock_send.called)
        call_kwargs = mock_send.call_args[1]
        self.assertEqual(call_kwargs["to_email"], "resend_tester@academy.test")
        self.assertIsInstance(call_kwargs["text_body"], str)
        self.assertIsInstance(call_kwargs["html_body"], str)
        self.assertIn("Temporary Password", call_kwargs["text_body"])
        self.assertIn("AcademixHive Administration Team", call_kwargs["text_body"])

    def test_23_resend_credentials_rejected_if_activated(self):
        """Rejects resend if Principal has already changed their password."""
        app = self._create_and_track_application(
            school_name="Activated Academy",
            school_email="activated@academy.test",
            applicant_name="Active Principal",
            applicant_email="active@academy.test",
        )

        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            res_app = self.client.post(
                f"/api/admin/school-registrations/{app.id}/approve",
                headers=self._admin_headers(),
            )
            app_data = res_app.get_json()
            self.created_school_ids.append(app_data["school"]["id"])
            self.created_user_ids.append(app_data["principal"]["id"])

        # Simulate user setting personal password
        principal = db.session.get(User, app_data["principal"]["id"])
        principal.must_change_password = False
        db.session.commit()

        res = self.client.post(
            f"/api/admin/school-registrations/{app.id}/resend-credentials",
            headers=self._admin_headers(),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("already activated their account", res.get_json()["error"])

    def test_24_resend_credentials_secondary_metadata_failure_safe_snapshot(self):
        """Secondary metadata failure on resend safely returns snapshot data."""
        app = self._create_and_track_application(
            school_name="Resend Meta Fail",
            school_email="resend_mf@academy.test",
            applicant_name="Resend Meta Tester",
            applicant_email="resend_mf@academy.test",
        )

        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            res_app = self.client.post(
                f"/api/admin/school-registrations/{app.id}/approve",
                headers=self._admin_headers(),
            )
            app_data = res_app.get_json()
            self.created_school_ids.append(app_data["school"]["id"])
            self.created_user_ids.append(app_data["principal"]["id"])

        principal = db.session.get(User, app_data["principal"]["id"])
        hash_before_resend = principal.password_hash

        commit_count = 0
        original_commit = db.session.commit

        def selective_commit(*args, **kwargs):
            nonlocal commit_count
            commit_count += 1
            if commit_count == 1:
                # 1st commit: primary password update succeeds
                return original_commit(*args, **kwargs)
            elif commit_count == 2:
                # 2nd commit: secondary metadata persistence fails
                raise Exception("Simulated resend metadata commit failure")
            return original_commit(*args, **kwargs)

        with patch("app.extensions.db.session.commit", side_effect=selective_commit):
            with patch("app.services.auth.school_registration_service.send_email", return_value=True):
                res = self.client.post(
                    f"/api/admin/school-registrations/{app.id}/resend-credentials",
                    headers=self._admin_headers(),
                )
                self.assertEqual(res.status_code, 200)
                data = res.get_json()

        self.assertTrue(data["password_updated"])
        self.assertTrue(data["email_sent"])
        self.assertFalse(data["metadata_persisted"])

        # Password remains updated in DB
        db.session.refresh(principal)
        self.assertNotEqual(principal.password_hash, hash_before_resend)

    def test_25_principal_mandatory_password_change_portal_restriction(self):
        """
        Principal provisioned via registration:
        1. Has must_change_password=True.
        2. Is blocked with 403 PASSWORD_CHANGE_REQUIRED on protected routes.
        3. Can access /api/auth/me and /api/auth/change-password.
        4. Successfully changing password clears restriction and restores access.
        """
        app = self._create_and_track_application(
            school_name="Portal Restriction Academy",
            school_email="portal@academy.test",
            applicant_name="Restricted Principal",
            applicant_email="restricted_p@academy.test",
        )

        with patch("app.services.auth.school_registration_service.send_email") as mock_send:
            res_app = self.client.post(
                f"/api/admin/school-registrations/{app.id}/approve",
                headers=self._admin_headers(),
            )
            self.assertEqual(res_app.status_code, 200)
            app_data = res_app.get_json()
            self.created_school_ids.append(app_data["school"]["id"])
            self.created_user_ids.append(app_data["principal"]["id"])

            # Extract temporary password from email body
            call_kwargs = mock_send.call_args[1]
            match = re.search(r"Temporary Password: ([A-Za-z0-9!@#$%^&*]+)", call_kwargs["text_body"])
            self.assertIsNotNone(match)
            temp_password = match.group(1).strip()

        # 1. Log in with temporary credentials
        login_res = self.client.post(
            "/api/auth/login",
            json={
                "email": "restricted_p@academy.test",
                "password": temp_password,
            },
        )
        self.assertEqual(login_res.status_code, 200)
        login_data = login_res.get_json()
        token = login_data["access_token"]
        self.assertTrue(login_data["user"]["must_change_password"])

        auth_headers = {"Authorization": f"Bearer {token}"}

        # 2. Blocked on protected endpoints with 403
        blocked_res = self.client.get(
            "/api/academic/sessions",
            headers=auth_headers,
        )
        self.assertEqual(blocked_res.status_code, 403)
        self.assertEqual(blocked_res.get_json().get("code"), "PASSWORD_CHANGE_REQUIRED")

        # 3. Exempt endpoints accessible
        me_res = self.client.get("/api/auth/me", headers=auth_headers)
        self.assertEqual(me_res.status_code, 200)
        self.assertTrue(me_res.get_json()["user"]["must_change_password"])

        # 4. Change password
        new_password = "MyNewPersonalPassword123!"
        change_res = self.client.post(
            "/api/auth/change-password",
            json={
                "current_password": temp_password,
                "new_password": new_password,
            },
            headers=auth_headers,
        )
        self.assertEqual(change_res.status_code, 200)
        self.assertFalse(change_res.get_json()["user"]["must_change_password"])

        # 5. Access restored
        restored_res = self.client.get(
            "/api/academic/sessions",
            headers=auth_headers,
        )
        self.assertEqual(restored_res.status_code, 200)

    @patch("app.services.auth.verification_service.send_email", return_value=True)
    def test_26_route_contract_token_only_resend_conflict_and_safe_email_errors(self, _mock_vc_send):
        """
        Verifies route-level contract guarantees:
        - /apply and /register reject 'verification_code' with HTTP 400 as a disallowed field.
        - /validate-access-code, /send-verification-code, and /verify-email accept intended fields.
        - /register accepts canonical 'verification_token'.
        - /resend-credentials maps ConflictError to HTTP 409.
        - /approve and /resend-credentials never leak internal SMTP details in email_error.
        """
        # 1 & 2. Both /apply and /register reject verification_code at the route boundary (HTTP 400)
        code_info = self._create_and_track_access_code()
        applicant_email = "route_contract26@donec.test"
        otp_payload = {
            "school_name": "Route Reject OTP Academy",
            "school_email": "route_reject_otp@academy.test",
            "school_phone": "08012345678",
            "school_address": "10 Route Blvd",
            "applicant_name": "Route Tester",
            "applicant_email": applicant_email,
            "applicant_phone": "08087654321",
            "verification_code": "123456",
            "access_code": code_info["code"],
        }
        for endpoint in ("/api/school-registrations/apply", "/api/school-registrations/register"):
            res_disallowed = self.client.post(endpoint, json=otp_payload)
            self.assertEqual(res_disallowed.status_code, 400)
            err_msg = res_disallowed.get_json()["error"]
            self.assertIn("Fields not allowed", err_msg)
            self.assertIn("verification_code", err_msg)

        # 3. Intended public endpoints work end-to-end and /register accepts verification_token
        res_val = self.client.post(
            "/api/school-registrations/validate-access-code",
            json={"access_code": code_info["code"]},
        )
        self.assertEqual(res_val.status_code, 200)
        self.assertTrue(res_val.get_json()["valid"])

        res_send_vc = self.client.post(
            "/api/school-registrations/send-verification-code",
            json={"applicant_email": applicant_email, "access_code": code_info["code"]},
        )
        self.assertEqual(res_send_vc.status_code, 200)

        otp = self._create_and_track_verification_code(applicant_email)
        res_verify = self.client.post(
            "/api/school-registrations/verify-email",
            json={
                "applicant_email": applicant_email,
                "access_code": code_info["code"],
                "verification_code": otp,
            },
        )
        self.assertEqual(res_verify.status_code, 200)
        token = res_verify.get_json()["verification_token"]

        res_register = self.client.post(
            "/api/school-registrations/register",
            json={
                "school_name": "Canonical Register Academy",
                "school_email": "canonical_register26@academy.test",
                "school_phone": "08012345679",
                "school_address": "11 Route Blvd",
                "applicant_name": "Route Principal",
                "applicant_email": applicant_email,
                "applicant_phone": "08087654322",
                "verification_token": token,
                "access_code": code_info["code"],
            },
        )
        self.assertEqual(res_register.status_code, 201)
        reg_data = res_register.get_json()
        app_id = reg_data["id"]
        self.created_app_ids.append(app_id)
        self.assertEqual(reg_data["status"], "PENDING")

        # 4. /resend-credentials translates service ConflictError to HTTP 409
        with patch.object(
            SchoolRegistrationService,
            "resend_credentials",
            side_effect=ConflictError("Concurrent credential rotation conflict."),
        ):
            res_conflict = self.client.post(
                f"/api/admin/school-registrations/{app_id}/resend-credentials",
                headers=self._admin_headers(),
            )
            self.assertEqual(res_conflict.status_code, 409)
            self.assertEqual(
                res_conflict.get_json(),
                {"error": "Concurrent credential rotation conflict."},
            )

        # 5. Safe email_error serialization on approval and resend (never leaks internal SMTP secrets)
        internal_secret_err = EmailDeliveryError(
            "SMTP 535 failed on smtp.internal.local:587 user=secret_smtp_key"
        )
        with patch(
            "app.services.auth.school_registration_service.send_email",
            side_effect=internal_secret_err,
        ):
            res_app = self.client.post(
                f"/api/admin/school-registrations/{app_id}/approve",
                headers=self._admin_headers(),
            )
            self.assertEqual(res_app.status_code, 200)
            app_body = res_app.get_json()
            self.created_school_ids.append(app_body["school"]["id"])
            self.created_user_ids.append(app_body["principal"]["id"])
            self.assertFalse(app_body["email_sent"])
            self.assertEqual(app_body["email_error"], "Email delivery failed.")
            app_dump = json.dumps(app_body)
            self.assertNotIn("smtp.internal.local", app_dump)
            self.assertNotIn("secret_smtp_key", app_dump)

        with patch(
            "app.services.auth.school_registration_service.send_email",
            side_effect=RuntimeError("Traceback internal_db_secret"),
        ):
            res_resend_err = self.client.post(
                f"/api/admin/school-registrations/{app_id}/resend-credentials",
                headers=self._admin_headers(),
            )
            self.assertEqual(res_resend_err.status_code, 200)
            resend_body = res_resend_err.get_json()
            self.assertFalse(resend_body["email_sent"])
            self.assertEqual(
                resend_body["email_error"],
                "Email delivery failed due to an unexpected error.",
            )
            resend_dump = json.dumps(resend_body)
            self.assertNotIn("internal_db_secret", resend_dump)
            self.assertNotIn("Traceback", resend_dump)


if __name__ == "__main__":
    unittest.main()
