from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import hashlib
import re
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
import sqlalchemy as sa
from werkzeug.security import check_password_hash, generate_password_hash
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from app.integrations.ses import EmailConfigurationError, EmailDeliveryError
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.password_reset_service import PasswordResetService
from app.services.auth.verification_service import VerificationService


def _extract_code(text_body: str) -> str:
    """Helper to extract 6-digit verification code from formatted email text body."""
    match = re.search(r"code is: (\d{6})", text_body)
    if not match:
        raise ValueError(f"Could not extract verification code from text body: {text_body}")
    return match.group(1)


class TestPasswordResetVerification(unittest.TestCase):
    """
    Focused automated tests proving verification-code generation, password-reset behavior,
    and email integration:
    1. Super Admin password reset request (global scope, school_id IS NULL, emailed code)
    2. Super Admin password reset completion (password update, authentication)
    3. Tenant user password reset (preserves tenant isolation and school_id)
    4. Registration code with NULL school raises ValueError
    5. Database check constraint ck_verification_codes_registration_school_id enforcement
    6. Code expiration validation
    7. Single-use code consumption
    8. Previous code invalidation
    9. Forgot-password route enumeration protection (HTTP 200 generic response)
    10. Reset-password route completion and error rejection
    11. Comprehensive security requirements verification
    12. PasswordResetService and route input validations
    13. SMTP/email delivery failure invalidates generated code
    14. Forgot-password route preserves enumeration protection on email delivery failure
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_pwd_reset")

        cls.test_password = "ResetSecurePass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not cls.role_super_admin or not cls.role_teacher:
            raise RuntimeError("Required system roles are missing from the test database.")

        cls.created_school_ids = []
        cls.created_user_ids = []
        cls.tracked_emails = [
            "superadmin_reset_test@test.com",
            "tenant_user_reset_test@test.com",
            "api_route_reset_test@test.com",
            "inactive_reset_test@test.com",
            "single_use_test@test.com",
            "invalidation_test@test.com",
            "expire_test@test.com",
            "reg_null_school@test.com",
            "db_constraint_check@test.com",
            "valid_reset_check@test.com",
            "sec_req_test@test.com",
            "return_tuple_test@test.com",
        ]

        # 2. Create SUPER_ADMIN owner and isolated single-use access code first
        cls.user_super_admin = User(
            full_name="Super Admin Reset Test",
            email="superadmin_reset_test@test.com",
            phone="08039990001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        cls.school_access_code = SchoolAccessCode(
            code_prefix="TESTPWD1",
            code_hash=hashlib.sha256(b"TESTPWD1-RESET-CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.school_access_code)
        db.session.flush()

        # 3. Create isolated test school bound to issuer & access code
        cls.school = School(
            name="Password Reset Test School",
            email="school_pwd_reset_test@test.com",
            phone="08099881122",
            address="42 Reset Avenue",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.school_access_code.id,
        )
        db.session.add(cls.school)
        db.session.flush()
        cls.created_school_ids.append(cls.school.id)

        # 4. Create tenant users bound to cls.school.id
        # A. TENANT user (school-scoped, school_id=cls.school.id)
        cls.user_tenant = User(
            full_name="Tenant Reset Test User",
            email="tenant_user_reset_test@test.com",
            phone="08039990002",
            school_id=cls.school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_tenant)
        db.session.flush()
        cls.created_user_ids.append(cls.user_tenant.id)
        db.session.add(UserRole(user_id=cls.user_tenant.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        # C. API Route test user (school-scoped)
        cls.user_api_route = User(
            full_name="API Route Reset User",
            email="api_route_reset_test@test.com",
            phone="08039990003",
            school_id=cls.school.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_api_route)
        db.session.flush()
        cls.created_user_ids.append(cls.user_api_route.id)
        db.session.add(UserRole(user_id=cls.user_api_route.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        # D. INACTIVE user for enumeration tests
        cls.user_inactive = User(
            full_name="Inactive Reset Test User",
            email="inactive_reset_test@test.com",
            phone="08039990004",
            school_id=cls.school.id,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add(cls.user_inactive)
        db.session.flush()
        cls.created_user_ids.append(cls.user_inactive.id)
        db.session.add(UserRole(user_id=cls.user_inactive.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    @patch("app.services.auth.password_reset_service.send_email")
    def test_01_super_admin_password_reset_request(self, mock_send):
        """
        Test Case 1: Super Admin password reset request
        - request_password_reset returns True (does NOT return plaintext code)
        - send_email is called exactly once with correct recipient and subject
        - plaintext verification code is present in the email body
        - verification_codes record created with purpose=PASSWORD_RESET
        - user_id points to Super Admin
        - school_id IS NULL
        - code_hash differs from plaintext code (not stored in plaintext)
        - Account remains global with school_id=None
        """
        mock_send.return_value = True
        success = PasswordResetService.request_password_reset(email=self.user_super_admin.email)

        self.assertTrue(success)
        self.assertNotIsInstance(success, str)
        mock_send.assert_called_once()

        call_kwargs = mock_send.call_args[1]
        self.assertEqual(call_kwargs["to_email"], self.user_super_admin.email)
        self.assertEqual(call_kwargs["subject"], "AcademixHive Password Reset")
        self.assertIn("15 minutes", call_kwargs["text_body"])

        code = _extract_code(call_kwargs["text_body"])
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

        record = VerificationCode.query.filter_by(
            email=self.user_super_admin.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()

        self.assertIsNotNone(record)
        self.assertEqual(record.purpose, VerificationPurpose.PASSWORD_RESET)
        self.assertEqual(record.user_id, self.user_super_admin.id)
        self.assertIsNone(record.school_id)
        self.assertNotEqual(record.code_hash, code)
        self.assertNotIn(code, record.code_hash)
        self.assertTrue(check_password_hash(record.code_hash, code))

        # Account remains global; no school assigned to Super Admin
        db.session.refresh(self.user_super_admin)
        self.assertIsNone(self.user_super_admin.school_id)

        # Store for test_02
        self.__class__.super_admin_code = code

    # =========================================================================
    # Test Case 2: Super Admin Password Reset Completion
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_02_super_admin_password_reset_completion(self, mock_send):
        """
        Test Case 2: Super Admin password reset completion
        - Reset succeeds with generated reset code
        - verification code used_at is populated
        - password_hash changes
        - Plaintext password is not stored
        - Super Admin authenticates with new password
        - Old password no longer authenticates
        """
        code = getattr(self.__class__, "super_admin_code", None)
        if not code:
            mock_send.return_value = True
            PasswordResetService.request_password_reset(email=self.user_super_admin.email)
            code = _extract_code(mock_send.call_args[1]["text_body"])

        record = VerificationCode.query.filter_by(
            email=self.user_super_admin.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()
        self.assertIsNotNone(record)

        old_hash = self.user_super_admin.password_hash
        old_password = self.test_password
        new_password = "SuperAdminNewPass456!"

        success = PasswordResetService.reset_password(
            email=self.user_super_admin.email,
            code=code,
            new_password=new_password,
        )
        self.assertTrue(success)

        # Verification code used_at is populated
        db.session.refresh(record)
        self.assertIsNotNone(record.used_at)

        # Password hash changes and plaintext password is not stored
        db.session.refresh(self.user_super_admin)
        self.assertNotEqual(self.user_super_admin.password_hash, old_hash)
        self.assertNotEqual(self.user_super_admin.password_hash, new_password)
        self.assertNotIn(new_password, self.user_super_admin.password_hash)

        # Super Admin can authenticate with the new password
        auth_user = AuthService.authenticate_user(
            email=self.user_super_admin.email,
            password=new_password,
        )
        self.assertIsNotNone(auth_user)
        self.assertEqual(auth_user.id, self.user_super_admin.id)

        # Old password no longer authenticates
        with self.assertRaises(ValueError):
            AuthService.authenticate_user(
                email=self.user_super_admin.email,
                password=old_password,
            )

        # Account remains global
        self.assertIsNone(self.user_super_admin.school_id)

    # =========================================================================
    # Test Case 3: Tenant User Password Reset
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_03_tenant_user_password_reset(self, mock_send):
        """
        Test Case 3: Tenant user password reset
        - verification_codes.school_id equals user's school_id
        - purpose == PASSWORD_RESET
        - user_id is the tenant user's ID
        - send_email called with tenant user's email
        - Generated code successfully resets that user's password
        - Proves tenant behavior was preserved
        """
        self.assertIsNotNone(self.user_tenant.school_id)
        self.assertEqual(self.user_tenant.school_id, self.school.id)

        old_tenant_hash = self.user_tenant.password_hash
        old_tenant_pass = self.test_password
        new_tenant_pass = "TenantUserNewPass456!"

        mock_send.return_value = True
        success_req = PasswordResetService.request_password_reset(email=self.user_tenant.email)
        self.assertTrue(success_req)
        mock_send.assert_called_once()
        self.assertEqual(mock_send.call_args[1]["to_email"], self.user_tenant.email)
        code = _extract_code(mock_send.call_args[1]["text_body"])

        record = VerificationCode.query.filter_by(
            email=self.user_tenant.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()

        self.assertIsNotNone(record)
        self.assertEqual(record.school_id, self.user_tenant.school_id)
        self.assertEqual(record.school_id, self.school.id)
        self.assertEqual(record.purpose, VerificationPurpose.PASSWORD_RESET)
        self.assertEqual(record.user_id, self.user_tenant.id)

        # Reset password
        success = PasswordResetService.reset_password(
            email=self.user_tenant.email,
            code=code,
            new_password=new_tenant_pass,
        )
        self.assertTrue(success)

        # Verify used_at and authentication
        db.session.refresh(record)
        self.assertIsNotNone(record.used_at)

        db.session.refresh(self.user_tenant)
        self.assertNotEqual(self.user_tenant.password_hash, old_tenant_hash)
        self.assertEqual(self.user_tenant.school_id, self.school.id)

        auth_user = AuthService.authenticate_user(
            email=self.user_tenant.email,
            password=new_tenant_pass,
        )
        self.assertEqual(auth_user.id, self.user_tenant.id)

        with self.assertRaises(ValueError):
            AuthService.authenticate_user(
                email=self.user_tenant.email,
                password=old_tenant_pass,
            )

    # =========================================================================
    # Test Case 4: Registration Code with NULL School
    # =========================================================================

    def test_04_registration_code_with_null_school(self):
        """
        Test Case 4: Registration code with NULL school
        - VerificationService.generate_code(purpose=REGISTRATION, school_id=None) raises ValueError
        - VerificationService.verify_code(purpose=REGISTRATION, school_id=None) raises ValueError
        """
        email = "reg_null_school@test.com"
        with self.assertRaises(ValueError) as ctx_gen:
            VerificationService.generate_code(
                email=email,
                purpose=VerificationPurpose.REGISTRATION,
                school_id=None,
            )
        self.assertEqual(
            str(ctx_gen.exception),
            "school_id is required for registration verification codes.",
        )

        with self.assertRaises(ValueError) as ctx_ver:
            VerificationService.verify_code(
                email=email,
                code="123456",
                purpose=VerificationPurpose.REGISTRATION,
                school_id=None,
            )
        self.assertEqual(
            str(ctx_ver.exception),
            "school_id is required for registration verification codes.",
        )

        # Also verify with string purpose "registration"
        with self.assertRaises(ValueError) as ctx_str_gen:
            VerificationService.generate_code(
                email=email,
                purpose="registration",
                school_id=None,
            )
        self.assertEqual(
            str(ctx_str_gen.exception),
            "school_id is required for registration verification codes.",
        )

        with self.assertRaises(ValueError) as ctx_str_ver:
            VerificationService.verify_code(
                email=email,
                code="123456",
                purpose="registration",
                school_id=None,
            )
        self.assertEqual(
            str(ctx_str_ver.exception),
            "school_id is required for registration verification codes.",
        )

    # =========================================================================
    # Test Case 5: Database Registration Check Constraint
    # =========================================================================

    def test_05_database_registration_constraint(self):
        """
        Test Case 5: Database registration check constraint
        - Direct VerificationCode registration record with school_id=NULL fails
          commit due to ck_verification_codes_registration_school_id
        - Direct VerificationCode PASSWORD_RESET record with school_id=NULL succeeds
        """
        bad_code = VerificationCode(
            school_id=None,
            email="db_constraint_check@test.com",
            user_id=None,
            code_hash=generate_password_hash("123456"),
            purpose=VerificationPurpose.REGISTRATION,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        db.session.add(bad_code)

        try:
            with self.assertRaises(IntegrityError) as ctx:
                db.session.commit()
            self.assertIn("ck_verification_codes_registration_school_id", str(ctx.exception).lower())
        finally:
            db.session.rollback()

        # Conversely, direct PASSWORD_RESET record with school_id=NULL commits successfully
        valid_reset = VerificationCode(
            school_id=None,
            email="valid_reset_check@test.com",
            user_id=None,
            code_hash=generate_password_hash("654321"),
            purpose=VerificationPurpose.PASSWORD_RESET,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        db.session.add(valid_reset)
        db.session.commit()
        self.assertIsNotNone(valid_reset.id)
        self.assertIsNone(valid_reset.school_id)

        # Clean up
        db.session.delete(valid_reset)
        db.session.commit()

    def test_05b_generate_code_returns_code_and_record_id(self):
        """
        Verify that VerificationService.generate_code returns both:
        - The plaintext verification code
        - The newly created VerificationCode record ID
        """
        email = "return_tuple_test@test.com"
        result = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)
        plaintext_code, record_id = result
        self.assertIsInstance(plaintext_code, str)
        self.assertEqual(len(plaintext_code), 6)
        self.assertIsInstance(record_id, int)

        # Load record directly from DB by primary key
        try:
            record = db.session.get(VerificationCode, record_id)
            self.assertIsNotNone(record)
            self.assertEqual(record.email, email)
            self.assertEqual(record.purpose, VerificationPurpose.PASSWORD_RESET)
            self.assertIsNone(record.used_at)
            self.assertTrue(check_password_hash(record.code_hash, plaintext_code))
        finally:
            db.session.query(VerificationCode).filter(
                VerificationCode.id == record_id
            ).delete(synchronize_session=False)
            db.session.commit()

    # =========================================================================
    # Test Case 6: Code Expiration
    # =========================================================================

    def test_06_code_expiration(self):
        """
        Test Case 6: Code expiration
        - Expired verification code cannot be successfully verified
        - reset_password raises ValueError for expired code
        """
        email = "expire_test@test.com"
        code, _ = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )

        record = VerificationCode.query.filter_by(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()
        self.assertIsNotNone(record)

        # Set expires_at in the past
        record.expires_at = datetime.now(timezone.utc) - timedelta(minutes=10)
        db.session.commit()

        # VerificationService.verify_code returns False
        is_valid = VerificationService.verify_code(
            email=email,
            code=code,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        self.assertFalse(is_valid)

        # Ensure used_at was not populated
        db.session.refresh(record)
        self.assertIsNone(record.used_at)

        # PasswordResetService.reset_password raises ValueError
        with self.assertRaises(ValueError) as ctx:
            PasswordResetService.reset_password(
                email=email,
                code=code,
                new_password="ExpiredPass123!Secure",
            )
        self.assertEqual(str(ctx.exception), "Invalid or expired verification code.")

    # =========================================================================
    # Test Case 7: Single-Use Code
    # =========================================================================

    def test_07_single_use_code(self):
        """
        Test Case 7: Single-use code
        - First verification succeeds and consumes code
        - Second verification with the same code fails
        """
        email = "single_use_test@test.com"
        code, _ = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )

        # First verification succeeds
        first_result = VerificationService.verify_code(
            email=email,
            code=code,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        self.assertTrue(first_result)

        record = VerificationCode.query.filter_by(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
        ).order_by(VerificationCode.id.desc()).first()
        self.assertIsNotNone(record)
        self.assertIsNotNone(record.used_at)

        # Second verification fails
        second_result = VerificationService.verify_code(
            email=email,
            code=code,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        self.assertFalse(second_result)

    # =========================================================================
    # Test Case 8: Previous Code Invalidation
    # =========================================================================

    def test_08_previous_code_invalidation(self):
        """
        Test Case 8: Previous code invalidation
        - Generating a new code for same email/purpose invalidates previous unused code
        - Previous code can no longer be verified
        - New code can be verified
        """
        email = "invalidation_test@test.com"

        # 1. Generate first code
        code_1, rec1_id = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        record_1 = VerificationCode.query.filter_by(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()
        self.assertIsNotNone(record_1)
        self.assertIsNone(record_1.used_at)
        self.assertEqual(record_1.id, rec1_id)

        # 2. Generate second code for same email and purpose
        code_2, rec2_id = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=None,
        )
        record_2 = VerificationCode.query.filter_by(
            email=email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()
        self.assertIsNotNone(record_2)
        self.assertNotEqual(record_2.id, rec1_id)
        self.assertEqual(record_2.id, rec2_id)

        # Verify record_1 is now invalidated (used_at is populated)
        db.session.refresh(record_1)
        self.assertIsNotNone(record_1.used_at)

        # Code 1 verification fails
        self.assertFalse(
            VerificationService.verify_code(
                email=email,
                code=code_1,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=None,
            )
        )

        # Code 2 verification succeeds
        self.assertTrue(
            VerificationService.verify_code(
                email=email,
                code=code_2,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=None,
            )
        )

    # =========================================================================
    # Test Case 9: Forgot-Password Route Enumeration Protection
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_09_forgot_password_route_enumeration_protection(self, mock_send):
        """
        Test Case 9: Forgot-password route enumeration protection
        - POST /api/auth/forgot-password with active account returns HTTP 200 and sends email
        - POST /api/auth/forgot-password with nonexistent email returns HTTP 200 and sends NO email
        - Both expose identical generic recovery message
        - Inactive account also receives identical HTTP 200 without sending email or creating code
        """
        expected_message = "If an account is associated with this email, a recovery code has been sent."

        # 1. Existing active account
        mock_send.return_value = True
        resp_active = self.client.post(
            "/api/auth/forgot-password",
            json={"email": self.user_super_admin.email},
        )
        self.assertEqual(resp_active.status_code, 200)
        data_active = resp_active.get_json()
        self.assertEqual(data_active.get("message"), expected_message)
        mock_send.assert_called_once()
        self.assertEqual(mock_send.call_args[1]["to_email"], self.user_super_admin.email)

        # 2. Nonexistent email
        mock_send.reset_mock()
        resp_nonexistent = self.client.post(
            "/api/auth/forgot-password",
            json={"email": "nonexistent_ghost_99999@test.com"},
        )
        self.assertEqual(resp_nonexistent.status_code, 200)
        data_nonexistent = resp_nonexistent.get_json()
        self.assertEqual(data_nonexistent.get("message"), expected_message)
        mock_send.assert_not_called()

        # Response payloads are identical
        self.assertEqual(data_active, data_nonexistent)

        # 3. Inactive account
        mock_send.reset_mock()
        resp_inactive = self.client.post(
            "/api/auth/forgot-password",
            json={"email": self.user_inactive.email},
        )
        self.assertEqual(resp_inactive.status_code, 200)
        data_inactive = resp_inactive.get_json()
        self.assertEqual(data_inactive.get("message"), expected_message)
        mock_send.assert_not_called()

        # Verify no code was created for inactive user
        inactive_code = VerificationCode.query.filter_by(email=self.user_inactive.email).first()
        self.assertIsNone(inactive_code)

    # =========================================================================
    # Test Case 10: Reset-Password Route
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_10_reset_password_route(self, mock_send):
        """
        Test Case 10: Reset-password route
        - POST /api/auth/reset-password with valid code returns HTTP 200
        - Success message returned
        - Password actually changed in database and can authenticate
        - Code/OTP/JWT not returned in response
        - Invalid code rejected with HTTP 400
        - Expired code rejected with HTTP 400
        """
        user = self.user_api_route
        old_hash = user.password_hash
        old_pass = self.test_password
        new_pass = "ResetViaRoute123!Secure"

        mock_send.return_value = True
        PasswordResetService.request_password_reset(email=user.email)
        valid_code = _extract_code(mock_send.call_args[1]["text_body"])

        # 1. Valid reset
        resp = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": user.email,
                "code": valid_code,
                "new_password": new_pass,
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data.get("message"), "Password reset successfully.")

        # Ensure OTP/code/tokens not returned
        self.assertNotIn("code", data)
        self.assertNotIn("otp", data)
        self.assertNotIn("access_token", data)
        self.assertNotIn("token", data)

        # Password actually changed in database
        db.session.refresh(user)
        self.assertNotEqual(user.password_hash, old_hash)
        self.assertTrue(check_password_hash(user.password_hash, new_pass))
        self.assertFalse(check_password_hash(user.password_hash, old_pass))

        # Can authenticate with new password
        auth_user = AuthService.authenticate_user(email=user.email, password=new_pass)
        self.assertEqual(auth_user.id, user.id)

        # 2. Invalid code rejected
        resp_invalid = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": user.email,
                "code": "999999",
                "new_password": "AnotherNewPass456!",
            },
        )
        self.assertEqual(resp_invalid.status_code, 400)
        self.assertIn("error", resp_invalid.get_json())
        self.assertEqual(resp_invalid.get_json()["error"], "Invalid or expired verification code.")

        # 3. Expired code rejected
        mock_send.reset_mock()
        PasswordResetService.request_password_reset(email=user.email)
        exp_code = _extract_code(mock_send.call_args[1]["text_body"])
        rec_exp = VerificationCode.query.filter_by(
            email=user.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            used_at=None,
        ).order_by(VerificationCode.id.desc()).first()
        rec_exp.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.commit()

        resp_expired = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": user.email,
                "code": exp_code,
                "new_password": "AnotherNewPass789!",
            },
        )
        self.assertEqual(resp_expired.status_code, 400)
        self.assertIn("error", resp_expired.get_json())
        self.assertEqual(resp_expired.get_json()["error"], "Invalid or expired verification code.")

    # =========================================================================
    # Test Case 11: Security Requirements
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_11_security_requirements(self, mock_send):
        """
        Security Requirements Verification:
        - Passwords are never returned by API responses.
        - password_hash is never returned by API responses.
        - Verification plaintext codes are not persisted.
        - Super Admin does not receive a fake/sentinel school.
        - Super Admin school_id remains NULL.
        - No JWT is issued by forgot-password or reset-password endpoints.
        """
        # 1. API endpoint responses inspection
        fp_resp = self.client.post(
            "/api/auth/forgot-password",
            json={"email": self.user_super_admin.email},
        )
        fp_data = fp_resp.get_json()
        fp_raw = fp_resp.get_data(as_text=True)

        mock_send.reset_mock()
        mock_send.return_value = True
        PasswordResetService.request_password_reset(email=self.user_api_route.email)
        sec_code = _extract_code(mock_send.call_args[1]["text_body"])
        sec_new_pass = "SecPassReqCheck123!XYZ"
        rp_resp = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": self.user_api_route.email,
                "code": sec_code,
                "new_password": sec_new_pass,
            },
        )
        rp_data = rp_resp.get_json()
        rp_raw = rp_resp.get_data(as_text=True)

        db.session.refresh(self.user_super_admin)
        db.session.refresh(self.user_api_route)

        # Passwords never returned by API responses
        self.assertNotIn("password", fp_data)
        self.assertNotIn(self.test_password, fp_raw)
        self.assertNotIn(sec_new_pass, rp_raw)

        # password_hash never returned by API responses
        self.assertNotIn("password_hash", fp_data)
        self.assertNotIn("password_hash", rp_data)
        self.assertNotIn("hash", fp_data)
        self.assertNotIn("hash", rp_data)
        self.assertNotIn(self.user_super_admin.password_hash, fp_raw)
        self.assertNotIn(self.user_api_route.password_hash, rp_raw)

        # No JWT is issued by forgot-password or reset-password endpoints
        for data in [fp_data, rp_data]:
            self.assertNotIn("access_token", data)
            self.assertNotIn("token", data)
            self.assertNotIn("jwt", data)
            self.assertNotIn("Authorization", data)

        # Verification plaintext codes are not persisted
        all_tracked_codes = VerificationCode.query.filter(
            VerificationCode.email.in_(self.tracked_emails)
        ).all()
        self.assertGreater(len(all_tracked_codes), 0)
        for record in all_tracked_codes:
            # Hash must never equal the plaintext code
            self.assertNotEqual(record.code_hash, sec_code)
            # Hash length must be standard Werkzeug hash length (>= 20 chars)
            self.assertGreater(len(record.code_hash), 20)
            self.assertTrue(
                record.code_hash.startswith("scrypt:") or record.code_hash.startswith("pbkdf2:"),
                f"Unexpected hash format: {record.code_hash}",
            )

        # Super Admin does not receive a fake/sentinel school; school_id remains NULL
        self.assertIsNone(self.user_super_admin.school_id)
        sa_codes = VerificationCode.query.filter_by(
            email=self.user_super_admin.email
        ).all()
        for sa_code in sa_codes:
            self.assertIsNone(sa_code.school_id)

    # =========================================================================
    # Test Case 12: Input and Route Validations
    # =========================================================================

    def test_12_password_reset_input_and_route_validations(self):
        """
        Validations on forgot-password and reset-password endpoints:
        - Invalid request bodies (non-JSON, missing fields, disallowed fields)
        - Password length validation (< 6 chars)
        - Blank/invalid emails
        """
        # forgot-password validation
        resp_no_json = self.client.post(
            "/api/auth/forgot-password",
            data="not json",
            content_type="text/plain",
        )
        self.assertEqual(resp_no_json.status_code, 400)

        resp_disallowed = self.client.post(
            "/api/auth/forgot-password",
            json={"email": self.user_super_admin.email, "extra": "field"},
        )
        self.assertEqual(resp_disallowed.status_code, 400)

        resp_empty_email = self.client.post(
            "/api/auth/forgot-password",
            json={"email": "   "},
        )
        self.assertEqual(resp_empty_email.status_code, 400)

        # reset-password validation
        resp_rp_no_json = self.client.post(
            "/api/auth/reset-password",
            data="not json",
            content_type="text/plain",
        )
        self.assertEqual(resp_rp_no_json.status_code, 400)

        resp_rp_disallowed = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": self.user_super_admin.email,
                "code": "123456",
                "new_password": "NewPass123!Secure",
                "extra": "field",
            },
        )
        self.assertEqual(resp_rp_disallowed.status_code, 400)

        resp_rp_short_pass = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": self.user_super_admin.email,
                "code": "123456",
                "new_password": "12345",
            },
        )
        self.assertEqual(resp_rp_short_pass.status_code, 400)
        self.assertIn("at least 6 characters", resp_rp_short_pass.get_json().get("error", ""))

        # Service level: empty or non-string inputs return False
        self.assertFalse(PasswordResetService.request_password_reset(None))
        self.assertFalse(PasswordResetService.request_password_reset(""))
        self.assertFalse(PasswordResetService.request_password_reset(123))

        with self.assertRaises(ValueError):
            PasswordResetService.reset_password(email="", code="123456", new_password="ValidPassword123!")
        with self.assertRaises(ValueError):
            PasswordResetService.reset_password(email="test@test.com", code="", new_password="ValidPassword123!")
        with self.assertRaises(ValueError):
            PasswordResetService.reset_password(email="test@test.com", code="123456", new_password="")
        with self.assertRaises(ValueError):
            PasswordResetService.reset_password(email="test@test.com", code="123456", new_password="short")

    # =========================================================================
    # Test Case 13: Email Delivery Failure Invalidates Code
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_13_email_delivery_failure_invalidates_code(self, mock_send):
        """
        Verify that if send_email raises EmailDeliveryError:
        - Generated verification code is immediately invalidated (used_at populated)
        - Code cannot subsequently be verified or used for password reset
        - EmailDeliveryError is re-raised to the caller
        - Plaintext code is not returned
        - Unrelated verification codes are NOT invalidated
        """
        mock_send.side_effect = EmailDeliveryError("SMTP connection dropped.")

        # Create an unrelated verification code for another user
        unrelated_code, unrelated_id = VerificationService.generate_code(
            email=self.user_tenant.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.user_tenant.school_id,
        )

        with self.assertRaises(EmailDeliveryError):
            PasswordResetService.request_password_reset(email=self.user_api_route.email)

        # Check DB record was invalidated (used_at is not None)
        record = VerificationCode.query.filter_by(
            email=self.user_api_route.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
        ).order_by(VerificationCode.id.desc()).first()

        self.assertIsNotNone(record)
        self.assertIsNotNone(record.used_at)

        # Code cannot be verified
        is_valid = VerificationService.verify_code(
            email=self.user_api_route.email,
            code="123456",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.user_api_route.school_id,
        )
        self.assertFalse(is_valid)

        # Cannot reset password
        with self.assertRaises(ValueError) as ctx:
            PasswordResetService.reset_password(
                email=self.user_api_route.email,
                code="123456",
                new_password="NewPass123!Secure",
            )
        self.assertEqual(str(ctx.exception), "Invalid or expired verification code.")

        # Verify that unrelated verification code was NOT invalidated
        unrelated_record = db.session.get(VerificationCode, unrelated_id)
        self.assertIsNotNone(unrelated_record)
        self.assertIsNone(unrelated_record.used_at)

        # Unrelated code can still be verified
        self.assertTrue(
            VerificationService.verify_code(
                email=self.user_tenant.email,
                code=unrelated_code,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.user_tenant.school_id,
            )
        )

    # =========================================================================
    # Test Case 14: Forgot-Password Route Preserves Enumeration Protection on Failure
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    def test_14_forgot_password_route_handles_email_failure_gracefully(self, mock_send):
        """
        Verify that if email delivery fails during POST /api/auth/forgot-password:
        - Route still returns HTTP 200 with standard generic recovery message
        - Account enumeration protection is preserved
        - No internal/SMTP error is exposed to client
        """
        mock_send.side_effect = EmailDeliveryError("SMTP connection dropped.")

        resp = self.client.post(
            "/api/auth/forgot-password",
            json={"email": self.user_super_admin.email},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(
            data.get("message"),
            "If an account is associated with this email, a recovery code has been sent.",
        )
        self.assertNotIn("error", data)
        self.assertNotIn("smtp", str(data).lower())
        self.assertNotIn("code", data)

    # =========================================================================
    # Test Case 15: Password Reset Email Cleanup Failure Handles Exception and Re-raises
    # =========================================================================

    @patch("app.services.auth.password_reset_service.send_email")
    @patch("app.services.auth.password_reset_service.db.session.get")
    @patch("app.services.auth.password_reset_service.db.session.rollback")
    def test_15_password_reset_email_cleanup_failure_handles_exception_and_reraises(
        self, mock_rollback, mock_db_get, mock_send
    ):
        """
        Verify that if cleanup raises an unexpected exception after EmailDeliveryError:
        - Transaction is rolled back
        - Cleanup failure is logged with logger.exception
        - Original EmailDeliveryError is re-raised without being replaced/masked
        """
        mock_send.side_effect = EmailDeliveryError("SMTP network failure.")
        mock_db_get.side_effect = Exception("Simulated DB error during cleanup.")

        with self.assertLogs("app.services.auth.password_reset_service", level="ERROR") as log_cm:
            with self.assertRaises(EmailDeliveryError) as ctx:
                PasswordResetService.request_password_reset(email=self.user_api_route.email)

        self.assertIn("SMTP network failure.", str(ctx.exception))
        mock_rollback.assert_called_once()
        self.assertTrue(
            any("Failed to invalidate generated password reset code" in msg for msg in log_cm.output)
        )

    # =========================================================================
    # Test Case 16: M1 Failed-Attempt Concurrency & Final-Attempt Serialization
    # =========================================================================

    def test_16_concurrent_failed_attempts_and_final_attempt_race(self):
        """
        Proves M1 concurrency guarantees on PostgreSQL:
        1. Parallel wrong attempts serialize safely, lock out at max_attempts, and never exceed max_attempts.
        2. A correct verification cannot execute between row-lock release and failed-attempt persistence
           on the final permitted failed attempt.
        3. Successful consumption prevents subsequent failed attempts from incrementing attempts.
        """
        # Part A: 6 parallel wrong attempts on max_attempts=3
        code_a, rec_a_id = VerificationService.generate_code(
            email="concurrent_fail_a@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            max_attempts=3,
        )
        barrier_a = threading.Barrier(6)

        def fail_worker():
            try:
                with self.app.app_context():
                    barrier_a.wait(timeout=10)
                    return (
                        "RES",
                        VerificationService.verify_code(
                            email="concurrent_fail_a@test.com",
                            code="000000",
                            purpose=VerificationPurpose.PASSWORD_RESET,
                            school_id=self.school.id,
                        ),
                    )
            except Exception as exc:
                return ("ERR", repr(exc))
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=6) as ex:
            results_a = [f.result(timeout=15) for f in [ex.submit(fail_worker) for _ in range(6)]]

        self.assertEqual([r for r in results_a if r[0] == "ERR"], [])
        self.assertEqual([r[1] for r in results_a], [False] * 6)

        db.session.expire_all()
        rec_a = db.session.get(VerificationCode, rec_a_id)
        self.assertEqual(rec_a.attempts, 3)
        self.assertIsNotNone(rec_a.used_at)
        # Subsequent correct code must fail and keep attempts == 3
        self.assertFalse(
            VerificationService.verify_code(
                email="concurrent_fail_a@test.com",
                code=code_a,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )
        db.session.expire_all()
        self.assertEqual(db.session.get(VerificationCode, rec_a_id).attempts, 3)

        # Part B: Deterministic reproduction of the former TOCTOU window between
        # db.session.rollback() and out-of-band attempt increment on the final permitted attempt.
        code_b, rec_b_id = VerificationService.generate_code(
            email="concurrent_final_race@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            max_attempts=2,
        )
        # Consume 1st attempt -> attempts == 1 (1 attempt remaining)
        self.assertFalse(
            VerificationService.verify_code(
                email="concurrent_final_race@test.com",
                code="111111",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )

        rollback_reached = threading.Event()
        orig_rollback = db.session.rollback
        wrong_tid = [None]
        race_results = {}

        def hooked_rollback(*args, **kwargs):
            orig_rollback(*args, **kwargs)
            if threading.get_ident() == wrong_tid[0]:
                rollback_reached.set()
                # Yield CPU slightly so Thread 2 has every chance to overtake if unlocked
                threading.Event().wait(0.05)

        def wrong_final_worker():
            wrong_tid[0] = threading.get_ident()
            try:
                with self.app.app_context():
                    race_results["wrong"] = VerificationService.verify_code(
                        email="concurrent_final_race@test.com",
                        code="999999",
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                    )
            finally:
                with self.app.app_context():
                    db.session.remove()

        def right_racing_worker():
            self.assertTrue(rollback_reached.wait(timeout=10))
            try:
                with self.app.app_context():
                    race_results["right"] = VerificationService.verify_code(
                        email="concurrent_final_race@test.com",
                        code=code_b,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                    )
            finally:
                with self.app.app_context():
                    db.session.remove()

        with patch.object(db.session, "rollback", side_effect=hooked_rollback):
            with ThreadPoolExecutor(max_workers=2) as ex:
                f_wrong = ex.submit(wrong_final_worker)
                f_right = ex.submit(right_racing_worker)
                f_wrong.result(timeout=15)
                f_right.result(timeout=15)

        self.assertFalse(race_results["wrong"])
        self.assertFalse(race_results["right"])
        db.session.expire_all()
        rec_b = db.session.get(VerificationCode, rec_b_id)
        self.assertEqual(rec_b.attempts, 2)
        self.assertIsNotNone(rec_b.used_at)

        # Part C: Racing right + wrong attempts when fresh -> mutually consistent & never > max_attempts,
        # and no attempt increment after successful consumption
        code_c, rec_c_id = VerificationService.generate_code(
            email="concurrent_consume_race@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            max_attempts=5,
        )
        barrier_c = threading.Barrier(2)

        def verify_c(submitted_code):
            try:
                with self.app.app_context():
                    barrier_c.wait(timeout=10)
                    return VerificationService.verify_code(
                        email="concurrent_consume_race@test.com",
                        code=submitted_code,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                    )
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as ex:
            r_ok = ex.submit(verify_c, code_c)
            r_bad = ex.submit(verify_c, "000000")
            self.assertTrue(r_ok.result(timeout=15))
            self.assertFalse(r_bad.result(timeout=15))

        db.session.expire_all()
        rec_c = db.session.get(VerificationCode, rec_c_id)
        self.assertIsNotNone(rec_c.used_at)
        attempts_after_consume = rec_c.attempts
        self.assertLessEqual(attempts_after_consume, 1)
        # Further wrong guess after consumption must never increment attempts
        self.assertFalse(
            VerificationService.verify_code(
                email="concurrent_consume_race@test.com",
                code="000000",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )
        db.session.expire_all()
        self.assertEqual(db.session.get(VerificationCode, rec_c_id).attempts, attempts_after_consume)

    # =========================================================================
    # Test Case 17: L1 Identity-Map Refresh & L2 Standalone Invalidation Tx
    # =========================================================================

    def test_17_stale_identity_map_refresh_and_invalidation_tx_contract(self):
        """
        Proves:
        - L1: verify_code_and_get_record() and invalidate_previous_code() use populate_existing()
          and honor concurrent DB updates even when an ORM row is cached in db.session.
        - L2: invalidate_previous_code(commit=True) closes tx and advisory lock when 0 rows match,
          while commit=False preserves unrelated staged changes.
        """
        code, rec_id = VerificationService.generate_code(
            email="stale_imap@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        # Load row into db.session identity map BEFORE external DB mutation
        cached = db.session.get(VerificationCode, rec_id)
        self.assertIsNone(cached.used_at)
        self.assertEqual(cached.attempts, 0)

        # External connection marks row used_at & attempts=5
        with db.engine.begin() as conn:
            conn.execute(
                sa.update(VerificationCode)
                .where(VerificationCode.id == rec_id)
                .values(attempts=5, used_at=datetime.now(timezone.utc))
            )

        # Without populate_existing(), cached ORM row would appear unused
        self.assertIsNone(
            VerificationService.verify_code_and_get_record(
                email="stale_imap@test.com",
                code=code,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )

        # Second check: stale identity map during verify (expires_at) & invalidate_previous_code() (used_at)
        code2, rec2_id = VerificationService.generate_code(
            email="stale_inv@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        _ = db.session.get(VerificationCode, rec2_id)
        past_exp = datetime.now(timezone.utc) - timedelta(minutes=20)
        with db.engine.begin() as conn:
            conn.execute(
                sa.update(VerificationCode)
                .where(VerificationCode.id == rec2_id)
                .values(expires_at=past_exp)
            )
        refreshed = VerificationService.verify_code_and_get_record(
            email="stale_inv@test.com",
            code=code2,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        self.assertIsNone(refreshed)

        # Also test invalidate_previous_code() with stale identity-map row modified externally to used
        _, rec3_id = VerificationService.generate_code(
            email="stale_inv_refresh@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        _ = db.session.get(VerificationCode, rec3_id)
        ext_used_at = datetime.now(timezone.utc) - timedelta(seconds=30)
        with db.engine.begin() as conn:
            conn.execute(
                sa.update(VerificationCode)
                .where(VerificationCode.id == rec3_id)
                .values(used_at=ext_used_at)
            )
        inv_stale = VerificationService.invalidate_previous_code(
            email="stale_inv_refresh@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        self.assertEqual(inv_stale, 0)
        db.session.expire_all()
        self.assertEqual(db.session.get(VerificationCode, rec3_id).used_at, ext_used_at)

        # L2: invalidate_previous_code(commit=True) with 0 matching rows closes tx cleanly
        db.session.commit()
        inv_count = VerificationService.invalidate_previous_code(
            email="no_unused_codes@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            commit=True,
        )
        self.assertEqual(inv_count, 0)
        self.assertIsNone(db.session().get_transaction())
        self.assertFalse(db.session().in_transaction())
        adv_locks = db.session.execute(
            sa.text(
                "SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
            )
        ).scalar()
        self.assertEqual(adv_locks, 0)
        db.session.commit()

        # L2: commit=False does not commit unrelated staged writes
        staged_code = VerificationCode(
            school_id=self.school.id,
            email="staged_uncommitted@test.com",
            user_id=None,
            code_hash=generate_password_hash("123456"),
            purpose=VerificationPurpose.PASSWORD_RESET.value,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=15),
        )
        db.session.add(staged_code)
        VerificationService.invalidate_previous_code(
            email="other_user@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            commit=False,
        )
        self.assertTrue(db.session().in_transaction())
        # Must still be uncommitted from an independent connection's perspective
        with db.engine.connect() as ext_conn:
            committed_count = ext_conn.execute(
                sa.text(
                    "SELECT COUNT(*) FROM verification_codes WHERE email = 'staged_uncommitted@test.com'"
                )
            ).scalar()
            self.assertEqual(committed_count, 0)
        db.session.rollback()
        self.assertEqual(
            VerificationCode.query.filter_by(email="staged_uncommitted@test.com").count(),
            0,
        )

    # =========================================================================
    # Test Case 18: L3 Ordering Tiebreaker & L4 Validation / Scope Guards
    # =========================================================================

    def test_18_deterministic_ordering_and_validation_edge_cases(self):
        """
        Proves L3 & L4:
        - Equal created_at timestamps deterministically prefer highest VerificationCode.id DESC.
        - school_id <= 0 rejected on generation/invalidation and returns None/False on verify/status.
        - get_active_code_status() enforces REGISTRATION school_id and blocks unscoped tenant leakage.
        - send_verification_email() rejects non-empty custom templates lacking '{code}' before minting.
        """
        # L3: Same created_at tiebreaker selects higher ID first in both status & verify
        fixed_ts = datetime.now(timezone.utc)
        rec_low = VerificationCode(
            school_id=self.school.id,
            email="tiebreak@test.com",
            code_hash=generate_password_hash("111111"),
            purpose=VerificationPurpose.PASSWORD_RESET.value,
            expires_at=fixed_ts + timedelta(minutes=15),
            created_at=fixed_ts,
        )
        rec_high = VerificationCode(
            school_id=self.school.id,
            email="tiebreak@test.com",
            code_hash=generate_password_hash("222222"),
            purpose=VerificationPurpose.PASSWORD_RESET.value,
            expires_at=fixed_ts + timedelta(minutes=15),
            created_at=fixed_ts,
        )
        db.session.add_all([rec_low, rec_high])
        db.session.commit()

        status = VerificationService.get_active_code_status(
            email="tiebreak@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        self.assertIsNotNone(status)
        self.assertEqual(status["id"], rec_high.id)
        self.assertTrue(
            VerificationService.verify_code(
                email="tiebreak@test.com",
                code="222222",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )

        # L4: school_id <= 0 validation
        for bad_school_id in (0, -1):
            with self.assertRaises(ValueError):
                VerificationService.generate_code(
                    email="bad_sid@test.com",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=bad_school_id,
                )
            with self.assertRaises(ValueError):
                VerificationService.invalidate_previous_code(
                    email="bad_sid@test.com",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=bad_school_id,
                )
            self.assertFalse(
                VerificationService.verify_code(
                    email="bad_sid@test.com",
                    code="123456",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=bad_school_id,
                )
            )
            self.assertIsNone(
                VerificationService.get_active_code_status(
                    email="bad_sid@test.com",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=bad_school_id,
                )
            )

        # L4: get_active_code_status() REGISTRATION & cross-school scope guard
        with self.assertRaises(ValueError):
            VerificationService.get_active_code_status(
                email="scope_guard@test.com",
                purpose=VerificationPurpose.REGISTRATION,
                school_id=None,
            )

        VerificationService.generate_code(
            email="tenant_only_status@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        self.assertIsNone(
            VerificationService.get_active_code_status(
                email="tenant_only_status@test.com",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=None,
                exact_scope=False,
            )
        )
        self.assertIsNotNone(
            VerificationService.get_active_code_status(
                email="tenant_only_status@test.com",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        )

        # L4: Custom email templates omitting '{code}' fail before generating any record
        VerificationService.generate_code(
            email="template_guard@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        before_count = VerificationCode.query.filter_by(
            email="template_guard@test.com", used_at=None
        ).count()
        self.assertEqual(before_count, 1)

        with self.assertRaises(ValueError):
            VerificationService.send_verification_email(
                email="template_guard@test.com",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
                text_body="Missing placeholder body",
            )
        with self.assertRaises(ValueError):
            VerificationService.send_verification_email(
                email="template_guard@test.com",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
                html_body="<p>Missing placeholder html</p>",
            )
        # Existing code was NOT invalidated and no spare code was created
        self.assertEqual(
            VerificationCode.query.filter_by(email="template_guard@test.com", used_at=None).count(),
            1,
        )

    @patch("app.services.auth.password_reset_service.send_email")
    def test_19_dynamic_expiry_text_pii_free_logs_and_config_error_handling(self, mock_send):
        """
        Verify PasswordResetService derives expiration wording dynamically from
        VERIFICATION_CODE_EXPIRES_MINUTES, logs user_id instead of raw email PII on failure,
        and forgot-password logs EmailConfigurationError at ERROR while preserving 200.
        """
        orig_expiry = self.app.config.get("VERIFICATION_CODE_EXPIRES_MINUTES")
        self.app.config["VERIFICATION_CODE_EXPIRES_MINUTES"] = 25
        try:
            self.assertTrue(PasswordResetService.request_password_reset(email=self.user_api_route.email))
            sent_kwargs = mock_send.call_args[1]
            self.assertIn("25 minutes", sent_kwargs["text_body"])
            self.assertIn("25 minutes", sent_kwargs["html_body"])

            # Configuration error logs at ERROR with user_id only (no raw email PII)
            # and route still returns HTTP 200 anti-enumeration response.
            mock_send.reset_mock()
            mock_send.side_effect = EmailConfigurationError("RESEND_API_KEY configuration is required.")
            with self.assertLogs("app.services.auth.password_reset_service", level="ERROR") as svc_logs, \
                 self.assertLogs("app.routes.auth_routes", level="ERROR") as route_logs:
                resp = self.client.post(
                    "/api/auth/forgot-password",
                    json={"email": self.user_api_route.email},
                )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(
                resp.get_json()["message"],
                "If an account is associated with this email, a recovery code has been sent.",
            )
            svc_text = " ".join(svc_logs.output)
            route_text = " ".join(route_logs.output)
            self.assertIn(f"user_id={self.user_api_route.id}", svc_text)
            self.assertNotIn(self.user_api_route.email, svc_text)
            self.assertIn("email configuration error", route_text.lower())
            self.assertNotIn(self.user_api_route.email, route_text)
        finally:
            if orig_expiry is not None:
                self.app.config["VERIFICATION_CODE_EXPIRES_MINUTES"] = orig_expiry
            else:
                self.app.config.pop("VERIFICATION_CODE_EXPIRES_MINUTES", None)

    def test_20_verification_service_control_char_email_and_non_leaking_purpose_validation(self):
        """Reject CR/LF & control chars in emails and reject invalid purposes without echoing input."""
        for bad_email in (
            "user\r\ninjected@test.com",
            "user@test.com\r\n",
            "\nuser@test.com",
            "user@test.com\x00",
            "a..b@test.com",
        ):
            with self.assertRaises(ValueError):
                VerificationService._normalize_email(bad_email)
            with self.assertRaises(ValueError):
                VerificationService.generate_code(
                    email=bad_email,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=self.school.id,
                )
            self.assertFalse(
                VerificationService.verify_code(
                    email=bad_email,
                    code="123456",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=self.school.id,
                )
            )

        leaked_sentinel = "SENSITIVE_CALLER_TOKEN_XYZ"
        for bad_purpose in (
            12345,
            {"token": leaked_sentinel},
            f"{leaked_sentinel}\r\n",
            "",
            "   ",
            "p" * 65,
        ):
            with self.assertRaises(ValueError) as ctx:
                VerificationService._normalize_purpose(bad_purpose)
            self.assertNotIn(leaked_sentinel, str(ctx.exception))
            self.assertNotIn("12345", str(ctx.exception))

        # Preserves valid enum and trimmed lowercase string behavior
        self.assertEqual(
            VerificationService._normalize_purpose(VerificationPurpose.PASSWORD_RESET),
            "password_reset",
        )
        self.assertEqual(
            VerificationService._normalize_purpose("  Custom_Flow "),
            "custom_flow",
        )

    def test_21_advisory_lock_cleanup_on_exception_and_unlock_failure(self):
        """Verify lock_conn unlock/invalidate/close lifecycle across lock errors, verify errors, and unlock failures."""
        school_id = self.school.id
        code, _ = VerificationService.generate_code(
            email="lock_cleanup@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=school_id,
        )

        # 1. Exception after acquiring pg_advisory_lock still releases lock and closes connection
        db.session.execute(sa.text("SELECT 1"))
        mock_conn = MagicMock()
        mock_conn.execute.return_value.scalar.return_value = True
        with patch.object(db.engine, "connect", return_value=mock_conn), \
             patch("app.services.auth.verification_service.check_password_hash", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                VerificationService.verify_code_and_get_record(
                    email="lock_cleanup@test.com",
                    code=code,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=school_id,
                )
        sql_calls = [str(call.args[0]) for call in mock_conn.execute.call_args_list if call.args]
        self.assertTrue(any("pg_advisory_lock" in s for s in sql_calls))
        self.assertTrue(any("pg_advisory_unlock" in s for s in sql_calls))
        mock_conn.invalidate.assert_not_called()
        mock_conn.close.assert_called_once()
        db.session.rollback()

        # 2. Failure acquiring pg_advisory_lock skips spurious pg_advisory_unlock, invalidates uncertain conn, and closes
        db.session.execute(sa.text("SELECT 1"))
        mock_conn_acq_fail = MagicMock()
        mock_conn_acq_fail.execute.side_effect = RuntimeError("lock acquire failed")
        with patch.object(db.engine, "connect", return_value=mock_conn_acq_fail):
            with self.assertRaises(RuntimeError) as ctx_acq:
                VerificationService.verify_code_and_get_record(
                    email="lock_cleanup@test.com",
                    code=code,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=school_id,
                )
        self.assertEqual(str(ctx_acq.exception), "lock acquire failed")
        self.assertEqual(mock_conn_acq_fail.execute.call_count, 1)
        mock_conn_acq_fail.invalidate.assert_called_once()
        mock_conn_acq_fail.close.assert_called_once()
        db.session.rollback()

        # 3. Failure releasing pg_advisory_unlock invalidates pooled connection before closing
        db.session.execute(sa.text("SELECT 1"))
        mock_conn_unlock_fail = MagicMock()

        def exec_behavior(stmt, params=None):
            if "pg_advisory_unlock" in str(stmt):
                raise RuntimeError("unlock failed")
            return MagicMock()

        mock_conn_unlock_fail.execute.side_effect = exec_behavior
        with patch.object(db.engine, "connect", return_value=mock_conn_unlock_fail):
            with self.assertLogs("app.services.auth.verification_service", level="ERROR") as log_cap:
                matched = VerificationService.verify_code_and_get_record(
                    email="lock_cleanup@test.com",
                    code=code,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=school_id,
                    commit=False,
                )
        self.assertIsNotNone(matched)
        mock_conn_unlock_fail.invalidate.assert_called_once()
        mock_conn_unlock_fail.close.assert_called_once()
        self.assertIn("Failed to cleanly release verification advisory lock", " ".join(log_cap.output))
        db.session.rollback()

        # 4. Non-True unlock return values (False, None, "unexpected") invalidate connection
        for non_true_val in (False, None, "true"):
            db.session.execute(sa.text("SELECT 1"))
            mock_conn_bad_val = MagicMock()
            mock_conn_bad_val.execute.return_value.scalar.return_value = non_true_val
            with patch.object(db.engine, "connect", return_value=mock_conn_bad_val):
                with self.assertLogs("app.services.auth.verification_service", level="ERROR"):
                    matched_nv = VerificationService.verify_code_and_get_record(
                        email="lock_cleanup@test.com",
                        code=code,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=school_id,
                        commit=False,
                    )
            self.assertIsNotNone(matched_nv)
            mock_conn_bad_val.invalidate.assert_called_once()
            mock_conn_bad_val.close.assert_called_once()
            db.session.rollback()

        # 5. Failure during invalidate(), close(), lock commit(), and _persist_failed_attempt() never mask primary error
        # 5a: invalidate() & close() both fail while primary RuntimeError still propagates cleanly
        db.session.execute(sa.text("SELECT 1"))
        mock_conn_all_fail = MagicMock()
        mock_conn_all_fail.execute.side_effect = lambda stmt, p=None: (_ for _ in ()).throw(
            RuntimeError("unlock broke")
        ) if "pg_advisory_unlock" in str(stmt) else MagicMock()
        mock_conn_all_fail.invalidate.side_effect = RuntimeError("invalidate broke")
        mock_conn_all_fail.close.side_effect = RuntimeError("close broke")
        with patch.object(db.engine, "connect", return_value=mock_conn_all_fail), \
             patch("app.services.auth.verification_service.check_password_hash", side_effect=ValueError("primary verify failure")):
            with self.assertLogs("app.services.auth.verification_service", level="ERROR") as multi_logs:
                with self.assertRaises(ValueError) as ctx_primary:
                    VerificationService.verify_code_and_get_record(
                        email="lock_cleanup@test.com",
                        code=code,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=school_id,
                    )
        self.assertEqual(str(ctx_primary.exception), "primary verify failure")
        mock_conn_all_fail.invalidate.assert_called_once()
        mock_conn_all_fail.detach.assert_called_once()
        mock_conn_all_fail.close.assert_called_once()
        joined_multi = " ".join(multi_logs.output)
        self.assertIn("Failed to invalidate verification lock connection", joined_multi)
        self.assertIn("Failed to close verification advisory-lock connection", joined_multi)
        db.session.rollback()

        # 5b: Failure on lock_conn.commit() right after acquiring lock unlocks cleanly & preserves commit error
        db.session.execute(sa.text("SELECT 1"))
        mock_conn_commit_fail = MagicMock()
        mock_conn_commit_fail.execute.return_value.scalar.return_value = True
        mock_conn_commit_fail.commit.side_effect = [RuntimeError("commit after lock failed"), None]
        with patch.object(db.engine, "connect", return_value=mock_conn_commit_fail):
            with self.assertRaises(RuntimeError) as ctx_cf:
                VerificationService.verify_code_and_get_record(
                    email="lock_cleanup@test.com",
                    code=code,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=school_id,
                )
        self.assertEqual(str(ctx_cf.exception), "commit after lock failed")
        unlock_sqls = [str(c.args[0]) for c in mock_conn_commit_fail.execute.call_args_list if c.args]
        self.assertTrue(any("pg_advisory_unlock" in s for s in unlock_sqls))
        mock_conn_commit_fail.close.assert_called_once()
        db.session.rollback()

        # 5c: Failure inside _persist_failed_attempt() releases advisory lock & propagates persist exception
        db.session.execute(sa.text("SELECT 1"))
        mock_conn_persist_fail = MagicMock()
        mock_conn_persist_fail.execute.return_value.scalar.return_value = True
        with patch.object(db.engine, "connect", return_value=mock_conn_persist_fail), \
             patch.object(VerificationService, "_persist_failed_attempt", side_effect=RuntimeError("persist broke")):
            with self.assertRaises(RuntimeError) as ctx_pf:
                VerificationService.verify_code_and_get_record(
                    email="lock_cleanup@test.com",
                    code="000000",
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=school_id,
                )
        self.assertEqual(str(ctx_pf.exception), "persist broke")
        pf_sqls = [str(c.args[0]) for c in mock_conn_persist_fail.execute.call_args_list if c.args]
        self.assertTrue(any("pg_advisory_unlock" in s for s in pf_sqls))
        mock_conn_persist_fail.close.assert_called_once()
        db.session.rollback()

    @patch("app.services.auth.verification_service.send_email")
    def test_22_commit_false_rollback_behavior_and_delivery_cleanup_fallback(self, mock_send):
        """Verify commit=False lock/rollback semantics and undelivered-code invalidation fallback when session cleanup fails."""
        # 1. commit=False on success retains uncommitted used_at until caller commits (and rollback cancels consumption)
        code, rec_id = VerificationService.generate_code(
            email="commit_false@test.com",
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        rec = VerificationService.verify_code_and_get_record(
            email="commit_false@test.com",
            code=code,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            commit=False,
        )
        self.assertIsNotNone(rec)
        self.assertIsNotNone(rec.used_at)
        db.session.rollback()
        refreshed = db.session.get(VerificationCode, rec_id, populate_existing=True)
        self.assertIsNone(refreshed.used_at)

        # Failed commit=False persists out-of-band failed attempt increment
        self.assertIsNone(
            VerificationService.verify_code_and_get_record(
                email="commit_false@test.com",
                code="000000",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
                commit=False,
            )
        )
        refreshed_after_fail = db.session.get(VerificationCode, rec_id, populate_existing=True)
        self.assertEqual(refreshed_after_fail.attempts, 1)

        # 2. Email delivery failure when db.session cleanup fails -> out-of-band fallback invalidates undelivered code
        mock_send.side_effect = EmailDeliveryError("Resend upstream 502 error")
        real_commit = db.session.commit
        commit_calls = {"count": 0}

        def commit_fail_on_second():
            commit_calls["count"] += 1
            if commit_calls["count"] == 2:
                raise RuntimeError("session commit broken during cleanup")
            return real_commit()

        target_email = "cleanup_fallback_secret@test.com"
        with patch.object(db.session, "commit", side_effect=commit_fail_on_second):
            with self.assertLogs("app.services.auth.verification_service", level="WARNING") as warn_logs:
                with self.assertRaises(EmailDeliveryError) as ctx_deliv:
                    VerificationService.send_verification_email(
                        email=target_email,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                    )
        self.assertEqual(str(ctx_deliv.exception), "Resend upstream 502 error")
        warn_text = " ".join(warn_logs.output)
        self.assertNotIn(target_email, warn_text)
        # Code was invalidated by out-of-band fallback despite db.session.commit failure
        latest = (
            VerificationCode.query.filter_by(email=target_email)
            .order_by(VerificationCode.id.desc())
            .first()
        )
        self.assertIsNotNone(latest)
        self.assertIsNotNone(latest.used_at)

        # 3. Both session cleanup and out-of-band fallback fail -> logs PII-free and re-raises original exception
        mock_send.side_effect = EmailConfigurationError("RESEND_API_KEY invalid secret_re_123")
        with patch.object(db.engine, "begin", side_effect=RuntimeError("db down")), \
             patch.object(db.session, "commit", side_effect=[None, RuntimeError("session down")]):
            with self.assertLogs("app.services.auth.verification_service", level="ERROR") as err_logs:
                with self.assertRaises(EmailConfigurationError) as ctx_cfg:
                    VerificationService.send_verification_email(
                        email="both_cleanup_fail@test.com",
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                    )
        self.assertIn("RESEND_API_KEY invalid", str(ctx_cfg.exception))
        err_text = " ".join(err_logs.output)
        self.assertNotIn("both_cleanup_fail@test.com", err_text)
        self.assertNotIn("secret_re_123", err_text)

    def test_23_postgresql_advisory_lock_persistence_and_unlock_failure_invalidation(self):
        """Real PostgreSQL proof: session lock survives rollback/commit, and unlock failure invalidates pooled connection."""
        bind = db.session.get_bind()
        self.assertIsNotNone(bind)
        self.assertEqual(bind.dialect.name, "postgresql")

        target_email = "pg_lock_lifecycle@test.com"
        code, rec_id = VerificationService.generate_code(
            email=target_email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )
        lock_key = VerificationService._build_verify_advisory_lock_key(
            normalized_email=target_email,
            normalized_purpose=VerificationPurpose.PASSWORD_RESET.value,
        )

        # 1. Session advisory lock survives db.session.rollback() + lock_conn.commit() inside _persist_failed_attempt()
        real_persist = VerificationService._persist_failed_attempt.__func__
        observed = {"lock_held_after_persist_commit": None}

        @classmethod
        def probed_persist(cls, record_id, now, conn=None):
            real_persist(cls, record_id=record_id, now=now, conn=conn)
            with db.engine.connect() as probe_conn:
                try:
                    acquired_concurrently = probe_conn.execute(
                        sa.text("SELECT pg_try_advisory_lock(:key)"),
                        {"key": lock_key},
                    ).scalar()
                    observed["lock_held_after_persist_commit"] = (acquired_concurrently is False)
                    if acquired_concurrently:
                        probe_conn.execute(
                            sa.text("SELECT pg_advisory_unlock(:key)"),
                            {"key": lock_key},
                        )
                finally:
                    probe_conn.commit()

        with patch.object(VerificationService, "_persist_failed_attempt", probed_persist):
            res = VerificationService.verify_code_and_get_record(
                email=target_email,
                code="000000",
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=self.school.id,
            )
        self.assertIsNone(res)
        self.assertTrue(observed["lock_held_after_persist_commit"])

        # After verify_code_and_get_record() exits, lock must be released
        with db.engine.connect() as post_probe:
            try:
                self.assertTrue(
                    post_probe.execute(
                        sa.text("SELECT pg_try_advisory_lock(:key)"),
                        {"key": lock_key},
                    ).scalar()
                )
                post_probe.execute(sa.text("SELECT pg_advisory_unlock(:key)"), {"key": lock_key})
            finally:
                post_probe.commit()

        # 2. Failed pg_advisory_unlock invalidates the real PG connection so the session lock does not leak into the pool
        real_connect = db.engine.connect

        class _UnlockFailingConnWrapper:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, statement, parameters=None, *args, **kwargs):
                if "pg_advisory_unlock" in str(statement):
                    raise RuntimeError("simulated unlock transport failure")
                return self._inner.execute(statement, parameters, *args, **kwargs)

            def __getattr__(self, item):
                return getattr(self._inner, item)

        db.session.execute(sa.text("SELECT 1"))
        with patch.object(db.engine, "connect", side_effect=lambda *a, **kw: _UnlockFailingConnWrapper(real_connect(*a, **kw))):
            with self.assertLogs("app.services.auth.verification_service", level="ERROR") as err_logs:
                matched = VerificationService.verify_code_and_get_record(
                    email=target_email,
                    code=code,
                    purpose=VerificationPurpose.PASSWORD_RESET,
                    school_id=self.school.id,
                    commit=True,
                )
        self.assertIsNotNone(matched)
        self.assertIn("Failed to cleanly release verification advisory lock", " ".join(err_logs.output))

        # Fresh connection from pool can immediately acquire lock_key (old session was closed/invalidated)
        with db.engine.connect() as pool_probe:
            try:
                reacquired = pool_probe.execute(
                    sa.text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": lock_key},
                ).scalar()
                self.assertTrue(reacquired)
                pool_probe.execute(sa.text("SELECT pg_advisory_unlock(:key)"), {"key": lock_key})
            finally:
                pool_probe.commit()

        # 3. Real PG lock + pg_advisory_unlock returning False triggers invalidate() & releases session lock
        code2, _ = VerificationService.generate_code(
            email=target_email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
        )

        class _UnlockFalseConnWrapper:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, statement, parameters=None, *args, **kwargs):
                if "pg_advisory_unlock" in str(statement):
                    fake_res = MagicMock()
                    fake_res.scalar.return_value = False
                    return fake_res
                return self._inner.execute(statement, parameters, *args, **kwargs)

            def __getattr__(self, item):
                return getattr(self._inner, item)

        db.session.execute(sa.text("SELECT 1"))
        with patch.object(db.engine, "connect", side_effect=lambda *a, **kw: _UnlockFalseConnWrapper(real_connect(*a, **kw))):
            with self.assertLogs("app.services.auth.verification_service", level="ERROR"):
                self.assertIsNotNone(
                    VerificationService.verify_code_and_get_record(
                        email=target_email,
                        code=code2,
                        purpose=VerificationPurpose.PASSWORD_RESET,
                        school_id=self.school.id,
                        commit=True,
                    )
                )

        with db.engine.connect() as pool_probe_2:
            try:
                reacquired_2 = pool_probe_2.execute(
                    sa.text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": lock_key},
                ).scalar()
                self.assertTrue(reacquired_2)
                pool_probe_2.execute(sa.text("SELECT pg_advisory_unlock(:key)"), {"key": lock_key})
            finally:
                pool_probe_2.commit()

    def test_24_postgresql_concurrent_generation_verification_and_deadlock_regression(self):
        """Concurrent generation/invalidation and verification with multiple active rows in inverted created_at order never deadlocks."""
        bind = db.session.get_bind()
        self.assertEqual(bind.dialect.name, "postgresql")

        other_code = SchoolAccessCode(
            code_prefix="DEADLCK2",
            code_hash=hashlib.sha256(b"DEADLCK2-CODE").hexdigest(),
            issuer_id=self.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(other_code)
        db.session.flush()
        other_school = School(
            name="Deadlock Test School",
            address="45 Lock St",
            phone="08030009999",
            email="deadlock-school@test.com",
            owner_id=self.user_super_admin.id,
            access_code_id=other_code.id,
        )
        db.session.add(other_school)
        db.session.commit()
        school_1_id = self.school.id
        school_2_id = other_school.id

        race_email = "pg_deadlock_regression@test.com"
        for round_idx in range(4):
            base_ts = datetime.now(timezone.utc)
            # Lower id row intentionally has NEWER created_at than higher id row (inverted vs id ASC)
            rec_low = VerificationCode(
                school_id=school_1_id,
                email=race_email,
                code_hash=generate_password_hash("111111"),
                purpose=VerificationPurpose.PASSWORD_RESET.value,
                expires_at=base_ts + timedelta(minutes=15),
                created_at=base_ts + timedelta(seconds=10),
            )
            rec_high = VerificationCode(
                school_id=school_2_id,
                email=race_email,
                code_hash=generate_password_hash("222222"),
                purpose=VerificationPurpose.PASSWORD_RESET.value,
                expires_at=base_ts + timedelta(minutes=15),
                created_at=base_ts,
            )
            db.session.add_all([rec_low, rec_high])
            db.session.commit()

            barrier = threading.Barrier(2)

            def invalidate_or_generate():
                try:
                    with self.app.app_context():
                        barrier.wait(timeout=10)
                        return VerificationService.generate_code(
                            email=race_email,
                            purpose=VerificationPurpose.PASSWORD_RESET,
                            school_id=None,
                            exact_scope=False,
                        )
                finally:
                    with self.app.app_context():
                        db.session.remove()

            def verify_cross_scope():
                try:
                    with self.app.app_context():
                        barrier.wait(timeout=10)
                        rec = VerificationService.verify_code_and_get_record(
                            email=race_email,
                            code="111111",
                            purpose=VerificationPurpose.PASSWORD_RESET,
                            school_id=None,
                            exact_scope=False,
                            commit=False,
                        )
                        if rec is not None:
                            db.session.commit()
                            return True
                        return False
                finally:
                    with self.app.app_context():
                        db.session.remove()

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_gen = pool.submit(invalidate_or_generate)
                f_ver = pool.submit(verify_cross_scope)
                new_code, new_rec_id = f_gen.result(timeout=15)
                ver_result = f_ver.result(timeout=15)

            self.assertIsInstance(new_code, str)
            self.assertIsInstance(ver_result, bool)
            db.session.expire_all()
            # Exactly one active unused code (newly generated) remains after round completes
            active_rows = VerificationCode.query.filter_by(
                email=race_email,
                used_at=None,
            ).all()
            self.assertEqual([r.id for r in active_rows], [new_rec_id], f"round {round_idx} mismatch")

    def test_25_password_reset_shared_email_validation_concurrency_and_rollback(self):
        """Verify shared email validation, out-of-band delivery cleanup fallback, rollback atomicity, and concurrent reset locking."""
        from unittest.mock import patch
        from sqlalchemy.exc import SQLAlchemyError
        from werkzeug.security import check_password_hash, generate_password_hash
        from app.integrations.ses import EmailDeliveryError
        from app.models.user import User
        from app.services.auth.password_reset_service import PasswordResetService

        with self.app.app_context():
            # 1. Shared email validation in request_password_reset() (returns False) & reset_password() (raises ValueError)
            malformed_emails = [
                None,
                "",
                "   \t  ",
                "bad-email-without-at",
                f"{self.user_tenant.email}\r\nBcc:evil@example.com",
                f"{self.user_tenant.email}\n",
                "user\x00@example.com",
                "  invalid..dots@example.com  ",
            ]
            with patch("app.services.auth.password_reset_service.send_email") as mock_send:
                for bad_email in malformed_emails:
                    self.assertFalse(PasswordResetService.request_password_reset(bad_email))
                    with self.assertRaises(ValueError):
                        PasswordResetService.reset_password(bad_email, "123456", "NewStr0ng!Pass123")
                mock_send.assert_not_called()

            # Non-existent valid syntax email stays non-enumerating in both methods
            with patch("app.services.auth.password_reset_service.send_email") as mock_send:
                self.assertFalse(PasswordResetService.request_password_reset("  Missing.User@Example.com  "))
                mock_send.assert_not_called()
                with self.assertRaisesRegex(ValueError, "Invalid or expired verification code"):
                    PasswordResetService.reset_password("missing.user@example.com", "123456", "NewStr0ng!Pass123")

            # Clean existing reset codes for user_tenant
            VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).delete(synchronize_session=False)
            db.session.commit()

            # 2. Out-of-band db.engine.begin() invalidation fallback on EmailDeliveryError + session cleanup failure
            unrelated_code, unrelated_id = VerificationService.generate_code(
                email=self.user_super_admin.email,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=None,
                exact_scope=True,
            )
            self.assertIsNotNone(unrelated_code)

            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=EmailDeliveryError("Simulated SMTP/Resend failure"),
            ):
                with patch(
                    "app.services.auth.password_reset_service.db.session.get",
                    side_effect=SQLAlchemyError("Simulated session cleanup failure"),
                ):
                    with self.assertRaises(EmailDeliveryError):
                        PasswordResetService.request_password_reset(f"  {self.user_tenant.email.upper()}  ")

            db.session.expire_all()
            tenant_codes = VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).all()
            self.assertEqual(len(tenant_codes), 1)
            self.assertIsNotNone(tenant_codes[0].used_at)

            unrelated_row = db.session.get(VerificationCode, unrelated_id)
            self.assertIsNotNone(unrelated_row)
            self.assertIsNone(unrelated_row.used_at)
            db.session.delete(unrelated_row)
            VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).delete(synchronize_session=False)
            db.session.commit()

            # 3. Rollback atomicity: commit failure preserves code as unused and keeps old password & must_change_password
            user_row = db.session.get(User, self.user_tenant.id)
            user_row.password_hash = generate_password_hash(self.test_password)
            user_row.must_change_password = True
            db.session.commit()

            sent_payloads = []

            def _capture_send(**kwargs):
                sent_payloads.append(kwargs)

            with patch("app.services.auth.password_reset_service.send_email", side_effect=_capture_send):
                ok = PasswordResetService.request_password_reset(f"  {self.user_tenant.email.upper()}  ")
                self.assertTrue(ok)
            self.assertEqual(len(sent_payloads), 1)
            import re
            match = re.search(r"\b(\d{6})\b", sent_payloads[0]["text_body"])
            self.assertIsNotNone(match)
            code_to_use = match.group(1)

            with patch(
                "app.services.auth.password_reset_service.db.session.commit",
                side_effect=SQLAlchemyError("Simulated commit failure"),
            ):
                with self.assertRaises(SQLAlchemyError):
                    PasswordResetService.reset_password(
                        f" {self.user_tenant.email.upper()} ",
                        code_to_use,
                        "RolledBack!Pass999",
                    )

            db.session.expire_all()
            code_row = VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
                used_at=None,
            ).first()
            self.assertIsNotNone(code_row)
            user_after_rollback = db.session.get(User, self.user_tenant.id)
            self.assertTrue(check_password_hash(user_after_rollback.password_hash, self.test_password))
            self.assertTrue(user_after_rollback.must_change_password)

            # 4. Concurrent reset_password() calls racing on the same single-use code: exactly one succeeds
            barrier = threading.Barrier(2)

            def _attempt_concurrent_reset(new_pwd):
                try:
                    with self.app.app_context():
                        barrier.wait(timeout=10)
                        try:
                            return PasswordResetService.reset_password(
                                self.user_tenant.email,
                                code_to_use,
                                new_pwd,
                            )
                        except ValueError:
                            return False
                finally:
                    with self.app.app_context():
                        db.session.remove()

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_attempt_concurrent_reset, "WinnerOne!Pass123")
                f2 = pool.submit(_attempt_concurrent_reset, "WinnerTwo!Pass456")
                res1 = f1.result(timeout=15)
                res2 = f2.result(timeout=15)

            self.assertEqual(sorted([res1, res2]), [False, True])
            db.session.expire_all()
            final_user = db.session.get(User, self.user_tenant.id)
            self.assertFalse(final_user.must_change_password)
            expected_winner_pwd = "WinnerOne!Pass123" if res1 else "WinnerTwo!Pass456"
            self.assertTrue(check_password_hash(final_user.password_hash, expected_winner_pwd))

            # Restore fixture password state for any subsequent tests
            final_user.password_hash = generate_password_hash(self.test_password)
            final_user.must_change_password = False
            db.session.commit()

    def test_26_password_reset_fallback_preservation_double_failure_logs_and_purpose_isolation(self):
        """Verify inactive accounts, pre-consumed preservation, double invalidation failure, log redaction, and wrong-purpose rejection."""
        import re
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        import sqlalchemy as sa
        from sqlalchemy.exc import SQLAlchemyError
        from app.integrations.ses import EmailDeliveryError
        from app.services.auth.password_reset_service import PasswordResetService

        with self.app.app_context():
            # 1. Inactive account: request_password_reset returns False & sends no email; reset_password rejects
            with patch("app.services.auth.password_reset_service.send_email") as mock_send:
                self.assertFalse(PasswordResetService.request_password_reset(self.user_inactive.email))
                mock_send.assert_not_called()
                with self.assertRaisesRegex(ValueError, "Invalid or expired verification code"):
                    PasswordResetService.reset_password(self.user_inactive.email, "123456", "NewStr0ng!Pass123")

            inactive_codes = VerificationCode.query.filter_by(
                email=self.user_inactive.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).all()
            self.assertEqual(inactive_codes, [])

            # Clean active reset codes for user_tenant before fallback checks
            VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).delete(synchronize_session=False)
            db.session.commit()

            # 2. Already-consumed code must NOT have its used_at overwritten by the out-of-band fallback
            preconsumed_ts = datetime.now(timezone.utc) - timedelta(seconds=30)
            captured_secret_codes = []

            def _preconsume_then_fail(**kwargs):
                match = re.search(r"\b(\d{6})\b", kwargs["text_body"])
                if match:
                    captured_secret_codes.append(match.group(1))
                latest = (
                    VerificationCode.query.filter_by(
                        email=self.user_tenant.email.lower(),
                        purpose=VerificationPurpose.PASSWORD_RESET,
                    )
                    .order_by(VerificationCode.id.desc())
                    .first()
                )
                with db.engine.begin() as ext_conn:
                    ext_conn.execute(
                        sa.update(VerificationCode)
                        .where(VerificationCode.id == latest.id)
                        .values(used_at=preconsumed_ts)
                    )
                raise EmailDeliveryError("Simulated delivery drop")

            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=_preconsume_then_fail,
            ):
                with patch(
                    "app.services.auth.password_reset_service.db.session.get",
                    side_effect=SQLAlchemyError("Simulated normal cleanup error"),
                ):
                    with self.assertLogs("app.services.auth.password_reset_service", level="WARNING") as log_cm:
                        with self.assertRaises(EmailDeliveryError):
                            PasswordResetService.request_password_reset(self.user_tenant.email)

            db.session.expire_all()
            row_after_preconsume = (
                VerificationCode.query.filter_by(
                    email=self.user_tenant.email.lower(),
                    purpose=VerificationPurpose.PASSWORD_RESET,
                )
                .order_by(VerificationCode.id.desc())
                .first()
            )
            self.assertIsNotNone(row_after_preconsume)
            self.assertEqual(row_after_preconsume.used_at, preconsumed_ts)

            log_blob = "\n".join(log_cm.output)
            self.assertNotIn(self.user_tenant.email, log_blob)
            self.assertNotIn(self.test_password, log_blob)
            self.assertNotIn("Your AcademixHive password reset verification code is", log_blob)
            for secret_code in captured_secret_codes:
                self.assertNotIn(secret_code, log_blob)

            # 3. Both invalidation paths failing still re-raises original EmailDeliveryError and emits PII-free logs
            captured_double_fail_codes = []

            def _capture_then_fail(**kwargs):
                match = re.search(r"\b(\d{6})\b", kwargs["text_body"])
                if match:
                    captured_double_fail_codes.append(match.group(1))
                raise EmailDeliveryError("Primary delivery transport timeout")

            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=_capture_then_fail,
            ):
                with patch(
                    "app.services.auth.password_reset_service.db.session.get",
                    side_effect=SQLAlchemyError("Simulated primary cleanup error"),
                ):
                    with patch.object(
                        db.engine,
                        "begin",
                        side_effect=SQLAlchemyError("Simulated fallback cleanup error"),
                    ):
                        with self.assertLogs("app.services.auth.password_reset_service", level="ERROR") as err_logs:
                            with self.assertRaises(EmailDeliveryError) as exc_ctx:
                                PasswordResetService.request_password_reset(self.user_tenant.email)

            self.assertIn("Primary delivery transport timeout", str(exc_ctx.exception))
            err_blob = "\n".join(err_logs.output)
            self.assertIn("Failed to invalidate generated password reset code", err_blob)
            self.assertIn("Out-of-band password reset code invalidation fallback failed", err_blob)
            self.assertNotIn(self.user_tenant.email, err_blob)
            self.assertNotIn(self.test_password, err_blob)
            self.assertNotIn("Your AcademixHive password reset verification code is", err_blob)
            for secret_code in captured_double_fail_codes:
                self.assertNotIn(secret_code, err_blob)

            VerificationCode.query.filter_by(
                email=self.user_tenant.email.lower(),
                purpose=VerificationPurpose.PASSWORD_RESET,
            ).delete(synchronize_session=False)
            db.session.commit()

            # 4. Wrong-purpose code (REGISTRATION) must be rejected by reset_password() and stay unused
            reg_code, reg_id = VerificationService.generate_code(
                email=self.user_tenant.email,
                purpose=VerificationPurpose.REGISTRATION,
                school_id=self.user_tenant.school_id,
                exact_scope=True,
            )
            with self.assertRaisesRegex(ValueError, "Invalid or expired verification code"):
                PasswordResetService.reset_password(
                    self.user_tenant.email,
                    reg_code,
                    "NewStr0ng!Pass123",
                )
            reg_row = db.session.get(VerificationCode, reg_id)
            self.assertIsNotNone(reg_row)
            self.assertIsNone(reg_row.used_at)
            db.session.delete(reg_row)
            db.session.commit()

    def test_27_auth_routes_security_validation_logging_and_enumeration(self):
        """
        Verify auth_routes hardening:
        - forgot_password logs EmailConfigurationError and EmailDeliveryError safely (category only, no exc message or PII)
        - forgot_password returns identical 200 payload for active, nonexistent, inactive, invalid-syntax, config error, delivery error
        - reset_password prevents account enumeration and rejects malformed requests
        - JSON body/Content-Type/array/scalar/disallowed-field enforcement across login, PATCH /me, forgot/reset/change-password
        - Authenticated login, /auth/me, PATCH /auth/me, and /auth/change-password regression checks
        """
        import json
        import re
        from unittest.mock import patch
        from werkzeug.security import generate_password_hash
        from app.integrations.ses import EmailConfigurationError, EmailDeliveryError
        from app.models.user import User

        expected_fp_body = {
            "message": "If an account is associated with this email, a recovery code has been sent."
        }

        with self.app.app_context():
            # Reset fixture user_api_route password to known baseline before auth route tests
            user_row = db.session.get(User, self.user_api_route.id)
            user_row.password_hash = generate_password_hash(self.test_password)
            user_row.must_change_password = False
            db.session.commit()

            # 1. Login + /auth/me + token for protected route validation checks
            login_res = self.client.post(
                "/api/auth/login",
                json={"email": self.user_api_route.email, "password": self.test_password},
            )
            self.assertEqual(login_res.status_code, 200)
            access_token = login_res.get_json()["access_token"]
            auth_headers = {"Authorization": f"Bearer {access_token}"}

            me_res = self.client.get("/api/auth/me", headers=auth_headers)
            self.assertEqual(me_res.status_code, 200)
            self.assertEqual(me_res.get_json()["user"]["email"], self.user_api_route.email)

            # Wrong password -> 401; unauthenticated protected routes -> 401
            self.assertEqual(
                self.client.post(
                    "/api/auth/login",
                    json={"email": self.user_api_route.email, "password": "WrongPassword!9"},
                ).status_code,
                401,
            )
            self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
            self.assertEqual(self.client.patch("/api/auth/me", json={"full_name": "Nope"}).status_code, 401)
            self.assertEqual(
                self.client.post(
                    "/api/auth/change-password",
                    json={"current_password": self.test_password, "new_password": "NewPass!1234"},
                ).status_code,
                401,
            )

            # 2. Configuration & delivery exception logging in forgot_password must NOT leak exc messages or PII
            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=EmailConfigurationError("SECRET_RESEND_KEY_re_live_12345_provider_msg"),
            ):
                with self.assertLogs("app.routes.auth_routes", level="ERROR") as cfg_logs:
                    res_cfg = self.client.post(
                        "/api/auth/forgot-password",
                        json={"email": self.user_api_route.email},
                    )
            self.assertEqual(res_cfg.status_code, 200)
            self.assertEqual(res_cfg.get_json(), expected_fp_body)
            cfg_text = "\n".join(cfg_logs.output)
            self.assertIn("EmailConfigurationError", cfg_text)
            self.assertNotIn("SECRET_RESEND_KEY_re_live_12345_provider_msg", cfg_text)
            self.assertNotIn(self.user_api_route.email, cfg_text)

            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=EmailDeliveryError("SECRET_PROVIDER_BODY_XYZ"),
            ):
                with self.assertLogs("app.routes.auth_routes", level="WARNING") as deliv_logs:
                    res_deliv = self.client.post(
                        "/api/auth/forgot-password",
                        json={"email": self.user_api_route.email},
                    )
            self.assertEqual(res_deliv.status_code, 200)
            self.assertEqual(res_deliv.get_json(), expected_fp_body)
            deliv_text = "\n".join(deliv_logs.output)
            self.assertIn("EmailDeliveryError", deliv_text)
            self.assertNotIn("SECRET_PROVIDER_BODY_XYZ", deliv_text)
            self.assertNotIn(self.user_api_route.email, deliv_text)

            # 3. Account-enumeration parity on /api/auth/forgot-password across all non-sending/sending paths
            with patch("app.services.auth.password_reset_service.send_email", return_value=True):
                for test_email in [
                    self.user_api_route.email,
                    "never_registered_ghost_user@example.com",
                    self.user_inactive.email,
                    "not-an-email-syntax",
                    f"{self.user_api_route.email}\r\n",
                    "crlf\x00user@example.com",
                ]:
                    res_fp = self.client.post("/api/auth/forgot-password", json={"email": test_email})
                    self.assertEqual(res_fp.status_code, 200, f"forgot-password failed for {test_email!r}")
                    self.assertEqual(res_fp.get_json(), expected_fp_body)

            # 4. Request JSON/Content-Type/array/scalar/extra-field enforcement across auth endpoints
            auth_json_endpoints = [
                ("POST", "/api/auth/login", {"email": self.user_api_route.email, "password": self.test_password}, {}),
                ("PATCH", "/api/auth/me", {"full_name": "Updated Route User"}, auth_headers),
                ("POST", "/api/auth/forgot-password", {"email": self.user_api_route.email}, {}),
                ("POST", "/api/auth/reset-password", {"email": self.user_api_route.email, "code": "123456", "new_password": "ValidPassword!1"}, {}),
                ("POST", "/api/auth/change-password", {"current_password": self.test_password, "new_password": "ValidPassword!2"}, auth_headers),
            ]
            for method, url, valid_payload, hdrs in auth_json_endpoints:
                # Wrong Content-Type
                res_ct = self.client.open(
                    url,
                    method=method,
                    data=json.dumps(valid_payload),
                    content_type="text/plain",
                    headers=hdrs,
                )
                self.assertEqual(res_ct.status_code, 400, f"{method} {url} text/plain")
                self.assertEqual(res_ct.get_json()["error"], "Content-Type must be application/json.")

                # Malformed JSON, invalid UTF-8, empty/whitespace body, arrays, scalars
                for bad_raw in [b"{bad json", b"\xff\xfe", b"", b"   ", b"[]", b"[1]", b"123", b'"str"', b"true", b"null"]:
                    res_bad = self.client.open(
                        url,
                        method=method,
                        data=bad_raw,
                        content_type="application/json",
                        headers=hdrs,
                    )
                    self.assertEqual(res_bad.status_code, 400, f"{method} {url} raw={bad_raw!r}")

                # Disallowed extra field
                extra_payload = dict(valid_payload)
                extra_payload["unexpected_extra_field"] = "nope"
                res_extra = self.client.open(url, method=method, json=extra_payload, headers=hdrs)
                self.assertEqual(res_extra.status_code, 400, f"{method} {url} extra field")
                self.assertEqual(res_extra.get_json()["error"], "Fields not allowed: unexpected_extra_field")

            # 5. reset_password enumeration parity across nonexistent, inactive, and active+wrong-code
            for candidate_email in [
                "never_registered_ghost_user@example.com",
                self.user_inactive.email,
                self.user_api_route.email,
            ]:
                res_rp_err = self.client.post(
                    "/api/auth/reset-password",
                    json={"email": candidate_email, "code": "999999", "new_password": "ValidPassword!3"},
                )
                self.assertEqual(res_rp_err.status_code, 400)
                self.assertEqual(res_rp_err.get_json()["error"], "Invalid or expired verification code.")

            # 6. End-to-end profile update, change-password, and forgot->reset flow regression
            patch_res = self.client.patch(
                "/api/auth/me",
                json={"full_name": "Updated Auth Route User"},
                headers=auth_headers,
            )
            self.assertEqual(patch_res.status_code, 200)
            self.assertEqual(patch_res.get_json()["user"]["full_name"], "Updated Auth Route User")

            # Change password fails on wrong current password, succeeds on valid password
            bad_cp = self.client.post(
                "/api/auth/change-password",
                json={"current_password": "WrongCurrent!1", "new_password": "ChangedPass!123"},
                headers=auth_headers,
            )
            self.assertEqual(bad_cp.status_code, 400)

            ok_cp = self.client.post(
                "/api/auth/change-password",
                json={"current_password": self.test_password, "new_password": "ChangedPass!123"},
                headers=auth_headers,
            )
            self.assertEqual(ok_cp.status_code, 200)

            # Forgot -> reset restores password cleanly
            sent_box = []
            with patch(
                "app.services.auth.password_reset_service.send_email",
                side_effect=lambda **kw: sent_box.append(kw),
            ):
                fp_ok = self.client.post("/api/auth/forgot-password", json={"email": self.user_api_route.email})
                self.assertEqual(fp_ok.status_code, 200)
            otp = re.search(r"\b(\d{6})\b", sent_box[0]["text_body"]).group(1)
            rp_ok = self.client.post(
                "/api/auth/reset-password",
                json={"email": self.user_api_route.email, "code": otp, "new_password": self.test_password},
            )
            self.assertEqual(rp_ok.status_code, 200)
            self.assertEqual(rp_ok.get_json()["message"], "Password reset successfully.")

            # Used code and wrong-purpose code are both rejected on /api/auth/reset-password with 400
            rp_reused = self.client.post(
                "/api/auth/reset-password",
                json={"email": self.user_api_route.email, "code": otp, "new_password": "ReusedAttempt!123"},
            )
            self.assertEqual(rp_reused.status_code, 400)
            self.assertEqual(rp_reused.get_json()["error"], "Invalid or expired verification code.")

            wrong_purpose_code, wrong_purpose_id = VerificationService.generate_code(
                email=self.user_api_route.email,
                purpose=VerificationPurpose.REGISTRATION,
                school_id=self.user_api_route.school_id,
                exact_scope=True,
            )
            rp_wrong_purpose = self.client.post(
                "/api/auth/reset-password",
                json={"email": self.user_api_route.email, "code": wrong_purpose_code, "new_password": "WrongPurpose!123"},
            )
            self.assertEqual(rp_wrong_purpose.status_code, 400)
            self.assertEqual(rp_wrong_purpose.get_json()["error"], "Invalid or expired verification code.")
            wrong_row = db.session.get(VerificationCode, wrong_purpose_id)
            if wrong_row is not None:
                db.session.delete(wrong_row)
                db.session.commit()

            # 7. Unexpected internal errors in JSON parsing are not concealed as HTTP 400
            orig_propagate = self.app.config.get("PROPAGATE_EXCEPTIONS")
            orig_expose = self.app.config.get("EXPOSE_ERROR_DETAILS")
            self.app.config["PROPAGATE_EXCEPTIONS"] = False
            self.app.config["EXPOSE_ERROR_DETAILS"] = False
            try:
                with patch("flask.wrappers.Request.get_json", side_effect=RuntimeError("internal_stream_failure")):
                    res_internal = self.client.post(
                        "/api/auth/login",
                        data="{}",
                        content_type="application/json",
                    )
            finally:
                self.app.config["PROPAGATE_EXCEPTIONS"] = orig_propagate
                self.app.config["EXPOSE_ERROR_DETAILS"] = orig_expose
            self.assertEqual(res_internal.status_code, 500)
            self.assertEqual(res_internal.get_json(), {"error": "Internal server error."})
