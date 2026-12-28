from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import re
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
from werkzeug.security import check_password_hash, generate_password_hash
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from app.integrations.ses import EmailDeliveryError
from app.models.role import Role
from app.models.school import School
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

        # 2. Create isolated test school
        cls.school = School(
            name="Password Reset Test School",
            email="school_pwd_reset_test@test.com",
            phone="08099881122",
            address="42 Reset Avenue",
        )
        db.session.add(cls.school)
        db.session.flush()

        cls.created_school_ids = [cls.school.id]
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

        # 3. Create test users
        # A. SUPER_ADMIN user (platform level, school_id=None)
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

        # B. TENANT user (school-scoped, school_id=cls.school.id)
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
        cls.school.owner_id = cls.user_super_admin.id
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
