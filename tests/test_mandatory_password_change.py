from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import hashlib
import unittest
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Blueprint, jsonify

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.decorators import auth_required, permission_required
from app.services.auth.verification_service import VerificationService


class TestMandatoryPasswordChange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_mandatory_pwd")

        # Register a test route decorated with @permission_required to test restriction enforcement
        cls.test_bp = Blueprint("test_perm_bp", __name__)

        @cls.test_bp.get("/test/permission-protected-endpoint")
        @permission_required("view_students")
        def _dummy_permission_endpoint():
            return jsonify({"status": "permitted"}), 200

        cls.app.register_blueprint(cls.test_bp, url_prefix="/api")

        cls.initial_password = "TempPassword123!"
        hashed_initial_password = generate_password_hash(cls.initial_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not cls.role_super_admin or not cls.role_teacher:
            raise RuntimeError("Required system roles are missing from test database.")

        cls.created_user_ids = []
        cls.created_school_ids = []

        # 2. Create SUPER_ADMIN owner and isolated single-use access code first
        cls.user_super_admin = User(
            full_name="Super Admin Mandatory Pwd",
            email="superadmin_mandatory_pwd@test.com",
            phone="08010000000",
            school_id=None,
            password_hash=hashed_initial_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None)
        )

        cls.school_access_code = SchoolAccessCode(
            code_prefix="TESTMPW1",
            code_hash=hashlib.sha256(b"TESTMPW1-MPWD-CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.school_access_code)
        db.session.flush()

        # 3. Create isolated test school bound to issuer & access code
        cls.school = School(
            name="Password Change Test School",
            email="pwd_school@test.com",
            phone="08012345678",
            address="123 Test Street",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.school_access_code.id,
        )
        db.session.add(cls.school)
        db.session.flush()
        cls.created_school_ids.append(cls.school.id)

        # 3. Create test users:
        # A. Normal user (must_change_password=False)
        cls.user_normal = User(
            full_name="Normal Teacher",
            email="teacher_normal_pwd@test.com",
            phone="08010000001",
            school_id=cls.school.id,
            password_hash=hashed_initial_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.user_normal)
        db.session.flush()
        cls.created_user_ids.append(cls.user_normal.id)
        db.session.add(UserRole(user_id=cls.user_normal.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        # B. Restricted user (must_change_password=True)
        cls.user_restricted = User(
            full_name="Restricted Teacher",
            email="teacher_restricted_pwd@test.com",
            phone="08010000002",
            school_id=cls.school.id,
            password_hash=hashed_initial_password,
            is_active=True,
            must_change_password=True,
        )
        db.session.add(cls.user_restricted)
        db.session.flush()
        cls.created_user_ids.append(cls.user_restricted.id)
        db.session.add(UserRole(user_id=cls.user_restricted.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        # C. User for password reset flow (must_change_password=True)
        cls.user_reset = User(
            full_name="Reset User",
            email="user_reset_pwd@test.com",
            phone="08010000003",
            school_id=cls.school.id,
            password_hash=hashed_initial_password,
            is_active=True,
            must_change_password=True,
        )
        db.session.add(cls.user_reset)
        db.session.flush()
        cls.created_user_ids.append(cls.user_reset.id)
        db.session.add(UserRole(user_id=cls.user_reset.id, role_id=cls.role_teacher.id, school_id=cls.school.id))

        db.session.commit()

        # 4. Generate JWT tokens
        cls.token_normal = AuthService.create_access_token(user=cls.user_normal)
        cls.token_restricted = AuthService.create_access_token(user=cls.user_restricted)
        cls.token_reset = AuthService.create_access_token(user=cls.user_reset)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def test_01_normal_user_access_unaffected(self):
        """Users with must_change_password=False retain normal access to protected endpoints."""
        res = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_normal),
        )
        self.assertEqual(res.status_code, 200)

    def test_02_restricted_user_blocked_on_ordinary_auth_required_routes(self):
        """Users with must_change_password=True are blocked from normal @auth_required routes with 403."""
        res = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_restricted),
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertEqual(
            data.get("error"),
            "Password change required before accessing this resource.",
        )
        self.assertEqual(data.get("code"), "PASSWORD_CHANGE_REQUIRED")

    def test_03_restricted_user_blocked_on_permission_required_routes(self):
        """Users with must_change_password=True are blocked on @permission_required routes with 403."""
        res = self.client.get(
            "/api/test/permission-protected-endpoint",
            headers=self._auth_header(self.token_restricted),
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertEqual(
            data.get("error"),
            "Password change required before accessing this resource.",
        )
        self.assertEqual(data.get("code"), "PASSWORD_CHANGE_REQUIRED")

    def test_04_exempt_endpoints_remain_accessible_for_restricted_users(self):
        """GET /api/auth/me and POST /api/auth/change-password remain accessible when restricted."""
        # 1. GET /api/auth/me succeeds and exposes must_change_password=True
        res_me = self.client.get(
            "/api/auth/me",
            headers=self._auth_header(self.token_restricted),
        )
        self.assertEqual(res_me.status_code, 200)
        data_me = res_me.get_json()
        self.assertIn("user", data_me)
        self.assertTrue(data_me["user"]["must_change_password"])

        # 2. POST /api/auth/change-password is not blocked by the 403 decorator check
        res_change = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={},  # empty payload triggers 400 validation, NOT 403 decorator block
        )
        self.assertEqual(res_change.status_code, 400)
        self.assertNotEqual(res_change.status_code, 403)

    def test_05_change_password_input_validation(self):
        """POST /api/auth/change-password rejects missing, short, incorrect, or unexpected fields."""
        # A. Malformed non-dict body
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            data="not json",
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("valid JSON object", res.get_json()["error"])

        # B. Disallowed extra fields
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={
                "current_password": self.initial_password,
                "new_password": "NewValidPass123!",
                "role": "SUPER_ADMIN",
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed: role", res.get_json()["error"])

        # C. Missing current password
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={"new_password": "NewValidPass123!"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Current password is required.")

        # D. Missing new password
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={"current_password": self.initial_password},
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "New password is required.")

        # E. Short new password (< 6 chars)
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={
                "current_password": self.initial_password,
                "new_password": "12345",
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Password must be at least 6 characters long.")

        # F. Incorrect current password
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={
                "current_password": "WrongPassword999!",
                "new_password": "NewValidPass123!",
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Invalid current password.")

        # G. Same new password as current password
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={
                "current_password": self.initial_password,
                "new_password": self.initial_password,
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(
            res.get_json()["error"],
            "New password cannot be the same as the current password.",
        )

        # Confirm user in DB still has must_change_password=True and initial hash
        user_db = db.session.get(User, self.user_restricted.id)
        self.assertTrue(user_db.must_change_password)
        self.assertTrue(check_password_hash(user_db.password_hash, self.initial_password))

    def test_06_successful_password_change_clears_flag_and_restores_access(self):
        """Successful password change clears must_change_password, updates hash, and restores normal access."""
        new_password = "BrandNewSecretPassword456!"
        res = self.client.post(
            "/api/auth/change-password",
            headers=self._auth_header(self.token_restricted),
            json={
                "current_password": self.initial_password,
                "new_password": new_password,
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data.get("message"), "Password changed successfully.")
        self.assertIn("user", data)
        self.assertFalse(data["user"]["must_change_password"])

        # Database verification
        user_db = db.session.get(User, self.user_restricted.id)
        self.assertFalse(user_db.must_change_password)
        self.assertTrue(check_password_hash(user_db.password_hash, new_password))
        self.assertFalse(check_password_hash(user_db.password_hash, self.initial_password))

        # Access restoration verification using the exact same JWT token
        res_access = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_restricted),
        )
        self.assertEqual(res_access.status_code, 200)

    def test_07_successful_password_reset_clears_must_change_password(self):
        """Password reset via recovery code atomically clears must_change_password flag."""
        # 1. Assert user starts with must_change_password=True
        user_db = db.session.get(User, self.user_reset.id)
        self.assertTrue(user_db.must_change_password)

        # 2. Generate a valid verification code
        code, _ = VerificationService.generate_code(
            email=self.user_reset.email,
            purpose=VerificationPurpose.PASSWORD_RESET,
            school_id=self.school.id,
            user_id=self.user_reset.id,
        )

        # 3. Call reset-password endpoint
        new_password = "ResetPermanentPass789!"
        res = self.client.post(
            "/api/auth/reset-password",
            json={
                "email": self.user_reset.email,
                "code": code,
                "new_password": new_password,
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json().get("message"), "Password reset successfully.")

        # 4. Verify in database: must_change_password is now False and new password is set
        db.session.expire_all()
        user_after = db.session.get(User, self.user_reset.id)
        self.assertFalse(user_after.must_change_password)
        self.assertTrue(check_password_hash(user_after.password_hash, new_password))

        # 5. User can now authenticate and access protected endpoints with cleared flag
        login_res = self.client.post(
            "/api/auth/login",
            json={
                "email": self.user_reset.email,
                "password": new_password,
            },
        )
        self.assertEqual(login_res.status_code, 200)
        login_data = login_res.get_json()
        self.assertFalse(login_data["user"]["must_change_password"])

        new_token = login_data["access_token"]
        access_res = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(new_token),
        )
        self.assertEqual(access_res.status_code, 200)
