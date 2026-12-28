from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import unittest
from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.routes.user_routes import serialize_user
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.staff_provisioning_service import StaffProvisioningService


class TestStaffProvisioning(unittest.TestCase):
    """
    Comprehensive test suite for Administrative Staff Account Provisioning:
    - Matrix enforcement across SUPER_ADMIN, PRINCIPAL, ICT_ADMIN, TEACHER
    - Tenant isolation and TargetSchoolResolver behavior
    - Account and input validations
    - Security and password hashing guarantees
    - Transactional atomicity and rollback
    - Authentication and immediate usability
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_staff_prov")

        cls.test_password = "ProvisionTestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Provision Test School A",
            email="prov_school_a@test.com",
            phone="08011112233",
            address="1 Provision Way A",
        )
        cls.school_b = School(
            name="Provision Test School B",
            email="prov_school_b@test.com",
            phone="08022223344",
            address="2 Provision Way B",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        # 3. Create actors
        # A. SUPER_ADMIN (Platform level, school_id=None)
        cls.user_super_admin = User(
            full_name="Provisioning Super Admin",
            email="superadmin_prov@test.com",
            phone="08039999011",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # B. PRINCIPAL in School A
        cls.user_principal_a = User(
            full_name="Principal School A",
            email="principal_prov_a@test.com",
            phone="08039999012",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # C. ICT_ADMIN in School A
        cls.user_ict_admin_a = User(
            full_name="ICT Admin School A",
            email="ictadmin_prov_a@test.com",
            phone="08039999013",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin_a)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # D. TEACHER in School A
        cls.user_teacher_a = User(
            full_name="Teacher School A",
            email="teacher_prov_a@test.com",
            phone="08039999014",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # Commit setup
        db.session.commit()

        # Generate tokens
        cls.token_super_admin = AuthService.create_access_token(cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(cls.user_teacher_a)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # =========================================================================
    # A. SUPER_ADMIN PROVISIONING TESTS
    # =========================================================================

    def test_01_super_admin_can_provision_principal(self):
        """SUPER_ADMIN can provision a PRINCIPAL in School A when school_id is provided."""
        payload = {
            "school_id": self.school_a.id,
            "role": "PRINCIPAL",
            "full_name": "New Principal School A",
            "email": "new_principal_a_prov@test.com",
            "phone": "08012340001",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("id", data)
        self.assertEqual(data["full_name"], "New Principal School A")
        self.assertEqual(data["email"], "new_principal_a_prov@test.com")
        self.assertEqual(data["role"], "PRINCIPAL")
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertTrue(data["is_active"])
        self.assertNotIn("password", data)
        self.assertNotIn("password_hash", data)

    def test_02_super_admin_can_provision_ict_admin(self):
        """SUPER_ADMIN can provision an ICT_ADMIN in School A when school_id is provided."""
        payload = {
            "school_id": self.school_a.id,
            "role": "ICT_ADMIN",
            "full_name": "New ICT Admin School A",
            "email": "new_ict_a_prov@test.com",
            "phone": "08012340002",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["role"], "ICT_ADMIN")
        self.assertEqual(data["school_id"], self.school_a.id)

    def test_03_super_admin_can_provision_teacher(self):
        """SUPER_ADMIN can provision a TEACHER in School A when school_id is provided."""
        payload = {
            "school_id": self.school_a.id,
            "role": "TEACHER",
            "full_name": "New Teacher School A",
            "email": "new_teacher_a_prov@test.com",
            "phone": "08012340003",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["role"], "TEACHER")
        self.assertEqual(data["school_id"], self.school_a.id)

    def test_04_super_admin_cannot_provision_without_target_school(self):
        """SUPER_ADMIN cannot provision a staff member without specifying school_id."""
        payload = {
            "role": "TEACHER",
            "full_name": "No School Teacher",
            "email": "no_school_teacher_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    def test_05_super_admin_cannot_provision_with_nonexistent_school(self):
        """SUPER_ADMIN cannot provision a staff member for a nonexistent school_id."""
        payload = {
            "school_id": 999999,
            "role": "TEACHER",
            "full_name": "Ghost School Teacher",
            "email": "ghost_school_teacher_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    def test_06_super_admin_cannot_provision_super_admin_via_staff_endpoint(self):
        """SUPER_ADMIN cannot provision another SUPER_ADMIN via the staff provisioning endpoint."""
        payload = {
            "school_id": self.school_a.id,
            "role": "SUPER_ADMIN",
            "full_name": "Illegal Super Admin",
            "email": "illegal_super_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_super_admin), json=payload)
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    # =========================================================================
    # B. PRINCIPAL PROVISIONING TESTS
    # =========================================================================

    def test_07_principal_can_provision_ict_admin_in_own_school(self):
        """PRINCIPAL can provision an ICT_ADMIN in their own school."""
        payload = {
            "role": "ICT_ADMIN",
            "full_name": "Principal Provisioned ICT",
            "email": "p_created_ict_prov@test.com",
            "phone": "08012340004",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["role"], "ICT_ADMIN")
        self.assertEqual(data["school_id"], self.school_a.id)

    def test_08_principal_can_provision_teacher_in_own_school(self):
        """PRINCIPAL can provision a TEACHER in their own school."""
        payload = {
            "role": "TEACHER",
            "full_name": "Principal Provisioned Teacher",
            "email": "p_created_teacher_prov@test.com",
            "phone": "08012340005",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["role"], "TEACHER")
        self.assertEqual(data["school_id"], self.school_a.id)

    def test_09_principal_cannot_provision_principal(self):
        """PRINCIPAL cannot provision another PRINCIPAL (forbidden by matrix)."""
        payload = {
            "role": "PRINCIPAL",
            "full_name": "Duplicate Principal",
            "email": "p_created_principal_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_10_principal_cannot_provision_in_another_school(self):
        """PRINCIPAL cannot provision any user in another school (School B)."""
        payload = {
            "school_id": self.school_b.id,
            "role": "TEACHER",
            "full_name": "Cross School Teacher",
            "email": "cross_school_teacher_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    # =========================================================================
    # C. ICT_ADMIN PROVISIONING TESTS
    # =========================================================================

    def test_11_ict_admin_can_provision_teacher_in_own_school(self):
        """ICT_ADMIN can provision a TEACHER in their own school."""
        payload = {
            "role": "TEACHER",
            "full_name": "ICT Provisioned Teacher",
            "email": "ict_created_teacher_prov@test.com",
            "phone": "08012340006",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_ict_admin_a), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["role"], "TEACHER")
        self.assertEqual(data["school_id"], self.school_a.id)

    def test_12_ict_admin_cannot_provision_ict_admin(self):
        """ICT_ADMIN cannot provision another ICT_ADMIN."""
        payload = {
            "role": "ICT_ADMIN",
            "full_name": "Duplicate ICT Admin",
            "email": "duplicate_ict_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_ict_admin_a), json=payload)
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_13_ict_admin_cannot_provision_principal(self):
        """ICT_ADMIN cannot provision a PRINCIPAL."""
        payload = {
            "role": "PRINCIPAL",
            "full_name": "Escalated Principal",
            "email": "ict_created_principal_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_ict_admin_a), json=payload)
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_14_ict_admin_cannot_provision_in_another_school(self):
        """ICT_ADMIN cannot provision a teacher in another school."""
        payload = {
            "school_id": self.school_b.id,
            "role": "TEACHER",
            "full_name": "Cross School Teacher ICT",
            "email": "cross_school_ict_teacher_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_ict_admin_a), json=payload)
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    # =========================================================================
    # D. TEACHER PROVISIONING TESTS
    # =========================================================================

    def test_15_teacher_cannot_provision_any_user(self):
        """TEACHER cannot provision any user (forbidden for TEACHER, ICT_ADMIN, PRINCIPAL)."""
        for target_role in ["TEACHER", "ICT_ADMIN", "PRINCIPAL"]:
            payload = {
                "role": target_role,
                "full_name": f"Teacher Attempted {target_role}",
                "email": f"teacher_attempt_{target_role.lower()}_prov@test.com",
                "password": "InitialPassword123!",
            }
            res = self.client.post("/api/users", headers=self._headers(self.token_teacher_a), json=payload)
            self.assertEqual(res.status_code, 403, f"Expected 403 when TEACHER attempts to provision {target_role}")
            self.assertIn("error", res.get_json())

    # =========================================================================
    # E. ACCOUNT & PAYLOAD VALIDATIONS
    # =========================================================================

    def test_16_duplicate_email_rejected_case_insensitively(self):
        """Duplicate email address is rejected with 400 Bad Request."""
        payload1 = {
            "role": "TEACHER",
            "full_name": "Unique Teacher 1",
            "email": "unique_email_prov@test.com",
            "password": "InitialPassword123!",
        }
        res1 = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload1)
        self.assertEqual(res1.status_code, 201)

        # Attempt to create again with uppercase version of the same email
        payload2 = {
            "role": "TEACHER",
            "full_name": "Unique Teacher 2",
            "email": "UNIQUE_EMAIL_PROV@TEST.COM",
            "password": "InitialPassword123!",
        }
        res2 = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload2)
        self.assertEqual(res2.status_code, 400)
        self.assertIn("error", res2.get_json())
        self.assertIn("already exists", res2.get_json()["error"])

    def test_17_invalid_role_rejected(self):
        """Nonexistent or invalid role name is rejected with 400 Bad Request."""
        payload = {
            "role": "NON_EXISTENT_ROLE",
            "full_name": "Invalid Role User",
            "email": "invalid_role_prov@test.com",
            "password": "InitialPassword123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    def test_18_missing_required_fields_rejected(self):
        """Missing or empty required fields (name, email, password, role) return 400."""
        base_payload = {
            "role": "TEACHER",
            "full_name": "Valid Name",
            "email": "valid_email_check_prov@test.com",
            "password": "InitialPassword123!",
        }

        # Missing / empty full_name
        for bad_name in [None, "", "   "]:
            p = dict(base_payload)
            if bad_name is None:
                del p["full_name"]
            else:
                p["full_name"] = bad_name
            res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=p)
            self.assertEqual(res.status_code, 400)

        # Missing / invalid email
        for bad_email in [None, "", "not-an-email", "missingat.com"]:
            p = dict(base_payload)
            if bad_email is None:
                del p["email"]
            else:
                p["email"] = bad_email
            res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=p)
            self.assertEqual(res.status_code, 400)

        # Missing / short password
        for bad_pass in [None, "", "   ", "12345"]:
            p = dict(base_payload)
            if bad_pass is None:
                del p["password"]
            else:
                p["password"] = bad_pass
            res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=p)
            self.assertEqual(res.status_code, 400)

    def test_19_disallowed_keys_rejected(self):
        """Disallowed extra fields in request payload return 400 Bad Request."""
        payload = {
            "role": "TEACHER",
            "full_name": "Extra Fields User",
            "email": "extra_fields_prov@test.com",
            "password": "InitialPassword123!",
            "is_admin": True,
            "must_change_password": False,
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())
        self.assertIn("Fields not allowed", res.get_json()["error"])

    # =========================================================================
    # F. SECURITY & PASSWORD HASHING
    # =========================================================================

    def test_20_password_is_securely_hashed_and_not_exposed(self):
        """Password is hashed using Werkzeug, never stored plaintext, and not returned in responses."""
        plaintext_pass = "SuperSecretPassword789!"
        payload = {
            "role": "TEACHER",
            "full_name": "Security Test Teacher",
            "email": "security_test_prov@test.com",
            "password": plaintext_pass,
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()

        # Check response body does not leak sensitive keys
        self.assertNotIn("password", data)
        self.assertNotIn("password_hash", data)

        # Check database record
        user_record = User.query.filter_by(email="security_test_prov@test.com").first()
        self.assertIsNotNone(user_record)
        self.assertNotEqual(user_record.password_hash, plaintext_pass)
        self.assertTrue(check_password_hash(user_record.password_hash, plaintext_pass))

        # Check serialization helper
        serialized = serialize_user(user_record)
        self.assertNotIn("password", serialized)
        self.assertNotIn("password_hash", serialized)

    # =========================================================================
    # G. TRANSACTION ATOMICITY & ROLLBACK
    # =========================================================================

    def test_21_transaction_rollback_on_failure(self):
        """If an error occurs during provisioning, no orphaned User or UserRole record remains."""
        test_email = "rollback_test_prov@test.com"
        initial_user_count = User.query.filter_by(email=test_email).count()
        self.assertEqual(initial_user_count, 0)

        # Simulate provisioning with an invalid target role in service call directly
        with self.assertRaises(ValueError):
            StaffProvisioningService.provision_staff(
                calling_user=self.user_principal_a,
                full_name="Rollback User",
                email=test_email,
                password="Password123!",
                role_name="NON_EXISTENT_ROLE",
            )

        # Verify no user record was persisted
        post_user_count = User.query.filter_by(email=test_email).count()
        self.assertEqual(post_user_count, 0)

    # =========================================================================
    # H. AUTHENTICATION & LOGIN WORKFLOW
    # =========================================================================

    def test_22_newly_provisioned_user_can_login_immediately(self):
        """
        A provisioned staff member can immediately log in via /api/auth/login,
        receive an access token, hydrate /api/auth/me, and has no forced password change.
        """
        staff_email = "login_ready_prov@test.com"
        staff_password = "LoginReadyPassword123!"

        # 1. Principal creates ICT Admin
        payload = {
            "role": "ICT_ADMIN",
            "full_name": "Login Ready ICT Admin",
            "email": staff_email,
            "password": staff_password,
        }
        res_create = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res_create.status_code, 201)

        # 2. New user logs in
        res_login = self.client.post(
            "/api/auth/login",
            json={
                "email": staff_email,
                "password": staff_password,
            },
        )
        self.assertEqual(res_login.status_code, 200)
        login_data = res_login.get_json()
        self.assertIn("access_token", login_data)
        self.assertIn("user", login_data)

        user_info = login_data["user"]
        self.assertEqual(user_info["email"], staff_email)
        self.assertIn("ICT_ADMIN", user_info["roles"])
        self.assertEqual(user_info["school_id"], self.school_a.id)

        # 3. New user accesses /api/auth/me with the access token
        new_token = login_data["access_token"]
        res_me = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {new_token}"},
        )
        self.assertEqual(res_me.status_code, 200)
        me_user = res_me.get_json()["user"]
        self.assertEqual(me_user["id"], user_info["id"])
        self.assertIn("ICT_ADMIN", me_user["roles"])
        self.assertIn("manage_classes", me_user["permissions"])

        # 4. Newly provisioned ICT Admin can now immediately provision a Teacher in their school
        res_teacher = self.client.post(
            "/api/users",
            headers=self._headers(new_token),
            json={
                "role": "TEACHER",
                "full_name": "Chained Teacher By New ICT",
                "email": "chained_teacher_prov@test.com",
                "password": "ChainedPassword123!",
            },
        )
        self.assertEqual(res_teacher.status_code, 201)


if __name__ == "__main__":
    unittest.main()
