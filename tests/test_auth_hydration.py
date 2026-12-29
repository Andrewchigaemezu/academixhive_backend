import unittest
from datetime import timedelta
from werkzeug.security import generate_password_hash
from flask_jwt_extended import create_access_token

from app import create_app
from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService
from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestAuthHydration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_auth_hydration")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        cls.created_user_ids = []

        # 2. Create platform SUPER_ADMIN owner first
        cls.user_super_admin = User(
            full_name="Super Admin User",
            email="superadmin_hydration@test.com",
            phone="08030000001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # 3. Create isolated test schools with valid single-use access codes
        cls.school_1 = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Hydration Test School 1",
            email="school1_hydration@test.com",
            phone="08011111111",
            address="1 Hydration Way",
        )
        cls.school_2 = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Hydration Test School 2",
            email="school2_hydration@test.com",
            phone="08022222222",
            address="2 Hydration Way",
        )

        cls.created_school_ids = [cls.school_1.id, cls.school_2.id]

        # 4. Create school-bound test users

        # B. PRINCIPAL user (school 1)
        cls.user_principal = User(
            full_name="Principal User",
            email="principal_hydration@test.com",
            phone="08030000002",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal.id)
        db.session.add(UserRole(user_id=cls.user_principal.id, role_id=cls.role_principal.id, school_id=cls.school_1.id))

        # C. ICT_ADMIN user (school 1)
        cls.user_ict_admin = User(
            full_name="ICT Admin User",
            email="ictadmin_hydration@test.com",
            phone="08030000003",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin.id, role_id=cls.role_ict_admin.id, school_id=cls.school_1.id))

        # D. TEACHER user (school 1)
        cls.user_teacher = User(
            full_name="Teacher User",
            email="teacher_hydration@test.com",
            phone="08030000004",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher.id)
        db.session.add(UserRole(user_id=cls.user_teacher.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        # E. MULTI_ROLE user (both TEACHER and ICT_ADMIN in school 1)
        cls.user_multi_role = User(
            full_name="Multi Role User",
            email="multirole_hydration@test.com",
            phone="08030000005",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_multi_role)
        db.session.flush()
        cls.created_user_ids.append(cls.user_multi_role.id)
        db.session.add(UserRole(user_id=cls.user_multi_role.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))
        db.session.add(UserRole(user_id=cls.user_multi_role.id, role_id=cls.role_ict_admin.id, school_id=cls.school_1.id))

        # F. CROSS_SCHOOL user (TEACHER in school 1, but has a role assigned in school 2)
        cls.user_cross_school = User(
            full_name="Cross School User",
            email="cross_school_hydration@test.com",
            phone="08030000006",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_cross_school)
        db.session.flush()
        cls.created_user_ids.append(cls.user_cross_school.id)
        # Teacher at school 1
        db.session.add(UserRole(user_id=cls.user_cross_school.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))
        # Principal at school 2 (foreign school)
        db.session.add(UserRole(user_id=cls.user_cross_school.id, role_id=cls.role_principal.id, school_id=cls.school_2.id))

        # G. INACTIVE user
        cls.user_inactive = User(
            full_name="Inactive User",
            email="inactive_hydration@test.com",
            phone="08030000007",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add(cls.user_inactive)
        db.session.flush()
        cls.created_user_ids.append(cls.user_inactive.id)
        db.session.add(UserRole(user_id=cls.user_inactive.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def test_login_hydrates_roles_and_permissions(self):
        """
        Test A: POST /api/auth/login returns access_token and hydrated user context
        with id, full_name, email, school_id, roles, and permissions.
        """
        response = self.client.post(
            "/api/auth/login",
            json={
                "email": "teacher_hydration@test.com",
                "password": self.test_password,
            },
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()

        self.assertIn("access_token", data)
        self.assertIsInstance(data["access_token"], str)
        self.assertIn("user", data)

        user_data = data["user"]
        self.assertEqual(user_data["id"], self.user_teacher.id)
        self.assertEqual(user_data["full_name"], "Teacher User")
        self.assertEqual(user_data["email"], "teacher_hydration@test.com")
        self.assertEqual(user_data["phone"], "08030000004")
        self.assertEqual(user_data["school_id"], self.school_1.id)
        self.assertIn("school", user_data)
        self.assertIsInstance(user_data["school"], dict)
        self.assertEqual(user_data["school"]["id"], self.school_1.id)
        self.assertEqual(user_data["school"]["name"], "Hydration Test School 1")
        self.assertEqual(user_data["school"]["email"], "school1_hydration@test.com")
        self.assertEqual(user_data["school"]["phone"], "08011111111")
        self.assertEqual(user_data["school"]["address"], "1 Hydration Way")
        self.assertEqual(user_data["roles"], ["TEACHER"])
        self.assertIsInstance(user_data["permissions"], list)
        self.assertIn("enter_scores", user_data["permissions"])
        self.assertIn("view_students", user_data["permissions"])

    def test_get_auth_me_with_valid_jwt(self):
        """
        Test B: GET /api/auth/me with a valid JWT returns 200 and matches the login payload.
        """
        # 1. Login to get token and context
        login_res = self.client.post(
            "/api/auth/login",
            json={
                "email": "teacher_hydration@test.com",
                "password": self.test_password,
            },
        )
        login_data = login_res.get_json()
        token = login_data["access_token"]
        expected_user_context = login_data["user"]

        # 2. Call /api/auth/me
        me_res = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.get_json()

        self.assertIn("user", me_data)
        self.assertEqual(me_data["user"], expected_user_context)

    def test_role_correctness_principal(self):
        """
        Test C1: PRINCIPAL role hydration and permission derivation.
        """
        token = AuthService.create_access_token(user=self.user_principal)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        self.assertEqual(user_data["roles"], ["PRINCIPAL"])
        self.assertIn("publish_results", user_data["permissions"])
        self.assertIn("compute_results", user_data["permissions"])
        self.assertIn("manage_academic_sessions", user_data["permissions"])

    def test_role_correctness_ict_admin(self):
        """
        Test C2: ICT_ADMIN role hydration and permission derivation.
        """
        token = AuthService.create_access_token(user=self.user_ict_admin)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        self.assertEqual(user_data["roles"], ["ICT_ADMIN"])
        self.assertIn("manage_classes", user_data["permissions"])
        self.assertIn("manage_subjects", user_data["permissions"])
        self.assertIn("assign_form_teachers", user_data["permissions"])
        self.assertIn("assign_subject_teachers", user_data["permissions"])

    def test_role_correctness_teacher(self):
        """
        Test C3: TEACHER role hydration and permission derivation.
        """
        token = AuthService.create_access_token(user=self.user_teacher)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        self.assertEqual(user_data["roles"], ["TEACHER"])
        self.assertIn("enter_scores", user_data["permissions"])
        self.assertIn("edit_scores", user_data["permissions"])
        self.assertIn("enter_psychomotor_scores", user_data["permissions"])
        # Should not have administrative permissions
        self.assertNotIn("publish_results", user_data["permissions"])
        self.assertNotIn("manage_classes", user_data["permissions"])

    def test_role_correctness_super_admin(self):
        """
        Test C4: SUPER_ADMIN platform-level role and permission derivation.
        """
        token = AuthService.create_access_token(user=self.user_super_admin)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        self.assertIsNone(user_data["school_id"])
        self.assertIsNone(user_data["school"])
        self.assertEqual(user_data["roles"], ["SUPER_ADMIN"])
        self.assertIn("manage_school", user_data["permissions"])
        self.assertIn("restore_student_data", user_data["permissions"])
        self.assertIn("download_backup", user_data["permissions"])

        # 13 explicit permissions from consolidation migration c1a2b3d4e5f6
        approved_13 = [
            "create_students",
            "view_students",
            "edit_students",
            "move_students",
            "view_score_sheets",
            "view_score_history",
            "manage_result_computation",
            "view_results",
            "publish_results",
            "unpublish_results",
            "print_scratch_cards",
            "manage_result_settings",
            "manage_psychomotor_skills",
        ]
        for perm in approved_13:
            self.assertIn(perm, user_data["permissions"])

        # Intentional exclusions must remain absent
        intentional_exclusions = [
            "enter_scores",
            "edit_scores",
            "enter_psychomotor_scores",
            "submit_exemption_request",
            "submit_wallet_funding_request",
            "view_own_bonus",
        ]
        for perm in intentional_exclusions:
            self.assertNotIn(perm, user_data["permissions"])

    def test_multi_role_hydration_deduplicated_and_sorted(self):
        """
        Test C5: Multi-role user receives all applicable roles sorted and deduplicated,
        and permissions from all active roles are merged.
        """
        token = AuthService.create_access_token(user=self.user_multi_role)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        self.assertEqual(user_data["roles"], ["ICT_ADMIN", "TEACHER"])
        # Has teacher permissions
        self.assertIn("enter_scores", user_data["permissions"])
        # Has ICT admin permissions
        self.assertIn("manage_classes", user_data["permissions"])
        # Check permissions list is sorted
        self.assertEqual(user_data["permissions"], sorted(user_data["permissions"]))
        # Check permissions list has no duplicates
        self.assertEqual(len(user_data["permissions"]), len(set(user_data["permissions"])))

    def test_cross_school_role_isolation(self):
        """
        Test C6: Cross-school role isolation.
        A user belonging to school 1 who was also assigned a role in school 2
        must NOT receive the school 2 role or school 2 permissions in their current context.
        """
        token = AuthService.create_access_token(user=self.user_cross_school)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]

        # Only school 1 role (TEACHER) should be present; school 2 role (PRINCIPAL) must be excluded
        self.assertEqual(user_data["roles"], ["TEACHER"])
        self.assertNotIn("PRINCIPAL", user_data["roles"])
        # Permissions unique to PRINCIPAL must not appear
        self.assertNotIn("publish_results", user_data["permissions"])
        self.assertNotIn("unpublish_results", user_data["permissions"])

    def test_permission_correctness_matches_db(self):
        """
        Test D: Permissions are derived from actual DB role_permissions records,
        matching AuthorizationService.has_permission_for_school().
        """
        db_perms = (
            db.session.query(Permission.name)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .filter(Role.name == "TEACHER")
            .distinct()
            .order_by(Permission.name.asc())
            .all()
        )
        expected_perms = [p[0] for p in db_perms]

        context = AuthService.get_authenticated_user_context(user=self.user_teacher)
        self.assertEqual(context["permissions"], expected_perms)

    def test_missing_authentication_returns_401(self):
        """
        Test E1: Missing Authorization header returns 401.
        """
        response = self.client.get("/api/auth/me")
        self.assertEqual(response.status_code, 401)
        data = response.get_json()
        self.assertIn("error", data)

    def test_invalid_token_returns_401(self):
        """
        Test E2: Invalid token returns 401.
        """
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer invalid.token.payload"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.get_json()
        self.assertIn("error", data)

    def test_expired_token_returns_401(self):
        """
        Test E3: Expired token returns 401.
        """
        expired_token = create_access_token(
            identity=str(self.user_teacher.id),
            expires_delta=timedelta(seconds=-10),
        )
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.get_json()
        self.assertIn("error", data)

    def test_inactive_user_cannot_login(self):
        """
        Test F1: Inactive user cannot authenticate via login (returns 401).
        """
        response = self.client.post(
            "/api/auth/login",
            json={
                "email": "inactive_hydration@test.com",
                "password": self.test_password,
            },
        )
        self.assertEqual(response.status_code, 401)
        data = response.get_json()
        self.assertIn("error", data)

    def test_inactive_user_token_rejected_at_auth_me(self):
        """
        Test F2: Inactive user token is rejected at GET /api/auth/me (returns 401).
        """
        token = AuthService.create_access_token(user=self.user_inactive)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 401)
        data = response.get_json()
        self.assertIn("error", data)

    def test_no_sensitive_fields_exposed_in_login_or_me(self):
        """
        Test G: Responses do not expose sensitive internal fields:
        password, password_hash, verification_codes, reset_codes.
        """
        forbidden_substrings = [
            "password",
            "hash",
            "verification",
            "reset_code",
            "secret",
        ]

        # Check login response
        login_res = self.client.post(
            "/api/auth/login",
            json={
                "email": "teacher_hydration@test.com",
                "password": self.test_password,
            },
        )
        login_data = login_res.get_json()
        user_in_login = login_data["user"]

        for key in user_in_login.keys():
            if key == "must_change_password":
                continue
            for forbidden in forbidden_substrings:
                self.assertNotIn(forbidden, key.lower())

        self.assertIn("must_change_password", user_in_login)
        self.assertIs(user_in_login["must_change_password"], False)

        # Check /auth/me response
        token = login_data["access_token"]
        me_res = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        me_data = me_res.get_json()
        user_in_me = me_data["user"]

        for key in user_in_me.keys():
            if key == "must_change_password":
                continue
            for forbidden in forbidden_substrings:
                self.assertNotIn(forbidden, key.lower())

        self.assertIn("must_change_password", user_in_me)
        self.assertIs(user_in_me["must_change_password"], False)

    def test_login_and_me_payload_consistency(self):
        """
        Test H: Authenticated user context returned from login and /auth/me
        must be identical for the same user.
        """
        login_res = self.client.post(
            "/api/auth/login",
            json={
                "email": "principal_hydration@test.com",
                "password": self.test_password,
            },
        )
        self.assertEqual(login_res.status_code, 200)
        login_user = login_res.get_json()["user"]
        token = login_res.get_json()["access_token"]

        me_res = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(me_res.status_code, 200)
        me_user = me_res.get_json()["user"]

        self.assertEqual(login_user, me_user)

    def test_phone_attribute_in_authenticated_user_context(self):
        """
        Test I: Authenticated user context explicitly includes the phone field.
        """
        token = AuthService.create_access_token(user=self.user_teacher)
        response = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)
        user_data = response.get_json()["user"]
        self.assertIn("phone", user_data)
        self.assertEqual(user_data["phone"], "08030000004")

        # Test user with None phone
        user_no_phone = User(
            full_name="No Phone User",
            email="no_phone_hydration@test.com",
            phone=None,
            school_id=self.school_1.id,
            password_hash=generate_password_hash(self.test_password),
            is_active=True,
        )
        db.session.add(user_no_phone)
        db.session.flush()
        db.session.add(UserRole(user_id=user_no_phone.id, role_id=self.role_teacher.id, school_id=self.school_1.id))
        db.session.commit()

        token_no_phone = AuthService.create_access_token(user=user_no_phone)
        res_no_phone = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token_no_phone}"},
        )
        self.assertEqual(res_no_phone.status_code, 200)
        self.assertIn("phone", res_no_phone.get_json()["user"])
        self.assertIsNone(res_no_phone.get_json()["user"]["phone"])

