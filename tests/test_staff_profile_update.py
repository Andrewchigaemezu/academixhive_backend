import time
import threading
import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.auth.staff_management_service import StaffManagementService
from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestStaffProfileUpdate(unittest.TestCase):
    """
    Comprehensive test suite for Phase 1 Staff Profile Updates:
    - Self-service profile updates (PATCH /api/auth/me)
    - Administrative staff profile updates (PATCH /api/users/<id>)
    - Whitelist validation and mass-assignment protection
    - Input sanitization, trimming, and phone clearing
    - Directional RBAC authority enforcement
    - School tenant isolation enforcement
    - Mandatory password change gate enforcement
    - Transaction rollback and row locking concurrency
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_staff_prof")

        cls.test_password = "ProfilePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test database.")

        # 2. Create platform SUPER_ADMIN owners first (A owns School A; B owns School B)
        cls.user_super_admin = User(
            full_name="Super Admin Profile",
            email="superadmin_profile@test.com",
            phone="08090000001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_b = User(
            full_name="Super Admin Profile B",
            email="superadmin_profile_b@test.com",
            phone="08090000099",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_admin, cls.user_super_admin_b])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None),
        ])

        # 3. Create isolated test schools with valid single-use access codes
        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Profile Test School A",
            email="prof_school_a@test.com",
            phone="08011112233",
            address="1 School A Way",
            is_active=True,
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin_b.id,
            name="Profile Test School B",
            email="prof_school_b@test.com",
            phone="08022223344",
            address="2 School B Way",
            is_active=True,
        )

        # 4. Create school-bound actors
        # B. PRINCIPAL in School A
        cls.user_principal_a = User(
            full_name="Principal School A",
            email="principal_profile_a@test.com",
            phone="08090000002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # C. ICT_ADMIN in School A
        cls.user_ict_admin_a = User(
            full_name="ICT Admin School A",
            email="ictadmin_profile_a@test.com",
            phone="08090000003",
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
            email="teacher_profile_a@test.com",
            phone="08090000004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # D2. Second TEACHER in School A
        cls.user_teacher_a_2 = User(
            full_name="Second Teacher School A",
            email="teacher2_profile_a@test.com",
            phone="08090000044",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a_2)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_teacher_a_2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # E. PRINCIPAL in School B
        cls.user_principal_b = User(
            full_name="Principal School B",
            email="principal_profile_b@test.com",
            phone="08090000005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        # F. TEACHER in School B
        cls.user_teacher_b = User(
            full_name="Teacher School B",
            email="teacher_profile_b@test.com",
            phone="08090000006",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_b)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id))

        # G. User with must_change_password=True
        cls.user_must_change_pwd = User(
            full_name="Must Change Password User",
            email="must_change_pwd_prof@test.com",
            phone="08090000007",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=True,
        )
        db.session.add(cls.user_must_change_pwd)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_must_change_pwd.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        db.session.commit()

        # Cache authentication tokens
        cls.token_super_admin = AuthService.create_access_token(cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(cls.user_principal_b)
        cls.token_teacher_b = AuthService.create_access_token(cls.user_teacher_b)
        cls.token_must_change_pwd = AuthService.create_access_token(cls.user_must_change_pwd)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    # -------------------------------------------------------------------------
    # 1. Self-Service Profile Update Tests (PATCH /api/auth/me)
    # -------------------------------------------------------------------------

    def test_self_update_name_only(self):
        """Updating only full_name succeeds and leaves phone unchanged."""
        orig_phone = self.user_teacher_a.phone
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": "Teacher A Renamed"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["user"]
        self.assertEqual(data["full_name"], "Teacher A Renamed")
        self.assertEqual(data["phone"], orig_phone)

        # Confirm DB persistence
        db.session.expire_all()
        user_db = db.session.get(User, self.user_teacher_a.id)
        self.assertEqual(user_db.full_name, "Teacher A Renamed")
        self.assertEqual(user_db.phone, orig_phone)

    def test_self_update_phone_only(self):
        """Updating only phone succeeds and leaves full_name unchanged."""
        current_name = self.user_teacher_a.full_name
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": "08099887766"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["user"]
        self.assertEqual(data["full_name"], current_name)
        self.assertEqual(data["phone"], "08099887766")

        db.session.expire_all()
        user_db = db.session.get(User, self.user_teacher_a.id)
        self.assertEqual(user_db.phone, "08099887766")
        self.assertEqual(user_db.full_name, current_name)

    def test_self_update_both_fields(self):
        """Updating both full_name and phone succeeds simultaneously."""
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={
                "full_name": "Teacher A Updated",
                "phone": "08012345678",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["user"]
        self.assertEqual(data["full_name"], "Teacher A Updated")
        self.assertEqual(data["phone"], "08012345678")

    def test_self_update_whitespace_normalization_and_phone_clearing(self):
        """Surrounding whitespace is trimmed; empty phone clears value to None."""
        # 1. Name trimming
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={
                "full_name": "   Trimmed Teacher Name   ",
                "phone": "  08055554444  ",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()["user"]
        self.assertEqual(data["full_name"], "Trimmed Teacher Name")
        self.assertEqual(data["phone"], "08055554444")

        # 2. Clearing phone with explicit None
        res_none = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": None},
        )
        self.assertEqual(res_none.status_code, 200)
        self.assertIsNone(res_none.get_json()["user"]["phone"])

        db.session.expire_all()
        user_db = db.session.get(User, self.user_teacher_a.id)
        self.assertIsNone(user_db.phone)

        # 3. Clearing phone with whitespace-only string
        # Set phone first
        self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": "08011223344"},
        )
        # Clear with whitespace
        res_ws = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": "    "},
        )
        self.assertEqual(res_ws.status_code, 200)
        self.assertIsNone(res_ws.get_json()["user"]["phone"])

        db.session.expire_all()
        self.assertIsNone(db.session.get(User, self.user_teacher_a.id).phone)

    def test_self_update_validation_errors(self):
        """Invalid full_name or phone formats are rejected with 400."""
        # A. Empty name
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": ""},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Full name is required", res.get_json()["error"])

        # B. Whitespace-only name
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": "     "},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Full name is required", res.get_json()["error"])

        # C. Non-string name
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": 12345},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Full name is required", res.get_json()["error"])

        # D. Name exceeding 255 chars
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": "A" * 256},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Full name must not exceed 255 characters", res.get_json()["error"])

        # E. Non-string phone
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": 123456789},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Phone number must be a string", res.get_json()["error"])

        # F. Phone exceeding 30 chars
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"phone": "1" * 31},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Phone number must not exceed 30 characters", res.get_json()["error"])

    def test_self_update_payload_structure_errors(self):
        """Malformed JSON, non-object bodies, and empty updates are rejected with 400."""
        # Non-object (list)
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json=["not", "an", "object"],
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", res.get_json()["error"])

        # Empty object {}
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Request body must contain at least one field to update", res.get_json()["error"])

    def test_self_update_mass_assignment_protection(self):
        """Protected fields are strictly disallowed and cannot be modified."""
        forbidden_fields = [
            ("email", "hacked_email@test.com"),
            ("role", "SUPER_ADMIN"),
            ("roles", ["SUPER_ADMIN"]),
            ("school_id", self.school_b.id),
            ("is_active", False),
            ("password_hash", "newhash"),
            ("must_change_password", False),
            ("id", 9999),
            ("user_id", 9999),
        ]

        for field, value in forbidden_fields:
            res = self.client.patch(
                "/api/auth/me",
                headers={"Authorization": f"Bearer {self.token_teacher_a}"},
                json={"full_name": "Valid Name", field: value},
            )
            self.assertEqual(res.status_code, 400, f"Expected 400 for forbidden field: {field}")
            self.assertIn(f"Fields not allowed: {field}", res.get_json()["error"])

        # Confirm user record in DB was untouched
        db.session.expire_all()
        user_db = db.session.get(User, self.user_teacher_a.id)
        self.assertEqual(user_db.email, "teacher_profile_a@test.com")
        self.assertEqual(user_db.school_id, self.school_a.id)
        self.assertTrue(user_db.is_active)

    def test_self_update_authentication_and_gate_restrictions(self):
        """Unauthenticated requests, mandatory-password-change users, and inactive users are rejected."""
        # 1. Unauthenticated request -> 401
        res = self.client.patch(
            "/api/auth/me",
            json={"full_name": "Unauthorized Attempt"},
        )
        self.assertEqual(res.status_code, 401)

        # 2. User with must_change_password=True -> 403
        res = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {self.token_must_change_pwd}"},
            json={"full_name": "Blocked User Update"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.get_json().get("code"), "PASSWORD_CHANGE_REQUIRED")

        # 3. Inactive user cannot update profile via HTTP -> 401
        user_inactive = User(
            full_name="Inactive Teacher Profile",
            email="inactive_teacher_prof@test.com",
            phone="08090000088",
            school_id=self.school_a.id,
            password_hash=generate_password_hash(self.test_password),
            is_active=False,
        )
        db.session.add(user_inactive)
        db.session.flush()
        db.session.add(UserRole(user_id=user_inactive.id, role_id=self.role_teacher.id, school_id=self.school_a.id))
        db.session.commit()

        token_inactive = AuthService.create_access_token(user_inactive)
        res_inactive = self.client.patch(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {token_inactive}"},
            json={"full_name": "Inactive Update Attempt"},
        )
        self.assertEqual(res_inactive.status_code, 401)

        # 4. Inactive user cannot update profile via service layer -> ValueError
        with self.assertRaises(ValueError) as ctx_inactive:
            StaffManagementService.update_staff_profile(
                calling_user=user_inactive,
                target_user_id=user_inactive.id,
                full_name="Inactive Service Update",
                is_self_service=True,
            )
        self.assertIn("User account is inactive", str(ctx_inactive.exception))

        # 5. User cannot update another user's profile through self-service -> ValueError
        with self.assertRaises(ValueError) as ctx_cross:
            StaffManagementService.update_staff_profile(
                calling_user=self.user_teacher_a,
                target_user_id=self.user_teacher_b.id,
                full_name="Cross Self Update Attempt",
                is_self_service=True,
            )
        self.assertIn("Users cannot update other accounts through self-service profile updates", str(ctx_cross.exception))

    # -------------------------------------------------------------------------
    # 2. Administrative Profile Update Tests (PATCH /api/users/<id>)
    # -------------------------------------------------------------------------

    def test_admin_super_admin_updates_staff(self):
        """SUPER_ADMIN can update Principal, ICT Admin, and Teacher in owned school."""
        # 1. Super Admin updates Principal A
        res = self.client.patch(
            f"/api/users/{self.user_principal_a.id}",
            headers={"Authorization": f"Bearer {self.token_super_admin}"},
            json={"full_name": "Principal A Renamed by SA", "phone": "08088881111"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["full_name"], "Principal A Renamed by SA")
        self.assertEqual(data["phone"], "08088881111")
        self.assertEqual(data["role"], "PRINCIPAL")

        # 2. Super Admin updates ICT Admin A
        res = self.client.patch(
            f"/api/users/{self.user_ict_admin_a.id}",
            headers={"Authorization": f"Bearer {self.token_super_admin}"},
            json={"full_name": "ICT Admin A Renamed by SA"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["full_name"], "ICT Admin A Renamed by SA")

        # 3. Super Admin updates Teacher A
        res = self.client.patch(
            f"/api/users/{self.user_teacher_a.id}",
            headers={"Authorization": f"Bearer {self.token_super_admin}"},
            json={"full_name": "Teacher A Renamed by SA"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["full_name"], "Teacher A Renamed by SA")

    def test_admin_principal_updates_subordinates(self):
        """PRINCIPAL can update ICT_ADMIN and TEACHER in their own school."""
        # 1. Principal A updates ICT Admin A
        res = self.client.patch(
            f"/api/users/{self.user_ict_admin_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "ICT Admin A Renamed by Principal", "phone": "08077772222"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["full_name"], "ICT Admin A Renamed by Principal")
        self.assertEqual(res.get_json()["phone"], "08077772222")

        # 2. Principal A updates Teacher A
        res = self.client.patch(
            f"/api/users/{self.user_teacher_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "Teacher A Renamed by Principal"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["full_name"], "Teacher A Renamed by Principal")

    def test_admin_ict_admin_updates_teacher(self):
        """ICT_ADMIN can update TEACHER in their own school."""
        res = self.client.patch(
            f"/api/users/{self.user_teacher_a.id}",
            headers={"Authorization": f"Bearer {self.token_ict_admin_a}"},
            json={"full_name": "Teacher A Renamed by ICT Admin", "phone": "08066663333"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["full_name"], "Teacher A Renamed by ICT Admin")
        self.assertEqual(res.get_json()["phone"], "08066663333")

    def test_admin_directional_authority_protections(self):
        """Directional authority matrix is strictly enforced on administrative updates."""
        # 1. ICT_ADMIN cannot update PRINCIPAL -> 403
        res = self.client.patch(
            f"/api/users/{self.user_principal_a.id}",
            headers={"Authorization": f"Bearer {self.token_ict_admin_a}"},
            json={"full_name": "Hacked Principal Name"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Principal accounts cannot be updated", res.get_json()["error"])

        # 2. ICT_ADMIN cannot update another ICT_ADMIN -> 403
        # Create second ICT Admin in School A
        ict_admin_2 = User(
            full_name="Second ICT Admin",
            email="ictadmin2_profile_a@test.com",
            phone="08090000099",
            school_id=self.school_a.id,
            password_hash=generate_password_hash(self.test_password),
            is_active=True,
        )
        db.session.add(ict_admin_2)
        db.session.flush()
        db.session.add(UserRole(user_id=ict_admin_2.id, role_id=self.role_ict_admin.id, school_id=self.school_a.id))
        db.session.commit()

        res = self.client.patch(
            f"/api/users/{ict_admin_2.id}",
            headers={"Authorization": f"Bearer {self.token_ict_admin_a}"},
            json={"full_name": "Peer ICT Admin Renamed"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("not authorized to update", res.get_json()["error"])

        # 3. PRINCIPAL cannot update platform SUPER_ADMIN -> 403
        res = self.client.patch(
            f"/api/users/{self.user_super_admin.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "Hacked Super Admin"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Platform administrators cannot be managed", res.get_json()["error"])

        # 4. SUPER_ADMIN cannot manage another SUPER_ADMIN via staff lifecycle -> 403
        super_admin_2 = User(
            full_name="Second Super Admin",
            email="superadmin2_profile@test.com",
            phone="08090000098",
            school_id=None,
            password_hash=generate_password_hash(self.test_password),
            is_active=True,
        )
        db.session.add(super_admin_2)
        db.session.flush()
        db.session.add(UserRole(user_id=super_admin_2.id, role_id=self.role_super_admin.id, school_id=None))
        db.session.commit()

        res = self.client.patch(
            f"/api/users/{super_admin_2.id}",
            headers={"Authorization": f"Bearer {self.token_super_admin}"},
            json={"full_name": "Super Admin 2 Renamed"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Platform administrators cannot be managed", res.get_json()["error"])

    def test_admin_teacher_cannot_update_anyone(self):
        """TEACHER lacks manage_users permission and is rejected with 403."""
        # 1. Teacher A tries to update Teacher A 2 in the same school -> 403
        res = self.client.patch(
            f"/api/users/{self.user_teacher_a_2.id}",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": "Teacher A 2 Renamed by Peer Teacher"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("permission to manage staff", res.get_json()["error"])

        # 2. Teacher A tries to update Teacher B in another school -> 403
        res_cross = self.client.patch(
            f"/api/users/{self.user_teacher_b.id}",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            json={"full_name": "Teacher B Renamed by Cross Teacher"},
        )
        self.assertEqual(res_cross.status_code, 403)

    def test_admin_cross_school_updates_rejected(self):
        """Staff from one school cannot update staff from another school."""
        # Principal A tries to update Teacher B -> 403
        res = self.client.patch(
            f"/api/users/{self.user_teacher_b.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "Cross School Update Attempt"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Cannot access or operate on another school", res.get_json()["error"])

        # ICT Admin A tries to update Teacher B -> 403
        res = self.client.patch(
            f"/api/users/{self.user_teacher_b.id}",
            headers={"Authorization": f"Bearer {self.token_ict_admin_a}"},
            json={"full_name": "Cross School Update Attempt"},
        )
        self.assertEqual(res.status_code, 403)

    def test_admin_self_targeting_rejected(self):
        """Administrative endpoint rejects self-targeting (must use /auth/me)."""
        res = self.client.patch(
            f"/api/users/{self.user_principal_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "Self Update Via Admin Route"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Users cannot update their own account", res.get_json()["error"])

    def test_admin_target_not_found(self):
        """Non-existent target user ID returns 404."""
        res = self.client.patch(
            "/api/users/999999",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            json={"full_name": "Nonexistent User"},
        )
        self.assertEqual(res.status_code, 404)
        self.assertIn("User with ID 999999 not found", res.get_json()["error"])

    # -------------------------------------------------------------------------
    # 3. Data Integrity, Rollback, and Concurrency Tests
    # -------------------------------------------------------------------------

    def test_transaction_rollback_on_failure(self):
        """Unexpected database error during commit triggers rollback and recovers session."""
        orig_name = self.user_teacher_a.full_name
        orig_phone = self.user_teacher_a.phone

        with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated DB connection failure")):
            with self.assertRaises(RuntimeError):
                StaffManagementService.update_staff_profile(
                    calling_user=self.user_teacher_a,
                    target_user_id=self.user_teacher_a.id,
                    full_name="Rollback Test Name",
                    phone="08099998888",
                    is_self_service=True,
                )

        # Confirm session recovers and values in DB are unchanged
        db.session.expire_all()
        user_db = db.session.get(User, self.user_teacher_a.id)
        self.assertEqual(user_db.full_name, orig_name)
        self.assertEqual(user_db.phone, orig_phone)

    def test_row_locking_concurrency(self):
        """Concurrent updates serialize cleanly using with_for_update() row lock."""
        teacher_id = self.user_teacher_a.id
        a_locked = threading.Event()
        b_finished = threading.Event()
        errors = []

        def worker_a():
            with self.app.app_context():
                try:
                    # Thread A acquires lock via with_for_update
                    user_a = (
                        db.session.query(User)
                        .filter(User.id == teacher_id)
                        .with_for_update()
                        .first()
                    )
                    user_a.full_name = "Thread A Name"
                    a_locked.set()
                    # Hold lock briefly to ensure Thread B arrives and waits
                    time.sleep(0.4)
                    db.session.commit()
                except Exception as exc:
                    errors.append(("worker_a", exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        def worker_b():
            with self.app.app_context():
                try:
                    # Wait until Thread A has locked the row
                    if not a_locked.wait(timeout=5):
                        raise TimeoutError("Timed out waiting for Thread A lock.")
                    # Thread B attempts to update the same user
                    StaffManagementService.update_staff_profile(
                        calling_user=self.user_principal_a,
                        target_user_id=teacher_id,
                        full_name="Thread B Final Name",
                        is_self_service=False,
                    )
                except Exception as exc:
                    errors.append(("worker_b", exc))
                finally:
                    b_finished.set()
                    db.session.rollback()
                    db.session.remove()

        thread_a = threading.Thread(target=worker_a)
        thread_b = threading.Thread(target=worker_b)

        thread_a.start()
        thread_b.start()

        thread_a.join(timeout=10)
        thread_b.join(timeout=10)

        self.assertEqual(errors, [], f"Encountered unexpected concurrency errors: {errors}")

        # The final value must be Thread B's update because Thread B ran after Thread A committed
        db.session.expire_all()
        final_user = db.session.get(User, teacher_id)
        self.assertEqual(final_user.full_name, "Thread B Final Name")
