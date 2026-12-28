
import unittest
from datetime import date
from werkzeug.security import generate_password_hash
from flask_jwt_extended import create_access_token

from app import create_app
from app.extensions import db
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema, copy_reference_rbac_tables

from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.session_service import AcademicSessionService
from app.services.academic.term_service import AcademicTermService
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService


class TestAuthorizationArchitecture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_auth_arch")
        cls.client = cls.app.test_client()

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Verify SUPER_ADMIN has manage_academic_sessions assigned via migration a4b5c6d7e8f9
        perm_sessions = Permission.query.filter_by(name="manage_academic_sessions").first()
        if not perm_sessions:
            raise RuntimeError("Required permission 'manage_academic_sessions' is missing from the test database.")
        rp = RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id,
            permission_id=perm_sessions.id,
        ).first()
        if not rp:
            raise RuntimeError("SUPER_ADMIN role does not have 'manage_academic_sessions' permission assigned. Ensure migration a4b5c6d7e8f9 is applied.")

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Auth Arch Test School A",
            email="school_a_arch@test.com",
            phone="08031111111",
            address="1 School A Way",
        )
        cls.school_b = School(
            name="Auth Arch Test School B",
            email="school_b_arch@test.com",
            phone="08032222222",
            address="2 School B Way",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]
        cls.created_user_ids = []

        # 3. Create test users
        # A. SUPER_ADMIN user (platform level, school_id=None)
        cls.user_super_admin = User(
            full_name="Arch Super Admin",
            email="superadmin_arch@test.com",
            phone="08039999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # B. PRINCIPAL user (School A)
        cls.user_principal_a = User(
            full_name="Arch Principal School A",
            email="principal_a_arch@test.com",
            phone="08039999002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # C. ICT_ADMIN user (School A)
        cls.user_ict_admin_a = User(
            full_name="Arch ICT Admin School A",
            email="ictadmin_a_arch@test.com",
            phone="08039999003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin_a.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # D. TEACHER user (School A - lacks manage permissions)
        cls.user_teacher_a = User(
            full_name="Arch Teacher School A",
            email="teacher_a_arch@test.com",
            phone="08039999004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # E. PRINCIPAL user (School B)
        cls.user_principal_b = User(
            full_name="Arch Principal School B",
            email="principal_b_arch@test.com",
            phone="08039999005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_b.id)
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        db.session.commit()

        # Auth tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.rollback()
            # Clean up academic data created during tests for our test schools
            if cls.created_school_ids:
                AcademicTerm.query.filter(AcademicTerm.academic_session.has(AcademicSession.school_id.in_(cls.created_school_ids))).delete(synchronize_session=False)
                SchoolClass.query.filter(SchoolClass.school_id.in_(cls.created_school_ids)).delete(synchronize_session=False)
                Subject.query.filter(Subject.school_id.in_(cls.created_school_ids)).delete(synchronize_session=False)
                AcademicSession.query.filter(AcademicSession.school_id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            if cls.created_user_ids:
                UserRole.query.filter(UserRole.user_id.in_(cls.created_user_ids)).delete(synchronize_session=False)
                User.query.filter(User.id.in_(cls.created_user_ids)).delete(synchronize_session=False)

            if cls.created_school_ids:
                School.query.filter(School.id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            teardown_isolated_schema(cls)

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # Test 1: Tenant route with valid permission
    # =========================================================================
    def test_01_tenant_route_with_valid_permission_operates_on_school_a(self):
        """Authenticated user from School A with valid permission can operate on School A."""
        res = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "name": "2026/2027 Valid Test",
                "start_date": "2026-09-01",
                "end_date": "2027-07-20",
            },
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["name"], "2026/2027 Valid Test")

    # =========================================================================
    # Test 2: Tenant cross-school attempt
    # =========================================================================
    def test_02_tenant_cross_school_attempt_rejected(self):
        """Authenticated user from School A cannot operate on School B even if supplying school_id."""
        res = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "school_id": self.school_b.id,
                "name": "2026/2027 Cross School Attempt",
                "start_date": "2026-09-01",
                "end_date": "2027-07-20",
            },
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertIn("error", data)
        self.assertIn("another school", data["error"].lower())

    # =========================================================================
    # Test 3: Removing @permission_required does NOT weaken authorization
    # =========================================================================
    def test_03_removing_permission_required_does_not_weaken_authorization(self):
        """An authenticated user without the required school-scoped permission receives 403 from service."""
        # Teacher is authenticated via JWT (@auth_required passes), but lacks manage_academic_sessions
        res = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_teacher_a),
            json={
                "name": "2026/2027 Teacher Attempt",
                "start_date": "2026-09-01",
                "end_date": "2027-07-20",
            },
        )
        self.assertEqual(res.status_code, 403)
        data = res.get_json()
        self.assertIn("error", data)
        self.assertIn("permission", data["error"].lower())

    # =========================================================================
    # Test 4: PermissionError from service becomes HTTP 403 rather than 500
    # =========================================================================
    def test_04_permission_error_from_service_becomes_http_403_not_500(self):
        """Verify that service-raised PermissionError produces HTTP 403 across standardized blueprints."""
        # A. Subject route
        res_subj = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_teacher_a),
            json={"name": "Forbidden Subject 101"},
        )
        self.assertEqual(res_subj.status_code, 403)
        self.assertIn("error", res_subj.get_json())

        # B. Academic class route
        res_class = self.client.post(
            "/api/academic/classes",
            headers=self._auth_header(self.token_teacher_a),
            json={"academic_session_id": 99999, "level": "JS 1", "arm": "Gold"},
        )
        self.assertEqual(res_class.status_code, 403)
        self.assertIn("error", res_class.get_json())

        # C. Subject teacher assignment route
        res_assign = self.client.get(
            "/api/academic/subject-teacher-assignments",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res_assign.status_code, 403)
        self.assertIn("error", res_assign.get_json())

        # D. Score entry suspension route
        res_susp = self.client.get(
            "/api/academic/score-entry-suspensions",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res_susp.status_code, 403)
        self.assertIn("error", res_susp.get_json())

    # =========================================================================
    # Test 5: SchoolService.get_school() authorized principal
    # =========================================================================
    def test_05_school_service_get_school_authorized_principal(self):
        """SchoolService.get_school(): authorized principal can access their school."""
        school = SchoolService.get_school(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
        )
        self.assertIsNotNone(school)
        self.assertEqual(school.id, self.school_a.id)

    # =========================================================================
    # Test 6: SchoolService.get_school() authorized ICT_ADMIN
    # =========================================================================
    def test_06_school_service_get_school_authorized_ict_admin(self):
        """SchoolService.get_school(): authorized ICT_ADMIN can access their school."""
        school = SchoolService.get_school(
            calling_user=self.user_ict_admin_a,
            school_id=self.school_a.id,
        )
        self.assertIsNotNone(school)
        self.assertEqual(school.id, self.school_a.id)

    # =========================================================================
    # Test 7: SchoolService.get_school() unauthorized role rejected
    # =========================================================================
    def test_07_school_service_get_school_unauthorized_role_rejected(self):
        """SchoolService.get_school(): unauthorized role cannot access the school."""
        # Teacher lacks manage_school
        with self.assertRaises(PermissionError):
            SchoolService.get_school(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
            )

        # Principal A cannot access School B
        with self.assertRaises(PermissionError):
            SchoolService.get_school(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
            )

    # =========================================================================
    # Test 8: SchoolService.get_school() SUPER_ADMIN behavior
    # =========================================================================
    def test_08_school_service_get_school_super_admin(self):
        """SchoolService.get_school(): SUPER_ADMIN follows has_permission_for_school()."""
        school_a = SchoolService.get_school(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertEqual(school_a.id, self.school_a.id)

        school_b = SchoolService.get_school(
            calling_user=self.user_super_admin,
            school_id=self.school_b.id,
        )
        self.assertEqual(school_b.id, self.school_b.id)

    # =========================================================================
    # Test 9: Academic session create as tenant user
    # =========================================================================
    def test_09_academic_session_create_as_tenant_user(self):
        """Academic session create as tenant user creates for the tenant's own school."""
        res = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "name": "2027/2028 Tenant Session",
                "start_date": "2027-09-01",
                "end_date": "2028-07-20",
            },
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["name"], "2027/2028 Tenant Session")

    # =========================================================================
    # Test 10: Academic session create as SUPER_ADMIN
    # =========================================================================
    def test_10_academic_session_create_as_super_admin(self):
        """Academic session create as SUPER_ADMIN: explicit school_id targets requested school."""
        # 1. Missing explicit school_id is rejected
        res_missing = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_super_admin),
            json={
                "name": "2028/2029 No School",
                "start_date": "2028-09-01",
                "end_date": "2029-07-20",
            },
        )
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("Target school_id is required", res_missing.get_json()["error"])

        # 2. Explicit school_id targets requested school
        res_valid = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_super_admin),
            json={
                "school_id": self.school_b.id,
                "name": "2028/2029 Super Admin Session",
                "start_date": "2028-09-01",
                "end_date": "2029-07-20",
            },
        )
        self.assertEqual(res_valid.status_code, 201)
        data = res_valid.get_json()
        self.assertEqual(data["school_id"], self.school_b.id)
        self.assertEqual(data["name"], "2028/2029 Super Admin Session")

    # =========================================================================
    # Test 11: Academic session list as SUPER_ADMIN
    # =========================================================================
    def test_11_academic_session_list_as_super_admin(self):
        """Academic session list as SUPER_ADMIN: explicit school_id returns requested school's sessions."""
        res = self.client.get(
            f"/api/academic/sessions?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)
        self.assertTrue(len(data) >= 1)
        for s in data:
            self.assertEqual(s["school_id"], self.school_b.id)

    # =========================================================================
    # Test 12: Academic subject create as tenant user
    # =========================================================================
    def test_12_academic_subject_create_as_tenant_user(self):
        """Academic subject create as tenant user creates for tenant's own school."""
        res = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_principal_a),
            json={
                "name": "Introductory Technology A",
                "code": "INTTECH-A",
            },
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["name"], "Introductory Technology A")

    # =========================================================================
    # Test 13: Academic subject create as SUPER_ADMIN
    # =========================================================================
    def test_13_academic_subject_create_as_super_admin(self):
        """Academic subject create as SUPER_ADMIN: explicit school_id targets requested school."""
        # 1. Missing explicit school_id is rejected
        res_missing = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_super_admin),
            json={"name": "Robotics Without School"},
        )
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("Target school_id is required", res_missing.get_json()["error"])

        # 2. Explicit school_id targets requested school
        res_valid = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_super_admin),
            json={
                "school_id": self.school_b.id,
                "name": "Robotics School B",
                "code": "ROB-B",
            },
        )
        self.assertEqual(res_valid.status_code, 201)
        data = res_valid.get_json()
        self.assertEqual(data["school_id"], self.school_b.id)
        self.assertEqual(data["name"], "Robotics School B")

    # =========================================================================
    # Test 14: Academic subject list as SUPER_ADMIN
    # =========================================================================
    def test_14_academic_subject_list_as_super_admin(self):
        """Academic subject list as SUPER_ADMIN: explicit school_id returns requested school's subjects."""
        res = self.client.get(
            f"/api/academic/subjects?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)
        self.assertTrue(len(data) >= 1)
        for s in data:
            self.assertEqual(s["school_id"], self.school_b.id)

    # =========================================================================
    # Test 15: Tenant user supplying another school's school_id for sessions rejected
    # =========================================================================
    def test_15_tenant_user_supply_other_school_id_for_sessions_rejected(self):
        """Tenant user attempting to supply another school's school_id for sessions is rejected."""
        # POST
        res_post = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "school_id": self.school_b.id,
                "name": "Illegal School B Session",
                "start_date": "2029-09-01",
                "end_date": "2030-07-20",
            },
        )
        self.assertEqual(res_post.status_code, 403)
        self.assertIn("another school", res_post.get_json()["error"].lower())

        # GET
        res_get = self.client.get(
            f"/api/academic/sessions?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_get.status_code, 403)
        self.assertIn("another school", res_get.get_json()["error"].lower())

    # =========================================================================
    # Test 16: Tenant user supplying another school's school_id for subjects rejected
    # =========================================================================
    def test_16_tenant_user_supply_other_school_id_for_subjects_rejected(self):
        """Tenant user attempting to supply another school's school_id for subjects is rejected."""
        # POST
        res_post = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_principal_a),
            json={
                "school_id": self.school_b.id,
                "name": "Illegal School B Subject",
            },
        )
        self.assertEqual(res_post.status_code, 403)
        self.assertIn("another school", res_post.get_json()["error"].lower())

        # GET
        res_get = self.client.get(
            f"/api/academic/subjects?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_get.status_code, 403)
        self.assertIn("another school", res_get.get_json()["error"].lower())

    # =========================================================================
    # Test 17: Service validation errors remain HTTP 400
    # =========================================================================
    def test_17_service_validation_errors_remain_http_400(self):
        """Validation errors from domain services continue to return HTTP 400."""
        # A. Invalid date format
        res_date = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "name": "Invalid Date Session",
                "start_date": "not-a-date",
                "end_date": "2027-07-20",
            },
        )
        self.assertEqual(res_date.status_code, 400)
        self.assertIn("error", res_date.get_json())

        # B. Start date after end date
        res_range = self.client.post(
            "/api/academic/sessions",
            headers=self._auth_header(self.token_principal_a),
            json={
                "name": "Invalid Range Session",
                "start_date": "2028-09-01",
                "end_date": "2027-07-20",
            },
        )
        self.assertEqual(res_range.status_code, 400)
        self.assertIn("Start date cannot be after end date", res_range.get_json()["error"])

        # C. Empty subject name
        res_subj = self.client.post(
            "/api/academic/subjects",
            headers=self._auth_header(self.token_principal_a),
            json={"name": "   "},
        )
        self.assertEqual(res_subj.status_code, 400)
        self.assertIn("Subject name is required", res_subj.get_json()["error"])

    # =========================================================================
    # Test 18: Authorization happens through has_permission_for_school() rather than is_super_admin() bypass
    # =========================================================================
    def test_18_authorization_happens_through_has_permission_for_school_not_bypass(self):
        """Verify that authorization strictly relies on has_permission_for_school() without unconditional bypass."""
        # 1. SUPER_ADMIN satisfies has_permission_for_school for manage_academic_sessions
        has_perm = AuthorizationService.has_permission_for_school(
            user=self.user_super_admin,
            permission_name="manage_academic_sessions",
            school_id=self.school_a.id,
        )
        self.assertTrue(has_perm)

        # 2. For an unassigned permission, has_permission_for_school returns False even for SUPER_ADMIN
        has_unassigned = AuthorizationService.has_permission_for_school(
            user=self.user_super_admin,
            permission_name="unassigned_dummy_permission",
            school_id=self.school_a.id,
        )
        self.assertFalse(has_unassigned)

        # 3. An unauthorized caller calling AcademicSessionService directly raises PermissionError
        with self.assertRaises(PermissionError):
            AcademicSessionService.create_session(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
                name="2030/2031 Unauthorized Session",
                start_date="2030-09-01",
                end_date="2031-07-20",
            )

        # 4. An unauthorized caller calling AcademicTermService directly raises PermissionError
        with self.assertRaises(PermissionError):
            AcademicTermService._require_permission(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
            )

        # 5. SUPER_ADMIN authorizes via has_permission_for_school in AcademicTermService
        AcademicTermService._require_permission(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )


if __name__ == "__main__":
    unittest.main()
