import unittest
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema


class TestTeacherDetailEndpoint(unittest.TestCase):
    """
    Comprehensive test suite for the read-only teacher detail endpoint:
    GET /api/teachers/<int:teacher_id>

    Tests:
    1. Principal can retrieve School 1 teacher identity (200).
    2. ICT Admin can retrieve School 1 teacher identity (200).
    3. Ordinary teacher without assign_subject_teachers permission is rejected (403).
    4. Cross-school isolation: School 1 Principal cannot retrieve School 2 teacher (404).
    5. Cross-school isolation: School 2 ICT Admin cannot retrieve School 1 teacher (404).
    6. Cross-school parameter override attempt is rejected (403).
    7. Non-existent teacher ID (e.g. 999999) returns 404.
    8. Existing non-teacher user (Principal user ID) returns 404.
    9. Existing non-teacher user (ICT Admin user ID) returns 404.
    10. Inactive teacher can be retrieved and preserves is_active=False (200).
    11. Platform Super Admin can retrieve teacher when specifying school_id (200), requires school_id (400).
    12. Disallowed query parameters are rejected (400).
    13. Request body provided on GET is rejected (400).
    14. Unauthenticated request returns 401.
    15. Regression: GET /api/teachers continues to behave correctly with is_active filters and permission enforcement.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_teacher_detail")

        cls.test_password = "TeacherDetailSecure123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # 2. Create isolated test schools
        cls.school_1 = School(
            name="Teacher Detail School 1",
            email="s1_teacher_detail@test.com",
            phone="08081111111",
            address="1 Detail Ave",
        )
        cls.school_2 = School(
            name="Teacher Detail School 2",
            email="s2_teacher_detail@test.com",
            phone="08082222222",
            address="2 Detail Ave",
        )
        db.session.add_all([cls.school_1, cls.school_2])
        db.session.flush()

        cls.created_school_ids = [cls.school_1.id, cls.school_2.id]
        cls.created_user_ids = []

        # 3. Create test users

        # Super Admin
        cls.user_super_admin = User(
            full_name="Detail Super Admin",
            email="superadmin_tdetail@test.com",
            phone="08089999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # Assign ownership of test schools to Super Admin
        cls.school_1.owner_id = cls.user_super_admin.id
        cls.school_2.owner_id = cls.user_super_admin.id
        db.session.flush()

        # School 1 - Principal
        cls.user_principal_s1 = User(
            full_name="Principal Detail S1",
            email="principal_s1_tdetail@test.com",
            phone="08089999002",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_s1)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_s1.id)
        db.session.add(UserRole(user_id=cls.user_principal_s1.id, role_id=cls.role_principal.id, school_id=cls.school_1.id))

        # School 1 - ICT Admin
        cls.user_ict_admin_s1 = User(
            full_name="ICT Admin Detail S1",
            email="ictadmin_s1_tdetail@test.com",
            phone="08089999003",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin_s1)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin_s1.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin_s1.id, role_id=cls.role_ict_admin.id, school_id=cls.school_1.id))

        # School 1 - Active Teacher
        cls.user_teacher_active_s1 = User(
            full_name="Adaobi Eze",
            email="adaobi_s1_tdetail@test.com",
            phone="08089999004",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_active_s1)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_active_s1.id)
        db.session.add(UserRole(user_id=cls.user_teacher_active_s1.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        # School 1 - Inactive Teacher
        cls.user_teacher_inactive_s1 = User(
            full_name="Babatunde Adeleke",
            email="babatunde_s1_tdetail@test.com",
            phone="08089999005",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add(cls.user_teacher_inactive_s1)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_inactive_s1.id)
        db.session.add(UserRole(user_id=cls.user_teacher_inactive_s1.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        # School 2 - ICT Admin
        cls.user_ict_admin_s2 = User(
            full_name="ICT Admin Detail S2",
            email="ictadmin_s2_tdetail@test.com",
            phone="08089999006",
            school_id=cls.school_2.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin_s2)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin_s2.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin_s2.id, role_id=cls.role_ict_admin.id, school_id=cls.school_2.id))

        # School 2 - Active Teacher
        cls.user_teacher_s2 = User(
            full_name="Chinwe Okafor",
            email="chinwe_s2_tdetail@test.com",
            phone="08089999007",
            school_id=cls.school_2.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_s2)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_s2.id)
        db.session.add(UserRole(user_id=cls.user_teacher_s2.id, role_id=cls.role_teacher.id, school_id=cls.school_2.id))

        db.session.commit()

        # JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_s1 = AuthService.create_access_token(user=cls.user_principal_s1)
        cls.token_ict_admin_s1 = AuthService.create_access_token(user=cls.user_ict_admin_s1)
        cls.token_teacher_active_s1 = AuthService.create_access_token(user=cls.user_teacher_active_s1)
        cls.token_ict_admin_s2 = AuthService.create_access_token(user=cls.user_ict_admin_s2)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # --------------------------------------------------------------------------
    # Test 1 — Principal can retrieve teacher
    # --------------------------------------------------------------------------
    def test_01_principal_can_retrieve_teacher(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["id"], self.user_teacher_active_s1.id)
        self.assertEqual(data["full_name"], "Adaobi Eze")
        self.assertEqual(data["email"], "adaobi_s1_tdetail@test.com")
        self.assertEqual(data["phone"], "08089999004")
        self.assertEqual(data["school_id"], self.school_1.id)
        self.assertIs(data["is_active"], True)

        # Invariant checks: sensitive credentials and unrequested fields must not be present
        self.assertNotIn("password_hash", data)
        self.assertNotIn("assignments", data)
        self.assertNotIn("subjects", data)
        self.assertNotIn("classes", data)

    # --------------------------------------------------------------------------
    # Test 2 — ICT Admin can retrieve teacher
    # --------------------------------------------------------------------------
    def test_02_ict_admin_can_retrieve_teacher(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_ict_admin_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["id"], self.user_teacher_active_s1.id)
        self.assertEqual(data["full_name"], "Adaobi Eze")
        self.assertEqual(data["email"], "adaobi_s1_tdetail@test.com")
        self.assertEqual(data["phone"], "08089999004")
        self.assertEqual(data["school_id"], self.school_1.id)
        self.assertIs(data["is_active"], True)

    # --------------------------------------------------------------------------
    # Test 3 — Ordinary teacher role cannot access teacher detail (403)
    # --------------------------------------------------------------------------
    def test_03_ordinary_teacher_cannot_retrieve_teacher(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_teacher_active_s1))

        self.assertEqual(resp.status_code, 403)
        data = resp.get_json()
        self.assertIn("error", data)

    # --------------------------------------------------------------------------
    # Test 4 — Cross-school tenant isolation
    # --------------------------------------------------------------------------
    def test_04_cross_school_principal_cannot_get_other_school_teacher(self):
        # School 1 Principal attempts to GET School 2 Teacher
        url = f"/api/teachers/{self.user_teacher_s2.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        # Must not reveal cross-school teacher details; treated as not found in caller's school
        self.assertEqual(resp.status_code, 404)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_05_cross_school_ict_admin_cannot_get_other_school_teacher(self):
        # School 2 ICT Admin attempts to GET School 1 Teacher
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_ict_admin_s2))

        # Must not reveal cross-school teacher details; treated as not found in caller's school
        self.assertEqual(resp.status_code, 404)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_06_cross_school_explicit_param_rejected(self):
        # School 1 Principal attempts to explicitly specify School 2 via query param
        url = f"/api/teachers/{self.user_teacher_s2.id}?school_id={self.school_2.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 403)
        data = resp.get_json()
        self.assertIn("error", data)

    # --------------------------------------------------------------------------
    # Test 5 — Nonexistent teacher ID (404)
    # --------------------------------------------------------------------------
    def test_07_nonexistent_teacher_returns_404(self):
        url = "/api/teachers/999999"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 404)
        data = resp.get_json()
        self.assertIn("error", data)
        self.assertIn("999999", data["error"])

    # --------------------------------------------------------------------------
    # Test 6 — Existing non-teacher User (404)
    # --------------------------------------------------------------------------
    def test_08_existing_non_teacher_principal_returns_404(self):
        # Principal exists in School 1, but is not a TEACHER
        url = f"/api/teachers/{self.user_principal_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 404)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_09_existing_non_teacher_ict_admin_returns_404(self):
        # ICT Admin exists in School 1, but is not a TEACHER
        url = f"/api/teachers/{self.user_ict_admin_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 404)
        data = resp.get_json()
        self.assertIn("error", data)

    # --------------------------------------------------------------------------
    # Test 7 — Inactive teacher can be retrieved and preserves is_active=False
    # --------------------------------------------------------------------------
    def test_10_inactive_teacher_retrieval(self):
        url = f"/api/teachers/{self.user_teacher_inactive_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["id"], self.user_teacher_inactive_s1.id)
        self.assertEqual(data["full_name"], "Babatunde Adeleke")
        self.assertEqual(data["email"], "babatunde_s1_tdetail@test.com")
        self.assertIs(data["is_active"], False)

    # --------------------------------------------------------------------------
    # Test 8 — Platform Super Admin
    # --------------------------------------------------------------------------
    def test_11_super_admin_access(self):
        # Super Admin specifying target school_id succeeds
        url = f"/api/teachers/{self.user_teacher_active_s1.id}?school_id={self.school_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_super_admin))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["id"], self.user_teacher_active_s1.id)

        # Super Admin without specifying school_id is rejected with 400
        url_no_school = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp_no_school = self.client.get(url_no_school, headers=self._headers(self.token_super_admin))
        self.assertEqual(resp_no_school.status_code, 400)

    # --------------------------------------------------------------------------
    # Input Validation & Request Guards
    # --------------------------------------------------------------------------
    def test_12_disallowed_query_parameters_returns_400(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}?unrecognized=value"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_13_request_body_rejected_returns_400(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(
            url,
            data=b'{"not_allowed": true}',
            headers=self._headers(self.token_principal_s1),
        )

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_14_unauthenticated_request_returns_401(self):
        url = f"/api/teachers/{self.user_teacher_active_s1.id}"
        resp = self.client.get(url)

        self.assertEqual(resp.status_code, 401)

    # --------------------------------------------------------------------------
    # Regression Test: GET /api/teachers list endpoint remains intact
    # --------------------------------------------------------------------------
    def test_15_regression_list_teachers(self):
        # Principal can list teachers in School 1
        url = "/api/teachers"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))
        self.assertEqual(resp.status_code, 200)
        teachers = resp.get_json()
        teacher_ids = [t["id"] for t in teachers]
        self.assertIn(self.user_teacher_active_s1.id, teacher_ids)
        self.assertIn(self.user_teacher_inactive_s1.id, teacher_ids)
        self.assertNotIn(self.user_teacher_s2.id, teacher_ids)

        # Filtering with is_active=true
        resp_active = self.client.get("/api/teachers?is_active=true", headers=self._headers(self.token_principal_s1))
        self.assertEqual(resp_active.status_code, 200)
        active_ids = [t["id"] for t in resp_active.get_json()]
        self.assertIn(self.user_teacher_active_s1.id, active_ids)
        self.assertNotIn(self.user_teacher_inactive_s1.id, active_ids)

        # Filtering with is_active=false
        resp_inactive = self.client.get("/api/teachers?is_active=false", headers=self._headers(self.token_principal_s1))
        self.assertEqual(resp_inactive.status_code, 200)
        inactive_ids = [t["id"] for t in resp_inactive.get_json()]
        self.assertIn(self.user_teacher_inactive_s1.id, inactive_ids)
        self.assertNotIn(self.user_teacher_active_s1.id, inactive_ids)

        # Ordinary teacher is denied access to list endpoint
        resp_teacher = self.client.get("/api/teachers", headers=self._headers(self.token_teacher_active_s1))
        self.assertEqual(resp_teacher.status_code, 403)


if __name__ == "__main__":
    unittest.main()
