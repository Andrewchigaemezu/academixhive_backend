from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService


class TestFormTeacherByTeacher(unittest.TestCase):
    """
    Test suite for teacher-centric form teacher assignment retrieval:
    GET /api/academic/form-teachers?teacher_id=<teacher_id>

    Tests:
    1. Principal/ICT Admin can retrieve Form Teacher assignments for a teacher in their school (200).
    2. Multiple assignments across different classes/terms are all returned.
    3. Assignments belonging to another teacher are excluded.
    4. Invalid / nonexistent teacher IDs return 400.
    5. Non-teacher user ID returns 400.
    6. Tenant isolation: School 1 Principal cannot retrieve School 2 teacher assignments (403).
    7. is_active=true and is_active=false filtering works correctly.
    8. Existing class-centric endpoint GET /api/academic/classes/<class_id>/form-teachers/<term_id> remains intact.
    9. Input guards: missing teacher_id, invalid params, request body, unauthenticated access.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_form_teacher")

        cls.test_password = "FormTeacherPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # 2. Create platform SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="FT By Teacher Super Admin",
            email="superadmin_ft_byteacher@test.com",
            phone="08039999000",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        cls.school_1 = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="FT By Teacher School 1",
            email="s1_ft_byteacher@test.com",
            phone="08031111111",
            address="1 Form Teacher Way",
        )
        cls.school_2 = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="FT By Teacher School 2",
            email="s2_ft_byteacher@test.com",
            phone="08032222222",
            address="2 Form Teacher Way",
        )

        cls.created_school_ids = [cls.school_1.id, cls.school_2.id]
        cls.created_user_ids = []

        # 3. Create test users
        cls.user_principal_s1 = User(
            full_name="Principal S1 FT",
            email="principal_s1_ft@test.com",
            phone="08039999001",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_s1 = User(
            full_name="ICT Admin S1 FT",
            email="ictadmin_s1_ft@test.com",
            phone="08039999002",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_1 = User(
            full_name="Teacher One S1",
            email="teacher1_s1_ft@test.com",
            phone="08039999003",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_2 = User(
            full_name="Teacher Two S1",
            email="teacher2_s1_ft@test.com",
            phone="08039999004",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_s2 = User(
            full_name="Principal S2 FT",
            email="principal_s2_ft@test.com",
            phone="08039999005",
            school_id=cls.school_2.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_s2 = User(
            full_name="Teacher S2 FT",
            email="teacher_s2_ft@test.com",
            phone="08039999006",
            school_id=cls.school_2.id,
            password_hash=hashed_password,
            is_active=True,
        )

        db.session.add_all([
            cls.user_principal_s1,
            cls.user_ict_admin_s1,
            cls.user_teacher_1,
            cls.user_teacher_2,
            cls.user_principal_s2,
            cls.user_teacher_s2,
        ])
        db.session.flush()

        cls.created_user_ids = [
            cls.user_principal_s1.id,
            cls.user_ict_admin_s1.id,
            cls.user_teacher_1.id,
            cls.user_teacher_2.id,
            cls.user_principal_s2.id,
            cls.user_teacher_s2.id,
        ]

        db.session.add_all([
            UserRole(user_id=cls.user_principal_s1.id, role_id=cls.role_principal.id, school_id=cls.school_1.id),
            UserRole(user_id=cls.user_ict_admin_s1.id, role_id=cls.role_ict_admin.id, school_id=cls.school_1.id),
            UserRole(user_id=cls.user_teacher_1.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id),
            UserRole(user_id=cls.user_teacher_2.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id),
            UserRole(user_id=cls.user_principal_s2.id, role_id=cls.role_principal.id, school_id=cls.school_2.id),
            UserRole(user_id=cls.user_teacher_s2.id, role_id=cls.role_teacher.id, school_id=cls.school_2.id),
        ])

        # 4. Academic Structure for School 1
        cls.session_1 = AcademicSession(
            school_id=cls.school_1.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_1)
        db.session.flush()

        cls.term_1 = AcademicTerm(
            academic_session_id=cls.session_1.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_2 = AcademicTerm(
            academic_session_id=cls.session_1.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_1, cls.term_2])
        db.session.flush()

        cls.class_1a = SchoolClass(
            school_id=cls.school_1.id,
            academic_session_id=cls.session_1.id,
            level="JSS 1",
            arm="A",
        )
        cls.class_1b = SchoolClass(
            school_id=cls.school_1.id,
            academic_session_id=cls.session_1.id,
            level="JSS 1",
            arm="B",
        )
        db.session.add_all([cls.class_1a, cls.class_1b])
        db.session.flush()

        # Academic Structure for School 2
        cls.session_s2 = AcademicSession(
            school_id=cls.school_2.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_s2)
        db.session.flush()

        cls.term_s2 = AcademicTerm(
            academic_session_id=cls.session_s2.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_s2)
        db.session.flush()

        cls.class_s2 = SchoolClass(
            school_id=cls.school_2.id,
            academic_session_id=cls.session_s2.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add(cls.class_s2)
        db.session.flush()

        # Form Teacher Assignments
        # Assignment 1: Teacher 1 -> Class 1A, Term 1, is_active=True, is_portfolio=True
        cls.fa_1 = FormTeacherAssignment(
            teacher_id=cls.user_teacher_1.id,
            school_class_id=cls.class_1a.id,
            academic_term_id=cls.term_1.id,
            is_portfolio=True,
            is_active=True,
        )
        # Assignment 2: Teacher 1 -> Class 1B, Term 2, is_active=False, is_portfolio=False
        cls.fa_2 = FormTeacherAssignment(
            teacher_id=cls.user_teacher_1.id,
            school_class_id=cls.class_1b.id,
            academic_term_id=cls.term_2.id,
            is_portfolio=False,
            is_active=False,
        )
        # Assignment 3: Teacher 2 -> Class 1B, Term 1, is_active=True, is_portfolio=True
        cls.fa_3 = FormTeacherAssignment(
            teacher_id=cls.user_teacher_2.id,
            school_class_id=cls.class_1b.id,
            academic_term_id=cls.term_1.id,
            is_portfolio=True,
            is_active=True,
        )
        # Assignment 4: School 2 Teacher -> Class S2, Term S2, is_active=True
        cls.fa_s2 = FormTeacherAssignment(
            teacher_id=cls.user_teacher_s2.id,
            school_class_id=cls.class_s2.id,
            academic_term_id=cls.term_s2.id,
            is_portfolio=True,
            is_active=True,
        )
        db.session.add_all([cls.fa_1, cls.fa_2, cls.fa_3, cls.fa_s2])
        db.session.commit()

        # Auth tokens
        cls.token_principal_s1 = AuthService.create_access_token(user=cls.user_principal_s1)
        cls.token_ict_admin_s1 = AuthService.create_access_token(user=cls.user_ict_admin_s1)
        cls.token_teacher_1 = AuthService.create_access_token(user=cls.user_teacher_1)
        cls.token_principal_s2 = AuthService.create_access_token(user=cls.user_principal_s2)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # --------------------------------------------------------------------------
    # 1. Successful Retrieval (Principal & ICT Admin)
    # --------------------------------------------------------------------------
    def test_01_principal_can_retrieve_teacher_form_assignments(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 2)  # fa_1 and fa_2

        # Verify response structure for first assignment
        first = data[0]
        self.assertEqual(first["id"], self.fa_1.id)
        self.assertEqual(first["teacher_id"], self.user_teacher_1.id)
        self.assertEqual(first["school_class_id"], self.class_1a.id)
        self.assertEqual(first["academic_term_id"], self.term_1.id)
        self.assertTrue(first["is_portfolio"])
        self.assertTrue(first["is_active"])

        # Verify joined entity structure
        self.assertIn("class", first)
        self.assertEqual(first["class"]["id"], self.class_1a.id)
        self.assertEqual(first["class"]["level"], "JSS 1")
        self.assertEqual(first["class"]["arm"], "A")
        self.assertEqual(first["class_name"], "JSS 1 A")

        self.assertIn("term", first)
        self.assertEqual(first["term"]["id"], self.term_1.id)
        self.assertEqual(first["term"]["name"], "First Term")
        self.assertEqual(first["term"]["term_number"], 1)
        self.assertEqual(first["term_name"], "First Term")

        self.assertIn("academic_session", first)
        self.assertEqual(first["academic_session"]["id"], self.session_1.id)
        self.assertEqual(first["academic_session"]["name"], "2025/2026")
        self.assertEqual(first["academic_session_id"], self.session_1.id)

    def test_02_ict_admin_can_retrieve_teacher_form_assignments(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_ict_admin_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data), 2)

    # --------------------------------------------------------------------------
    # 2. Multiple Assignments & Differentiation Between Teachers
    # --------------------------------------------------------------------------
    def test_03_different_teacher_assignments_isolated(self):
        # Teacher 2 only has fa_3
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_2.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["id"], self.fa_3.id)
        self.assertEqual(data[0]["teacher_id"], self.user_teacher_2.id)

    # --------------------------------------------------------------------------
    # 3. Active / Inactive Filtering
    # --------------------------------------------------------------------------
    def test_04_active_filter_true(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}&is_active=true"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["id"], self.fa_1.id)
        self.assertTrue(data[0]["is_active"])

    def test_05_active_filter_false(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}&is_active=false"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["id"], self.fa_2.id)
        self.assertFalse(data[0]["is_active"])

    # --------------------------------------------------------------------------
    # 4. Teacher Validation & Non-Teacher Users
    # --------------------------------------------------------------------------
    def test_06_nonexistent_teacher_id_returns_400(self):
        url = "/api/academic/form-teachers?teacher_id=999999"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_07_non_teacher_user_id_returns_400(self):
        # Principal is not a teacher
        url = f"/api/academic/form-teachers?teacher_id={self.user_principal_s1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("TEACHER role", data["error"])

    # --------------------------------------------------------------------------
    # 5. Tenant Isolation
    # --------------------------------------------------------------------------
    def test_08_cross_school_principal_cannot_get_school_2_teacher_assignments(self):
        # School 1 Principal attempts to retrieve School 2 Teacher's assignments
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_s2.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 403)
        data = resp.get_json()
        self.assertIn("error", data)

    def test_09_cross_school_principal_s2_cannot_get_school_1_teacher_assignments(self):
        # School 2 Principal attempts to retrieve School 1 Teacher's assignments
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s2))

        self.assertEqual(resp.status_code, 403)

    # --------------------------------------------------------------------------
    # 6. Authorization: Ordinary Teacher is Forbidden
    # --------------------------------------------------------------------------
    def test_10_ordinary_teacher_cannot_access_endpoint(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_teacher_1))

        self.assertEqual(resp.status_code, 403)

    # --------------------------------------------------------------------------
    # 7. Request Guards & Validation
    # --------------------------------------------------------------------------
    def test_11_missing_teacher_id_returns_400(self):
        url = "/api/academic/form-teachers"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("teacher_id query parameter is required", data["error"])

    def test_12_invalid_teacher_id_returns_400(self):
        url = "/api/academic/form-teachers?teacher_id=invalid"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)

        url_negative = "/api/academic/form-teachers?teacher_id=-5"
        resp_neg = self.client.get(url_negative, headers=self._headers(self.token_principal_s1))
        self.assertEqual(resp_neg.status_code, 400)

    def test_13_disallowed_query_param_returns_400(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}&unsupported=true"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Invalid query parameters", data["error"])

    def test_14_request_body_rejected_on_get(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(
            url,
            data=b'{"disallowed": true}',
            headers=self._headers(self.token_principal_s1),
        )

        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertIn("Request body not allowed", data["error"])

    def test_15_unauthenticated_request_returns_401(self):
        url = f"/api/academic/form-teachers?teacher_id={self.user_teacher_1.id}"
        resp = self.client.get(url)

        self.assertEqual(resp.status_code, 401)

    # --------------------------------------------------------------------------
    # 8. Regression Test: Existing Class-Centric Form Teacher Endpoint Remains Functional
    # --------------------------------------------------------------------------
    def test_16_regression_class_centric_endpoint(self):
        url = f"/api/academic/classes/{self.class_1a.id}/form-teachers/{self.term_1.id}"
        resp = self.client.get(url, headers=self._headers(self.token_principal_s1))

        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["id"], self.fa_1.id)
        self.assertEqual(data[0]["teacher_id"], self.user_teacher_1.id)


if __name__ == "__main__":
    unittest.main()
