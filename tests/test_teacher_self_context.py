from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import threading
import unittest
from datetime import date
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.class_subject_offering_service import ClassSubjectOfferingService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.academic.teacher_service import TeacherService
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService


class TestTeacherSelfContext(unittest.TestCase):
    """
    Focused test suite for teacher self-assignment discovery:
    GET /api/academic/teachers/me/assignments
    and the associated ClassSubjectOffering <-> SubjectTeacherAssignment lifecycle invariants.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_teacher_ctx")

        cls.test_password = "TeacherPassword123!"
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
            name="Teacher Context Test School 1",
            email="school1_teacher_ctx@test.com",
            phone="08051111111",
            address="1 Teacher Way",
        )
        cls.school_2 = School(
            name="Teacher Context Test School 2",
            email="school2_teacher_ctx@test.com",
            phone="08052222222",
            address="2 Teacher Way",
        )
        db.session.add_all([cls.school_1, cls.school_2])
        db.session.flush()

        cls.created_school_ids = [cls.school_1.id, cls.school_2.id]
        cls.created_user_ids = []

        # 3. Create test users
        cls.user_super_admin = User(
            full_name="Context Super Admin",
            email="superadmin_ctx@test.com",
            phone="08059999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        cls.user_principal = User(
            full_name="Context Principal",
            email="principal_ctx@test.com",
            phone="08059999002",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal)
        db.session.flush()
        cls.school_1.owner_id = cls.user_super_admin.id
        cls.school_2.owner_id = cls.user_super_admin.id
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal.id)
        db.session.add(UserRole(user_id=cls.user_principal.id, role_id=cls.role_principal.id, school_id=cls.school_1.id))

        cls.user_ict_admin = User(
            full_name="Context ICT Admin",
            email="ictadmin_ctx@test.com",
            phone="08059999003",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin.id, role_id=cls.role_ict_admin.id, school_id=cls.school_1.id))

        cls.user_teacher_1 = User(
            full_name="Chidi Okonkwo",
            email="teacher1_ctx@test.com",
            phone="08059999004",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_1)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_1.id)
        db.session.add(UserRole(user_id=cls.user_teacher_1.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        cls.user_teacher_2 = User(
            full_name="Fatima Bello",
            email="teacher2_ctx@test.com",
            phone="08059999005",
            school_id=cls.school_1.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_2)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_2.id)
        db.session.add(UserRole(user_id=cls.user_teacher_2.id, role_id=cls.role_teacher.id, school_id=cls.school_1.id))

        cls.user_teacher_school_2 = User(
            full_name="Emeka Davis",
            email="teacher_s2_ctx@test.com",
            phone="08059999006",
            school_id=cls.school_2.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_school_2)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_school_2.id)
        db.session.add(UserRole(user_id=cls.user_teacher_school_2.id, role_id=cls.role_teacher.id, school_id=cls.school_2.id))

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

        cls.class_jss1a = SchoolClass(
            school_id=cls.school_1.id,
            academic_session_id=cls.session_1.id,
            level="JSS 1",
            arm="A",
        )
        cls.class_jss1b = SchoolClass(
            school_id=cls.school_1.id,
            academic_session_id=cls.session_1.id,
            level="JSS 1",
            arm="B",
        )
        db.session.add_all([cls.class_jss1a, cls.class_jss1b])
        db.session.flush()

        cls.subject_math = Subject(
            school_id=cls.school_1.id,
            name="Mathematics",
            code="MTH",
            is_active=True,
        )
        cls.subject_eng = Subject(
            school_id=cls.school_1.id,
            name="English Language",
            code="ENG",
            is_active=True,
        )
        cls.subject_sci = Subject(
            school_id=cls.school_1.id,
            name="Basic Science",
            code="SCI",
            is_active=True,
        )
        db.session.add_all([cls.subject_math, cls.subject_eng, cls.subject_sci])
        db.session.flush()

        # Class Subject Offerings
        cls.offering_math_jss1a = ClassSubjectOffering(
            school_class_id=cls.class_jss1a.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_1.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_eng_jss1a = ClassSubjectOffering(
            school_class_id=cls.class_jss1a.id,
            subject_id=cls.subject_eng.id,
            academic_term_id=cls.term_1.id,
            display_order=2,
            is_active=True,
        )
        db.session.add_all([cls.offering_math_jss1a, cls.offering_eng_jss1a])
        db.session.flush()

        # 5. Academic Structure for School 2
        cls.session_s2 = AcademicSession(
            school_id=cls.school_2.id,
            name="2025/2026 S2",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_s2)
        db.session.flush()

        cls.term_s2 = AcademicTerm(
            academic_session_id=cls.session_s2.id,
            name="First Term S2",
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
        cls.subject_s2 = Subject(
            school_id=cls.school_2.id,
            name="French S2",
            code="FRN",
            is_active=True,
        )
        db.session.add_all([cls.class_s2, cls.subject_s2])
        db.session.flush()

        cls.offering_s2 = ClassSubjectOffering(
            school_class_id=cls.class_s2.id,
            subject_id=cls.subject_s2.id,
            academic_term_id=cls.term_s2.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_s2)
        db.session.flush()

        db.session.commit()

        # Tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal = AuthService.create_access_token(user=cls.user_principal)
        cls.token_ict_admin = AuthService.create_access_token(user=cls.user_ict_admin)
        cls.token_teacher_1 = AuthService.create_access_token(user=cls.user_teacher_1)
        cls.token_teacher_2 = AuthService.create_access_token(user=cls.user_teacher_2)
        cls.token_teacher_s2 = AuthService.create_access_token(user=cls.user_teacher_school_2)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Clean assignments before each test
        SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.teacher_id.in_(self.created_user_ids)
        ).delete(synchronize_session=False)
        FormTeacherAssignment.query.filter(
            FormTeacherAssignment.teacher_id.in_(self.created_user_ids)
        ).delete(synchronize_session=False)

        # Deactivate all offerings for class_jss1a and term_1 first to prevent display_order collision
        ClassSubjectOffering.query.filter(
            ClassSubjectOffering.school_class_id == self.class_jss1a.id,
            ClassSubjectOffering.academic_term_id == self.term_1.id,
        ).update({"is_active": False})
        db.session.flush()

        # Reset base offerings to active and default display_order
        off1 = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        if off1:
            off1.is_active = True
            off1.display_order = 1
        off2 = db.session.get(ClassSubjectOffering, self.offering_eng_jss1a.id)
        if off2:
            off2.is_active = True
            off2.display_order = 2
        offs2 = db.session.get(ClassSubjectOffering, self.offering_s2.id)
        if offs2:
            offs2.is_active = True
            offs2.display_order = 1

        db.session.commit()

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. Teacher with no assignments
    # =========================================================================
    def test_01_teacher_with_no_assignments(self):
        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertIn("teacher", data)
        self.assertIn("form_teacher_assignments", data)
        self.assertIn("subject_teacher_assignments", data)
        self.assertEqual(data["form_teacher_assignments"], [])
        self.assertEqual(data["subject_teacher_assignments"], [])

    # =========================================================================
    # 2. Teacher with a form-teacher assignment
    # =========================================================================
    def test_02_teacher_with_form_teacher_assignment(self):
        fa = FormTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_portfolio=False,
            is_active=True,
        )
        db.session.add(fa)
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["form_teacher_assignments"]), 1)
        item = data["form_teacher_assignments"][0]
        self.assertEqual(item["assignment_id"], fa.id)
        self.assertEqual(item["school_class_id"], self.class_jss1a.id)
        self.assertEqual(item["class_name"], "JSS 1 A")
        self.assertEqual(item["class_level"], "JSS 1")
        self.assertEqual(item["arm"], "A")
        self.assertEqual(item["academic_term_id"], self.term_1.id)
        self.assertEqual(item["term_name"], "First Term")
        self.assertEqual(item["academic_session_id"], self.session_1.id)
        self.assertEqual(item["session_name"], "2025/2026")
        self.assertTrue(item["is_active"])

    # =========================================================================
    # 3. Teacher with a subject-teacher assignment
    # =========================================================================
    def test_03_teacher_with_subject_teacher_assignment(self):
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["subject_teacher_assignments"]), 1)
        item = data["subject_teacher_assignments"][0]
        self.assertEqual(item["assignment_id"], sa.id)
        self.assertEqual(item["class_subject_offering_id"], self.offering_math_jss1a.id)
        self.assertEqual(item["school_class_id"], self.class_jss1a.id)
        self.assertEqual(item["class_name"], "JSS 1 A")
        self.assertEqual(item["class_level"], "JSS 1")
        self.assertEqual(item["arm"], "A")
        self.assertEqual(item["subject_id"], self.subject_math.id)
        self.assertEqual(item["subject_name"], "Mathematics")
        self.assertEqual(item["subject_code"], "MTH")
        self.assertEqual(item["academic_term_id"], self.term_1.id)
        self.assertEqual(item["term_name"], "First Term")
        self.assertEqual(item["academic_session_id"], self.session_1.id)
        self.assertEqual(item["session_name"], "2025/2026")
        self.assertEqual(item["display_order"], 1)
        self.assertTrue(item["is_active"])

    # =========================================================================
    # 4. Teacher with both assignment types
    # =========================================================================
    def test_04_teacher_with_both_assignment_types(self):
        fa = FormTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add_all([fa, sa])
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["form_teacher_assignments"]), 1)
        self.assertEqual(len(data["subject_teacher_assignments"]), 1)

    # =========================================================================
    # 5. Inactive form-teacher assignment is excluded
    # =========================================================================
    def test_05_inactive_form_teacher_assignment_excluded(self):
        fa_active = FormTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        fa_inactive = FormTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            school_class_id=self.class_jss1b.id,
            academic_term_id=self.term_1.id,
            is_active=False,
        )
        db.session.add_all([fa_active, fa_inactive])
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["form_teacher_assignments"]), 1)
        self.assertEqual(data["form_teacher_assignments"][0]["assignment_id"], fa_active.id)

    # =========================================================================
    # 6. Inactive subject-teacher assignment is excluded
    # =========================================================================
    def test_06_inactive_subject_teacher_assignment_excluded(self):
        sa_active = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        sa_inactive = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_eng.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=False,
        )
        db.session.add_all([sa_active, sa_inactive])
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["subject_teacher_assignments"]), 1)
        self.assertEqual(data["subject_teacher_assignments"][0]["assignment_id"], sa_active.id)

    # =========================================================================
    # 7. Inactive ClassSubjectOffering is excluded
    # =========================================================================
    def test_07_inactive_class_subject_offering_excluded(self):
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        # Deactivate offering
        offering = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        offering.is_active = False
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data["subject_teacher_assignments"]), 0)

    # =========================================================================
    # 8. Class/session/term consistency
    # =========================================================================
    def test_08_class_session_term_consistency(self):
        """
        Assignments where SchoolClass.academic_session_id does not match
        AcademicTerm.academic_session_id are excluded from the response.
        """
        # class_jss1a is in session_1; term_s2 is in session_s2
        inconsistent_fa = FormTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_s2.id,
            is_active=True,
        )
        inconsistent_sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_s2.id,
            is_active=True,
        )
        db.session.add_all([inconsistent_fa, inconsistent_sa])
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(len(data["form_teacher_assignments"]), 0)
        self.assertEqual(len(data["subject_teacher_assignments"]), 0)

    # =========================================================================
    # 9. Cross-school isolation
    # =========================================================================
    def test_09_cross_school_isolation(self):
        sa_s2 = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_school_2.id,
            subject_id=self.subject_s2.id,
            school_class_id=self.class_s2.id,
            academic_term_id=self.term_s2.id,
            is_active=True,
        )
        db.session.add(sa_s2)
        db.session.commit()

        # Teacher 1 (School 1) cannot see School 2 assignment
        resp_s1 = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp_s1.status_code, 200)
        self.assertEqual(len(resp_s1.get_json()["subject_teacher_assignments"]), 0)

        # Teacher S2 (School 2) sees only their School 2 assignment
        resp_s2 = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_s2),
        )
        self.assertEqual(resp_s2.status_code, 200)
        data_s2 = resp_s2.get_json()
        self.assertEqual(len(data_s2["subject_teacher_assignments"]), 1)
        self.assertEqual(data_s2["subject_teacher_assignments"][0]["assignment_id"], sa_s2.id)

    # =========================================================================
    # 10. Inactive teacher
    # =========================================================================
    def test_10_inactive_teacher(self):
        self.user_teacher_1.is_active = False
        db.session.commit()

        try:
            resp = self.client.get(
                "/api/academic/teachers/me/assignments",
                headers=self._auth_header(self.token_teacher_1),
            )
            # Inactive account is rejected by auth pipeline (401 or 403)
            self.assertIn(resp.status_code, [401, 403])
            self.assertIn("error", resp.get_json())

            # Service layer also rejects inactive user
            with self.assertRaises(ValueError) as ctx:
                TeacherService.get_my_assignments(self.user_teacher_1.id)
            self.assertIn("User account is inactive", str(ctx.exception))
        finally:
            self.user_teacher_1.is_active = True
            db.session.commit()

    # =========================================================================
    # 11. Non-teacher user
    # =========================================================================
    def test_11_non_teacher_user(self):
        for token in [self.token_super_admin, self.token_principal, self.token_ict_admin]:
            resp = self.client.get(
                "/api/academic/teachers/me/assignments",
                headers=self._auth_header(token),
            )
            self.assertEqual(resp.status_code, 403)
            self.assertIn("error", resp.get_json())

    # =========================================================================
    # 12. Unauthenticated request
    # =========================================================================
    def test_12_unauthenticated_request(self):
        resp_none = self.client.get("/api/academic/teachers/me/assignments")
        self.assertEqual(resp_none.status_code, 401)

        resp_invalid = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers={"Authorization": "Bearer invalid_token_xyz"},
        )
        self.assertEqual(resp_invalid.status_code, 401)

    # =========================================================================
    # 13. Client cannot override teacher identity
    # =========================================================================
    def test_13_client_cannot_override_teacher_identity(self):
        resp = self.client.get(
            f"/api/academic/teachers/me/assignments?teacher_id={self.user_teacher_2.id}",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid query parameters", resp.get_json()["error"])

    # =========================================================================
    # 14. Client cannot override school context
    # =========================================================================
    def test_14_client_cannot_override_school_context(self):
        resp = self.client.get(
            f"/api/academic/teachers/me/assignments?school_id={self.school_2.id}",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid query parameters", resp.get_json()["error"])

    # =========================================================================
    # 15. Unexpected query parameters
    # =========================================================================
    def test_15_unexpected_query_parameters(self):
        resp = self.client.get(
            "/api/academic/teachers/me/assignments?foo=bar",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid query parameters", resp.get_json()["error"])

    # =========================================================================
    # 16. Request body is rejected
    # =========================================================================
    def test_16_request_body_is_rejected(self):
        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
            json={"foo": "bar"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Request body not allowed.", resp.get_json()["error"])

    # =========================================================================
    # 17. Self-discovery does NOT require admin teacher-management permission
    # =========================================================================
    def test_17_self_discovery_does_not_require_admin_permissions(self):
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                user=self.user_teacher_1,
                permission_name="assign_subject_teachers",
                school_id=self.school_1.id,
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                user=self.user_teacher_1,
                permission_name="assign_form_teachers",
                school_id=self.school_1.id,
            )
        )

        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(len(data["subject_teacher_assignments"]), 1)

    # =========================================================================
    # 18. Teacher identity response
    # =========================================================================
    def test_18_teacher_identity_response(self):
        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        teacher = resp.get_json()["teacher"]

        self.assertEqual(teacher["id"], self.user_teacher_1.id)
        self.assertEqual(teacher["full_name"], "Chidi Okonkwo")
        self.assertEqual(teacher["first_name"], "Chidi")
        self.assertEqual(teacher["last_name"], "Okonkwo")
        self.assertEqual(teacher["email"], "teacher1_ctx@test.com")
        self.assertEqual(teacher["school_id"], self.school_1.id)

    # =========================================================================
    # 19. Ordering
    # =========================================================================
    def test_19_ordering(self):
        """
        Subject teacher assignments are sorted primarily by curriculum display_order,
        then subject name and id.
        """
        sa_math = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        sa_eng = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_eng.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add_all([sa_math, sa_eng])
        db.session.commit()

        # Math display_order=1, English display_order=2 -> Math must be first
        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        items = resp.get_json()["subject_teacher_assignments"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["subject_name"], "Mathematics")
        self.assertEqual(items[0]["display_order"], 1)
        self.assertEqual(items[1]["subject_name"], "English Language")
        self.assertEqual(items[1]["display_order"], 2)

    # =========================================================================
    # 20. Offering metadata
    # =========================================================================
    def test_20_offering_metadata(self):
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        item = resp.get_json()["subject_teacher_assignments"][0]
        self.assertEqual(item["class_subject_offering_id"], self.offering_math_jss1a.id)
        self.assertEqual(item["display_order"], self.offering_math_jss1a.display_order)

    # =========================================================================
    # 21. No duplicate records
    # =========================================================================
    def test_21_no_duplicate_records(self):
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        resp = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._auth_header(self.token_teacher_1),
        )
        self.assertEqual(resp.status_code, 200)
        items = resp.get_json()["subject_teacher_assignments"]
        self.assertEqual(len(items), 1)

    # =========================================================================
    # 22. Lifecycle: assign_subject_teacher requires active offering
    # =========================================================================
    def test_22_lifecycle_assign_requires_active_offering(self):
        # 1. Missing offering
        with self.assertRaises(ValueError) as ctx_missing:
            SubjectTeacherService.assign_subject_teacher(
                calling_user=self.user_principal.id,
                teacher_id=self.user_teacher_1.id,
                subject_id=self.subject_sci.id,
                school_class_id=self.class_jss1a.id,
                academic_term_id=self.term_1.id,
            )
        self.assertIn("is not offered for class", str(ctx_missing.exception))

        # 2. Inactive offering
        off_math = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        off_math.is_active = False
        db.session.commit()

        with self.assertRaises(ValueError) as ctx_inactive:
            SubjectTeacherService.assign_subject_teacher(
                calling_user=self.user_principal.id,
                teacher_id=self.user_teacher_1.id,
                subject_id=self.subject_math.id,
                school_class_id=self.class_jss1a.id,
                academic_term_id=self.term_1.id,
            )
        self.assertIn("is inactive and must be activated", str(ctx_inactive.exception))

    # =========================================================================
    # 23. Lifecycle: remove_offering / update_offering deactivates assignment
    # =========================================================================
    def test_23_lifecycle_remove_offering_deactivates_assignment(self):
        sa = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add(sa)
        db.session.commit()

        ClassSubjectOfferingService.remove_offering(
            calling_user=self.user_principal.id,
            offering_id=self.offering_math_jss1a.id,
        )

        db.session.rollback()
        sta = db.session.get(SubjectTeacherAssignment, sa.id)
        off = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        self.assertFalse(off.is_active)
        self.assertFalse(sta.is_active)

    # =========================================================================
    # 24. Lifecycle: sync_offerings reorder preserves assignments
    # =========================================================================
    def test_24_lifecycle_sync_reorder_preserves_assignments(self):
        sa_math = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        sa_eng = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_2.id,
            subject_id=self.subject_eng.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add_all([sa_math, sa_eng])
        db.session.commit()

        # Reorder subjects: English first, Math second
        ClassSubjectOfferingService.sync_offerings(
            calling_user=self.user_principal.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            subject_ids=[self.subject_eng.id, self.subject_math.id],
        )

        db.session.rollback()
        sta_m = db.session.get(SubjectTeacherAssignment, sa_math.id)
        sta_e = db.session.get(SubjectTeacherAssignment, sa_eng.id)
        self.assertTrue(sta_m.is_active)
        self.assertTrue(sta_e.is_active)

    # =========================================================================
    # 25. Lifecycle: sync removal deactivates assignments
    # =========================================================================
    def test_25_lifecycle_sync_removal_deactivates_assignments(self):
        sa_math = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_1.id,
            subject_id=self.subject_math.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        sa_eng = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_2.id,
            subject_id=self.subject_eng.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        )
        db.session.add_all([sa_math, sa_eng])
        db.session.commit()

        # Sync keeping only Math (Eng removed)
        ClassSubjectOfferingService.sync_offerings(
            calling_user=self.user_principal.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_1.id,
            subject_ids=[self.subject_math.id],
        )

        db.session.rollback()
        sta_m = db.session.get(SubjectTeacherAssignment, sa_math.id)
        sta_e = db.session.get(SubjectTeacherAssignment, sa_eng.id)
        self.assertTrue(sta_m.is_active)
        self.assertFalse(sta_e.is_active)

    # =========================================================================
    # 26. Concurrency: assign_teacher vs offering deactivation
    # =========================================================================
    def test_26_concurrency_assign_vs_offering_deactivation(self):
        barrier = threading.Barrier(2)
        results = {"assign_error": None, "remove_error": None}

        def worker_assign():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    SubjectTeacherService.assign_subject_teacher(
                        calling_user=self.user_principal.id,
                        teacher_id=self.user_teacher_1.id,
                        subject_id=self.subject_math.id,
                        school_class_id=self.class_jss1a.id,
                        academic_term_id=self.term_1.id,
                    )
                except Exception as exc:
                    results["assign_error"] = str(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        def worker_remove():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ClassSubjectOfferingService.remove_offering(
                        calling_user=self.user_principal.id,
                        offering_id=self.offering_math_jss1a.id,
                    )
                except Exception as exc:
                    results["remove_error"] = str(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker_assign)
        t2 = threading.Thread(target=worker_remove)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        db.session.rollback()
        off = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        active_assignments = SubjectTeacherAssignment.query.filter_by(
            school_class_id=self.class_jss1a.id,
            subject_id=self.subject_math.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        ).all()

        if not off.is_active:
            self.assertEqual(len(active_assignments), 0)

    # =========================================================================
    # 27. Concurrency: concurrent reactivation and deactivation of same offering
    # =========================================================================
    def test_27_concurrency_reactivation_vs_deactivation(self):
        off = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        off.is_active = False
        db.session.commit()

        barrier = threading.Barrier(2)
        results = {"reactivate_error": None, "deactivate_error": None}

        def worker_reactivate():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ClassSubjectOfferingService.create_offering(
                        calling_user=self.user_principal.id,
                        school_class_id=self.class_jss1a.id,
                        subject_id=self.subject_math.id,
                        academic_term_id=self.term_1.id,
                        display_order=1,
                    )
                except Exception as exc:
                    results["reactivate_error"] = str(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        def worker_deactivate():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ClassSubjectOfferingService.remove_offering(
                        calling_user=self.user_principal.id,
                        offering_id=self.offering_math_jss1a.id,
                    )
                except Exception as exc:
                    results["deactivate_error"] = str(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker_reactivate)
        t2 = threading.Thread(target=worker_deactivate)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        db.session.rollback()
        final_off = db.session.get(ClassSubjectOffering, self.offering_math_jss1a.id)
        active_sta = SubjectTeacherAssignment.query.filter_by(
            school_class_id=self.class_jss1a.id,
            subject_id=self.subject_math.id,
            academic_term_id=self.term_1.id,
            is_active=True,
        ).all()

        if not final_off.is_active:
            self.assertEqual(len(active_sta), 0)

    # =========================================================================
    # 28. Invariant postcondition verification across entire DB
    # =========================================================================
    def test_28_invariant_postcondition_always_satisfied(self):
        active_sta = SubjectTeacherAssignment.query.filter_by(is_active=True).all()
        for sta in active_sta:
            matching_off = ClassSubjectOffering.query.filter_by(
                school_class_id=sta.school_class_id,
                subject_id=sta.subject_id,
                academic_term_id=sta.academic_term_id,
            ).first()
            self.assertIsNotNone(matching_off, f"Assignment {sta.id} has no matching ClassSubjectOffering!")
            self.assertTrue(matching_off.is_active, f"Assignment {sta.id} is active but ClassSubjectOffering is inactive!")


if __name__ == "__main__":
    unittest.main()
