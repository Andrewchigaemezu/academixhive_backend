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
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService


class TestSuperAdminTeacherAssignments(unittest.TestCase):
    """
    Test suite for Super Admin authorization and tenant boundaries on:
    - Subject Teacher Assignments (GET, POST, REASSIGN, DELETE)
    - Form Teacher Assignments (GET, POST, PATCH, DELETE)
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sa_assign")

        cls.test_password = "SuperAdminTeacherPass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure RolePermission records for SUPER_ADMIN exist in the test DB
        perm_sub = Permission.query.filter_by(name="assign_subject_teachers").first()
        perm_form = Permission.query.filter_by(name="assign_form_teachers").first()
        if not perm_sub or not perm_form:
            raise RuntimeError("Required permissions are missing from the database.")

        for perm in [perm_sub, perm_form]:
            rp = RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id,
                permission_id=perm.id,
            ).first()
            if not rp:
                db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.commit()

        cls.created_user_ids = []

        # 2. Create Super Admin owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Global Super Admin",
            email="global_super_assign@test.com",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Super Admin Assignment School A",
            email="s_admin_s_a@test.com",
            phone="08031112222",
            address="1 Assignment Way",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Super Admin Assignment School B",
            email="s_admin_s_b@test.com",
            phone="08032223333",
            address="2 Assignment Way",
        )

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound users
        # Principal School A
        cls.user_principal_a = User(
            full_name="Principal School A",
            email="principal_assign_a@test.com",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # ICT Admin School A
        cls.user_ict_admin_a = User(
            full_name="ICT Admin School A",
            email="ictadmin_assign_a@test.com",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Teacher 1 School A
        cls.user_teacher_a1 = User(
            full_name="Teacher A1",
            email="teacher_a1_assign@test.com",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Teacher 2 School A (for reassignment)
        cls.user_teacher_a2 = User(
            full_name="Teacher A2",
            email="teacher_a2_assign@test.com",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Teacher School B
        cls.user_teacher_b1 = User(
            full_name="Teacher B1",
            email="teacher_b1_assign@test.com",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        school_users = [
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_a1,
            cls.user_teacher_a2,
            cls.user_teacher_b1,
        ]
        db.session.add_all(school_users)
        db.session.flush()

        for u in ([cls.user_super_admin] + school_users):
            cls.created_user_ids.append(u.id)

        # Assign user roles
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_a1.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_b1.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id))

        # 4. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 20),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        cls.subject_a = Subject(
            school_id=cls.school_a.id,
            name="Mathematics",
            code="MTH101",
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.class_a, cls.subject_a])
        db.session.flush()

        # Class Subject Offering for School A (mandatory prerequisite for Subject Teacher Assignment)
        cls.offering_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subject_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_a)

        db.session.commit()

        # Tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a1 = AuthService.create_access_token(user=cls.user_teacher_a1)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # --------------------------------------------------------------------------
    # 1. Super Admin Subject Teacher Assignments
    # --------------------------------------------------------------------------
    def test_01_super_admin_can_list_subject_teacher_assignments(self):
        """Verify SUPER_ADMIN can list subject teacher assignments for a teacher."""
        res = self.client.get(
            f"/api/academic/subject-teacher-assignments?teacher_id={self.user_teacher_a1.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        self.assertIsInstance(res.get_json(), list)

    def test_02_super_admin_can_create_subject_teacher_assignment(self):
        """Verify SUPER_ADMIN can assign a teacher to an active ClassSubjectOffering."""
        payload = {
            "teacher_id": self.user_teacher_a1.id,
            "subject_id": self.subject_a.id,
            "school_class_id": self.class_a.id,
            "academic_term_id": self.term_a.id,
        }
        res = self.client.post(
            "/api/academic/subject-teacher-assignments",
            headers=self._headers(self.token_super_admin),
            json=payload,
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["teacher_id"], self.user_teacher_a1.id)
        self.assertEqual(data["subject_id"], self.subject_a.id)
        self.assertEqual(data["school_class_id"], self.class_a.id)
        self.assertEqual(data["academic_term_id"], self.term_a.id)
        self.assertTrue(data["is_active"])
        self.assignment_id = data["id"]

    def test_03_super_admin_can_reassign_subject_teacher(self):
        """Verify SUPER_ADMIN can reassign a subject assignment to another teacher in School A."""
        # Find active assignment
        assignment = SubjectTeacherAssignment.query.filter_by(
            subject_id=self.subject_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()
        self.assertIsNotNone(assignment)

        res = self.client.post(
            f"/api/academic/subject-teacher-assignments/{assignment.id}/reassign",
            headers=self._headers(self.token_super_admin),
            json={"new_teacher_id": self.user_teacher_a2.id},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["teacher_id"], self.user_teacher_a2.id)
        self.assertTrue(data["is_active"])

    def test_04_super_admin_can_deactivate_subject_teacher_assignment(self):
        """Verify SUPER_ADMIN can soft delete (deactivate) a subject assignment."""
        assignment = SubjectTeacherAssignment.query.filter_by(
            subject_id=self.subject_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()
        self.assertIsNotNone(assignment)

        res = self.client.delete(
            f"/api/academic/subject-teacher-assignments/{assignment.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)

        # Confirm is_active is now False
        refreshed = db.session.get(SubjectTeacherAssignment, assignment.id)
        self.assertFalse(refreshed.is_active)

    # --------------------------------------------------------------------------
    # 2. Super Admin Form Teacher Assignments
    # --------------------------------------------------------------------------
    def test_05_super_admin_can_list_form_teacher_assignments(self):
        """Verify SUPER_ADMIN can list form teacher assignments."""
        res = self.client.get(
            f"/api/academic/form-teachers?teacher_id={self.user_teacher_a1.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        self.assertIsInstance(res.get_json(), list)

    def test_06_super_admin_can_create_form_teacher_assignment(self):
        """Verify SUPER_ADMIN can assign a Form Teacher to a class."""
        payload = {
            "teacher_id": self.user_teacher_a1.id,
            "school_class_id": self.class_a.id,
            "academic_term_id": self.term_a.id,
            "is_portfolio": False,
        }
        res = self.client.post(
            "/api/academic/form-teachers",
            headers=self._headers(self.token_super_admin),
            json=payload,
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["teacher_id"], self.user_teacher_a1.id)
        self.assertEqual(data["school_class_id"], self.class_a.id)
        self.assertTrue(data["is_active"])

    def test_07_super_admin_can_update_form_teacher_assignment(self):
        """Verify SUPER_ADMIN can update form teacher assignment status or portfolio flag."""
        assignment = FormTeacherAssignment.query.filter_by(
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()
        self.assertIsNotNone(assignment)

        res = self.client.patch(
            f"/api/academic/form-teachers/{assignment.id}",
            headers=self._headers(self.token_super_admin),
            json={"is_portfolio": True},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_portfolio"])

    def test_08_super_admin_can_deactivate_form_teacher_assignment(self):
        """Verify SUPER_ADMIN can deactivate a form teacher assignment."""
        assignment = FormTeacherAssignment.query.filter_by(
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()
        self.assertIsNotNone(assignment)

        res = self.client.delete(
            f"/api/academic/form-teachers/{assignment.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)

        refreshed = db.session.get(FormTeacherAssignment, assignment.id)
        self.assertFalse(refreshed.is_active)

    # --------------------------------------------------------------------------
    # 3. Tenant Role Access & Protection
    # --------------------------------------------------------------------------
    def test_09_principal_and_ict_admin_maintain_access(self):
        """Verify Principal and ICT Admin can list subject teacher assignments."""
        res_principal = self.client.get(
            f"/api/academic/subject-teacher-assignments?teacher_id={self.user_teacher_a1.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_principal.status_code, 200)

        res_ict = self.client.get(
            f"/api/academic/subject-teacher-assignments?teacher_id={self.user_teacher_a1.id}",
            headers=self._headers(self.token_ict_admin_a),
        )
        self.assertEqual(res_ict.status_code, 200)

    def test_10_teacher_cannot_manage_assignments(self):
        """Verify TEACHER role cannot assign or delete subject/form assignments."""
        payload = {
            "teacher_id": self.user_teacher_a1.id,
            "subject_id": self.subject_a.id,
            "school_class_id": self.class_a.id,
            "academic_term_id": self.term_a.id,
        }
        res = self.client.post(
            "/api/academic/subject-teacher-assignments",
            headers=self._headers(self.token_teacher_a1),
            json=payload,
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())
