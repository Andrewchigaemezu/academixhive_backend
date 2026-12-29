from contextlib import contextmanager
from datetime import date
import unittest
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService
from app.services.auth.auth_service import AuthService
from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)


@contextmanager
def without_role_permission(role_name: str, permission_name: str):
    role = Role.query.filter_by(name=role_name).first()
    perm = Permission.query.filter_by(name=permission_name).first()
    if not role or not perm:
        yield
        return

    mapping = RolePermission.query.filter_by(
        role_id=role.id,
        permission_id=perm.id,
    ).first()
    if not mapping:
        yield
        return

    db.session.delete(mapping)
    db.session.commit()
    try:
        yield
    finally:
        db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))
        db.session.commit()


class TestScoreEntrySuspensionStatusRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_susp_status")

        hashed_password = generate_password_hash("SuspensionAuditPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([
            cls.role_super_admin,
            cls.role_principal,
            cls.role_ict_admin,
            cls.role_teacher,
        ]):
            raise RuntimeError("Required system roles missing from test schema.")

        # Two platform Super Admins to test ownership isolation
        cls.user_super_owner = User(
            full_name="Owner Super Admin",
            email="super_owner_susp@test.com",
            phone="08070000001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_other = User(
            full_name="Other Super Admin",
            email="super_other_susp@test.com",
            phone="08070000002",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_owner, cls.user_super_other])
        db.session.flush()

        # Schools A & B with valid owner-bound single-use access codes
        cls.school_a = create_test_school(
            owner_id=cls.user_super_owner.id,
            name="Suspension Test School A",
            email="school_a_susp@test.com",
            phone="08071110001",
            address="10 School A Street",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_other.id,
            name="Suspension Test School B",
            email="school_b_susp@test.com",
            phone="08072220002",
            address="20 School B Street",
        )

        # School A users
        cls.user_principal_a = User(
            full_name="Principal School A",
            email="principal_a_susp@test.com",
            phone="08070000003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_a = User(
            full_name="ICT Admin School A",
            email="ict_a_susp@test.com",
            phone="08070000004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a1 = User(
            full_name="Assigned Teacher School A",
            email="teacher_a1_susp@test.com",
            phone="08070000005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a2 = User(
            full_name="Unassigned Teacher School A",
            email="teacher_a2_susp@test.com",
            phone="08070000006",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_b = User(
            full_name="Teacher School B",
            email="teacher_b_susp@test.com",
            phone="08070000007",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_inactive_teacher = User(
            full_name="Inactive Teacher School A",
            email="teacher_inactive_susp@test.com",
            phone="08070000008",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_ict_a,
            cls.user_teacher_a1,
            cls.user_teacher_a2,
            cls.user_teacher_b,
            cls.user_inactive_teacher,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_super_owner.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_other.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a1.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
            UserRole(user_id=cls.user_inactive_teacher.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
        ])
        db.session.flush()

        # School A academics: 2 sessions (for mismatched session validation), terms, classes
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_a2 = AcademicSession(
            school_id=cls.school_a.id,
            name="2024/2025",
            start_date=date(2024, 9, 1),
            end_date=date(2025, 7, 31),
            is_active=False,
        )
        db.session.add_all([cls.session_a, cls.session_a2])
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 10),
            is_active=False,
        )
        cls.term_a_other_session = AcademicTerm(
            academic_session_id=cls.session_a2.id,
            name="First Term",
            term_number=1,
            start_date=date(2024, 9, 1),
            end_date=date(2024, 12, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_a1, cls.term_a2, cls.term_a_other_session])
        db.session.flush()

        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 1",
            arm="A",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 1",
            arm="B",
        )
        db.session.add_all([cls.class_a1, cls.class_a2])
        db.session.flush()

        cls.subject_a = Subject(
            school_id=cls.school_a.id,
            name="Mathematics",
            code="MTH",
        )
        db.session.add(cls.subject_a)
        db.session.flush()

        cls.offering_a1 = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_a.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_a1)
        db.session.flush()

        # Assign teacher_a1 ONLY to (class_a1, term_a1), and create inactive assignment on (class_a2, term_a2)
        cls.assign_active = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a1.id,
            subject_id=cls.subject_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assign_inactive = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a1.id,
            subject_id=cls.subject_a.id,
            school_class_id=cls.class_a2.id,
            academic_term_id=cls.term_a2.id,
            is_active=False,
        )
        cls.assign_inactive_user = SubjectTeacherAssignment(
            teacher_id=cls.user_inactive_teacher.id,
            subject_id=cls.subject_a.id,
            school_class_id=cls.class_a2.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        db.session.add_all([cls.assign_active, cls.assign_inactive, cls.assign_inactive_user])
        db.session.flush()

        # Enrolled student in class_a1 / term_a1 for score write enforcement tests
        cls.student_a = Student(
            school_id=cls.school_a.id,
            registration_number="AX-SUSP-001",
            first_name="Ada",
            surname="Okafor",
            gender="Female",
            date_of_birth=date(2012, 5, 14),
            is_active=True,
        )
        db.session.add(cls.student_a)
        db.session.flush()

        cls.enrollment_a = StudentEnrollment(
            student_id=cls.student_a.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(cls.enrollment_a)
        db.session.flush()

        cls.placement_a = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(cls.placement_a)
        db.session.flush()

        # School B academics for cross-school checks
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_b)
        db.session.flush()

        cls.term_b1 = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_b1)
        db.session.flush()

        cls.class_b1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JS 1",
            arm="A",
        )
        db.session.add(cls.class_b1)
        db.session.commit()

        cls.tokens = {
            "super_owner": AuthService.create_access_token(cls.user_super_owner),
            "super_other": AuthService.create_access_token(cls.user_super_other),
            "principal_a": AuthService.create_access_token(cls.user_principal_a),
            "ict_a": AuthService.create_access_token(cls.user_ict_a),
            "teacher_a1": AuthService.create_access_token(cls.user_teacher_a1),
            "teacher_a2": AuthService.create_access_token(cls.user_teacher_a2),
            "teacher_b": AuthService.create_access_token(cls.user_teacher_b),
            "inactive_teacher": AuthService.create_access_token(cls.user_inactive_teacher),
        }

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Reset any active/inactive suspensions between tests
        db.session.query(ScoreEntrySuspension).delete()
        db.session.commit()

    def _headers(self, role_key: str) -> dict:
        return {"Authorization": f"Bearer {self.tokens[role_key]}"}

    # -------------------------------------------------------------------------
    # Teacher Status Access Tests
    # -------------------------------------------------------------------------

    def test_01_assigned_teacher_status_when_open(self):
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["is_suspended"], False)
        self.assertIsNone(data["scope"])
        self.assertIsNone(data["active_suspension"])
        self.assertIsNone(data["global_suspension"])
        self.assertIsNone(data["class_term_suspension"])

    def test_02_assigned_teacher_status_when_global_suspension_active(self):
        create_res = self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
            json={"reason": "School-wide audit freeze"},
        )
        self.assertEqual(create_res.status_code, 201)

        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_suspended"])
        self.assertEqual(data["scope"], "GLOBAL")
        self.assertNotIn("target_school_id", data)
        self.assertNotIn("can_manage", data)
        self.assertEqual(data["active_suspension"]["reason"], "School-wide audit freeze")
        self.assertIn("suspended_at", data["active_suspension"])
        for hidden_key in (
            "id",
            "school_id",
            "suspended_by",
            "lifted_by",
            "lifted_at",
            "created_at",
            "updated_at",
        ):
            self.assertNotIn(hidden_key, data["active_suspension"])
            self.assertNotIn(hidden_key, data["global_suspension"])

    def test_03_assigned_teacher_status_when_class_term_suspension_active(self):
        create_res = self.client.post(
            "/api/academic/score-entry-suspensions/class-term",
            headers=self._headers("principal_a"),
            json={
                "school_class_id": self.class_a1.id,
                "academic_term_id": self.term_a1.id,
                "reason": "JS 1 A moderation",
            },
        )
        self.assertEqual(create_res.status_code, 201)

        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_suspended"])
        self.assertEqual(data["scope"], "CLASS_TERM")
        self.assertNotIn("target_school_id", data)
        self.assertNotIn("can_manage", data)
        self.assertEqual(data["active_suspension"]["reason"], "JS 1 A moderation")
        self.assertEqual(data["class_term_suspension"]["school_class_id"], self.class_a1.id)
        for hidden_key in (
            "id",
            "school_id",
            "suspended_by",
            "lifted_by",
            "lifted_at",
            "created_at",
            "updated_at",
        ):
            self.assertNotIn(hidden_key, data["active_suspension"])
            self.assertNotIn(hidden_key, data["class_term_suspension"])

    def test_04_assigned_teacher_status_after_suspension_lifted(self):
        self.client.post(
            "/api/academic/score-entry-suspensions/class-term",
            headers=self._headers("principal_a"),
            json={
                "school_class_id": self.class_a1.id,
                "academic_term_id": self.term_a1.id,
                "reason": "Temporary lock",
            },
        )
        lift_res = self.client.delete(
            f"/api/academic/score-entry-suspensions/class-term"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("principal_a"),
        )
        self.assertEqual(lift_res.status_code, 200)

        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertFalse(data["is_suspended"])
        self.assertIsNone(data["active_suspension"])

    def test_05_teacher_cannot_query_without_both_class_and_term(self):
        res_only_class = self.client.get(
            f"/api/academic/score-entry-suspensions/status?school_class_id={self.class_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_only_class.status_code, 400)

        res_only_term = self.client.get(
            f"/api/academic/score-entry-suspensions/status?academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_only_term.status_code, 400)

    def test_06_teacher_cannot_query_school_wide_status(self):
        res = self.client.get(
            "/api/academic/score-entry-suspensions/status",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 403)

    def test_07_teacher_cannot_query_unassigned_class(self):
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a2.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 403)

    def test_08_teacher_cannot_query_unassigned_term(self):
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a2.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 403)

    def test_09_teacher_cannot_query_without_active_assignment(self):
        # Unassigned teacher in School A
        res_unassigned = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a2"),
        )
        self.assertEqual(res_unassigned.status_code, 403)

        # Inactive assignment on class_a2 / term_a2 for teacher_a1
        res_inactive = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a2.id}&academic_term_id={self.term_a2.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_inactive.status_code, 403)

    def test_10_teacher_cannot_query_another_schools_status(self):
        res_explicit = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_id={self.school_b.id}&school_class_id={self.class_b1.id}&academic_term_id={self.term_b1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_explicit.status_code, 403)

        res_class_from_other = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_b1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertIn(res_class_from_other.status_code, (400, 403))

        res_term_from_other = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_b1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertIn(res_term_from_other.status_code, (400, 403))

    def test_11_teacher_without_enter_scores_rejected(self):
        with without_role_permission("TEACHER", "enter_scores"):
            res = self.client.get(
                f"/api/academic/score-entry-suspensions/status"
                f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers("teacher_a1"),
            )
            self.assertEqual(res.status_code, 403)

    def test_11b_mismatched_sessions_rejected(self):
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a_other_session.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res.status_code, 400)

    def test_11c_user_without_active_teacher_role_rejected(self):
        teacher_role_row = UserRole.query.filter_by(
            user_id=self.user_teacher_a1.id,
            role_id=self.role_teacher.id,
            school_id=self.school_a.id,
        ).first()
        self.assertIsNotNone(teacher_role_row)
        db.session.delete(teacher_role_row)
        db.session.commit()
        try:
            res = self.client.get(
                f"/api/academic/score-entry-suspensions/status"
                f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers("teacher_a1"),
            )
            self.assertEqual(res.status_code, 403)
        finally:
            db.session.add(
                UserRole(
                    user_id=self.user_teacher_a1.id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a.id,
                )
            )
            db.session.commit()

    def test_11d_inactive_user_rejected_at_route_and_service(self):
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a2.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("inactive_teacher"),
        )
        self.assertEqual(res.status_code, 401)

        with self.assertRaises(ValueError) as ctx:
            ScoreEntrySuspensionService.get_suspension_status(
                calling_user=self.user_inactive_teacher,
                school_class_id=self.class_a2.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("inactive", str(ctx.exception).lower())

    # -------------------------------------------------------------------------
    # Management Permissions Remain Forbidden for Teachers
    # -------------------------------------------------------------------------

    def test_12_to_16_teacher_cannot_manage_or_list_suspensions(self):
        res_create_global = self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("teacher_a1"),
            json={"reason": "Unauthorized"},
        )
        self.assertEqual(res_create_global.status_code, 403)

        res_lift_global = self.client.delete(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_lift_global.status_code, 403)

        res_create_ct = self.client.post(
            "/api/academic/score-entry-suspensions/class-term",
            headers=self._headers("teacher_a1"),
            json={
                "school_class_id": self.class_a1.id,
                "academic_term_id": self.term_a1.id,
            },
        )
        self.assertEqual(res_create_ct.status_code, 403)

        res_lift_ct = self.client.delete(
            f"/api/academic/score-entry-suspensions/class-term"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_lift_ct.status_code, 403)

        res_list = self.client.get(
            "/api/academic/score-entry-suspensions",
            headers=self._headers("teacher_a1"),
        )
        self.assertEqual(res_list.status_code, 403)

    # -------------------------------------------------------------------------
    # Administrator Regression & Ownership Isolation Tests
    # -------------------------------------------------------------------------

    def test_17_principal_retains_status_access(self):
        self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
            json={"reason": "Admin serialization check"},
        )
        res = self.client.get(
            "/api/academic/score-entry-suspensions/status",
            headers=self._headers("principal_a"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_suspended"])
        self.assertNotIn("target_school_id", data)
        self.assertNotIn("can_manage", data)
        for admin_key in (
            "id",
            "school_id",
            "scope",
            "is_active",
            "reason",
            "suspended_by",
            "suspended_at",
            "lifted_by",
            "lifted_at",
            "created_at",
            "updated_at",
        ):
            self.assertIn(admin_key, data["active_suspension"])

        # Backward compatibility of default direct service return shape
        svc_result = ScoreEntrySuspensionService.get_suspension_status(
            calling_user=self.user_principal_a,
        )
        self.assertEqual(
            set(svc_result.keys()),
            {
                "is_suspended",
                "scope",
                "active_suspension",
                "global_suspension",
                "class_term_suspension",
            },
        )

    def test_18_ict_admin_retains_status_access(self):
        self.client.post(
            "/api/academic/score-entry-suspensions/class-term",
            headers=self._headers("ict_a"),
            json={
                "school_class_id": self.class_a1.id,
                "academic_term_id": self.term_a1.id,
                "reason": "ICT full payload check",
            },
        )
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("ict_a"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_suspended"])
        self.assertIn("suspended_by", data["class_term_suspension"])

    def test_19_super_admin_retains_owned_school_status_access(self):
        self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
            json={"reason": "Super Admin check"},
        )
        res = self.client.get(
            f"/api/academic/score-entry-suspensions/status?school_id={self.school_a.id}",
            headers=self._headers("super_owner"),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_suspended"])
        self.assertIn("suspended_by", data["global_suspension"])
        self.assertNotIn("target_school_id", data)
        self.assertNotIn("can_manage", data)

    def test_20_super_admin_requires_explicit_owned_school_id(self):
        res_missing = self.client.get(
            "/api/academic/score-entry-suspensions/status",
            headers=self._headers("super_owner"),
        )
        self.assertEqual(res_missing.status_code, 400)

        res_unowned = self.client.get(
            f"/api/academic/score-entry-suspensions/status?school_id={self.school_b.id}",
            headers=self._headers("super_owner"),
        )
        self.assertEqual(res_unowned.status_code, 403)

    # -------------------------------------------------------------------------
    # Score-Writing Suspension Enforcement Remains Unchanged
    # -------------------------------------------------------------------------

    def test_21_to_25_score_writing_enforces_active_and_lifted_suspensions(self):
        # 21. Active global suspension blocks create_score
        self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
            json={"reason": "Global write block"},
        )
        res_global_create = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers("teacher_a1"),
            json={
                "student_id": self.student_a.id,
                "class_subject_offering_id": self.offering_a1.id,
                "ca_score": 20,
                "exam_score": 40,
            },
        )
        self.assertEqual(res_global_create.status_code, 400)
        self.assertIn("suspended", res_global_create.get_json()["error"].lower())

        # Lift global suspension
        self.client.delete(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
        )

        # 22. Active class-term suspension blocks create_score
        self.client.post(
            "/api/academic/score-entry-suspensions/class-term",
            headers=self._headers("principal_a"),
            json={
                "school_class_id": self.class_a1.id,
                "academic_term_id": self.term_a1.id,
                "reason": "Class-term write block",
            },
        )
        res_ct_create = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers("teacher_a1"),
            json={
                "student_id": self.student_a.id,
                "class_subject_offering_id": self.offering_a1.id,
                "ca_score": 20,
                "exam_score": 40,
            },
        )
        self.assertEqual(res_ct_create.status_code, 400)
        self.assertIn("suspended", res_ct_create.get_json()["error"].lower())

        # 24a. Active class-term suspension also blocks bulk_save
        res_ct_bulk = self.client.post(
            "/api/student-subject-scores/bulk",
            headers=self._headers("teacher_a1"),
            json={
                "class_subject_offering_id": self.offering_a1.id,
                "scores": [
                    {
                        "student_id": self.student_a.id,
                        "ca_score": 20,
                        "exam_score": 40,
                    }
                ],
            },
        )
        self.assertEqual(res_ct_bulk.status_code, 400)
        self.assertIn("suspended", res_ct_bulk.get_json()["error"].lower())

        # Lift class-term suspension
        self.client.delete(
            f"/api/academic/score-entry-suspensions/class-term"
            f"?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers("principal_a"),
        )

        # 25a. Lifted suspension permits score creation
        res_create_ok = self.client.post(
            "/api/student-subject-scores",
            headers=self._headers("teacher_a1"),
            json={
                "student_id": self.student_a.id,
                "class_subject_offering_id": self.offering_a1.id,
                "ca_score": 22,
                "exam_score": 42,
            },
        )
        self.assertEqual(res_create_ok.status_code, 201)
        score_id = res_create_ok.get_json()["id"]

        # 23 & 24b. Re-suspending blocks update_score and bulk_save_scores
        self.client.post(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
            json={"reason": "Update block"},
        )
        res_update_blocked = self.client.patch(
            f"/api/student-subject-scores/{score_id}",
            headers=self._headers("teacher_a1"),
            json={"exam_score": 45},
        )
        self.assertEqual(res_update_blocked.status_code, 400)
        self.assertIn("suspended", res_update_blocked.get_json()["error"].lower())

        res_bulk_blocked = self.client.post(
            "/api/student-subject-scores/bulk",
            headers=self._headers("teacher_a1"),
            json={
                "class_subject_offering_id": self.offering_a1.id,
                "scores": [
                    {
                        "student_id": self.student_a.id,
                        "ca_score": 23,
                        "exam_score": 45,
                    }
                ],
            },
        )
        self.assertEqual(res_bulk_blocked.status_code, 400)
        self.assertIn("suspended", res_bulk_blocked.get_json()["error"].lower())

        # Lift global suspension -> update and bulk save succeed again
        self.client.delete(
            "/api/academic/score-entry-suspensions/global",
            headers=self._headers("principal_a"),
        )
        res_update_ok = self.client.patch(
            f"/api/student-subject-scores/{score_id}",
            headers=self._headers("teacher_a1"),
            json={"exam_score": 46},
        )
        self.assertEqual(res_update_ok.status_code, 200)
        self.assertEqual(res_update_ok.get_json()["exam_score"], 46)

        res_bulk_ok = self.client.post(
            "/api/student-subject-scores/bulk",
            headers=self._headers("teacher_a1"),
            json={
                "class_subject_offering_id": self.offering_a1.id,
                "scores": [
                    {
                        "student_id": self.student_a.id,
                        "ca_score": 40,
                        "exam_score": 50,
                    }
                ],
            },
        )
        self.assertEqual(res_bulk_ok.status_code, 200)
        self.assertEqual(res_bulk_ok.get_json()["scores"][0]["total"], 90)


if __name__ == "__main__":
    unittest.main()
