from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
from datetime import date, datetime, timezone
import threading
import time
import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.routes.user_routes import serialize_user
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.auth_service import AuthService
from app.services.auth.staff_management_service import StaffManagementService
from app.services.result.scratch_card_service import ScratchCardService


class TestStaffLifecycle(unittest.TestCase):
    """
    Comprehensive test suite for Phase 2A Staff Lifecycle Management:
    - Directional authorization (SUPER_ADMIN > PRINCIPAL > ICT_ADMIN > TEACHER)
    - Self-deactivation and platform administrator protection
    - Principal protection (succession workflow exclusion)
    - Cross-school isolation for listing, inspection, and lifecycle operations
    - Immediate token invalidation upon account deactivation
    - Atomic teacher assignment soft-closing (subject and form teacher)
    - Successful replacement teacher assignment on vacated scopes
    - Reactivation without assignment collision
    - Transactional rollback on failure
    - Staff provisioning regression
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_staff_lc")

        cls.test_password = "StaffLifecyclePass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        cls.created_school_ids = []
        cls.created_user_ids = []
        cls.created_session_ids = []
        cls.created_term_ids = []
        cls.created_class_ids = []
        cls.created_subject_ids = []
        cls.created_offering_ids = []
        cls.created_subject_assignment_ids = []
        cls.created_form_assignment_ids = []

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Lifecycle Test School A",
            email="staff_lc_school_a@test.com",
            phone="08091112233",
            address="1 Staff Lifecycle Way A",
            is_active=True,
        )
        cls.school_b = School(
            name="Lifecycle Test School B",
            email="staff_lc_school_b@test.com",
            phone="08092223344",
            address="2 Staff Lifecycle Way B",
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()
        cls.created_school_ids.extend([cls.school_a.id, cls.school_b.id])

        # 3. Create actors
        # A. SUPER_ADMIN (Platform level, school_id=None)
        cls.user_super_admin = User(
            full_name="Staff LC Super Admin",
            email="superadmin_staff_lc@test.com",
            phone="08099990001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # B. PRINCIPAL in School A
        cls.user_principal_a = User(
            full_name="Principal Staff LC A",
            email="principal_staff_lc_a@test.com",
            phone="08099990002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # C. PRINCIPAL in School B
        cls.user_principal_b = User(
            full_name="Principal Staff LC B",
            email="principal_staff_lc_b@test.com",
            phone="08099990003",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_b.id)
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        # D. ICT_ADMIN 1 in School A
        cls.user_ict_1_a = User(
            full_name="ICT Admin 1 Staff LC A",
            email="ict1_staff_lc_a@test.com",
            phone="08099990004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_1_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_1_a.id)
        db.session.add(UserRole(user_id=cls.user_ict_1_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # E. ICT_ADMIN 2 in School A (peer ICT admin)
        cls.user_ict_2_a = User(
            full_name="ICT Admin 2 Staff LC A",
            email="ict2_staff_lc_a@test.com",
            phone="08099990005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_2_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_2_a.id)
        db.session.add(UserRole(user_id=cls.user_ict_2_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # F. TEACHER 1 in School A
        cls.user_teacher_1_a = User(
            full_name="Teacher 1 Staff LC A",
            email="teacher1_staff_lc_a@test.com",
            phone="08099990006",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_1_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_1_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_1_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # G. TEACHER 2 in School A (replacement teacher)
        cls.user_teacher_2_a = User(
            full_name="Teacher 2 Staff LC A",
            email="teacher2_staff_lc_a@test.com",
            phone="08099990007",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_2_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_2_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_2_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # H. TEACHER 1 in School B
        cls.user_teacher_1_b = User(
            full_name="Teacher 1 Staff LC B",
            email="teacher1_staff_lc_b@test.com",
            phone="08099990008",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_1_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_1_b.id)
        db.session.add(UserRole(user_id=cls.user_teacher_1_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id))

        # I. School A user with NO assigned roles (to test REC-01)
        cls.user_no_role_a = User(
            full_name="No Role User Staff LC A",
            email="norole_staff_lc_a@test.com",
            phone="08099990009",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_no_role_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_no_role_a.id)

        # 4. Academic structures in School A for assignment tests
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 Staff LC",
            start_date="2026-09-01",
            end_date="2027-07-20",
        )
        db.session.add(cls.session_a)
        db.session.flush()
        cls.created_session_ids.append(cls.session_a.id)

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term Staff LC",
            term_number=1,
            start_date="2026-09-01",
            end_date="2026-12-15",
        )
        db.session.add(cls.term_a)
        db.session.flush()
        cls.created_term_ids.append(cls.term_a.id)

        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="SS 1",
            arm="Gold",
        )
        db.session.add(cls.class_a)
        db.session.flush()
        cls.created_class_ids.append(cls.class_a.id)

        cls.subject_a = Subject(
            school_id=cls.school_a.id,
            name="Staff LC Mathematics",
            code="MTH-SLC",
        )
        db.session.add(cls.subject_a)
        db.session.flush()
        cls.created_subject_ids.append(cls.subject_a.id)

        cls.offering_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subject_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_a)
        db.session.flush()
        cls.created_offering_ids.append(cls.offering_a.id)

        # 5. Create active assignments for Teacher 1 in School A
        cls.subj_assign = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_1_a.id,
            subject_id=cls.subject_a.id,
            school_class_id=cls.class_a.id,
            academic_term_id=cls.term_a.id,
            is_active=True,
        )
        cls.form_assign = FormTeacherAssignment(
            teacher_id=cls.user_teacher_1_a.id,
            school_class_id=cls.class_a.id,
            academic_term_id=cls.term_a.id,
            is_portfolio=True,
            is_active=True,
        )
        db.session.add_all([cls.subj_assign, cls.form_assign])
        db.session.flush()
        cls.created_subject_assignment_ids.append(cls.subj_assign.id)
        cls.created_form_assignment_ids.append(cls.form_assign.id)

        db.session.commit()

        # 6. Generate authentication tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
        cls.token_ict_1_a = AuthService.create_access_token(user=cls.user_ict_1_a)
        cls.token_ict_2_a = AuthService.create_access_token(user=cls.user_ict_2_a)
        cls.token_teacher_1_a = AuthService.create_access_token(user=cls.user_teacher_1_a)
        cls.token_teacher_2_a = AuthService.create_access_token(user=cls.user_teacher_2_a)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    def setUp(self):
        db.session.rollback()

    def tearDown(self):
        db.session.rollback()

    # =========================================================================
    # 1. LISTING & RETRIEVAL TESTS
    # =========================================================================

    def test_01_list_staff_defaults_to_active(self):
        """GET /api/users defaults to is_active=True and returns active staff for the school."""
        res = self.client.get("/api/users", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIsInstance(data, list)
        self.assertGreaterEqual(len(data), 4)
        for u in data:
            self.assertTrue(u["is_active"])
            self.assertEqual(u["school_id"], self.school_a.id)
            self.assertIn(u["role"], ["PRINCIPAL", "ICT_ADMIN", "TEACHER"])
            self.assertNotIn("password_hash", u)

    def test_02_list_staff_role_filter(self):
        """GET /api/users?role=TEACHER returns only teachers."""
        res = self.client.get("/api/users?role=TEACHER", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertGreaterEqual(len(data), 2)
        for u in data:
            self.assertEqual(u["role"], "TEACHER")

    def test_03_list_staff_invalid_role_rejected(self):
        """GET /api/users?role=INVALID returns 400 Bad Request."""
        res = self.client.get("/api/users?role=INVALID", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid role filter", res.get_json()["error"])

    def test_04_get_staff_by_id(self):
        """
        GET /api/users/<id> retrieves eligible Teacher, ICT Admin, and Principal
        when authorized, without exposing sensitive fields.
        """
        # 1. Eligible Teacher retrieval (service & endpoint)
        teacher_service = StaffManagementService.get_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_1_a.id,
        )
        self.assertEqual(teacher_service.id, self.user_teacher_1_a.id)

        res_teacher = self.client.get(
            f"/api/users/{self.user_teacher_1_a.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_teacher.status_code, 200)
        data_teacher = res_teacher.get_json()
        self.assertEqual(data_teacher["id"], self.user_teacher_1_a.id)
        self.assertEqual(data_teacher["email"], "teacher1_staff_lc_a@test.com")
        self.assertEqual(data_teacher["role"], "TEACHER")
        self.assertNotIn("password", data_teacher)
        self.assertNotIn("password_hash", data_teacher)

        # 2. Eligible ICT Admin retrieval (service & endpoint)
        ict_service = StaffManagementService.get_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_ict_1_a.id,
        )
        self.assertEqual(ict_service.id, self.user_ict_1_a.id)

        res_ict = self.client.get(
            f"/api/users/{self.user_ict_1_a.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_ict.status_code, 200)
        data_ict = res_ict.get_json()
        self.assertEqual(data_ict["id"], self.user_ict_1_a.id)
        self.assertEqual(data_ict["role"], "ICT_ADMIN")

        # 3. Eligible Principal retrieval (service & endpoint)
        # Principal viewing Principal
        principal_service = StaffManagementService.get_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_principal_a.id,
        )
        self.assertEqual(principal_service.id, self.user_principal_a.id)

        # ICT Admin viewing Principal
        principal_by_ict = StaffManagementService.get_staff(
            calling_user=self.user_ict_1_a,
            user_id=self.user_principal_a.id,
        )
        self.assertEqual(principal_by_ict.id, self.user_principal_a.id)

        res_principal = self.client.get(
            f"/api/users/{self.user_principal_a.id}",
            headers=self._headers(self.token_ict_1_a),
        )
        self.assertEqual(res_principal.status_code, 200)
        data_principal = res_principal.get_json()
        self.assertEqual(data_principal["id"], self.user_principal_a.id)
        self.assertEqual(data_principal["role"], "PRINCIPAL")

    def test_05_get_staff_not_found(self):
        """Non-existent user ID returns 404 at endpoint and raises ValueError in service."""
        with self.assertRaises(ValueError) as ctx:
            StaffManagementService.get_staff(
                calling_user=self.user_principal_a,
                user_id=999999,
            )
        self.assertEqual(str(ctx.exception), "User with ID 999999 not found.")

        res = self.client.get("/api/users/999999", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 404)
        self.assertIn("User with ID 999999 not found", res.get_json()["error"])

    def test_05a_school_user_without_eligible_staff_role_treated_as_not_found(self):
        """
        A school-scoped user with no eligible staff role (VALID_STAFF_ROLES)
        must raise ValueError('User with ID {id} not found.') at the service level
        and return 404 Not Found at the endpoint (REC-01).
        """
        # Service level: School Principal caller
        with self.assertRaises(ValueError) as ctx:
            StaffManagementService.get_staff(
                calling_user=self.user_principal_a,
                user_id=self.user_no_role_a.id,
            )
        self.assertEqual(
            str(ctx.exception),
            f"User with ID {self.user_no_role_a.id} not found.",
        )

        # Service level: Super Admin caller
        with self.assertRaises(ValueError) as ctx:
            StaffManagementService.get_staff(
                calling_user=self.user_super_admin,
                user_id=self.user_no_role_a.id,
            )
        self.assertEqual(
            str(ctx.exception),
            f"User with ID {self.user_no_role_a.id} not found.",
        )

        # HTTP endpoint
        res = self.client.get(
            f"/api/users/{self.user_no_role_a.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 404)
        self.assertIn(
            f"User with ID {self.user_no_role_a.id} not found",
            res.get_json()["error"],
        )

    def test_05b_platform_admin_not_exposed_in_staff_directory(self):
        """
        A platform administrator (SUPER_ADMIN) account must not be exposed
        through the staff directory:
        - School admin caller raises PermissionError / 403 Forbidden.
        - Super Admin caller raises ValueError('User with ID {id} not found.') / 404 Not Found.
        """
        # Service level: School Admin caller
        with self.assertRaises(PermissionError) as ctx:
            StaffManagementService.get_staff(
                calling_user=self.user_principal_a,
                user_id=self.user_super_admin.id,
            )
        self.assertIn("Platform administrator accounts cannot be accessed", str(ctx.exception))

        # Service level: Super Admin caller
        with self.assertRaises(ValueError) as ctx:
            StaffManagementService.get_staff(
                calling_user=self.user_super_admin,
                user_id=self.user_super_admin.id,
            )
        self.assertEqual(
            str(ctx.exception),
            f"User with ID {self.user_super_admin.id} not found.",
        )

        # HTTP endpoint: School Admin caller
        res_school = self.client.get(
            f"/api/users/{self.user_super_admin.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_school.status_code, 403)
        self.assertIn("Platform administrator accounts cannot be accessed", res_school.get_json()["error"])

        # HTTP endpoint: Super Admin caller
        res_super = self.client.get(
            f"/api/users/{self.user_super_admin.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_super.status_code, 404)
        self.assertIn(f"User with ID {self.user_super_admin.id} not found", res_super.get_json()["error"])

    # =========================================================================
    # 2. TENANT ISOLATION TESTS
    # =========================================================================

    def test_06_cross_school_listing_denied(self):
        """School A Principal supplying school_id=School B is rejected with 403."""
        res = self.client.get(f"/api/users?school_id={self.school_b.id}", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 403)

    def test_07_cross_school_inspection_denied(self):
        """School A Principal attempting to inspect School B teacher returns 403."""
        # Service level
        with self.assertRaises(PermissionError):
            StaffManagementService.get_staff(
                calling_user=self.user_principal_a,
                user_id=self.user_teacher_1_b.id,
            )

        # Endpoint
        res = self.client.get(f"/api/users/{self.user_teacher_1_b.id}", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 403)

    def test_08_cross_school_deactivation_denied(self):
        """School A Principal attempting to deactivate School B teacher returns 403."""
        res = self.client.post(f"/api/users/{self.user_teacher_1_b.id}/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 403)

    # =========================================================================
    # 3. DIRECTIONAL AUTHORIZATION TESTS
    # =========================================================================

    def test_09_teacher_cannot_manage_staff(self):
        """Ordinary teacher is forbidden from listing, inspecting, or deactivating staff (403)."""
        # Service level
        with self.assertRaises(PermissionError):
            StaffManagementService.get_staff(
                calling_user=self.user_teacher_1_a,
                user_id=self.user_teacher_2_a.id,
            )

        res_list = self.client.get("/api/users", headers=self._headers(self.token_teacher_1_a))
        self.assertEqual(res_list.status_code, 403)

        res_get = self.client.get(f"/api/users/{self.user_teacher_2_a.id}", headers=self._headers(self.token_teacher_1_a))
        self.assertEqual(res_get.status_code, 403)

        res_deact = self.client.post(f"/api/users/{self.user_teacher_2_a.id}/deactivate", headers=self._headers(self.token_teacher_1_a))
        self.assertEqual(res_deact.status_code, 403)

    def test_10_self_deactivation_rejected(self):
        """User cannot deactivate their own account (400 Bad Request)."""
        res = self.client.post(f"/api/users/{self.user_principal_a.id}/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res.status_code, 400)
        self.assertIn("cannot deactivate their own account", res.get_json()["error"])

    def test_11_school_admin_cannot_target_super_admin(self):
        """School administrator cannot inspect or deactivate SUPER_ADMIN (403 Forbidden)."""
        res_get = self.client.get(f"/api/users/{self.user_super_admin.id}", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_get.status_code, 403)

        res_deact = self.client.post(f"/api/users/{self.user_super_admin.id}/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_deact.status_code, 403)

    def test_12_non_super_admin_cannot_deactivate_principal(self):
        """Non-SUPER_ADMIN callers cannot deactivate Principal accounts (403 Forbidden / 400 Self)."""
        # 1. ICT Admin targeting Principal
        res1 = self.client.post(f"/api/users/{self.user_principal_a.id}/deactivate", headers=self._headers(self.token_ict_1_a))
        self.assertEqual(res1.status_code, 403)
        self.assertIn("Principal accounts cannot be deactivated", res1.get_json()["error"])

        # 2. Teacher targeting Principal
        res2 = self.client.post(f"/api/users/{self.user_principal_a.id}/deactivate", headers=self._headers(self.token_teacher_1_a))
        self.assertEqual(res2.status_code, 403)

        # 3. Peer Principal in foreign school targeting Principal A
        res3 = self.client.post(f"/api/users/{self.user_principal_a.id}/deactivate", headers=self._headers(self.token_principal_b))
        self.assertEqual(res3.status_code, 403)

        # 4. Self-deactivation by Principal is rejected with 400
        res4 = self.client.post(f"/api/users/{self.user_principal_a.id}/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res4.status_code, 400)
        self.assertIn("cannot deactivate their own account", res4.get_json()["error"])

    def test_13_ict_admin_cannot_deactivate_peer(self):
        """ICT_ADMIN cannot deactivate peer ICT_ADMIN in the same school (403 Forbidden)."""
        res = self.client.post(f"/api/users/{self.user_ict_2_a.id}/deactivate", headers=self._headers(self.token_ict_1_a))
        self.assertEqual(res.status_code, 403)
        self.assertIn("not authorized to deactivate", res.get_json()["error"])

    def test_14_ict_admin_can_deactivate_and_reactivate_teacher(self):
        """ICT_ADMIN can successfully deactivate and reactivate a TEACHER in their school."""
        # Deactivate
        res_deact = self.client.post(f"/api/users/{self.user_teacher_2_a.id}/deactivate", headers=self._headers(self.token_ict_1_a))
        self.assertEqual(res_deact.status_code, 200)
        self.assertFalse(res_deact.get_json()["is_active"])

        u = db.session.get(User, self.user_teacher_2_a.id)
        self.assertFalse(u.is_active)

        # Reactivate
        res_react = self.client.post(f"/api/users/{self.user_teacher_2_a.id}/reactivate", headers=self._headers(self.token_ict_1_a))
        self.assertEqual(res_react.status_code, 200)
        self.assertTrue(res_react.get_json()["is_active"])

        u = db.session.get(User, self.user_teacher_2_a.id)
        self.assertTrue(u.is_active)

    def test_15_principal_can_deactivate_and_reactivate_ict_admin(self):
        """Principal can deactivate and reactivate an ICT_ADMIN."""
        res_deact = self.client.post(f"/api/users/{self.user_ict_2_a.id}/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_deact.status_code, 200)
        self.assertFalse(res_deact.get_json()["is_active"])

        res_react = self.client.post(f"/api/users/{self.user_ict_2_a.id}/reactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_react.status_code, 200)
        self.assertTrue(res_react.get_json()["is_active"])

    # =========================================================================
    # 4. ASSIGNMENT CLOSURE & AUTHENTICATION ENFORCEMENT TESTS
    # =========================================================================

    def test_16_teacher_deactivation_closes_assignments_and_invalidates_session(self):
        """
        Deactivating a TEACHER:
        1. Immediately invalidates active JWT on next authenticated request (401).
        2. Soft-closes active SubjectTeacherAssignment (is_active=False).
        3. Soft-closes active FormTeacherAssignment (is_active=False).
        4. Preserves assignment records in DB.
        5. Allows a replacement teacher to be assigned to the vacated scope.
        6. Reactivating teacher restores account without auto-restoring assignments.
        """
        # Verify initial assignment active states
        sa_initial = db.session.get(SubjectTeacherAssignment, self.subj_assign.id)
        fa_initial = db.session.get(FormTeacherAssignment, self.form_assign.id)
        self.assertTrue(sa_initial.is_active)
        self.assertTrue(fa_initial.is_active)

        # Verify Teacher 1 token works before deactivation
        res_auth_before = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_auth_before.status_code, 200)

        # Deactivate Teacher 1 via Principal
        res_deact = self.client.post(
            f"/api/users/{self.user_teacher_1_a.id}/deactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_deact.status_code, 200)
        self.assertFalse(res_deact.get_json()["is_active"])

        # 1. Existing JWT is instantly rejected with 401
        res_auth_after = self.client.get(
            "/api/academic/teachers/me/assignments",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_auth_after.status_code, 401)

        # 2 & 3. Both assignments are soft-closed
        db.session.expire_all()
        sa_after = db.session.get(SubjectTeacherAssignment, self.subj_assign.id)
        fa_after = db.session.get(FormTeacherAssignment, self.form_assign.id)
        self.assertFalse(sa_after.is_active)
        self.assertFalse(fa_after.is_active)

        # 4. Rows remain in the database (not hard-deleted)
        self.assertIsNotNone(sa_after)
        self.assertIsNotNone(fa_after)

        # 5. Replacement Teacher (Teacher 2) can now be assigned to the vacated scope
        replacement_assign = SubjectTeacherService.assign_subject_teacher(
            calling_user=self.user_principal_a,
            teacher_id=self.user_teacher_2_a.id,
            subject_id=self.subject_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
        )
        self.created_subject_assignment_ids.append(replacement_assign.id)
        self.assertTrue(replacement_assign.is_active)
        self.assertEqual(replacement_assign.teacher_id, self.user_teacher_2_a.id)

        # 6. Reactivate Teacher 1
        res_react = self.client.post(
            f"/api/users/{self.user_teacher_1_a.id}/reactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_react.status_code, 200)
        self.assertTrue(res_react.get_json()["is_active"])

        # Verify former assignments were NOT auto-reactivated
        db.session.expire_all()
        sa_reactivated = db.session.get(SubjectTeacherAssignment, self.subj_assign.id)
        self.assertFalse(sa_reactivated.is_active)

        # Verify replacement teacher assignment remains active and undamaged
        rep_current = db.session.get(SubjectTeacherAssignment, replacement_assign.id)
        self.assertTrue(rep_current.is_active)
        self.assertEqual(rep_current.teacher_id, self.user_teacher_2_a.id)

    # =========================================================================
    # 5. REGRESSION TESTS
    # =========================================================================

    def test_17_staff_provisioning_endpoint_preserved(self):
        """POST /api/users still provisions new staff accounts properly."""
        payload = {
            "school_id": self.school_a.id,
            "role": "TEACHER",
            "full_name": "Newly Provisioned Teacher Staff LC",
            "email": "newly_prov_teacher_staff_lc@test.com",
            "phone": "08098887766",
            "password": "Password123!",
        }
        res = self.client.post("/api/users", headers=self._headers(self.token_principal_a), json=payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("id", data)
        self.created_user_ids.append(data["id"])
        self.assertEqual(data["full_name"], "Newly Provisioned Teacher Staff LC")
        self.assertEqual(data["role"], "TEACHER")
        self.assertTrue(data["is_active"])

    # =========================================================================
    # 6. IDEMPOTENCY & TRANSACTION ROLLBACK TESTS (CORRECTION A)
    # =========================================================================

    def test_18_idempotent_deactivation_of_already_inactive_staff(self):
        """
        Deactivating an already inactive eligible staff account succeeds idempotently
        without creating unnecessary changes.
        Authorization must not be bypassed by idempotency.
        """
        # Ensure Teacher 2 is inactive and has no active assignments
        StaffManagementService.deactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        active_subj_count = SubjectTeacherAssignment.query.filter_by(
            teacher_id=self.user_teacher_2_a.id, is_active=True
        ).count()
        active_form_count = FormTeacherAssignment.query.filter_by(
            teacher_id=self.user_teacher_2_a.id, is_active=True
        ).count()
        self.assertEqual(active_subj_count, 0)
        self.assertEqual(active_form_count, 0)

        # Service level: Repeated deactivation on inactive teacher with no active assignments
        user_deact = StaffManagementService.deactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        self.assertFalse(user_deact.is_active)

        # Database state remains inactive and assignments remain 0
        db.session.expire_all()
        u = db.session.get(User, self.user_teacher_2_a.id)
        self.assertFalse(u.is_active)
        self.assertEqual(
            SubjectTeacherAssignment.query.filter_by(teacher_id=self.user_teacher_2_a.id, is_active=True).count(), 0
        )

        # HTTP Endpoint level: Repeated deactivation returns 200 OK
        res2 = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/deactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 200)
        self.assertFalse(res2.get_json()["is_active"])

        # Unauthorized caller cannot use idempotency to bypass authorization checks
        res_unauth = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/deactivate",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_unauth.status_code, 403)

    def test_19_idempotent_reactivation_of_already_active_staff(self):
        """
        Reactivating an already active eligible staff account succeeds idempotently
        without creating unnecessary changes.
        Authorization must not be bypassed by idempotency.
        """
        # Ensure Teacher 2 is active
        res1 = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/reactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 200)

        # Service level: Repeated reactivation
        user_react = StaffManagementService.reactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        self.assertTrue(user_react.is_active)

        # Database state remains active
        db.session.expire_all()
        u = db.session.get(User, self.user_teacher_2_a.id)
        self.assertTrue(u.is_active)

        # HTTP Endpoint level: Repeated reactivation returns 200 OK
        res2 = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/reactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 200)
        self.assertTrue(res2.get_json()["is_active"])

        # Unauthorized caller cannot use idempotency to bypass authorization checks
        res_unauth = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/reactivate",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_unauth.status_code, 403)

    def test_20_repeated_deactivation_closes_stale_active_assignments(self):
        """
        If an already inactive Teacher has stale active assignments left behind,
        repeated deactivation safely sweeps and soft-closes them as part of the
        same transaction without deleting historical records.
        """
        # Ensure Teacher 2 is deactivated
        StaffManagementService.deactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )

        # Create a dedicated subject to avoid duplicate constraint on (teacher, subject, class, term)
        test_subj = Subject(
            school_id=self.school_a.id,
            name="Stale Sweep Subject",
            code="SSS-001",
        )
        db.session.add(test_subj)
        db.session.flush()
        self.created_subject_ids.append(test_subj.id)

        # Create a stale active assignment directly in DB
        stale_assign = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_2_a.id,
            subject_id=test_subj.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        )
        db.session.add(stale_assign)
        db.session.commit()
        self.created_subject_assignment_ids.append(stale_assign.id)
        self.assertTrue(stale_assign.is_active)

        # Re-invoke deactivation on the already inactive Teacher
        user_deact = StaffManagementService.deactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        self.assertFalse(user_deact.is_active)

        # Verify stale assignment was safely closed (is_active = False)
        db.session.expire_all()
        sa_closed = db.session.get(SubjectTeacherAssignment, stale_assign.id)
        self.assertIsNotNone(sa_closed)
        self.assertFalse(sa_closed.is_active)

    def test_21_reactivation_never_restores_historical_assignments(self):
        """
        Reactivating a staff account never restores historical or soft-closed assignments.
        Assignments must remain inactive until deliberately reassigned.
        """
        # Teacher 2 was deactivated and assignments soft-closed
        # Reactivate Teacher 2
        user_react = StaffManagementService.reactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        self.assertTrue(user_react.is_active)

        # Check all assignments belonging to Teacher 2
        db.session.expire_all()
        t2_assignments = SubjectTeacherAssignment.query.filter_by(
            teacher_id=self.user_teacher_2_a.id
        ).all()
        for assign in t2_assignments:
            self.assertFalse(assign.is_active)

    def test_22_failed_assignment_closure_rolls_back_transaction(self):
        """
        If assignment closure fails during staff deactivation, all changes
        must roll back atomically (user remains active, no partial state committed).
        """
        # Ensure Teacher 2 is currently active
        StaffManagementService.reactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        teacher_id = self.user_teacher_2_a.id
        u_initial = db.session.get(User, teacher_id)
        self.assertTrue(u_initial.is_active)

        with patch.object(
            SubjectTeacherService,
            "deactivate_all_assignments_for_teacher",
            side_effect=RuntimeError("Simulated assignment closure failure"),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                StaffManagementService.deactivate_staff(
                    calling_user=self.user_principal_a,
                    user_id=teacher_id,
                )
            self.assertIn("Simulated assignment closure failure", str(ctx.exception))

        # Verify rollback: user remains active in DB
        db.session.expire_all()
        u_after_rollback = db.session.get(User, teacher_id)
        self.assertTrue(u_after_rollback.is_active)

    def test_22b_failed_form_teacher_closure_rolls_back_user_and_subject_assignments(self):
        """
        If FormTeacherService.deactivate_all_assignments_for_teacher() raises an exception
        after subject-teacher cleanup has executed, the entire transaction rolls back:
        - The target user's original active status is restored.
        - The original active status of affected subject-teacher assignments is restored.
        - The original active status of affected form-teacher assignments is restored.
        """
        # Create a dedicated teacher in School A
        test_teacher = User(
            full_name="Rollback Form LC Teacher",
            email="rollback_form_staff_lc@test.com",
            phone="08099990098",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("RollbackPass123!"),
            is_active=True,
        )
        db.session.add(test_teacher)
        db.session.flush()
        self.created_user_ids.append(test_teacher.id)
        db.session.add(UserRole(user_id=test_teacher.id, role_id=self.role_teacher.id, school_id=self.school_a.id))

        # Create a dedicated subject and offering
        rollback_subj = Subject(
            school_id=self.school_a.id,
            name="Rollback Form Subject",
            code="RBF-001",
        )
        db.session.add(rollback_subj)
        db.session.flush()
        self.created_subject_ids.append(rollback_subj.id)

        rollback_offering = ClassSubjectOffering(
            school_class_id=self.class_a.id,
            subject_id=rollback_subj.id,
            academic_term_id=self.term_a.id,
            display_order=50,
            is_active=True,
        )
        db.session.add(rollback_offering)
        db.session.flush()
        self.created_offering_ids.append(rollback_offering.id)

        # Create active subject teacher assignment
        subj_assign = SubjectTeacherAssignment(
            teacher_id=test_teacher.id,
            subject_id=rollback_subj.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        )
        # Create active form teacher assignment
        form_assign = FormTeacherAssignment(
            teacher_id=test_teacher.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_portfolio=False,
            is_active=True,
        )
        db.session.add_all([subj_assign, form_assign])
        db.session.commit()
        self.created_subject_assignment_ids.append(subj_assign.id)
        self.created_form_assignment_ids.append(form_assign.id)

        self.assertTrue(test_teacher.is_active)
        self.assertTrue(subj_assign.is_active)
        self.assertTrue(form_assign.is_active)

        # Simulate exception in FormTeacherService after SubjectTeacherService has already executed
        with patch.object(
            FormTeacherService,
            "deactivate_all_assignments_for_teacher",
            side_effect=RuntimeError("Simulated form teacher closure failure"),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                StaffManagementService.deactivate_staff(
                    calling_user=self.user_principal_a,
                    user_id=test_teacher.id,
                )
            self.assertIn("Simulated form teacher closure failure", str(ctx.exception))

        # Verify atomic rollback:
        # 1. Target user's original active status is restored
        db.session.expire_all()
        u_after = db.session.get(User, test_teacher.id)
        self.assertTrue(u_after.is_active)

        # 2. Subject-teacher assignment's original active status is restored
        sa_after = db.session.get(SubjectTeacherAssignment, subj_assign.id)
        self.assertTrue(sa_after.is_active)

        # 3. Form-teacher assignment's original active status is restored
        fa_after = db.session.get(FormTeacherAssignment, form_assign.id)
        self.assertTrue(fa_after.is_active)

    def test_23_authorization_rejection_after_row_lock_rolls_back_deactivation(self):
        """
        Authorization rejection occurring after row locking in deactivate_staff()
        must cleanly roll back the session transaction, propagate the exception,
        and leave account and assignment state completely uncommitted.
        """
        # Ensure Teacher 2 is active
        StaffManagementService.reactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        teacher_id = self.user_teacher_2_a.id
        u_initial = db.session.get(User, teacher_id)
        self.assertTrue(u_initial.is_active)

        # Teacher 1 attempting to deactivate Teacher 2 (rejected by authorization check)
        with self.assertRaises(PermissionError) as ctx:
            StaffManagementService.deactivate_staff(
                calling_user=self.user_teacher_1_a,
                user_id=teacher_id,
            )
        self.assertIn("does not have permission to manage staff", str(ctx.exception))

        # Verify session state: transaction was rolled back, user remains active
        db.session.expire_all()
        u_after = db.session.get(User, teacher_id)
        self.assertTrue(u_after.is_active)

    def test_24_authorization_rejection_after_row_lock_rolls_back_reactivation(self):
        """
        Authorization rejection occurring after row locking in reactivate_staff()
        must cleanly roll back the session transaction, propagate the exception,
        and leave account and assignment state completely uncommitted.
        """
        # Ensure Teacher 2 is inactive
        StaffManagementService.deactivate_staff(
            calling_user=self.user_principal_a,
            user_id=self.user_teacher_2_a.id,
        )
        teacher_id = self.user_teacher_2_a.id
        u_initial = db.session.get(User, teacher_id)
        self.assertFalse(u_initial.is_active)

        # Teacher 1 attempting to reactivate Teacher 2 (rejected by authorization check)
        with self.assertRaises(PermissionError) as ctx:
            StaffManagementService.reactivate_staff(
                calling_user=self.user_teacher_1_a,
                user_id=teacher_id,
            )
        self.assertIn("does not have permission to manage staff", str(ctx.exception))

        # Verify session state: transaction was rolled back, user remains inactive
        db.session.expire_all()
        u_after = db.session.get(User, teacher_id)
        self.assertFalse(u_after.is_active)

    # =========================================================================
    # 7. ROUTE HARDENING & HTTP-LEVEL CONTRACT TESTS
    # =========================================================================

    def test_25_unauthenticated_requests_rejected_on_all_five_routes(self):
        """Unauthenticated requests (missing Bearer token) return 401 across all 5 staff management routes."""
        # 1. POST /api/users
        res_post = self.client.post("/api/users", json={})
        self.assertEqual(res_post.status_code, 401)
        self.assertIn("error", res_post.get_json())

        # 2. GET /api/users
        res_list = self.client.get("/api/users")
        self.assertEqual(res_list.status_code, 401)
        self.assertIn("error", res_list.get_json())

        # 3. GET /api/users/<id>
        res_get = self.client.get(f"/api/users/{self.user_teacher_1_a.id}")
        self.assertEqual(res_get.status_code, 401)
        self.assertIn("error", res_get.get_json())

        # 4. POST /api/users/<id>/deactivate
        res_deact = self.client.post(f"/api/users/{self.user_teacher_1_a.id}/deactivate")
        self.assertEqual(res_deact.status_code, 401)
        self.assertIn("error", res_deact.get_json())

        # 5. POST /api/users/<id>/reactivate
        res_react = self.client.post(f"/api/users/{self.user_teacher_1_a.id}/reactivate")
        self.assertEqual(res_react.status_code, 401)
        self.assertIn("error", res_react.get_json())

    def test_26_super_admin_listing_requires_school_id(self):
        """
        SUPER_ADMIN calling GET /api/users:
        - Without school_id query parameter returns 400 Bad Request.
        - With valid school_id query parameter returns 200 OK scoped to that school.
        """
        # Without school_id
        res_no_school = self.client.get("/api/users", headers=self._headers(self.token_super_admin))
        self.assertEqual(res_no_school.status_code, 400)
        self.assertIn("school_id is required", res_no_school.get_json()["error"])

        # With school_id
        res_with_school = self.client.get(
            f"/api/users?school_id={self.school_a.id}",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_with_school.status_code, 200)
        data = res_with_school.get_json()
        self.assertIsInstance(data, list)
        self.assertGreater(len(data), 0)
        for u in data:
            self.assertEqual(u["school_id"], self.school_a.id)

    def test_27_list_staff_query_filters_and_validation(self):
        """
        GET /api/users query parameter validation:
        - Disallowed query parameter returns 400.
        - Invalid school_id (non-integer or <= 0) returns 400.
        - Empty role parameter returns 400.
        - is_active='false' returns inactive staff.
        - is_active='all' returns active and inactive staff.
        - is_active='invalid' returns 400.
        """
        # Disallowed parameter
        res_disallowed = self.client.get(
            "/api/users?unexpected_param=test",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_disallowed.status_code, 400)
        self.assertIn("Invalid query parameters", res_disallowed.get_json()["error"])

        # Invalid school_id format
        for bad_school in ["notanint", "-1", "0", "abc"]:
            res_bad_school = self.client.get(
                f"/api/users?school_id={bad_school}",
                headers=self._headers(self.token_principal_a),
            )
            self.assertEqual(res_bad_school.status_code, 400)
            self.assertIn("Invalid value for school_id", res_bad_school.get_json()["error"])

        # Empty role parameter
        res_empty_role = self.client.get(
            "/api/users?role=",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_empty_role.status_code, 400)
        self.assertIn("Role parameter cannot be empty", res_empty_role.get_json()["error"])

        # Invalid is_active value
        res_bad_active = self.client.get(
            "/api/users?is_active=maybe",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_bad_active.status_code, 400)
        self.assertIn("Invalid value for is_active query parameter", res_bad_active.get_json()["error"])

        # is_active='all' vs is_active='false' vs is_active='true'
        res_all = self.client.get(
            "/api/users?is_active=all",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_all.status_code, 200)

        res_false = self.client.get(
            "/api/users?is_active=false",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_false.status_code, 200)
        for u in res_false.get_json():
            self.assertFalse(u["is_active"])

    def test_28_get_staff_rejects_query_parameters_and_body(self):
        """
        GET /api/users/<id> rejects query parameters and request bodies with 400 Bad Request,
        matching the existing API conventions across the codebase.
        """
        # Rejects query parameters
        res_params = self.client.get(
            f"/api/users/{self.user_teacher_1_a.id}?extra=1&foo=bar",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_params.status_code, 400)
        self.assertIn("Invalid query parameters", res_params.get_json()["error"])

        # Rejects request bodies
        res_body = self.client.get(
            f"/api/users/{self.user_teacher_1_a.id}",
            headers=self._headers(self.token_principal_a),
            data='{"illegal": "body"}',
        )
        self.assertEqual(res_body.status_code, 400)
        self.assertEqual(res_body.get_json()["error"], "Request body not allowed.")

    def test_29_multiple_roles_serialization(self):
        """
        A user with multiple roles (e.g. TEACHER + ICT_ADMIN) is serialized deterministically:
        - Primary `role` is the highest-priority authority role (ICT_ADMIN).
        - `roles` contains all assigned roles ordered by priority ([ICT_ADMIN, TEACHER]).
        """
        multi_user = User(
            full_name="Multi Role Staff LC",
            email="multi_role_staff_lc@test.com",
            phone="08099990099",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("MultiPass123!"),
            is_active=True,
        )
        db.session.add(multi_user)
        db.session.flush()
        self.created_user_ids.append(multi_user.id)
        # Deliberately insert TEACHER first so the database order has TEACHER before ICT_ADMIN
        db.session.add(UserRole(user_id=multi_user.id, role_id=self.role_teacher.id, school_id=self.school_a.id))
        db.session.add(UserRole(user_id=multi_user.id, role_id=self.role_ict_admin.id, school_id=self.school_a.id))
        db.session.commit()

        res = self.client.get(
            f"/api/users/{multi_user.id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["id"], multi_user.id)
        self.assertEqual(data["role"], "ICT_ADMIN")
        self.assertEqual(data["roles"], ["ICT_ADMIN", "TEACHER"])

    def test_30_lifecycle_actions_edge_cases(self):
        """
        HTTP-level tests for lifecycle actions (deactivate & reactivate):
        - Non-existent target ID returns 404.
        - Cross-school reactivation is denied with 403.
        - Teacher attempting reactivation is denied with 403.
        - Self-reactivation is rejected with 400.
        - Principal reactivation is rejected with 403.
        """
        # 1. Non-existent ID returns 404
        res_deact_404 = self.client.post("/api/users/999999/deactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_deact_404.status_code, 404)
        self.assertIn("User with ID 999999 not found", res_deact_404.get_json()["error"])

        res_react_404 = self.client.post("/api/users/999999/reactivate", headers=self._headers(self.token_principal_a))
        self.assertEqual(res_react_404.status_code, 404)
        self.assertIn("User with ID 999999 not found", res_react_404.get_json()["error"])

        # 2. Cross-school reactivation returns 403
        res_cross_react = self.client.post(
            f"/api/users/{self.user_teacher_1_b.id}/reactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_cross_react.status_code, 403)

        # 3. Teacher attempting reactivation returns 403
        res_teacher_react = self.client.post(
            f"/api/users/{self.user_teacher_2_a.id}/reactivate",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_teacher_react.status_code, 403)

        # 4. Self-reactivation returns 400
        res_self_react = self.client.post(
            f"/api/users/{self.user_principal_a.id}/reactivate",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_self_react.status_code, 400)
        self.assertIn("cannot reactivate their own account", res_self_react.get_json()["error"])

        # 5. Non-SUPER_ADMIN Principal reactivation returns 403
        res_princ_react = self.client.post(
            f"/api/users/{self.user_principal_a.id}/reactivate",
            headers=self._headers(self.token_ict_1_a),
        )
        self.assertEqual(res_princ_react.status_code, 403)
        self.assertIn("Principal accounts cannot be reactivated", res_princ_react.get_json()["error"])

        # Teacher attempting Principal reactivation returns 403
        res_teach_react = self.client.post(
            f"/api/users/{self.user_principal_a.id}/reactivate",
            headers=self._headers(self.token_teacher_1_a),
        )
        self.assertEqual(res_teach_react.status_code, 403)

    def test_31_role_serialization_scoping_invariants(self):
        """
        Verify strict role-scope invariants in serialize_user():
        1. A platform SUPER_ADMIN with a null-scoped SUPER_ADMIN assignment serializes correctly.
        2. A school-bound user cannot have SUPER_ADMIN exposed through an inconsistent role assignment.
        3. Roles assigned to another School are excluded.
        4. Valid multi-role staff serialize with the expected primary role and complete valid role list.
        """
        # 1. Platform SUPER_ADMIN with null-scoped SUPER_ADMIN assignment
        serialized_super = serialize_user(self.user_super_admin)
        self.assertEqual(serialized_super["role"], "SUPER_ADMIN")
        self.assertEqual(serialized_super["roles"], ["SUPER_ADMIN"])
        self.assertIsNone(serialized_super["school_id"])
        self.assertIsNone(serialized_super["school"])

        # 2. School-bound user with an inconsistent SUPER_ADMIN role assignment
        inconsistent_user = User(
            full_name="Inconsistent Role User Staff LC",
            email="inconsistent_role_staff_lc@test.com",
            phone="08099990088",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("InconsistentPass123!"),
            is_active=True,
        )
        db.session.add(inconsistent_user)
        db.session.flush()
        self.created_user_ids.append(inconsistent_user.id)
        # Add legitimate TEACHER role in School A
        db.session.add(UserRole(user_id=inconsistent_user.id, role_id=self.role_teacher.id, school_id=self.school_a.id))
        # Add inconsistent SUPER_ADMIN role assignments (both null-scoped and school-scoped)
        db.session.add(UserRole(user_id=inconsistent_user.id, role_id=self.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=inconsistent_user.id, role_id=self.role_super_admin.id, school_id=self.school_a.id))
        db.session.commit()

        # SUPER_ADMIN must be strictly excluded for school-bound user
        serialized_inconsistent = serialize_user(inconsistent_user)
        self.assertEqual(serialized_inconsistent["role"], "TEACHER")
        self.assertEqual(serialized_inconsistent["roles"], ["TEACHER"])
        self.assertNotIn("SUPER_ADMIN", serialized_inconsistent["roles"])

        # 3. Roles assigned to another school are excluded
        cross_school_role_user = User(
            full_name="Cross School Role User Staff LC",
            email="cross_school_role_staff_lc@test.com",
            phone="08099990077",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("CrossRolePass123!"),
            is_active=True,
        )
        db.session.add(cross_school_role_user)
        db.session.flush()
        self.created_user_ids.append(cross_school_role_user.id)
        # Legitimate TEACHER role in School A
        db.session.add(UserRole(user_id=cross_school_role_user.id, role_id=self.role_teacher.id, school_id=self.school_a.id))
        # Inconsistent ICT_ADMIN role assigned in School B
        db.session.add(UserRole(user_id=cross_school_role_user.id, role_id=self.role_ict_admin.id, school_id=self.school_b.id))
        db.session.commit()

        # School B role must be strictly excluded
        serialized_cross = serialize_user(cross_school_role_user)
        self.assertEqual(serialized_cross["role"], "TEACHER")
        self.assertEqual(serialized_cross["roles"], ["TEACHER"])
        self.assertNotIn("ICT_ADMIN", serialized_cross["roles"])

        # 4. Valid multi-role staff in own school serialize with expected primary role and full role list
        multi_staff_user = User(
            full_name="Multi Staff Invariant User Staff LC",
            email="multi_staff_inv_staff_lc@test.com",
            phone="08099990066",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("MultiStaffPass123!"),
            is_active=True,
        )
        db.session.add(multi_staff_user)
        db.session.flush()
        self.created_user_ids.append(multi_staff_user.id)
        # Add TEACHER first, then ICT_ADMIN
        db.session.add(UserRole(user_id=multi_staff_user.id, role_id=self.role_teacher.id, school_id=self.school_a.id))
        db.session.add(UserRole(user_id=multi_staff_user.id, role_id=self.role_ict_admin.id, school_id=self.school_a.id))
        db.session.commit()

        serialized_multi = serialize_user(multi_staff_user)
        self.assertEqual(serialized_multi["role"], "ICT_ADMIN")
        self.assertEqual(serialized_multi["roles"], ["ICT_ADMIN", "TEACHER"])

    def test_32_concurrent_assignment_activation_and_staff_deactivation_serialized(self):
        """
        Verify concurrency invariants between assignment activation and staff deactivation:
        Assignment creation or reactivation cannot leave an active assignment attached to
        an inactive teacher when racing with staff deactivation.

        Tested deterministically using two-session synchronization across both lock orderings:
        - Ordering A1: Deactivation locks User first -> Subject teacher assignment creation
          blocks on User row lock, unblocks after deactivation commits, observes is_active=False
          via populate_existing(), and is rejected with ValueError.
        - Ordering A2: Deactivation locks User first -> Form teacher assignment creation
          blocks on User row lock, unblocks after deactivation commits, observes is_active=False
          via populate_existing(), and is rejected with ValueError.
        - Ordering A3: Deactivation locks User first -> Subject teacher assignment reactivation
          blocks on User row lock, unblocks after deactivation commits, observes is_active=False
          via populate_existing(), and is rejected with ValueError.
        - Ordering B: Assignment activation locks User first -> Staff deactivation blocks on
          User row lock, unblocks after assignment commits, acquires User lock, sets is_active=False,
          and atomically sweeps/soft-closes the newly committed assignment.
        """
        # Create dedicated actors and structures in School A
        t_a1 = User(
            full_name="Conc Teacher A1 Staff LC",
            email="conc_t_a1_staff_lc@test.com",
            phone="08099990111",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("ConcPass123!"),
            is_active=True,
        )
        t_a2 = User(
            full_name="Conc Teacher A2 Staff LC",
            email="conc_t_a2_staff_lc@test.com",
            phone="08099990112",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("ConcPass123!"),
            is_active=True,
        )
        t_a3 = User(
            full_name="Conc Teacher A3 Staff LC",
            email="conc_t_a3_staff_lc@test.com",
            phone="08099990113",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("ConcPass123!"),
            is_active=True,
        )
        t_b = User(
            full_name="Conc Teacher B Staff LC",
            email="conc_t_b_staff_lc@test.com",
            phone="08099990114",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("ConcPass123!"),
            is_active=True,
        )
        test_users = [t_a1, t_a2, t_a3, t_b]
        db.session.add_all(test_users)
        db.session.flush()
        for u in test_users:
            self.created_user_ids.append(u.id)
            db.session.add(UserRole(user_id=u.id, role_id=self.role_teacher.id, school_id=self.school_a.id))

        # Create separate class for Form Teacher test to guarantee portfolio isolation
        class_form = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS 2",
            arm="ConcForm",
        )
        db.session.add(class_form)
        db.session.flush()
        self.created_class_ids.append(class_form.id)

        # Create subjects and offerings
        subj_a1 = Subject(school_id=self.school_a.id, name="Conc Subj A1", code="CS-A1")
        subj_a3 = Subject(school_id=self.school_a.id, name="Conc Subj A3", code="CS-A3")
        subj_b = Subject(school_id=self.school_a.id, name="Conc Subj B", code="CS-B")
        test_subjects = [subj_a1, subj_a3, subj_b]
        db.session.add_all(test_subjects)
        db.session.flush()
        for s in test_subjects:
            self.created_subject_ids.append(s.id)

        off_a1 = ClassSubjectOffering(
            school_class_id=self.class_a.id,
            subject_id=subj_a1.id,
            academic_term_id=self.term_a.id,
            display_order=60,
            is_active=True,
        )
        off_a3 = ClassSubjectOffering(
            school_class_id=self.class_a.id,
            subject_id=subj_a3.id,
            academic_term_id=self.term_a.id,
            display_order=61,
            is_active=True,
        )
        off_b = ClassSubjectOffering(
            school_class_id=self.class_a.id,
            subject_id=subj_b.id,
            academic_term_id=self.term_a.id,
            display_order=62,
            is_active=True,
        )
        test_offerings = [off_a1, off_a3, off_b]
        db.session.add_all(test_offerings)
        db.session.flush()
        for off in test_offerings:
            self.created_offering_ids.append(off.id)

        # Pre-create inactive assignment for A3 reactivation test
        assign_a3_inactive = SubjectTeacherAssignment(
            teacher_id=t_a3.id,
            subject_id=subj_a3.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=False,
        )
        db.session.add(assign_a3_inactive)
        db.session.commit()
        self.created_subject_assignment_ids.append(assign_a3_inactive.id)

        try:
            # ---------------------------------------------------------------------
            # A1: Subject Teacher Creation Race (Deactivation locks User first)
            # ---------------------------------------------------------------------
            ev_l1 = threading.Event()
            ev_c1 = threading.Event()
            orig_val_dir = StaffManagementService._validate_directional_authority

            def hook_dir_a1(caller, target_user, action_name):
                orig_val_dir(caller, target_user, action_name)
                if target_user.id == t_a1.id:
                    ev_l1.set()
                    ev_c1.wait(timeout=5)

            res_a1 = {}
            with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_dir_a1):
                def th_d1():
                    with self.app.app_context():
                        StaffManagementService.deactivate_staff(self.user_principal_a.id, t_a1.id)

                def th_a1():
                    with self.app.app_context():
                        ev_l1.wait(timeout=5)
                        try:
                            a = SubjectTeacherService.assign_subject_teacher(
                                calling_user=self.user_principal_a.id,
                                teacher_id=t_a1.id,
                                subject_id=subj_a1.id,
                                school_class_id=self.class_a.id,
                                academic_term_id=self.term_a.id,
                            )
                            res_a1["assignment_id"] = a.id
                            res_a1["success"] = True
                        except ValueError as e:
                            res_a1["error"] = str(e)

                t1 = threading.Thread(target=th_d1)
                t2 = threading.Thread(target=th_a1)
                t1.start()
                ev_l1.wait(timeout=5)
                t2.start()
                time.sleep(0.05)
                ev_c1.set()
                t1.join(timeout=5)
                t2.join(timeout=5)

            if "assignment_id" in res_a1:
                self.created_subject_assignment_ids.append(res_a1["assignment_id"])
            self.assertIn("inactive", res_a1.get("error", "").lower())
            db.session.expire_all()
            self.assertFalse(db.session.get(User, t_a1.id).is_active)
            self.assertEqual(
                SubjectTeacherAssignment.query.filter_by(teacher_id=t_a1.id, is_active=True).count(), 0
            )

            # ---------------------------------------------------------------------
            # A2: Form Teacher Creation Race (Deactivation locks User first)
            # ---------------------------------------------------------------------
            ev_l2 = threading.Event()
            ev_c2 = threading.Event()

            def hook_dir_a2(caller, target_user, action_name):
                orig_val_dir(caller, target_user, action_name)
                if target_user.id == t_a2.id:
                    ev_l2.set()
                    ev_c2.wait(timeout=5)

            res_a2 = {}
            with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_dir_a2):
                def th_d2():
                    with self.app.app_context():
                        StaffManagementService.deactivate_staff(self.user_principal_a.id, t_a2.id)

                def th_a2():
                    with self.app.app_context():
                        ev_l2.wait(timeout=5)
                        try:
                            fa = FormTeacherService.assign_form_teacher(
                                calling_user=self.user_principal_a.id,
                                teacher_id=t_a2.id,
                                school_class_id=class_form.id,
                                academic_term_id=self.term_a.id,
                                is_portfolio=True,
                            )
                            res_a2["assignment_id"] = fa.id
                            res_a2["success"] = True
                        except ValueError as e:
                            res_a2["error"] = str(e)

                t1 = threading.Thread(target=th_d2)
                t2 = threading.Thread(target=th_a2)
                t1.start()
                ev_l2.wait(timeout=5)
                t2.start()
                time.sleep(0.05)
                ev_c2.set()
                t1.join(timeout=5)
                t2.join(timeout=5)

            if "assignment_id" in res_a2:
                self.created_form_assignment_ids.append(res_a2["assignment_id"])
            self.assertIn("inactive", res_a2.get("error", "").lower())
            db.session.expire_all()
            self.assertFalse(db.session.get(User, t_a2.id).is_active)
            self.assertEqual(
                FormTeacherAssignment.query.filter_by(teacher_id=t_a2.id, is_active=True).count(), 0
            )

            # ---------------------------------------------------------------------
            # A3: Subject Teacher Reactivation Race (Deactivation locks User first)
            # ---------------------------------------------------------------------
            ev_l3 = threading.Event()
            ev_c3 = threading.Event()

            def hook_dir_a3(caller, target_user, action_name):
                orig_val_dir(caller, target_user, action_name)
                if target_user.id == t_a3.id:
                    ev_l3.set()
                    ev_c3.wait(timeout=5)

            res_a3 = {}
            with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_dir_a3):
                def th_d3():
                    with self.app.app_context():
                        StaffManagementService.deactivate_staff(self.user_principal_a.id, t_a3.id)

                def th_a3():
                    with self.app.app_context():
                        ev_l3.wait(timeout=5)
                        try:
                            # Reactivates assign_a3_inactive
                            a = SubjectTeacherService.assign_subject_teacher(
                                calling_user=self.user_principal_a.id,
                                teacher_id=t_a3.id,
                                subject_id=subj_a3.id,
                                school_class_id=self.class_a.id,
                                academic_term_id=self.term_a.id,
                            )
                            res_a3["assignment_id"] = a.id
                            res_a3["success"] = True
                        except ValueError as e:
                            res_a3["error"] = str(e)

                t1 = threading.Thread(target=th_d3)
                t2 = threading.Thread(target=th_a3)
                t1.start()
                ev_l3.wait(timeout=5)
                t2.start()
                time.sleep(0.05)
                ev_c3.set()
                t1.join(timeout=5)
                t2.join(timeout=5)

            self.assertIn("inactive", res_a3.get("error", "").lower())
            db.session.expire_all()
            self.assertFalse(db.session.get(User, t_a3.id).is_active)
            self.assertEqual(
                SubjectTeacherAssignment.query.filter_by(teacher_id=t_a3.id, is_active=True).count(), 0
            )
            a3_check = db.session.get(SubjectTeacherAssignment, assign_a3_inactive.id)
            self.assertFalse(a3_check.is_active)

            # ---------------------------------------------------------------------
            # B: Assignment Activation Locks User First -> Deactivation Blocks
            # ---------------------------------------------------------------------
            ev_lb = threading.Event()
            ev_cb = threading.Event()
            orig_val_teacher = SubjectTeacherService._validate_teacher

            def hook_val_teacher_b(teacher_id, school_id):
                u = orig_val_teacher(teacher_id, school_id)
                if teacher_id == t_b.id:
                    ev_lb.set()
                    ev_cb.wait(timeout=5)
                return u

            res_b_assign = {}
            res_b_deact = {}
            with patch.object(SubjectTeacherService, "_validate_teacher", side_effect=hook_val_teacher_b):
                def th_ab():
                    with self.app.app_context():
                        try:
                            a = SubjectTeacherService.assign_subject_teacher(
                                calling_user=self.user_principal_a.id,
                                teacher_id=t_b.id,
                                subject_id=subj_b.id,
                                school_class_id=self.class_a.id,
                                academic_term_id=self.term_a.id,
                            )
                            res_b_assign["assignment_id"] = a.id
                            res_b_assign["success"] = True
                        except Exception as e:
                            res_b_assign["error"] = str(e)

                def th_db():
                    with self.app.app_context():
                        ev_lb.wait(timeout=5)
                        try:
                            StaffManagementService.deactivate_staff(self.user_principal_a.id, t_b.id)
                            res_b_deact["success"] = True
                        except Exception as e:
                            res_b_deact["error"] = str(e)

                t1 = threading.Thread(target=th_ab)
                t2 = threading.Thread(target=th_db)
                t1.start()
                ev_lb.wait(timeout=5)
                t2.start()
                time.sleep(0.05)
                ev_cb.set()
                t1.join(timeout=5)
                t2.join(timeout=5)

            if "assignment_id" in res_b_assign:
                self.created_subject_assignment_ids.append(res_b_assign["assignment_id"])
            self.assertTrue(res_b_assign.get("success"), f"Assignment failed: {res_b_assign.get('error')}")
            self.assertTrue(res_b_deact.get("success"), f"Deactivation failed: {res_b_deact.get('error')}")

            db.session.expire_all()
            self.assertFalse(db.session.get(User, t_b.id).is_active)
            # The assignment committed by Thread 1 was atomically swept and soft-closed by Thread 2
            self.assertEqual(
                SubjectTeacherAssignment.query.filter_by(teacher_id=t_b.id, is_active=True).count(), 0
            )
            self.assertEqual(
                SubjectTeacherAssignment.query.filter_by(teacher_id=t_b.id).count(), 1
            )
        finally:
            db.session.rollback()

    # =========================================================================
    # 8. PRINCIPAL LIFECYCLE MANAGEMENT TESTS (SUPER_ADMIN-ONLY)
    # =========================================================================

    def test_33_super_admin_can_deactivate_and_reactivate_principal(self):
        """
        SUPER_ADMIN can deactivate and reactivate a Principal:
        1. SUPER_ADMIN successfully deactivates Principal (200 OK, is_active=False).
        2. Principal User.id, school_id, and role assignments remain intact.
        3. Deactivated Principal existing JWT is immediately rejected (401).
        4. Inactive Principal login fails with generic error (AuthService.authenticate_user).
        5. Idempotent deactivation on already inactive Principal succeeds (200 OK).
        6. SUPER_ADMIN successfully reactivates Principal (200 OK, is_active=True).
        7. Reactivated Principal can log in again and obtain valid token.
        8. Idempotent reactivation on already active Principal succeeds (200 OK).
        """
        principal_id = self.user_principal_a.id
        initial_user = db.session.get(User, principal_id)
        self.assertTrue(initial_user.is_active)

        # Verify Principal token works before deactivation
        res_auth_before = self.client.get(
            f"/api/users/{principal_id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_auth_before.status_code, 200)

        # 1. SUPER_ADMIN deactivates Principal
        res_deact = self.client.post(
            f"/api/users/{principal_id}/deactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_deact.status_code, 200)
        data_deact = res_deact.get_json()
        self.assertFalse(data_deact["is_active"])
        self.assertEqual(data_deact["id"], principal_id)
        self.assertEqual(data_deact["role"], "PRINCIPAL")
        self.assertEqual(data_deact["school_id"], self.school_a.id)

        # 2. Database verification: ID, school, and role assignments intact
        db.session.expire_all()
        u_db = db.session.get(User, principal_id)
        self.assertFalse(u_db.is_active)
        self.assertEqual(u_db.id, principal_id)
        self.assertEqual(u_db.school_id, self.school_a.id)
        roles = StaffManagementService.get_assigned_roles_for_user(u_db)
        self.assertIn("PRINCIPAL", roles)

        # 3. Existing JWT is immediately rejected with 401
        res_auth_after = self.client.get(
            f"/api/users/{principal_id}",
            headers=self._headers(self.token_principal_a),
        )
        self.assertEqual(res_auth_after.status_code, 401)

        # 4. Inactive Principal cannot log in
        with self.assertRaises(ValueError) as ctx:
            AuthService.authenticate_user(self.user_principal_a.email, self.test_password)
        self.assertIn("Invalid email or password", str(ctx.exception))

        # Inactive Principal context retrieval fails
        with self.assertRaises(ValueError) as ctx:
            AuthService.get_authenticated_user_context(principal_id)
        self.assertIn("inactive", str(ctx.exception).lower())

        # 5. Idempotent deactivation returns 200 OK
        res_deact_repeat = self.client.post(
            f"/api/users/{principal_id}/deactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_deact_repeat.status_code, 200)
        self.assertFalse(res_deact_repeat.get_json()["is_active"])

        # 6. SUPER_ADMIN reactivates Principal
        res_react = self.client.post(
            f"/api/users/{principal_id}/reactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_react.status_code, 200)
        data_react = res_react.get_json()
        self.assertTrue(data_react["is_active"])
        self.assertEqual(data_react["id"], principal_id)
        self.assertEqual(data_react["role"], "PRINCIPAL")

        # Database verification: active status restored
        db.session.expire_all()
        u_react = db.session.get(User, principal_id)
        self.assertTrue(u_react.is_active)

        # 7. Reactivated Principal can authenticate again
        user_auth = AuthService.authenticate_user(self.user_principal_a.email, self.test_password)
        self.assertEqual(user_auth.id, principal_id)
        new_token = AuthService.create_access_token(user_auth)
        res_auth_restored = self.client.get(
            f"/api/users/{principal_id}",
            headers=self._headers(new_token),
        )
        self.assertEqual(res_auth_restored.status_code, 200)
        # Update class token so subsequent tests retain valid authentication
        self.__class__.token_principal_a = new_token

        # 8. Idempotent reactivation returns 200 OK
        res_react_repeat = self.client.post(
            f"/api/users/{principal_id}/reactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(res_react_repeat.status_code, 200)
        self.assertTrue(res_react_repeat.get_json()["is_active"])

    def test_34_principal_deactivation_preserves_historical_records(self):
        """
        Deactivating and reactivating a Principal preserves historical records:
        - ResultComputationRun (computed_by, published_by, unlocked_by)
        - ScoreEntrySuspension (suspended_by, lifted_by)
        - ScratchCard (created_by)
        All foreign keys, timestamps, and attribution data remain intact.
        """
        # Create student for scratch card
        student = Student(
            school_id=self.school_a.id,
            registration_number="STU/HIST/001",
            surname="Historical",
            first_name="Student",
            gender="M",
            date_of_birth=date(2010, 1, 1),
            is_active=True,
        )
        db.session.add(student)
        db.session.flush()

        # 1. Historical ResultComputationRun
        hist_run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
            computation_version=99,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=False,
            divisor=1,
            student_count=0,
            computed_by=self.user_principal_a.id,
            published_by=self.user_principal_a.id,
            unlocked_by=self.user_principal_a.id,
            unlock_reason="Historical audit unlock",
        )

        # 2. Historical ScoreEntrySuspension (inactive, with lifted_by)
        now_ts = datetime.now(timezone.utc)
        hist_suspension = ScoreEntrySuspension(
            school_id=self.school_a.id,
            scope="GLOBAL",
            is_active=False,
            reason="Historical suspension reason",
            suspended_by=self.user_principal_a.id,
            suspended_at=now_ts,
            lifted_by=self.user_principal_a.id,
            lifted_at=now_ts,
        )

        # 3. Historical ScratchCard
        hist_card = ScratchCard(
            school_id=self.school_a.id,
            student_id=student.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            pin_hash="historical_pin_hash_123",
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint("123456789012"),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal_a.id,
        )

        db.session.add_all([hist_run, hist_suspension, hist_card])
        db.session.commit()

        run_id = hist_run.id
        susp_id = hist_suspension.id
        card_id = hist_card.id
        student_id = student.id

        try:
            # Verify initial attribution
            r0 = db.session.get(ResultComputationRun, run_id)
            self.assertEqual(r0.computed_by, self.user_principal_a.id)
            self.assertEqual(r0.published_by, self.user_principal_a.id)
            self.assertEqual(r0.unlocked_by, self.user_principal_a.id)

            s0 = db.session.get(ScoreEntrySuspension, susp_id)
            self.assertEqual(s0.suspended_by, self.user_principal_a.id)
            self.assertEqual(s0.lifted_by, self.user_principal_a.id)

            c0 = db.session.get(ScratchCard, card_id)
            self.assertEqual(c0.created_by, self.user_principal_a.id)

            # Deactivate Principal via SUPER_ADMIN
            StaffManagementService.deactivate_staff(
                calling_user=self.user_super_admin.id,
                user_id=self.user_principal_a.id,
            )

            # Verify all historical records remain completely intact while Principal is inactive
            db.session.expire_all()
            r1 = db.session.get(ResultComputationRun, run_id)
            self.assertIsNotNone(r1)
            self.assertEqual(r1.computed_by, self.user_principal_a.id)
            self.assertEqual(r1.published_by, self.user_principal_a.id)
            self.assertEqual(r1.unlocked_by, self.user_principal_a.id)
            self.assertEqual(r1.computed_by_user.id, self.user_principal_a.id)
            self.assertEqual(r1.computed_by_user.full_name, self.user_principal_a.full_name)

            s1 = db.session.get(ScoreEntrySuspension, susp_id)
            self.assertIsNotNone(s1)
            self.assertEqual(s1.suspended_by, self.user_principal_a.id)
            self.assertEqual(s1.lifted_by, self.user_principal_a.id)
            self.assertEqual(s1.suspended_by_user.id, self.user_principal_a.id)

            c1 = db.session.get(ScratchCard, card_id)
            self.assertIsNotNone(c1)
            self.assertEqual(c1.created_by, self.user_principal_a.id)
            self.assertEqual(c1.created_by_user.id, self.user_principal_a.id)

            # Reactivate Principal via SUPER_ADMIN
            StaffManagementService.reactivate_staff(
                calling_user=self.user_super_admin.id,
                user_id=self.user_principal_a.id,
            )

            # Verify all historical records remain completely intact after reactivation
            db.session.expire_all()
            r2 = db.session.get(ResultComputationRun, run_id)
            self.assertEqual(r2.computed_by, self.user_principal_a.id)
            s2 = db.session.get(ScoreEntrySuspension, susp_id)
            self.assertEqual(s2.suspended_by, self.user_principal_a.id)
            c2 = db.session.get(ScratchCard, card_id)
            self.assertEqual(c2.created_by, self.user_principal_a.id)
        finally:
            db.session.rollback()
            # Clean up the historical test records
            ScratchCard.query.filter_by(id=card_id).delete(synchronize_session=False)
            ScoreEntrySuspension.query.filter_by(id=susp_id).delete(synchronize_session=False)
            ResultComputationRun.query.filter_by(id=run_id).delete(synchronize_session=False)
            Student.query.filter_by(id=student_id).delete(synchronize_session=False)
            db.session.commit()
            # Ensure principal is active for any subsequent operations
            p = db.session.get(User, self.user_principal_a.id)
            if not p.is_active:
                p.is_active = True
                db.session.commit()

    def test_35_failed_principal_deactivation_rolls_back_atomically(self):
        """
        If a database exception occurs during Principal deactivation,
        the transaction rolls back atomically leaving the account active.
        """
        principal_id = self.user_principal_a.id
        u_before = db.session.get(User, principal_id)
        self.assertTrue(u_before.is_active)

        with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated DB commit error")):
            with self.assertRaises(RuntimeError) as ctx:
                StaffManagementService.deactivate_staff(
                    calling_user=self.user_super_admin.id,
                    user_id=principal_id,
                )
            self.assertIn("Simulated DB commit error", str(ctx.exception))

        # Verify rollback: user remains active in DB
        db.session.expire_all()
        u_after = db.session.get(User, principal_id)
        self.assertTrue(u_after.is_active)

    def test_36_dual_role_principal_teacher_deactivation_soft_closes_assignments(self):
        """
        A user holding both PRINCIPAL and TEACHER roles:
        - Deactivation by SUPER_ADMIN soft-closes active teaching assignments.
        - Deactivation sets user.is_active = False while preserving both roles.
        - User and assignment records are not physically deleted.
        - Reactivation restores user.is_active = True without auto-restoring assignments.
        """
        # Create dual-role user in School A
        dual_user = User(
            full_name="Dual Role Principal Teacher LC",
            email="dual_principal_teacher_lc@test.com",
            phone="08099990555",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("DualPass123!"),
            is_active=True,
        )
        db.session.add(dual_user)
        db.session.flush()
        self.created_user_ids.append(dual_user.id)

        # Assign both PRINCIPAL and TEACHER roles in School A
        db.session.add(UserRole(user_id=dual_user.id, role_id=self.role_principal.id, school_id=self.school_a.id))
        db.session.add(UserRole(user_id=dual_user.id, role_id=self.role_teacher.id, school_id=self.school_a.id))

        # Create dedicated subject and offering
        dual_subj = Subject(school_id=self.school_a.id, name="Dual Role Subject", code="DRS-001")
        db.session.add(dual_subj)
        db.session.flush()
        self.created_subject_ids.append(dual_subj.id)

        dual_offering = ClassSubjectOffering(
            school_class_id=self.class_a.id,
            subject_id=dual_subj.id,
            academic_term_id=self.term_a.id,
            display_order=75,
            is_active=True,
        )
        db.session.add(dual_offering)
        db.session.flush()
        self.created_offering_ids.append(dual_offering.id)

        # Create active subject teacher assignment
        s_assign = SubjectTeacherAssignment(
            teacher_id=dual_user.id,
            subject_id=dual_subj.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        )
        # Create active form teacher assignment
        f_assign = FormTeacherAssignment(
            teacher_id=dual_user.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_portfolio=False,
            is_active=True,
        )
        db.session.add_all([s_assign, f_assign])
        db.session.commit()
        self.created_subject_assignment_ids.append(s_assign.id)
        self.created_form_assignment_ids.append(f_assign.id)

        self.assertTrue(dual_user.is_active)
        self.assertTrue(s_assign.is_active)
        self.assertTrue(f_assign.is_active)

        # Non-SUPER_ADMIN callers cannot deactivate the dual-role Principal
        with self.assertRaises(PermissionError):
            StaffManagementService.deactivate_staff(
                calling_user=self.user_ict_1_a.id,
                user_id=dual_user.id,
            )

        # SUPER_ADMIN deactivates dual-role user
        deactivated = StaffManagementService.deactivate_staff(
            calling_user=self.user_super_admin.id,
            user_id=dual_user.id,
        )
        self.assertFalse(deactivated.is_active)

        # Verify assignments are soft-closed
        db.session.expire_all()
        sa_check = db.session.get(SubjectTeacherAssignment, s_assign.id)
        fa_check = db.session.get(FormTeacherAssignment, f_assign.id)
        self.assertFalse(sa_check.is_active)
        self.assertFalse(fa_check.is_active)

        # Verify roles remain intact
        roles = StaffManagementService.get_assigned_roles_for_user(dual_user)
        self.assertEqual(sorted(roles), ["PRINCIPAL", "TEACHER"])

        # SUPER_ADMIN reactivates dual-role user
        reactivated = StaffManagementService.reactivate_staff(
            calling_user=self.user_super_admin.id,
            user_id=dual_user.id,
        )
        self.assertTrue(reactivated.is_active)

        # Verify teaching assignments were NOT auto-restored
        db.session.expire_all()
        sa_react = db.session.get(SubjectTeacherAssignment, s_assign.id)
        fa_react = db.session.get(FormTeacherAssignment, f_assign.id)
        self.assertFalse(sa_react.is_active)
        self.assertFalse(fa_react.is_active)

