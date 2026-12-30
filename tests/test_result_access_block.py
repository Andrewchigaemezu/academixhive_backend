from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date
from decimal import Decimal
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestResultAccessBlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_res_block")

        cls.test_password = "BlockAccessPass123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure required permissions exist and are assigned to respective roles
        cls.created_rp_ids = []
        cls.created_perm_ids = []
        required_perms = {
            "block_result_access": [cls.role_principal, cls.role_ict_admin],
            "manage_result_computation": [cls.role_principal, cls.role_ict_admin],
            "publish_results": [cls.role_principal, cls.role_ict_admin],
            "unpublish_results": [cls.role_principal, cls.role_ict_admin],
            "view_results": [cls.role_principal, cls.role_ict_admin, cls.role_teacher],
        }

        for perm_name, roles in required_perms.items():
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=f"Test permission {perm_name}")
                db.session.add(perm)
                db.session.flush()
                cls.created_perm_ids.append(perm.id)
            for r in roles:
                rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first()
                if not rp:
                    new_rp = RolePermission(role_id=r.id, permission_id=perm.id)
                    db.session.add(new_rp)
                    db.session.flush()
                    cls.created_rp_ids.append(new_rp.id)

        # 2. Create platform SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Block Super Admin",
            email="super_admin_block@test.com",
            phone="08090001001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Block Access School A",
            email="block_access_a@test.com",
            phone="08091113333",
            address="1 Block Way, Lagos",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Block Access School B",
            email="block_access_b@test.com",
            phone="08094445555",
            address="2 Block Way, Abuja",
        )
        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound test users
        cls.user_principal_a = User(
            full_name="Block Principal A",
            email="principal_a_block@test.com",
            phone="08090001002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_a = User(
            full_name="Block ICT Admin A",
            email="ict_admin_a_block@test.com",
            phone="08090001003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="Block Teacher A",
            email="teacher_a_block@test.com",
            phone="08090001004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Block Principal B",
            email="principal_b_block@test.com",
            phone="08090001005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_b = User(
            full_name="Block ICT Admin B",
            email="ict_admin_b_block@test.com",
            phone="08090001006",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        school_users = [
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_a,
            cls.user_principal_b,
            cls.user_ict_admin_b,
        ]
        db.session.add_all(school_users)
        db.session.flush()
        all_users = [cls.user_super_admin] + school_users
        cls.created_user_ids = [u.id for u in all_users]

        # 4. User Role mappings
        user_roles = [
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
            UserRole(user_id=cls.user_ict_admin_b.id, role_id=cls.role_ict_admin.id, school_id=cls.school_b.id),
        ]
        db.session.add_all(user_roles)
        db.session.flush()

        # 5. JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
        cls.token_ict_admin_b = AuthService.create_access_token(user=cls.user_ict_admin_b)

        # 6. Academic Sessions & Terms
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 Session A",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 Session B",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.session_a, cls.session_b])
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Term 1 A",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="Term 1 B",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.term_b])
        db.session.flush()

        # 7. School Classes
        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS1",
            arm="A",
        )
        cls.class_b = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JSS1",
            arm="B",
        )
        db.session.add_all([cls.class_a, cls.class_b])
        db.session.flush()

        # 8. Result Configuration & Grading Bands
        config_a = SchoolResultConfiguration(
            school_id=cls.school_a.id,
            ca_weight=40,
            exam_weight=60,
        )
        config_b = SchoolResultConfiguration(
            school_id=cls.school_b.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add_all([config_a, config_b])

        bands_a = [
            ResultGradingBand(school_id=cls.school_a.id, min_score=70, max_score=100, grade="A", remark="Excellent", display_order=1),
            ResultGradingBand(school_id=cls.school_a.id, min_score=60, max_score=69, grade="B", remark="Very Good", display_order=2),
            ResultGradingBand(school_id=cls.school_a.id, min_score=50, max_score=59, grade="C", remark="Good", display_order=3),
            ResultGradingBand(school_id=cls.school_a.id, min_score=0, max_score=49, grade="F", remark="Fail", display_order=4),
        ]
        bands_b = [
            ResultGradingBand(school_id=cls.school_b.id, min_score=70, max_score=100, grade="A", remark="Excellent", display_order=1),
            ResultGradingBand(school_id=cls.school_b.id, min_score=0, max_score=69, grade="F", remark="Fail", display_order=2),
        ]
        db.session.add_all(bands_a + bands_b)
        db.session.flush()

        # 9. Subjects & Offerings
        cls.subject_math_a = Subject(school_id=cls.school_a.id, name="Mathematics A", code="MTH_A", is_active=True)
        cls.subject_eng_a = Subject(school_id=cls.school_a.id, name="English A", code="ENG_A", is_active=True)
        cls.subject_math_b = Subject(school_id=cls.school_b.id, name="Mathematics B", code="MTH_B", is_active=True)
        db.session.add_all([cls.subject_math_a, cls.subject_eng_a, cls.subject_math_b])
        db.session.flush()

        cls.offering_math_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subject_math_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_eng_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subject_eng_a.id,
            academic_term_id=cls.term_a.id,
            display_order=2,
            is_active=True,
        )
        cls.offering_math_b = ClassSubjectOffering(
            school_class_id=cls.class_b.id,
            subject_id=cls.subject_math_b.id,
            academic_term_id=cls.term_b.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([cls.offering_math_a, cls.offering_eng_a, cls.offering_math_b])
        db.session.flush()

        # 10. Students, Enrollments, Placements
        cls.student_a1 = Student(
            school_id=cls.school_a.id,
            registration_number="REG-BLK-001",
            first_name="Alice",
            surname="Ade",
            gender="Female",
            date_of_birth=date(2010, 5, 12),
            is_active=True,
        )
        cls.student_a2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG-BLK-002",
            first_name="Bob",
            surname="Balogun",
            gender="Male",
            date_of_birth=date(2010, 8, 20),
            is_active=True,
        )
        cls.student_a3 = Student(
            school_id=cls.school_a.id,
            registration_number="REG-BLK-003",
            first_name="Charlie",
            surname="Chukwu",
            gender="Male",
            date_of_birth=date(2010, 11, 15),
            is_active=True,
        )
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="REG-BLK-B01",
            first_name="David",
            surname="Danladi",
            gender="Male",
            date_of_birth=date(2010, 3, 25),
            is_active=True,
        )
        db.session.add_all([cls.student_a1, cls.student_a2, cls.student_a3, cls.student_b1])
        db.session.flush()

        cls.enr_a1 = StudentEnrollment(student_id=cls.student_a1.id, academic_session_id=cls.session_a.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_a2 = StudentEnrollment(student_id=cls.student_a2.id, academic_session_id=cls.session_a.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_a3 = StudentEnrollment(student_id=cls.student_a3.id, academic_session_id=cls.session_a.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_b1 = StudentEnrollment(student_id=cls.student_b1.id, academic_session_id=cls.session_b.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([cls.enr_a1, cls.enr_a2, cls.enr_a3, cls.enr_b1])
        db.session.flush()

        # Students 1 and 2 placed currently in Class A
        cls.place_a1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a1.id,
            school_class_id=cls.class_a.id,
            academic_term_id=cls.term_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_a2 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a2.id,
            school_class_id=cls.class_a.id,
            academic_term_id=cls.term_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_b1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_b1.id,
            school_class_id=cls.class_b.id,
            academic_term_id=cls.term_b.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.place_a1, cls.place_a2, cls.place_b1])
        db.session.flush()

        # Raw scores for Students A1 and A2
        db.session.add_all([
            StudentSubjectScore(student_id=cls.student_a1.id, class_subject_offering_id=cls.offering_math_a.id, ca_score=40, exam_score=45, entered_by=cls.user_principal_a.id),
            StudentSubjectScore(student_id=cls.student_a1.id, class_subject_offering_id=cls.offering_eng_a.id, ca_score=35, exam_score=40, entered_by=cls.user_principal_a.id),
            StudentSubjectScore(student_id=cls.student_a2.id, class_subject_offering_id=cls.offering_math_a.id, ca_score=30, exam_score=35, entered_by=cls.user_principal_a.id),
            StudentSubjectScore(student_id=cls.student_a2.id, class_subject_offering_id=cls.offering_eng_a.id, ca_score=30, exam_score=40, entered_by=cls.user_principal_a.id),
            StudentSubjectScore(student_id=cls.student_b1.id, class_subject_offering_id=cls.offering_math_b.id, ca_score=35, exam_score=40, entered_by=cls.user_principal_b.id),
        ])
        db.session.commit()

        # 11. Initial Computation Run for School A
        cls.initial_run_a = ResultComputationService.compute_results(
            calling_user=cls.user_principal_a,
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a.id,
            school_class_id=cls.class_a.id,
        )

        # Initial Computation Run for School B
        cls.initial_run_b = ResultComputationService.compute_results(
            calling_user=cls.user_principal_b,
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            academic_term_id=cls.term_b.id,
            school_class_id=cls.class_b.id,
        )

        cls.tr_a1 = StudentTermResult.query.filter_by(
            computation_run_id=cls.initial_run_a.id, student_id=cls.student_a1.id
        ).first()
        cls.tr_a2 = StudentTermResult.query.filter_by(
            computation_run_id=cls.initial_run_a.id, student_id=cls.student_a2.id
        ).first()
        cls.tr_b1 = StudentTermResult.query.filter_by(
            computation_run_id=cls.initial_run_b.id, student_id=cls.student_b1.id
        ).first()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _auth_header(self, token):
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # A. SERVICE-LEVEL AUTHORIZATION & FUNCTIONALITY TESTS
    # =========================================================================

    def test_01_principal_can_block_and_unblock_term_result(self):
        """Authorized PRINCIPAL can block and unblock a student's term result."""
        # Block
        updated = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=self.tr_a1.id,
            is_access_blocked=True,
        )
        self.assertTrue(updated.is_access_blocked)

        persisted = db.session.get(StudentTermResult, self.tr_a1.id)
        self.assertTrue(persisted.is_access_blocked)

        # Unblock
        updated_unblock = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=self.tr_a1.id,
            is_access_blocked=False,
        )
        self.assertFalse(updated_unblock.is_access_blocked)

        persisted = db.session.get(StudentTermResult, self.tr_a1.id)
        self.assertFalse(persisted.is_access_blocked)

    def test_02_ict_admin_can_block_and_unblock_term_result(self):
        """Authorized ICT_ADMIN can block and unblock a student's term result."""
        updated = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_ict_admin_a,
            term_result_id=self.tr_a2.id,
            is_access_blocked=True,
        )
        self.assertTrue(updated.is_access_blocked)

        persisted = db.session.get(StudentTermResult, self.tr_a2.id)
        self.assertTrue(persisted.is_access_blocked)

        # Reset back to False
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_ict_admin_a,
            term_result_id=self.tr_a2.id,
            is_access_blocked=False,
        )

    def test_03_super_admin_can_block_and_unblock_across_schools(self):
        """SUPER_ADMIN can block and unblock results across schools."""
        # School A
        res_a = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_a1.id,
            is_access_blocked=True,
        )
        self.assertTrue(res_a.is_access_blocked)

        # School B
        res_b = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_b1.id,
            is_access_blocked=True,
        )
        self.assertTrue(res_b.is_access_blocked)

        # Cleanup
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_a1.id,
            is_access_blocked=False,
        )
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_b1.id,
            is_access_blocked=False,
        )

    def test_04_super_admin_explicit_school_rules(self):
        """SUPER_ADMIN follows target-school matching when explicit school_id is supplied."""
        # Matching school_id succeeds
        res = ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_a1.id,
            is_access_blocked=True,
            school_id=self.school_a.id,
        )
        self.assertTrue(res.is_access_blocked)

        # Mismatched school_id raises PermissionError
        with self.assertRaises(PermissionError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_super_admin,
                term_result_id=self.tr_a1.id,
                is_access_blocked=False,
                school_id=self.school_b.id,
            )

        # Reset
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_super_admin,
            term_result_id=self.tr_a1.id,
            is_access_blocked=False,
        )

    def test_05_teacher_role_is_denied(self):
        """TEACHER role is denied permission to block or unblock results."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_teacher_a,
                term_result_id=self.tr_a1.id,
                is_access_blocked=True,
            )
        self.assertIn("block_result_access", str(ctx.exception))

    def test_06_cross_school_access_is_denied(self):
        """Cross-school attempts are rejected with PermissionError."""
        # Principal B attempts to block School A's result
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_b,
                term_result_id=self.tr_a1.id,
                is_access_blocked=True,
            )
        self.assertIn("User does not have permission to access resources from another school.", str(ctx.exception))

        # ICT Admin B attempts to block School A's result
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_ict_admin_b,
                term_result_id=self.tr_a1.id,
                is_access_blocked=True,
            )
        self.assertIn("User does not have permission to access resources from another school.", str(ctx.exception))

    def test_07_service_strict_type_and_input_validation(self):
        """Service strictly enforces boolean types and valid IDs."""
        # Non-boolean integers must not be accepted
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=self.tr_a1.id,
                is_access_blocked=1,
            )
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=self.tr_a1.id,
                is_access_blocked=0,
            )
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=self.tr_a1.id,
                is_access_blocked="true",
            )
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=self.tr_a1.id,
                is_access_blocked=None,
            )

        # Invalid term_result_id
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=0,
                is_access_blocked=True,
            )
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=-5,
                is_access_blocked=True,
            )
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=True,
                is_access_blocked=True,
            )

        # Nonexistent term_result_id
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=999999,
                is_access_blocked=True,
            )

    # =========================================================================
    # B. ROUTE-LEVEL TESTS (PATCH /api/results/term-results/<id>/access-block)
    # =========================================================================

    def test_08_route_unauthenticated_returns_401(self):
        """Unauthenticated requests return 401."""
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 401)

    def test_09_route_principal_can_block_and_unblock(self):
        """Authorized Principal can block and unblock via HTTP route."""
        # Block
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["id"], self.tr_a1.id)
        self.assertTrue(data["is_access_blocked"])

        # Unblock
        res_unblock = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": False},
        )
        self.assertEqual(res_unblock.status_code, 200)
        data_unblock = res_unblock.get_json()
        self.assertEqual(data_unblock["id"], self.tr_a1.id)
        self.assertFalse(data_unblock["is_access_blocked"])

    def test_10_route_ict_admin_can_block_and_unblock(self):
        """Authorized ICT Admin can block and unblock via HTTP route."""
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a2.id}/access-block",
            headers=self._auth_header(self.token_ict_admin_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["is_access_blocked"])

        # Reset
        res_reset = self.client.patch(
            f"/api/results/term-results/{self.tr_a2.id}/access-block",
            headers=self._auth_header(self.token_ict_admin_a),
            json={"is_access_blocked": False},
        )
        self.assertEqual(res_reset.status_code, 200)

    def test_11_route_super_admin_can_block_and_unblock(self):
        """SUPER_ADMIN can block via HTTP route."""
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_super_admin),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.get_json()["is_access_blocked"])

        # Reset
        res_reset = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_super_admin),
            json={"is_access_blocked": False},
        )
        self.assertEqual(res_reset.status_code, 200)

    def test_12_route_teacher_denied_returns_403(self):
        """Teacher role receives 403 Forbidden."""
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_teacher_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_13_route_cross_school_denied_returns_403(self):
        """Cross-school request receives 403 Forbidden without leaking resource details."""
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_b),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_14_route_request_validation(self):
        """Route rejects missing fields, unknown fields, non-booleans, query parameters, etc."""
        # Query parameters rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block?extra=param",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

        # Missing request body
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

        # Empty JSON object
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("is_access_blocked is required", res.get_json()["error"])

        # Unknown extra fields
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": True, "extra_field": "hack"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed", res.get_json()["error"])

        # Integer 1 rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": 1},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("must be a boolean", res.get_json()["error"])

        # Integer 0 rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": 0},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("must be a boolean", res.get_json()["error"])

        # String "true" rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": "true"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("must be a boolean", res.get_json()["error"])

        # Null rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": None},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("must be a boolean", res.get_json()["error"])

        # Non-object JSON (array) rejected
        res = self.client.patch(
            f"/api/results/term-results/{self.tr_a1.id}/access-block",
            headers=self._auth_header(self.token_principal_a),
            json=[True],
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", res.get_json()["error"])

        # Nonexistent term_result_id rejected
        res = self.client.patch(
            "/api/results/term-results/999999/access-block",
            headers=self._auth_header(self.token_principal_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("not found", res.get_json()["error"])

    # =========================================================================
    # C. RECALCULATION & BLOCK PRESERVATION TESTS
    # =========================================================================

    def test_15_recomputation_preserves_block_from_immediate_predecessor(self):
        """
        Recomputing preserves a block from the immediately preceding active run.
        Student A1 is blocked; Student A2 is unblocked.
        Upon recomputation:
        - Student A1 remains blocked.
        - Student A2 remains unblocked.
        - Old active run is superseded.
        """
        # Unlock the current active run
        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=self.initial_run_a.id,
            unlock_reason="Unlocking for grade corrections",
        )

        # Block Student A1, leave Student A2 unblocked
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=self.tr_a1.id,
            is_access_blocked=True,
        )
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=self.tr_a2.id,
            is_access_blocked=False,
        )

        # Recompute results
        new_run = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )

        self.assertEqual(new_run.status, ResultComputationRun.STATUS_COMPUTED)
        self.assertTrue(new_run.is_active)
        self.assertEqual(new_run.computation_version, 2)

        # Predecessor run must now be SUPERSEDED and inactive
        old_run = db.session.get(ResultComputationRun, self.initial_run_a.id)
        self.assertEqual(old_run.status, ResultComputationRun.STATUS_SUPERSEDED)
        self.assertFalse(old_run.is_active)

        # Check preserved results in new_run
        new_tr_a1 = StudentTermResult.query.filter_by(
            computation_run_id=new_run.id, student_id=self.student_a1.id
        ).first()
        new_tr_a2 = StudentTermResult.query.filter_by(
            computation_run_id=new_run.id, student_id=self.student_a2.id
        ).first()

        self.assertIsNotNone(new_tr_a1)
        self.assertIsNotNone(new_tr_a2)
        self.assertTrue(new_tr_a1.is_access_blocked, "Student A1 block must be preserved as True.")
        self.assertFalse(new_tr_a2.is_access_blocked, "Student A2 status must be preserved as False.")

    def test_16_recomputation_preserves_explicitly_cleared_block(self):
        """
        Recomputing preserves an explicitly cleared block rather than restoring an older historical block.
        """
        # Get active run
        active_run = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()

        # Unlock the run
        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=active_run.id,
            unlock_reason="Unlocking to clear block and recompute",
        )

        active_tr_a1 = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a1.id
        ).first()

        # Explicitly unblock Student A1
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=active_tr_a1.id,
            is_access_blocked=False,
        )

        # Recompute
        run_v3 = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )
        self.assertEqual(run_v3.computation_version, 3)

        # In run_v3, Student A1 must remain unblocked (False)
        v3_tr_a1 = StudentTermResult.query.filter_by(
            computation_run_id=run_v3.id, student_id=self.student_a1.id
        ).first()
        self.assertFalse(v3_tr_a1.is_access_blocked, "Explicitly cleared block must remain False, not restored from v1.")

    def test_17_multiple_students_handled_independently(self):
        """Multiple students' block statuses are preserved independently during recomputation."""
        active_run = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()

        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=active_run.id,
            unlock_reason="Testing independent block states",
        )

        tr1 = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a1.id
        ).first()
        tr2 = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a2.id
        ).first()

        # Set tr1=False, tr2=True
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=tr1.id,
            is_access_blocked=False,
        )
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=tr2.id,
            is_access_blocked=True,
        )

        run_next = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )

        next_tr1 = StudentTermResult.query.filter_by(
            computation_run_id=run_next.id, student_id=self.student_a1.id
        ).first()
        next_tr2 = StudentTermResult.query.filter_by(
            computation_run_id=run_next.id, student_id=self.student_a2.id
        ).first()

        self.assertFalse(next_tr1.is_access_blocked)
        self.assertTrue(next_tr2.is_access_blocked)

    def test_18_new_student_without_predecessor_defaults_to_false(self):
        """A student with no matching result in predecessor run safely defaults to is_access_blocked=False."""
        active_run = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()

        ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=active_run.id,
            unlock_reason="Enrolling student 3",
        )

        # Place Student A3 in the class
        place_a3 = StudentTermPlacement(
            student_enrollment_id=self.enr_a3.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(place_a3)
        db.session.add_all([
            StudentSubjectScore(student_id=self.student_a3.id, class_subject_offering_id=self.offering_math_a.id, ca_score=35, exam_score=40, entered_by=self.user_principal_a.id),
            StudentSubjectScore(student_id=self.student_a3.id, class_subject_offering_id=self.offering_eng_a.id, ca_score=35, exam_score=40, entered_by=self.user_principal_a.id),
        ])
        db.session.commit()

        run_with_a3 = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a.id,
        )

        tr_a3 = StudentTermResult.query.filter_by(
            computation_run_id=run_with_a3.id, student_id=self.student_a3.id
        ).first()
        self.assertIsNotNone(tr_a3)
        self.assertFalse(tr_a3.is_access_blocked, "New student with no predecessor result must default to False.")

    def test_19_transaction_rollback_on_failure(self):
        """Failures roll back cleanly without leaving partial changes."""
        active_run = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()

        tr = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a1.id
        ).first()
        initial_val = tr.is_access_blocked

        # Attempt invalid update
        with self.assertRaises(ValueError):
            ResultComputationService.set_term_result_access_block(
                calling_user=self.user_principal_a,
                term_result_id=tr.id,
                is_access_blocked="not_a_bool",
            )

        db.session.expire_all()
        refreshed = db.session.get(StudentTermResult, tr.id)
        self.assertEqual(refreshed.is_access_blocked, initial_val)

    def test_20_route_get_results_exposes_is_access_blocked(self):
        """GET /api/results/runs/<run_id>/students exposes is_access_blocked on each serialized result."""
        active_run = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        ).first()

        # Set Student A1 blocked, Student A2 unblocked
        tr1 = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a1.id
        ).first()
        tr2 = StudentTermResult.query.filter_by(
            computation_run_id=active_run.id, student_id=self.student_a2.id
        ).first()

        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=tr1.id,
            is_access_blocked=True,
        )
        ResultComputationService.set_term_result_access_block(
            calling_user=self.user_principal_a,
            term_result_id=tr2.id,
            is_access_blocked=False,
        )

        # Restricted access-block listing succeeds even before Scratch Cards exist
        res_restricted = self.client.get(
            f"/api/results/runs/{active_run.id}/access-block-students",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_restricted.status_code, 200)
        restricted_data = res_restricted.get_json()
        self.assertEqual(set(restricted_data.keys()), {"students"})
        for item in restricted_data["students"]:
            self.assertEqual(
                set(item.keys()),
                {"student_term_result_id", "student_id", "name", "registration_number", "is_access_blocked"},
            )
        restricted_by_sid = {s["student_id"]: s for s in restricted_data["students"]}
        self.assertEqual(restricted_by_sid[self.student_a1.id]["student_term_result_id"], tr1.id)
        self.assertEqual(restricted_by_sid[self.student_a1.id]["name"], "Ade Alice")
        self.assertTrue(restricted_by_sid[self.student_a1.id]["is_access_blocked"])
        self.assertFalse(restricted_by_sid[self.student_a2.id]["is_access_blocked"])

        # Protected /students endpoint enforces complete Scratch Card coverage until cards exist
        res_blocked_cov = self.client.get(
            f"/api/results/runs/{active_run.id}/students",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_blocked_cov.status_code, 403)
        self.assertEqual(res_blocked_cov.get_json()["code"], "SCRATCH_CARD_COVERAGE_INCOMPLETE")

        run_student_ids = [
            row[0]
            for row in db.session.query(StudentTermResult.student_id)
            .filter_by(computation_run_id=active_run.id)
            .all()
        ]
        for stu_id in run_student_ids:
            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=stu_id,
                school_class_id=self.class_a.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))
        db.session.commit()

        res = self.client.get(
            f"/api/results/runs/{active_run.id}/students",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("results", data)
        self.assertTrue(len(data["results"]) >= 2)

        results_by_student_id = {r["student_id"]: r for r in data["results"]}
        self.assertIn(self.student_a1.id, results_by_student_id)
        self.assertIn(self.student_a2.id, results_by_student_id)
        self.assertTrue(results_by_student_id[self.student_a1.id]["is_access_blocked"])
        self.assertFalse(results_by_student_id[self.student_a2.id]["is_access_blocked"])


if __name__ == "__main__":
    unittest.main()
