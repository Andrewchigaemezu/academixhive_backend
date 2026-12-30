from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from contextlib import contextmanager
from datetime import date
from decimal import Decimal
from werkzeug.security import generate_password_hash
from sqlalchemy import text

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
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
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole

from app.services.academic.student_service import StudentService
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.academic.student_subject_score_history_service import StudentSubjectScoreHistoryService
from app.services.academic.teacher_service import TeacherService
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.staff_provisioning_service import StaffProvisioningService
from app.services.auth.staff_management_service import StaffManagementService
from app.services.result.master_sheet_service import MasterSheetService
from app.services.result.psychomotor_skill_service import PsychomotorSkillService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.result_configuration_service import ResultConfigurationService
from app.services.result.scratch_card_service import ScratchCardService
from app.services.result.student_psychomotor_evaluation_service import StudentPsychomotorEvaluationService


@contextmanager
def without_role_permission(role_name: str, permission_name: str):
    """
    Context manager that temporarily removes a RolePermission mapping in test isolation.
    Commits the deletion so that internal service rollbacks do not inadvertently
    restore the mapping mid-test. On exit, reliably restores the mapping and commits.
    """
    role = Role.query.filter_by(name=role_name).first()
    perm = Permission.query.filter_by(name=permission_name).first()
    if not role or not perm:
        raise RuntimeError(f"Role '{role_name}' or Permission '{permission_name}' not found.")

    existing_rp = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first()
    saved_id = existing_rp.id if existing_rp else None

    RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).delete(synchronize_session=False)
    db.session.commit()
    try:
        yield
    finally:
        try:
            db.session.rollback()
        except Exception:
            pass
        existing = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first()
        if not existing:
            if saved_id is not None:
                db.session.execute(
                    text("INSERT INTO role_permissions (id, role_id, permission_id) VALUES (:id, :role_id, :permission_id)"),
                    {"id": saved_id, "role_id": role.id, "permission_id": perm.id}
                )
            else:
                db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))
            db.session.commit()


@contextmanager
def with_role_permission(role_name: str, permission_name: str):
    """
    Context manager that temporarily adds a RolePermission mapping in test isolation.
    Commits the addition so internal service rollbacks do not affect it.
    On exit, safely removes the mapping and commits.
    """
    role = Role.query.filter_by(name=role_name).first()
    perm = Permission.query.filter_by(name=permission_name).first()
    if not role or not perm:
        raise RuntimeError(f"Role '{role_name}' or Permission '{permission_name}' not found.")

    already_exists = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first() is not None
    if not already_exists:
        rp = RolePermission(role_id=role.id, permission_id=perm.id)
        db.session.add(rp)
        db.session.commit()
    try:
        yield
    finally:
        try:
            db.session.rollback()
        except Exception:
            pass
        if not already_exists:
            RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).delete(synchronize_session=False)
            db.session.commit()


class TestSuperAdminRBACExplicit(unittest.TestCase):
    """
    Comprehensive service-level test suite proving:
    1. Authoritative explicit RBAC enforcement for the 13 approved SUPER_ADMIN permissions.
    2. Missing-mapping denial for each permission via test isolation.
    3. Scope resolution, explicit school_id requirement for platform callers, and tenant isolation.
    4. Preservation of intentional restrictions (no score entry, no psychomotor entry).
    """

    @classmethod
    def _cleanup_test_data(cls):
        try:
            db.session.rollback()
        except Exception:
            pass

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sa_rbac")

        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = "test_secret_hmac_key_min_32_bytes_long_12345!"

        cls._cleanup_test_data()

        cls.test_password = "SecureTestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles missing in test database.")

        # 2. Create Super Admin owner and isolated test schools
        cls.user_super_admin = User(
            full_name="RBAC Super Admin",
            email="superadmin_rbac@test.com",
            phone="08099111001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="RBAC Test School Alpha",
            email="rbac_alpha@test.com",
            phone="08099000001",
            address="1 Alpha Way",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="RBAC Test School Beta",
            email="rbac_beta@test.com",
            phone="08099000002",
            address="2 Beta Way",
        )

        # 3. Create school-bound test users
        # Principal A (School Alpha)
        cls.user_principal_a = User(
            full_name="RBAC Principal Alpha",
            email="principal_alpha_rbac@test.com",
            phone="08099111002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Principal B (School Beta)
        cls.user_principal_b = User(
            full_name="RBAC Principal Beta",
            email="principal_beta_rbac@test.com",
            phone="08099111003",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Teacher A (School Alpha)
        cls.user_teacher_a = User(
            full_name="RBAC Teacher Alpha",
            email="teacher_alpha_rbac@test.com",
            phone="08099111004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # ICT Admin A (School Alpha)
        cls.user_ict_a = User(
            full_name="RBAC ICT Admin Alpha",
            email="ict_alpha_rbac@test.com",
            phone="08099111005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_principal_a, cls.user_principal_b, cls.user_teacher_a, cls.user_ict_a])
        db.session.flush()

        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))
        db.session.flush()

        # 4. Academic Structure for School Alpha
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 RBAC Alpha Session",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 20),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_a)
        db.session.flush()

        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 1",
            arm="Alpha",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 1",
            arm="Beta",
        )
        # Additional transfer classes with no computation run
        cls.class_a_transfer_src = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 2",
            arm="Gold",
        )
        cls.class_a_transfer_dst = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 2",
            arm="Silver",
        )

        cls.subject_a = Subject(
            school_id=cls.school_a.id,
            name="Mathematics Alpha",
            code="MTH-A",
            is_active=True,
        )
        db.session.add_all([cls.class_a1, cls.class_a2, cls.class_a_transfer_src, cls.class_a_transfer_dst, cls.subject_a])
        db.session.flush()

        cls.offering_a = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_a)
        db.session.flush()

        # Form Teacher & Subject Teacher assignments
        db.session.add(
            FormTeacherAssignment(
                teacher_id=cls.user_teacher_a.id,
                school_class_id=cls.class_a1.id,
                academic_term_id=cls.term_a.id,
                is_active=True,
            )
        )
        db.session.add(
            SubjectTeacherAssignment(
                teacher_id=cls.user_teacher_a.id,
                subject_id=cls.subject_a.id,
                school_class_id=cls.class_a1.id,
                academic_term_id=cls.term_a.id,
                is_active=True,
            )
        )

        # Student in School Alpha
        cls.student_a = Student(
            school_id=cls.school_a.id,
            registration_number="REG-A-001",
            surname="Okonkwo",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2012, 1, 1),
            is_active=True,
        )
        # Dedicated student for transfer test
        cls.student_a_transfer = Student(
            school_id=cls.school_a.id,
            registration_number="REG-A-002-TRF",
            surname="Adeyemi",
            first_name="Tunde",
            gender="Male",
            date_of_birth=date(2012, 5, 5),
            is_active=True,
        )
        db.session.add_all([cls.student_a, cls.student_a_transfer])
        db.session.flush()

        cls.enrollment_a = StudentEnrollment(
            student_id=cls.student_a.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        cls.enrollment_a_transfer = StudentEnrollment(
            student_id=cls.student_a_transfer.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        db.session.add_all([cls.enrollment_a, cls.enrollment_a_transfer])
        db.session.flush()

        cls.placement_a = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a.id,
            placement_date=date(2026, 9, 1),
            is_current=True,
        )
        cls.placement_a_transfer = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_a_transfer.id,
            school_class_id=cls.class_a_transfer_src.id,
            academic_term_id=cls.term_a.id,
            placement_date=date(2026, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.placement_a, cls.placement_a_transfer])
        db.session.flush()

        # Score in School Alpha
        cls.score_a = StudentSubjectScore(
            class_subject_offering_id=cls.offering_a.id,
            student_id=cls.student_a.id,
            ca_score=33,
            exam_score=45,
            entered_by=cls.user_teacher_a.id,
        )
        db.session.add(cls.score_a)
        db.session.flush()

        # Audit record
        db.session.add(
            StudentSubjectScoreAudit(
                school_id=cls.school_a.id,
                student_subject_score_id=cls.score_a.id,
                student_id=cls.student_a.id,
                class_subject_offering_id=cls.offering_a.id,
                action=StudentSubjectScoreAudit.ACTION_CREATE,
                new_ca_score=33,
                new_exam_score=45,
                changed_by=cls.user_teacher_a.id,
            )
        )

        # Result Configuration & Grading Bands for School Alpha
        cls.config_a = SchoolResultConfiguration(
            school_id=cls.school_a.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add(cls.config_a)

        cls.bands_a = [
            ResultGradingBand(
                school_id=cls.school_a.id,
                grade="A",
                min_score=70,
                max_score=100,
                remark="Excellent",
                display_order=1,
            ),
            ResultGradingBand(
                school_id=cls.school_a.id,
                grade="B",
                min_score=60,
                max_score=69,
                remark="Very Good",
                display_order=2,
            ),
            ResultGradingBand(
                school_id=cls.school_a.id,
                grade="C",
                min_score=50,
                max_score=59,
                remark="Good",
                display_order=3,
            ),
            ResultGradingBand(
                school_id=cls.school_a.id,
                grade="F",
                min_score=0,
                max_score=49,
                remark="Fail",
                display_order=4,
            ),
        ]
        db.session.add_all(cls.bands_a)
        db.session.flush()

        # Psychomotor Skill in School Alpha
        cls.skill_a = PsychomotorSkill(
            school_id=cls.school_a.id,
            name="Handwriting Alpha",
            is_active=True,
        )
        db.session.add(cls.skill_a)

        # Computation Run in School Alpha (COMPUTED status) with persisted grading scale snapshots
        cls.run_a = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a.id,
            school_class_id=cls.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=cls.user_principal_a.id,
        )
        db.session.add(cls.run_a)
        db.session.flush()

        db.session.add_all([
            ResultComputationRunGradingBand(
                computation_run_id=cls.run_a.id,
                source_grading_band_id=band.id,
                grade=band.grade,
                min_score=band.min_score,
                max_score=band.max_score,
                remark=band.remark,
                display_order=band.display_order,
            )
            for band in cls.bands_a
        ])

        # 5. Academic Structure for School Beta (for tenant isolation tests)
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 RBAC Beta Session",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 20),
            is_active=True,
        )
        db.session.add(cls.session_b)
        db.session.flush()

        cls.term_b = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_b)
        db.session.flush()

        cls.class_b1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JS 1",
            arm="Alpha",
        )
        cls.class_b2 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JS 1",
            arm="Beta",
        )
        cls.subject_b = Subject(
            school_id=cls.school_b.id,
            name="Mathematics Beta",
            code="MTH-B",
            is_active=True,
        )
        db.session.add_all([cls.class_b1, cls.class_b2, cls.subject_b])
        db.session.flush()

        cls.offering_b = ClassSubjectOffering(
            school_class_id=cls.class_b1.id,
            subject_id=cls.subject_b.id,
            academic_term_id=cls.term_b.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_b)
        db.session.flush()

        cls.student_b = Student(
            school_id=cls.school_b.id,
            registration_number="REG-B-001",
            surname="Musa",
            first_name="Ibrahim",
            gender="Male",
            date_of_birth=date(2012, 2, 2),
            is_active=True,
        )
        db.session.add(cls.student_b)
        db.session.flush()

        cls.enrollment_b = StudentEnrollment(
            student_id=cls.student_b.id,
            academic_session_id=cls.session_b.id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        db.session.add(cls.enrollment_b)
        db.session.flush()

        cls.placement_b = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_b.id,
            school_class_id=cls.class_b1.id,
            academic_term_id=cls.term_b.id,
            placement_date=date(2026, 9, 1),
            is_current=True,
        )
        db.session.add(cls.placement_b)
        db.session.flush()

        cls.score_b = StudentSubjectScore(
            class_subject_offering_id=cls.offering_b.id,
            student_id=cls.student_b.id,
            ca_score=38,
            exam_score=48,
            entered_by=cls.user_principal_b.id,
        )
        db.session.add(cls.score_b)
        db.session.flush()

        db.session.add(
            StudentSubjectScoreAudit(
                school_id=cls.school_b.id,
                student_subject_score_id=cls.score_b.id,
                student_id=cls.student_b.id,
                class_subject_offering_id=cls.offering_b.id,
                action=StudentSubjectScoreAudit.ACTION_CREATE,
                new_ca_score=38,
                new_exam_score=48,
                changed_by=cls.user_principal_b.id,
            )
        )

        cls.config_b = SchoolResultConfiguration(
            school_id=cls.school_b.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add(cls.config_b)

        cls.skill_b = PsychomotorSkill(
            school_id=cls.school_b.id,
            name="Handwriting Beta",
            is_active=True,
        )
        db.session.add(cls.skill_b)

        cls.run_b = ResultComputationRun(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            academic_term_id=cls.term_b.id,
            school_class_id=cls.class_b1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=cls.user_principal_b.id,
        )
        db.session.add(cls.run_b)

        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    # =========================================================================
    # 1. create_students
    # =========================================================================
    def test_01_create_students(self):
        """1. create_students: Super Admin succeeds with mapping, denied without mapping, rejects missing scope, tenant isolation."""
        # A. Positive: Super Admin succeeds with explicit school_id
        student = StudentService.create_student(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            registration_number="REG-A-TEST-01",
            surname="Eze",
            first_name="Emeka",
            other_name=None,
            gender="Male",
            date_of_birth=date(2012, 1, 1),
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a1.id,
        )
        self.assertIsNotNone(student.id)
        self.assertEqual(student.school_id, self.school_a.id)

        # B. Negative: Super Admin denied when create_students mapping is absent
        with without_role_permission("SUPER_ADMIN", "create_students"):
            with self.assertRaises(PermissionError):
                StudentService.create_student(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    registration_number="REG-A-DENIED-01",
                    surname="Denied",
                    first_name="User",
                    other_name=None,
                    gender="Male",
                    date_of_birth=date(2012, 1, 1),
                    academic_session_id=self.session_a.id,
                    academic_term_id=self.term_a.id,
                    school_class_id=self.class_a1.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            StudentService.create_student(
                calling_user=self.user_super_admin,
                school_id=None,
                registration_number="REG-A-NOSCH",
                surname="NoSchool",
                first_name="User",
                other_name=None,
                gender="Male",
                date_of_birth=date(2012, 1, 1),
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a.id,
                school_class_id=self.class_a1.id,
            )

        # D. Tenant isolation: Principal Alpha cannot create student in School Beta
        with self.assertRaises(PermissionError):
            StudentService.create_student(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
                registration_number="REG-B-CROSS-01",
                surname="Cross",
                first_name="Student",
                other_name=None,
                gender="Female",
                date_of_birth=date(2012, 1, 1),
                academic_session_id=self.session_b.id,
                academic_term_id=self.term_b.id,
                school_class_id=self.class_b1.id,
            )

    # =========================================================================
    # 2. view_students
    # =========================================================================
    def test_02_view_students(self):
        """2. view_students: Super Admin succeeds with mapping, denied without mapping, rejects missing scope, tenant isolation."""
        # A. Positive: Super Admin lists students with explicit school_id and gets student
        students = StudentService.list_students(calling_user=self.user_super_admin, school_id=self.school_a.id)
        self.assertIsInstance(students, list)
        self.assertTrue(len(students) >= 1)

        s = StudentService.get_student(calling_user=self.user_super_admin, student_id=self.student_a.id)
        self.assertEqual(s.id, self.student_a.id)

        # B. Negative: Super Admin denied when view_students mapping is absent
        with without_role_permission("SUPER_ADMIN", "view_students"):
            with self.assertRaises(PermissionError):
                StudentService.list_students(calling_user=self.user_super_admin, school_id=self.school_a.id)
            with self.assertRaises(PermissionError):
                StudentService.get_student(calling_user=self.user_super_admin, student_id=self.student_a.id)

        # C. Missing context: Super Admin list_students without school_id rejected
        with self.assertRaises(ValueError):
            StudentService.list_students(calling_user=self.user_super_admin, school_id=None)

        # D. Tenant isolation: Principal Alpha cannot list or view School Beta students
        with self.assertRaises(PermissionError):
            StudentService.list_students(calling_user=self.user_principal_a, school_id=self.school_b.id)
        with self.assertRaises(PermissionError):
            StudentService.get_student(calling_user=self.user_principal_a, student_id=self.student_b.id)

    # =========================================================================
    # 3. edit_students
    # =========================================================================
    def test_03_edit_students(self):
        """3. edit_students: Super Admin succeeds with mapping, denied without mapping, tenant isolation."""
        # A. Positive: Super Admin updates student
        updated = StudentService.update_student(
            calling_user=self.user_super_admin,
            student_id=self.student_a.id,
            surname="Okonkwo-Updated",
        )
        self.assertEqual(updated.surname, "Okonkwo-Updated")

        # B. Negative: Super Admin denied when edit_students mapping is absent
        with without_role_permission("SUPER_ADMIN", "edit_students"):
            with self.assertRaises(PermissionError):
                StudentService.update_student(
                    calling_user=self.user_super_admin,
                    student_id=self.student_a.id,
                    surname="DeniedSurname",
                )

        # C. Tenant isolation: Principal Alpha cannot edit student in School Beta
        with self.assertRaises(PermissionError):
            StudentService.update_student(
                calling_user=self.user_principal_a,
                student_id=self.student_b.id,
                surname="CrossEdit",
            )

    # =========================================================================
    # 4. move_students
    # =========================================================================
    def test_04_move_students(self):
        """4. move_students: Super Admin succeeds with mapping, denied without mapping, tenant isolation."""
        # A. Positive: Super Admin transfers student within School Alpha
        transfer_res = StudentPlacementService.bulk_transfer_students(
            calling_user=self.user_super_admin,
            source_academic_session_id=self.session_a.id,
            source_academic_term_id=self.term_a.id,
            source_school_class_id=self.class_a_transfer_src.id,
            destination_academic_session_id=self.session_a.id,
            destination_academic_term_id=self.term_a.id,
            destination_school_class_id=self.class_a_transfer_dst.id,
            student_ids=[self.student_a_transfer.id],
            confirm_score_deletion=True,
        )
        self.assertEqual(transfer_res["students_processed"], 1)

        # B. Negative: Super Admin denied when move_students mapping is absent
        with without_role_permission("SUPER_ADMIN", "move_students"):
            with self.assertRaises(PermissionError):
                StudentPlacementService.bulk_transfer_students(
                    calling_user=self.user_super_admin,
                    source_academic_session_id=self.session_a.id,
                    source_academic_term_id=self.term_a.id,
                    source_school_class_id=self.class_a_transfer_dst.id,
                    destination_academic_session_id=self.session_a.id,
                    destination_academic_term_id=self.term_a.id,
                    destination_school_class_id=self.class_a_transfer_src.id,
                    student_ids=[self.student_a_transfer.id],
                    confirm_score_deletion=True,
                )

        # C. Tenant isolation: Principal Alpha cannot transfer students in School Beta
        with self.assertRaises(PermissionError):
            StudentPlacementService.bulk_transfer_students(
                calling_user=self.user_principal_a,
                source_academic_session_id=self.session_b.id,
                source_academic_term_id=self.term_b.id,
                source_school_class_id=self.class_b1.id,
                destination_academic_session_id=self.session_b.id,
                destination_academic_term_id=self.term_b.id,
                destination_school_class_id=self.class_b2.id,
                student_ids=[self.student_b.id],
            )

    # =========================================================================
    # 5. view_score_sheets
    # =========================================================================
    def test_05_view_score_sheets(self):
        """5. view_score_sheets: Super Admin succeeds with mapping, denied without mapping, rejects missing scope, tenant isolation."""
        # A. Positive: Super Admin views scores list and score sheet
        scores = StudentSubjectScoreService.list_scores(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_a1.id,
        )
        self.assertIsInstance(scores, list)

        sheet = StudentSubjectScoreService.get_score_sheet(
            calling_user=self.user_super_admin,
            class_subject_offering_id=self.offering_a.id,
        )
        self.assertIn("students", sheet)

        # B. Negative: Super Admin denied when view_score_sheets mapping is absent
        with without_role_permission("SUPER_ADMIN", "view_score_sheets"):
            with self.assertRaises(PermissionError):
                StudentSubjectScoreService.list_scores(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    academic_term_id=self.term_a.id,
                    school_class_id=self.class_a1.id,
                )
            with self.assertRaises(PermissionError):
                StudentSubjectScoreService.get_score_sheet(
                    calling_user=self.user_super_admin,
                    class_subject_offering_id=self.offering_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.list_scores(
                calling_user=self.user_super_admin,
                school_id=None,
                academic_term_id=self.term_a.id,
                school_class_id=self.class_a1.id,
            )

        # D. Tenant isolation: Principal Alpha cannot view score sheet in School Beta
        with self.assertRaises(PermissionError):
            StudentSubjectScoreService.list_scores(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
                academic_term_id=self.term_b.id,
                school_class_id=self.class_b1.id,
            )
        with self.assertRaises(PermissionError):
            StudentSubjectScoreService.get_score_sheet(
                calling_user=self.user_principal_a,
                class_subject_offering_id=self.offering_b.id,
            )

    # =========================================================================
    # 6. view_score_history
    # =========================================================================
    def test_06_view_score_history(self):
        """6. view_score_history: Super Admin succeeds with mapping, denied without mapping, rejects missing scope, tenant isolation."""
        # A. Positive: Super Admin views score history
        history = StudentSubjectScoreHistoryService.get_score_history(
            calling_user=self.user_super_admin,
            score_id=self.score_a.id,
            school_id=self.school_a.id,
        )
        self.assertIsInstance(history, list)

        # B. Negative: Super Admin denied when view_score_history mapping is absent
        with without_role_permission("SUPER_ADMIN", "view_score_history"):
            with self.assertRaises(PermissionError):
                StudentSubjectScoreHistoryService.get_score_history(
                    calling_user=self.user_super_admin,
                    score_id=self.score_a.id,
                    school_id=self.school_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            StudentSubjectScoreHistoryService.get_score_history(
                calling_user=self.user_super_admin,
                score_id=self.score_a.id,
                school_id=None,
            )

        # D. Tenant isolation: Principal Alpha cannot view score history for School B
        with self.assertRaises(PermissionError):
            StudentSubjectScoreHistoryService.get_score_history(
                calling_user=self.user_principal_a,
                score_id=self.score_b.id,
                school_id=self.school_b.id,
            )

    # =========================================================================
    # 7. manage_result_computation
    # =========================================================================
    def test_07_manage_result_computation(self):
        """7. manage_result_computation: Super Admin unlocks and computes with mapping, denied without mapping, tenant isolation."""
        run_a = db.session.get(ResultComputationRun, self.run_a.id)
        run_a.status = ResultComputationRun.STATUS_COMPUTED
        run_a.is_active = True
        db.session.commit()

        # A. Positive: Super Admin unlocks run
        unlocked_run = ResultComputationService.unlock_run(
            calling_user=self.user_super_admin,
            run_id=self.run_a.id,
            unlock_reason="Administrative review",
        )
        self.assertEqual(unlocked_run.status, ResultComputationRun.STATUS_UNLOCKED)

        # Re-set to COMPUTED to test negative unlock and compute
        run_a = db.session.get(ResultComputationRun, self.run_a.id)
        run_a.status = ResultComputationRun.STATUS_COMPUTED
        run_a.is_active = True
        db.session.commit()

        # B. Negative: Super Admin denied when manage_result_computation mapping is absent
        with without_role_permission("SUPER_ADMIN", "manage_result_computation"):
            with self.assertRaises(PermissionError):
                ResultComputationService.unlock_run(
                    calling_user=self.user_super_admin,
                    run_id=self.run_a.id,
                    unlock_reason="Denied unlock",
                )
            with self.assertRaises(PermissionError):
                ResultComputationService.compute_results(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    academic_session_id=self.session_a.id,
                    academic_term_id=self.term_a.id,
                    school_class_id=self.class_a1.id,
                )

        # C. Tenant isolation: Principal Alpha cannot unlock run for School Beta
        with self.assertRaises(PermissionError):
            ResultComputationService.unlock_run(
                calling_user=self.user_principal_a,
                run_id=self.run_b.id,
                unlock_reason="Cross school attempt",
            )

    # =========================================================================
    # 8. view_results
    # =========================================================================
    def test_08_view_results(self):
        """8. view_results: Super Admin views results with mapping, denied without mapping, rejects missing scope, tenant isolation."""
        # A. Positive: Super Admin lists runs and gets run
        runs = ResultComputationService.list_runs(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertIsInstance(runs, list)

        run = ResultComputationService.get_run(
            calling_user=self.user_super_admin,
            run_id=self.run_a.id,
        )
        self.assertEqual(run.id, self.run_a.id)

        # B. Negative: Super Admin denied when view_results mapping is absent
        with without_role_permission("SUPER_ADMIN", "view_results"):
            with self.assertRaises(PermissionError):
                ResultComputationService.list_runs(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )
            with self.assertRaises(PermissionError):
                ResultComputationService.get_run(
                    calling_user=self.user_super_admin,
                    run_id=self.run_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id for list_runs
        with self.assertRaises(ValueError):
            ResultComputationService.list_runs(
                calling_user=self.user_super_admin,
                school_id=None,
            )

        # D. Tenant isolation: Principal Alpha cannot view run in School Beta
        with self.assertRaises(PermissionError):
            ResultComputationService.get_run(
                calling_user=self.user_principal_a,
                run_id=self.run_b.id,
            )

    # =========================================================================
    # 9. publish_results
    # =========================================================================
    def test_09_publish_results(self):
        """9. publish_results: Super Admin publishes with mapping, denied without mapping, tenant isolation."""
        # Reset run_a to COMPUTED state
        run_a = db.session.get(ResultComputationRun, self.run_a.id)
        run_a.status = ResultComputationRun.STATUS_COMPUTED
        run_a.is_active = True
        db.session.commit()

        # A. Negative when mapping is absent
        with without_role_permission("SUPER_ADMIN", "publish_results"):
            with self.assertRaises(PermissionError):
                ResultComputationService.publish_run(
                    calling_user=self.user_super_admin,
                    run_id=self.run_a.id,
                )

        # B. Positive: Super Admin publishes run
        pub_run = ResultComputationService.publish_run(
            calling_user=self.user_super_admin,
            run_id=self.run_a.id,
        )
        self.assertEqual(pub_run.status, ResultComputationRun.STATUS_PUBLISHED)

        # C. Tenant isolation: Principal Alpha cannot publish run for School Beta
        with self.assertRaises(PermissionError):
            ResultComputationService.publish_run(
                calling_user=self.user_principal_a,
                run_id=self.run_b.id,
            )

    # =========================================================================
    # 10. unpublish_results
    # =========================================================================
    def test_10_unpublish_results(self):
        """10. unpublish_results: Super Admin unpublishes with mapping, denied without mapping, tenant isolation."""
        # Ensure run_a is PUBLISHED
        run_a = db.session.get(ResultComputationRun, self.run_a.id)
        run_a.status = ResultComputationRun.STATUS_PUBLISHED
        run_a.is_active = True
        db.session.commit()

        # A. Negative when mapping is absent
        with without_role_permission("SUPER_ADMIN", "unpublish_results"):
            with self.assertRaises(PermissionError):
                ResultComputationService.unpublish_run(
                    calling_user=self.user_super_admin,
                    run_id=self.run_a.id,
                )

        # B. Positive: Super Admin unpublishes run
        unpub_run = ResultComputationService.unpublish_run(
            calling_user=self.user_super_admin,
            run_id=self.run_a.id,
        )
        self.assertEqual(unpub_run.status, ResultComputationRun.STATUS_COMPUTED)

        # C. Tenant isolation: Principal Alpha cannot unpublish run for School Beta
        with self.assertRaises(PermissionError):
            ResultComputationService.unpublish_run(
                calling_user=self.user_principal_a,
                run_id=self.run_b.id,
            )

    # =========================================================================
    # 11. print_scratch_cards (SUPER_ADMIN-only)
    # =========================================================================
    def test_11_print_scratch_cards(self):
        """11. print_scratch_cards: Owning platform SUPER_ADMIN only; PRINCIPAL, ICT_ADMIN, TEACHER, non-owner denied."""
        # A. Positive: Owning platform SUPER_ADMIN generates and lists cards
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
        )
        self.assertIsNotNone(card.id)
        self.assertEqual(card.school_class_id, self.class_a1.id)
        self.assertEqual(len(pin), 12)

        cards = ScratchCardService.list_scratch_cards(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertIsInstance(cards, list)
        self.assertTrue(len(cards) >= 1)

        # B. Negative: Super Admin denied when print_scratch_cards mapping is absent
        with without_role_permission("SUPER_ADMIN", "print_scratch_cards"):
            with self.assertRaises(PermissionError):
                ScratchCardService.generate_scratch_card(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    student_id=self.student_a.id,
                    academic_session_id=self.session_a.id,
                    academic_term_id=self.term_a.id,
                )
            with self.assertRaises(PermissionError):
                ScratchCardService.list_scratch_cards(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            ScratchCardService.list_scratch_cards(
                calling_user=self.user_super_admin,
                school_id=None,
            )

        # D. School-bound roles (PRINCIPAL, ICT_ADMIN, TEACHER) unconditionally denied
        for staff_user in (self.user_principal_a, self.user_ict_a, self.user_teacher_a):
            with self.assertRaises(PermissionError):
                ScratchCardService.generate_scratch_card(
                    calling_user=staff_user,
                    school_id=self.school_a.id,
                    student_id=self.student_a.id,
                    academic_session_id=self.session_a.id,
                    academic_term_id=self.term_a.id,
                )
            with self.assertRaises(PermissionError):
                ScratchCardService.list_scratch_cards(
                    calling_user=staff_user,
                    school_id=self.school_a.id,
                )

        # E. Cross-school tenant isolation: Principal Alpha denied for School Beta
        with self.assertRaises(PermissionError):
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
                student_id=self.student_b.id,
                academic_session_id=self.session_b.id,
                academic_term_id=self.term_b.id,
            )

    # =========================================================================
    # 12. manage_result_settings
    # =========================================================================
    def test_12_manage_result_settings(self):
        """12. manage_result_settings: Super Admin configures settings with mapping, denied without mapping, tenant isolation."""
        # A. Positive: Super Admin gets configuration
        config, bands = ResultConfigurationService.get_result_configuration(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertIsNotNone(config)
        self.assertEqual(config.school_id, self.school_a.id)
        self.assertTrue(len(bands) >= 1)

        # B. Negative: Super Admin denied when manage_result_settings mapping is absent
        with without_role_permission("SUPER_ADMIN", "manage_result_settings"):
            with self.assertRaises(PermissionError):
                ResultConfigurationService.get_result_configuration(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            ResultConfigurationService.get_result_configuration(
                calling_user=self.user_super_admin,
                school_id=None,
            )

        # D. Tenant isolation: Principal Alpha cannot get config for School Beta
        with self.assertRaises(PermissionError):
            ResultConfigurationService.get_result_configuration(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
            )

    # =========================================================================
    # 13. manage_psychomotor_skills
    # =========================================================================
    def test_13_manage_psychomotor_skills(self):
        """13. manage_psychomotor_skills: Super Admin manages skills with mapping, denied without mapping, tenant isolation."""
        # A. Positive: Super Admin creates, lists, updates, and deletes skill
        skill = PsychomotorSkillService.create_psychomotor_skill(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            name="Agility Test",
        )
        self.assertIsNotNone(skill.id)

        skills = PsychomotorSkillService.list_psychomotor_skills(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertTrue(any(s.name == "Agility Test" for s in skills))

        updated_skill = PsychomotorSkillService.update_psychomotor_skill(
            calling_user=self.user_super_admin,
            skill_id=skill.id,
            name="Agility Test Updated",
        )
        self.assertEqual(updated_skill.name, "Agility Test Updated")

        deleted = PsychomotorSkillService.delete_psychomotor_skill(
            calling_user=self.user_super_admin,
            skill_id=skill.id,
        )
        self.assertTrue(deleted)

        # B. Negative: Super Admin denied when manage_psychomotor_skills mapping is absent
        with without_role_permission("SUPER_ADMIN", "manage_psychomotor_skills"):
            with self.assertRaises(PermissionError):
                PsychomotorSkillService.create_psychomotor_skill(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    name="Denied Skill",
                )
            with self.assertRaises(PermissionError):
                PsychomotorSkillService.list_psychomotor_skills(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            PsychomotorSkillService.create_psychomotor_skill(
                calling_user=self.user_super_admin,
                school_id=None,
                name="No School Skill",
            )

        # D. Tenant isolation: Principal Alpha cannot manage skills for School Beta
        with self.assertRaises(PermissionError):
            PsychomotorSkillService.create_psychomotor_skill(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
                name="Cross School Skill",
            )

    # =========================================================================
    # 14. Intentional Business Restrictions
    # =========================================================================
    def test_14_intentional_business_restrictions_preserved(self):
        """Intentional restrictions: Super Admin cannot enter subject scores or psychomotor evaluations, unassigned perms return False."""
        # A. Super Admin cannot enter subject scores (requires teacher assignment and role)
        with self.assertRaises(PermissionError):
            StudentSubjectScoreService.create_score(
                calling_user=self.user_super_admin,
                student_id=self.student_a.id,
                class_subject_offering_id=self.offering_a.id,
                ca_score=20,
                exam_score=30,
            )

        # B. Super Admin cannot enter student psychomotor evaluations
        with self.assertRaises(PermissionError):
            StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                calling_user=self.user_super_admin,
                school_id=self.school_a.id,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a.id,
            )

        with self.assertRaises(PermissionError):
            StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                calling_user=self.user_super_admin,
                school_id=self.school_a.id,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a.id,
                evaluations=[{"student_id": self.student_a.id, "ratings": {self.skill_a.id: 3}}],
            )

        # C. Intentional unassigned permissions return False for Super Admin
        excluded_perms = [
            "enter_scores",
            "edit_scores",
            "enter_psychomotor_scores",
            "submit_exemption_request",
            "submit_wallet_funding_request",
            "view_own_bonus",
        ]
        for perm in excluded_perms:
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    user=self.user_super_admin,
                    permission_name=perm,
                    school_id=self.school_a.id,
                ),
                f"Super Admin should NOT have permission '{perm}'",
            )

    # =========================================================================
    # 15. assign_subject_teachers (TeacherService)
    # =========================================================================
    def test_15_assign_subject_teachers(self):
        """15. assign_subject_teachers: Super Admin succeeds with mapping, denied without mapping, rejects invalid school, teacher role check."""
        # A. Positive: Super Admin lists teachers for School Alpha
        teachers = TeacherService.list_teachers(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
        )
        self.assertIsInstance(teachers, list)
        self.assertTrue(any(t.id == self.user_teacher_a.id for t in teachers))

        teacher = TeacherService.get_teacher(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            teacher_id=self.user_teacher_a.id,
        )
        self.assertIsNotNone(teacher)
        self.assertEqual(teacher.id, self.user_teacher_a.id)

        # B. Negative: Super Admin denied when assign_subject_teachers mapping is absent
        with without_role_permission("SUPER_ADMIN", "assign_subject_teachers"):
            with self.assertRaises(PermissionError):
                TeacherService.list_teachers(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )
            with self.assertRaises(PermissionError):
                TeacherService.get_teacher(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                    teacher_id=self.user_teacher_a.id,
                )

        # C. Target school validation: non-existent school ID raises ValueError
        with self.assertRaises(ValueError):
            TeacherService.list_teachers(
                calling_user=self.user_super_admin,
                school_id=999999,
            )

        # D. Ordinary teacher without assign_subject_teachers permission is rejected
        with self.assertRaises(PermissionError):
            TeacherService.list_teachers(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
            )

    # =========================================================================
    # 16. manage_score_entry_suspension (ScoreEntrySuspensionService)
    # =========================================================================
    def test_16_manage_score_entry_suspension(self):
        """16. manage_score_entry_suspension: Super Admin succeeds with mapping, denied without mapping, requires explicit school_id."""
        # A. Positive: Super Admin can suspend and lift score entry for class-term
        suspension = ScoreEntrySuspensionService.suspend_class_term(
            calling_user=self.user_super_admin,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a.id,
            reason="Test Super Admin class suspension",
            school_id=self.school_a.id,
        )
        self.assertIsNotNone(suspension.id)
        self.assertTrue(suspension.is_active)
        self.assertEqual(suspension.school_id, self.school_a.id)

        lifted = ScoreEntrySuspensionService.lift_class_term(
            calling_user=self.user_super_admin,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a.id,
            school_id=self.school_a.id,
        )
        self.assertFalse(lifted.is_active)

        # B. Negative: Super Admin denied when manage_score_entry_suspension is revoked
        with without_role_permission("SUPER_ADMIN", "manage_score_entry_suspension"):
            with self.assertRaises(PermissionError):
                ScoreEntrySuspensionService.suspend_class_term(
                    calling_user=self.user_super_admin,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a.id,
                    school_id=self.school_a.id,
                )
            with self.assertRaises(PermissionError):
                ScoreEntrySuspensionService.suspend_global(
                    calling_user=self.user_super_admin,
                    school_id=self.school_a.id,
                )

        # C. Missing context: Super Admin requires explicit school_id
        with self.assertRaises(ValueError):
            ScoreEntrySuspensionService.suspend_global(
                calling_user=self.user_super_admin,
                school_id=None,
            )

        # D. Non-super admin cross-school isolation: Principal Alpha cannot suspend School Beta
        with self.assertRaises(PermissionError):
            ScoreEntrySuspensionService.suspend_global(
                calling_user=self.user_principal_a,
                school_id=self.school_b.id,
            )

    # =========================================================================
    # 17. create_users (StaffProvisioningService)
    # =========================================================================
    def test_17_create_users(self):
        """17. create_users: Super Admin succeeds with mapping, denied without mapping, tenant isolation, role matrix preserved."""
        # A. Positive: Super Admin provisions ICT_ADMIN for School Alpha
        new_staff = StaffProvisioningService.provision_staff(
            calling_user=self.user_super_admin,
            full_name="Provisioned ICT Admin Alpha",
            email="provisioned_ict_rbac@test.com",
            password="SecureStaffPass123!",
            role_name="ICT_ADMIN",
            school_id=self.school_a.id,
            phone="08099881122",
        )
        self.assertIsNotNone(new_staff.id)
        self.assertEqual(new_staff.school_id, self.school_a.id)

        # B. Negative: Super Admin denied when create_users is revoked
        with without_role_permission("SUPER_ADMIN", "create_users"):
            with self.assertRaises(PermissionError):
                StaffProvisioningService.provision_staff(
                    calling_user=self.user_super_admin,
                    full_name="Provisioned Teacher Alpha",
                    email="provisioned_teacher_rbac@test.com",
                    password="SecureStaffPass123!",
                    role_name="TEACHER",
                    school_id=self.school_a.id,
                )

        # C. Target school required for Super Admin
        with self.assertRaises(ValueError):
            StaffProvisioningService.provision_staff(
                calling_user=self.user_super_admin,
                full_name="No School Staff",
                email="noschool_staff_rbac@test.com",
                password="SecureStaffPass123!",
                role_name="TEACHER",
                school_id=None,
            )

        # D. Non-super admin cross-school isolation: Principal Alpha cannot provision in School Beta
        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                calling_user=self.user_principal_a,
                full_name="Cross School Teacher",
                email="cross_teacher_rbac@test.com",
                password="SecureStaffPass123!",
                role_name="TEACHER",
                school_id=self.school_b.id,
            )

    # =========================================================================
    # 18. view_users & manage_users (StaffManagementService)
    # =========================================================================
    def test_18_view_users_and_manage_users(self):
        """18. view_users & manage_users: Super Admin succeeds with mapping, denied without mapping, directional and self guards preserved."""
        # A. Read operations succeed with view_users (or manage_users)
        staff_list = StaffManagementService.list_staff(
            calling_user=self.user_super_admin,
            explicit_school_id=self.school_a.id,
        )
        self.assertIsInstance(staff_list, list)

        staff_member = StaffManagementService.get_staff(
            calling_user=self.user_super_admin,
            user_id=self.user_teacher_a.id,
        )
        self.assertEqual(staff_member.id, self.user_teacher_a.id)

        # B. Read operations denied when BOTH view_users and manage_users are absent
        with without_role_permission("SUPER_ADMIN", "view_users"):
            with without_role_permission("SUPER_ADMIN", "manage_users"):
                with self.assertRaises(PermissionError):
                    StaffManagementService.list_staff(
                        calling_user=self.user_super_admin,
                        explicit_school_id=self.school_a.id,
                    )
                with self.assertRaises(PermissionError):
                    StaffManagementService.get_staff(
                        calling_user=self.user_super_admin,
                        user_id=self.user_teacher_a.id,
                    )

        # C. Read operations succeed if EITHER view_users OR manage_users is present
        with without_role_permission("SUPER_ADMIN", "view_users"):
            # Has manage_users -> succeeds
            staff_list_manage = StaffManagementService.list_staff(
                calling_user=self.user_super_admin,
                explicit_school_id=self.school_a.id,
            )
            self.assertIsInstance(staff_list_manage, list)

        # D. Mutation operations (deactivate/reactivate) require manage_users specifically
        with without_role_permission("SUPER_ADMIN", "manage_users"):
            with self.assertRaises(PermissionError):
                StaffManagementService.deactivate_staff(
                    calling_user=self.user_super_admin,
                    user_id=self.user_teacher_a.id,
                )
            with self.assertRaises(PermissionError):
                StaffManagementService.reactivate_staff(
                    calling_user=self.user_super_admin,
                    user_id=self.user_teacher_a.id,
                )

        # E. Mutations succeed with manage_users
        deactivated = StaffManagementService.deactivate_staff(
            calling_user=self.user_super_admin,
            user_id=self.user_teacher_a.id,
        )
        self.assertFalse(deactivated.is_active)

        reactivated = StaffManagementService.reactivate_staff(
            calling_user=self.user_super_admin,
            user_id=self.user_teacher_a.id,
        )
        self.assertTrue(reactivated.is_active)

        # F. Guards preserved: self-management rejected
        with self.assertRaises(ValueError):
            StaffManagementService.deactivate_staff(
                calling_user=self.user_super_admin,
                user_id=self.user_super_admin.id,
            )

        # G. Platform-administrator protection: platform administrator cannot be targeted
        with self.assertRaises(PermissionError):
            StaffManagementService.deactivate_staff(
                calling_user=self.user_principal_a,
                user_id=self.user_super_admin.id,
            )

    # =========================================================================
    # 19. view_master_sheets & view_results (MasterSheetService)
    # =========================================================================
    def test_19_view_master_sheets_and_view_results(self):
        """19. view_master_sheets: Super Admin requires view_master_sheets; view_results is not a substitute."""
        # A. Without view_master_sheets mapping, Super Admin is DENIED even with view_results
        with without_role_permission("SUPER_ADMIN", "view_master_sheets"):
            with self.assertRaises(PermissionError) as ctx:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_super_admin,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a.id,
                    school_id=self.school_a.id,
                )
            self.assertIn("view master sheets", str(ctx.exception))

        # Ensure run_a has computed status and consistent result data
        run_a = db.session.get(ResultComputationRun, self.run_a.id)
        run_a.status = ResultComputationRun.STATUS_COMPUTED
        run_a.is_active = True
        run_a.student_count = 1
        db.session.commit()

        tr = StudentTermResult.query.filter_by(computation_run_id=self.run_a.id).first()
        if not tr:
            tr = StudentTermResult(
                computation_run_id=self.run_a.id,
                student_id=self.student_a.id,
                student_enrollment_id=self.enrollment_a.id,
                student_term_placement_id=self.placement_a.id,
                total_score=85,
                divisor=1,
                average_score=Decimal("85.00"),
                position=None,
                class_size=1,
                is_access_blocked=False,
            )
            db.session.add(tr)
            db.session.flush()

            sr = StudentSubjectResult(
                student_term_result_id=tr.id,
                computation_run_id=self.run_a.id,
                student_id=self.student_a.id,
                class_subject_offering_id=self.offering_a.id,
                subject_id=self.subject_a.id,
                ca_score=40,
                exam_score=45,
                total_score=85,
                is_score_missing=False,
                grade="A",
                remark="Excellent",
            )
            db.session.add(sr)
            db.session.commit()

        # B. With view_master_sheets mapped, Super Admin succeeds
        with with_role_permission("SUPER_ADMIN", "view_master_sheets"):
            data = MasterSheetService.get_master_sheet_data(
                calling_user=self.user_super_admin,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a.id,
                school_id=self.school_a.id,
            )
            self.assertIsNotNone(data)
            self.assertEqual(data["school"]["id"], self.school_a.id)
            self.assertEqual(data["school_class"]["id"], self.class_a1.id)

            # C. When view_results is absent, Super Admin is DENIED even if view_master_sheets is present
            with without_role_permission("SUPER_ADMIN", "view_results"):
                with self.assertRaises(PermissionError) as ctx_res:
                    MasterSheetService.get_master_sheet_data(
                        calling_user=self.user_super_admin,
                        school_class_id=self.class_a1.id,
                        academic_term_id=self.term_a.id,
                        school_id=self.school_a.id,
                    )
                self.assertIn("view results", str(ctx_res.exception))

            # D. Super Admin requires explicit school_id
            with self.assertRaises(ValueError):
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_super_admin,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a.id,
                    school_id=None,
                )

            # E. Tenant isolation: Principal Alpha cannot access School Beta
            with self.assertRaises(PermissionError):
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=self.class_b1.id,
                    academic_term_id=self.term_b.id,
                    school_id=self.school_b.id,
                )


if __name__ == "__main__":
    unittest.main()
