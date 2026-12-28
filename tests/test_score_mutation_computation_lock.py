import os
import threading
import time
import unittest
from datetime import date, datetime, timezone
import psycopg
from sqlalchemy import event, text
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
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.score_entry_suspension_service import ScoreEntrySuspensionService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.result.result_computation_service import ResultComputationService


class TestScoreMutationComputationLock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 1. Database Safety: Connect via psycopg and set up an isolated test schema
        raw_db_url = os.getenv("DATABASE_URL") or os.getenv("SQLALCHEMY_DATABASE_URI")
        if not raw_db_url:
            raise RuntimeError("DATABASE_URL is not set.")
        cls.psycopg_conn_str = raw_db_url.replace("postgresql+psycopg://", "postgresql://")

        cls.schema_name = "test_mutation_lock_schema"
        raw_conn = psycopg.connect(cls.psycopg_conn_str)
        raw_conn.autocommit = True
        with raw_conn.cursor() as cur:
            cur.execute(f"CREATE SCHEMA IF NOT EXISTS {cls.schema_name};")
        raw_conn.close()

        # 2. Initialize Flask app with search_path pointing strictly to the isolated test schema
        cls.app = create_app()
        cls.app.config["ACADEMIXHIVE_ENV"] = "testing"
        cls.app.config["TESTING"] = True
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

        # Dispose any existing pooled connections so all checkouts go through listeners
        db.engine.dispose()

        def set_search_path_on_connect(dbapi_connection, connection_record):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        def set_search_path_on_checkout(dbapi_connection, connection_record, connection_proxy):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        cls._on_connect = set_search_path_on_connect
        cls._on_checkout = set_search_path_on_checkout
        event.listen(db.engine, "connect", cls._on_connect)
        event.listen(db.engine, "checkout", cls._on_checkout)

        # 3. Create tables in the isolated test schema
        db.create_all()

        # 4. Roles and Permissions
        cls.test_password = "LockTestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        cls.role_super_admin = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        db.session.add_all([cls.role_super_admin, cls.role_principal, cls.role_teacher])
        db.session.flush()

        perms = {
            "enter_scores": "Enter Scores",
            "view_score_sheets": "View Score Sheets",
            "manage_result_computation": "Manage Result Computation",
            "publish_results": "Publish Results",
            "unpublish_results": "Unpublish Results",
            "manage_score_entry_suspension": "Manage Score Entry Suspension",
        }
        cls.perm_objs = {}
        for p_name, p_desc in perms.items():
            p = Permission(name=p_name, description=p_desc)
            db.session.add(p)
            cls.perm_objs[p_name] = p
        db.session.flush()

        # Assign permissions
        # TEACHER: enter_scores, view_score_sheets
        db.session.add(RolePermission(role_id=cls.role_teacher.id, permission_id=cls.perm_objs["enter_scores"].id))
        db.session.add(RolePermission(role_id=cls.role_teacher.id, permission_id=cls.perm_objs["view_score_sheets"].id))

        # PRINCIPAL: manage_result_computation, publish_results, unpublish_results, view_score_sheets, manage_score_entry_suspension
        for p_key in ["manage_result_computation", "publish_results", "unpublish_results", "view_score_sheets", "manage_score_entry_suspension"]:
            db.session.add(RolePermission(role_id=cls.role_principal.id, permission_id=cls.perm_objs[p_key].id))

        # SUPER_ADMIN: all
        for p_key in perms:
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=cls.perm_objs[p_key].id))
        db.session.flush()

        # 5. School A (Target School)
        cls.school_a = School(
            name="Alpha Academy",
            email="alpha@test.com",
            phone="08011111111",
            address="1 Alpha Way",
        )
        # School B (Foreign School for Tenant Isolation)
        cls.school_b = School(
            name="Beta College",
            email="beta@test.com",
            phone="08022222222",
            address="2 Beta Avenue",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        # Result configurations & grading bands for School A & B
        for sch in [cls.school_a, cls.school_b]:
            cfg = SchoolResultConfiguration(
                school_id=sch.id,
                ca_weight=30,
                test_weight=20,
                exam_weight=50,
            )
            band = ResultGradingBand(
                school_id=sch.id,
                grade="A",
                min_score=0,
                max_score=100,
                remark="Pass",
                display_order=1,
            )
            db.session.add_all([cfg, band])
        db.session.flush()

        # Users for School A
        cls.user_super_admin = User(
            full_name="Global Super Admin",
            email="super_lock@test.com",
            phone="08099990001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_a = User(
            full_name="Principal Alpha",
            email="principal_a@test.com",
            phone="08099990002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a1 = User(
            full_name="Teacher Alpha One",
            email="teacher_a1@test.com",
            phone="08099990003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a2 = User(
            full_name="Teacher Alpha Two",
            email="teacher_a2@test.com",
            phone="08099990004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_unassigned = User(
            full_name="Teacher Unassigned",
            email="teacher_unassigned@test.com",
            phone="08099990005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Users for School B
        cls.user_principal_b = User(
            full_name="Principal Beta",
            email="principal_b@test.com",
            phone="08099990006",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_b = User(
            full_name="Teacher Beta One",
            email="teacher_b@test.com",
            phone="08099990007",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_super_admin,
            cls.user_principal_a,
            cls.user_teacher_a1,
            cls.user_teacher_a2,
            cls.user_teacher_unassigned,
            cls.user_principal_b,
            cls.user_teacher_b,
        ])
        db.session.flush()

        # User Roles
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_a1.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_teacher_unassigned.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))
        db.session.add(UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id))
        db.session.flush()

        # Academic Sessions & Terms for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 Session",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 18),
            is_active=True,
        )
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Second Term",
            term_number=2,
            start_date=date(2027, 1, 10),
            end_date=date(2027, 4, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_a1, cls.term_a2])
        db.session.flush()

        # Classes for School A
        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="SS1",
            arm="A",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="SS1",
            arm="B",
        )
        db.session.add_all([cls.class_a1, cls.class_a2])
        db.session.flush()

        # Academic Session & Term & Class for School B
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 Session B",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_b)
        db.session.flush()

        cls.term_b1 = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term B",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 18),
            is_active=True,
        )
        cls.class_b1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="SS1",
            arm="A",
        )
        db.session.add_all([cls.term_b1, cls.class_b1])
        db.session.flush()

        # Subjects
        cls.subject_math = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH")
        cls.subject_eng = Subject(school_id=cls.school_a.id, name="English", code="ENG")
        cls.subject_math_b = Subject(school_id=cls.school_b.id, name="Mathematics B", code="MTHB")
        db.session.add_all([cls.subject_math, cls.subject_eng, cls.subject_math_b])
        db.session.flush()

        # Class Subject Offerings
        # 1. School A Class A1 Term 1 Math
        cls.offering_a1_mth = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        # 2. School A Class A1 Term 1 English
        cls.offering_a1_eng = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_eng.id,
            academic_term_id=cls.term_a1.id,
            display_order=2,
            is_active=True,
        )
        # 3. School A Class A1 Term 2 Math
        cls.offering_a1_mth_t2 = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a2.id,
            display_order=1,
            is_active=True,
        )
        # 4. School A Class A2 Term 1 Math
        cls.offering_a2_mth = ClassSubjectOffering(
            school_class_id=cls.class_a2.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        # 5. School B Class B1 Term 1 Math
        cls.offering_b1_mth = ClassSubjectOffering(
            school_class_id=cls.class_b1.id,
            subject_id=cls.subject_math_b.id,
            academic_term_id=cls.term_b1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([
            cls.offering_a1_mth,
            cls.offering_a1_eng,
            cls.offering_a1_mth_t2,
            cls.offering_a2_mth,
            cls.offering_b1_mth,
        ])
        db.session.flush()

        # Subject Teacher Assignments
        # Teacher A1 assigned to A1/T1/Math and A1/T2/Math
        cls.assign_a1_mth = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a1.id,
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assign_a1_mth_t2 = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a1.id,
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a2.id,
            is_active=True,
        )
        # Teacher A2 assigned to A1/T1/English and A2/T1/Math
        cls.assign_a1_eng = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a2.id,
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_eng.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assign_a2_mth = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a2.id,
            school_class_id=cls.class_a2.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Teacher B assigned to B1/T1/Math
        cls.assign_b1_mth = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_b.id,
            school_class_id=cls.class_b1.id,
            subject_id=cls.subject_math_b.id,
            academic_term_id=cls.term_b1.id,
            is_active=True,
        )
        db.session.add_all([
            cls.assign_a1_mth,
            cls.assign_a1_mth_t2,
            cls.assign_a1_eng,
            cls.assign_a2_mth,
            cls.assign_b1_mth,
        ])
        db.session.flush()

        # Students in School A
        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A1/001",
            surname="Ade",
            first_name="Bisi",
            gender="Female",
            date_of_birth=date(2011, 1, 15),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A1/002",
            surname="Bello",
            first_name="Tunde",
            gender="Male",
            date_of_birth=date(2011, 2, 20),
            is_active=True,
        )
        cls.student_3 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A1/003",
            surname="Chukwu",
            first_name="Emeka",
            gender="Male",
            date_of_birth=date(2011, 3, 25),
            is_active=True,
        )
        cls.student_a2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A2/001",
            surname="Danjuma",
            first_name="Aliyu",
            gender="Male",
            date_of_birth=date(2011, 4, 10),
            is_active=True,
        )
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="REG/B1/001",
            surname="Eze",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 5, 5),
            is_active=True,
        )
        db.session.add_all([
            cls.student_1,
            cls.student_2,
            cls.student_3,
            cls.student_a2,
            cls.student_b1,
        ])
        db.session.flush()

        # Enrollments
        enr_1 = StudentEnrollment(student_id=cls.student_1.id, academic_session_id=cls.session_a.id, enrollment_date=date(2026, 9, 1), status="active")
        enr_2 = StudentEnrollment(student_id=cls.student_2.id, academic_session_id=cls.session_a.id, enrollment_date=date(2026, 9, 1), status="active")
        enr_3 = StudentEnrollment(student_id=cls.student_3.id, academic_session_id=cls.session_a.id, enrollment_date=date(2026, 9, 1), status="active")
        enr_a2 = StudentEnrollment(student_id=cls.student_a2.id, academic_session_id=cls.session_a.id, enrollment_date=date(2026, 9, 1), status="active")
        enr_b1 = StudentEnrollment(student_id=cls.student_b1.id, academic_session_id=cls.session_b.id, enrollment_date=date(2026, 9, 1), status="active")
        db.session.add_all([enr_1, enr_2, enr_3, enr_a2, enr_b1])
        db.session.flush()

        # Placements:
        # student_1, student_2, student_3 placed in Class A1 for Term A1
        # student_1 also placed in Class A1 for Term A2
        # student_a2 placed in Class A2 for Term A1
        # student_b1 placed in Class B1 for Term B1
        pl_1 = StudentTermPlacement(student_enrollment_id=enr_1.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2026, 9, 1), is_current=True)
        pl_1_t2 = StudentTermPlacement(student_enrollment_id=enr_1.id, academic_term_id=cls.term_a2.id, school_class_id=cls.class_a1.id, placement_date=date(2027, 1, 10), is_current=True)
        pl_2 = StudentTermPlacement(student_enrollment_id=enr_2.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2026, 9, 1), is_current=True)
        pl_3 = StudentTermPlacement(student_enrollment_id=enr_3.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2026, 9, 1), is_current=True)
        pl_a2 = StudentTermPlacement(student_enrollment_id=enr_a2.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a2.id, placement_date=date(2026, 9, 1), is_current=True)
        pl_b1 = StudentTermPlacement(student_enrollment_id=enr_b1.id, academic_term_id=cls.term_b1.id, school_class_id=cls.class_b1.id, placement_date=date(2026, 9, 1), is_current=True)
        db.session.add_all([pl_1, pl_1_t2, pl_2, pl_3, pl_a2, pl_b1])

        db.session.commit()

        # Cache primitive IDs to ensure cross-thread tests never suffer from ORM session expiry
        cls.student_1_id = cls.student_1.id
        cls.student_2_id = cls.student_2.id
        cls.student_3_id = cls.student_3.id
        cls.student_a2_id = cls.student_a2.id
        cls.student_b1_id = cls.student_b1.id
        cls.offering_a1_mth_id = cls.offering_a1_mth.id
        cls.offering_a1_eng_id = cls.offering_a1_eng.id
        cls.offering_a1_mth_t2_id = cls.offering_a1_mth_t2.id
        cls.offering_a2_mth_id = cls.offering_a2_mth.id
        cls.offering_b1_mth_id = cls.offering_b1_mth.id
        cls.class_a1_id = cls.class_a1.id
        cls.class_a2_id = cls.class_a2.id
        cls.class_b1_id = cls.class_b1.id
        cls.term_a1_id = cls.term_a1.id
        cls.term_a2_id = cls.term_a2.id
        cls.term_b1_id = cls.term_b1.id
        cls.session_a_id = cls.session_a.id
        cls.session_b_id = cls.session_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id

    @classmethod
    def tearDownClass(cls):
        # Clean teardown: drop the isolated schema CASCADE so zero test data remains
        try:
            db.session.remove()
            try:
                if hasattr(cls, "_on_connect"):
                    event.remove(db.engine, "connect", cls._on_connect)
                if hasattr(cls, "_on_checkout"):
                    event.remove(db.engine, "checkout", cls._on_checkout)
            except Exception:
                pass
            db.engine.dispose()
            raw_conn = psycopg.connect(cls.psycopg_conn_str)
            raw_conn.autocommit = True
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema_name} CASCADE;")
            raw_conn.close()
        finally:
            cls.app_context.pop()

    def setUp(self):
        db.session.execute(text(f"SET search_path TO {self.schema_name};"))

    def tearDown(self):
        db.session.rollback()

    # -------------------------------------------------------------------------
    # Helper to clean up active computation runs created during tests
    # -------------------------------------------------------------------------
    def _delete_runs_and_scores(self):
        db.session.query(StudentSubjectScoreAudit).delete()
        db.session.query(StudentSubjectScore).delete()
        db.session.query(ResultComputationRun).delete()
        db.session.query(ScoreEntrySuspension).delete()
        db.session.commit()

    # =========================================================================
    # Test 1: Score Creation Permitted When No Computation Lock Exists
    # =========================================================================
    def test_01_score_created_when_no_computation_lock(self):
        """A score can be created when no applicable computation lock exists and all other rules permit it."""
        self._delete_runs_and_scores()

        score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=25,
            test_score=15,
            exam_score=45,
        )
        self.assertIsNotNone(score.id)
        self.assertEqual(score.ca_score, 25)
        self.assertEqual(score.test_score, 15)
        self.assertEqual(score.exam_score, 45)
        self.assertEqual(score.entered_by, self.user_teacher_a1.id)

        # Verify audit record created
        audit = StudentSubjectScoreAudit.query.filter_by(student_subject_score_id=score.id).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.action, StudentSubjectScoreAudit.ACTION_CREATE)
        self.assertEqual(audit.new_ca_score, 25)
        self.assertEqual(audit.new_test_score, 15)
        self.assertEqual(audit.new_exam_score, 45)

    # =========================================================================
    # Test 2: Creating a Score is Rejected When Run is COMPUTED
    # =========================================================================
    def test_02_create_score_rejected_when_run_computed(self):
        """Creating a score is rejected when the applicable computation run is in COMPUTED status."""
        self._delete_runs_and_scores()

        # Setup an active COMPUTED run for Class A1 / Term A1
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        # Attempt to create score for student_2
        with self.assertRaises(ValueError) as ctx:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_2.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=20,
                test_score=10,
                exam_score=35,
            )
        self.assertIn("computed", str(ctx.exception).lower())
        self.assertIn("locked", str(ctx.exception).lower())
        self.assertIn("unlock", str(ctx.exception).lower())

        # Verify no score was inserted
        persisted = StudentSubjectScore.query.filter_by(
            student_id=self.student_2.id,
            class_subject_offering_id=self.offering_a1_mth.id,
        ).first()
        self.assertIsNone(persisted)

        # Verify no audit record was generated
        audits = StudentSubjectScoreAudit.query.filter_by(student_id=self.student_2.id).all()
        self.assertEqual(len(audits), 0)

    # =========================================================================
    # Test 3: Updating a Score is Rejected When Run is COMPUTED
    # =========================================================================
    def test_03_update_score_rejected_when_run_computed(self):
        """Updating an existing score is rejected when the applicable run is in COMPUTED status."""
        self._delete_runs_and_scores()

        # Create initial score before computation run exists
        initial_score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=20,
            test_score=10,
            exam_score=30,
        )
        score_id = initial_score.id

        # Now compute results (active run in COMPUTED status)
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        # Attempt to update the score
        with self.assertRaises(ValueError) as ctx:
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score_id,
                exam_score=48,
            )
        self.assertIn("computed", str(ctx.exception).lower())
        self.assertIn("locked", str(ctx.exception).lower())
        self.assertIn("unlock", str(ctx.exception).lower())

        # Verify score in DB remains unchanged
        refreshed = db.session.get(StudentSubjectScore, score_id)
        self.assertEqual(refreshed.exam_score, 30)

        # Verify no update audit was added (only the initial create audit exists)
        audits = StudentSubjectScoreAudit.query.filter_by(student_subject_score_id=score_id).all()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, StudentSubjectScoreAudit.ACTION_CREATE)

    # =========================================================================
    # Test 4: Bulk Score Saving is Rejected When Run is COMPUTED
    # =========================================================================
    def test_04_bulk_save_rejected_when_run_computed(self):
        """Bulk score saving is rejected when the applicable run is in COMPUTED status."""
        self._delete_runs_and_scores()

        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        payload = [
            {"student_id": self.student_1.id, "ca_score": 25, "test_score": 15, "exam_score": 40},
            {"student_id": self.student_2.id, "ca_score": 20, "test_score": 12, "exam_score": 38},
        ]

        with self.assertRaises(ValueError) as ctx:
            StudentSubjectScoreService.bulk_save_scores(
                calling_user=self.user_teacher_a1,
                class_subject_offering_id=self.offering_a1_mth.id,
                scores=payload,
            )
        self.assertIn("computed", str(ctx.exception).lower())
        self.assertIn("locked", str(ctx.exception).lower())
        self.assertIn("unlock", str(ctx.exception).lower())

        # Verify nothing was saved
        scores_count = StudentSubjectScore.query.filter_by(
            class_subject_offering_id=self.offering_a1_mth.id
        ).count()
        self.assertEqual(scores_count, 0)

    # =========================================================================
    # Test 5: Creating, Updating, and Bulk-Saving Rejected When Run is PUBLISHED
    # =========================================================================
    def test_05_create_update_bulk_rejected_when_run_published(self):
        """Creating, updating, and bulk-saving scores are all rejected when the applicable run is PUBLISHED."""
        self._delete_runs_and_scores()

        # Seed an existing score for student_1
        initial_score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=22,
            test_score=14,
            exam_score=44,
        )
        score_id = initial_score.id

        # Active run in PUBLISHED status
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
            published_by=self.user_principal_a.id,
            published_at=datetime.now(timezone.utc),
        )
        db.session.add(run)
        db.session.commit()

        # 1. Create single rejected
        with self.assertRaises(ValueError) as ctx_create:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_2.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=20,
                test_score=15,
                exam_score=35,
            )
        self.assertIn("published", str(ctx_create.exception).lower())
        self.assertIn("locked", str(ctx_create.exception).lower())

        # 2. Update existing rejected
        with self.assertRaises(ValueError) as ctx_update:
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score_id,
                ca_score=28,
            )
        self.assertIn("published", str(ctx_update.exception).lower())
        self.assertIn("locked", str(ctx_update.exception).lower())

        # 3. Bulk save rejected
        payload = [
            {"student_id": self.student_1.id, "ca_score": 30, "test_score": 20, "exam_score": 50},
            {"student_id": self.student_2.id, "ca_score": 25, "test_score": 15, "exam_score": 40},
        ]
        with self.assertRaises(ValueError) as ctx_bulk:
            StudentSubjectScoreService.bulk_save_scores(
                calling_user=self.user_teacher_a1,
                class_subject_offering_id=self.offering_a1_mth.id,
                scores=payload,
            )
        self.assertIn("published", str(ctx_bulk.exception).lower())
        self.assertIn("locked", str(ctx_bulk.exception).lower())

        # Verify state: initial_score has ca_score=22 untouched, student_2 has no score
        db.session.expire_all()
        refreshed_score = db.session.get(StudentSubjectScore, score_id)
        self.assertEqual(refreshed_score.ca_score, 22)
        student_2_score = StudentSubjectScore.query.filter_by(
            student_id=self.student_2.id,
            class_subject_offering_id=self.offering_a1_mth.id,
        ).first()
        self.assertIsNone(student_2_score)

    # =========================================================================
    # Test 6: Rejected Bulk Request Persists NONE of Its Requested Changes
    # =========================================================================
    def test_06_rejected_bulk_request_persists_none_of_requested_changes(self):
        """A bulk score save request rejected by the computation lock fails atomically with zero writes."""
        self._delete_runs_and_scores()

        # Seed an existing score for student_1
        score_1 = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=15,
            test_score=10,
            exam_score=25,
        )
        score_1_id = score_1.id
        initial_audit_count = StudentSubjectScoreAudit.query.count()

        # Lock the scope with COMPUTED run
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        # Payload: update student_1, create student_2 and student_3
        bulk_payload = [
            {"student_id": self.student_1.id, "ca_score": 30, "test_score": 20, "exam_score": 50},
            {"student_id": self.student_2.id, "ca_score": 22, "test_score": 18, "exam_score": 42},
            {"student_id": self.student_3.id, "ca_score": 24, "test_score": 16, "exam_score": 44},
        ]

        with self.assertRaises(ValueError):
            StudentSubjectScoreService.bulk_save_scores(
                calling_user=self.user_teacher_a1,
                class_subject_offering_id=self.offering_a1_mth.id,
                scores=bulk_payload,
            )

        # Verify atomic failure:
        db.session.expire_all()
        persisted_1 = db.session.get(StudentSubjectScore, score_1_id)
        self.assertEqual(persisted_1.ca_score, 15)
        self.assertEqual(persisted_1.test_score, 10)
        self.assertEqual(persisted_1.exam_score, 25)

        self.assertIsNone(StudentSubjectScore.query.filter_by(student_id=self.student_2.id).first())
        self.assertIsNone(StudentSubjectScore.query.filter_by(student_id=self.student_3.id).first())

        # No new audit records created
        self.assertEqual(StudentSubjectScoreAudit.query.count(), initial_audit_count)

    # =========================================================================
    # Test 7: Authorized Unlock Workflow Releases Lock; Recomputation Relocks
    # =========================================================================
    def test_07_authorized_unlock_workflow_allows_mutations(self):
        """Authorized unlock allows mutations; recomputing relocks the run."""
        self._delete_runs_and_scores()

        # Create initial score for student_1
        score_1 = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=18,
            test_score=12,
            exam_score=36,
        )

        # Create COMPUTED run
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        # Score mutation is locked
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score_1.id,
                exam_score=45,
            )

        # 1. Authorized unlock workflow via ResultComputationService.unlock_run
        unlocked_run = ResultComputationService.unlock_run(
            calling_user=self.user_principal_a,
            run_id=run.id,
            unlock_reason="Authorized score correction for continuous assessment",
        )
        self.assertEqual(unlocked_run.status, ResultComputationRun.STATUS_UNLOCKED)
        self.assertEqual(unlocked_run.unlock_reason, "Authorized score correction for continuous assessment")
        self.assertEqual(unlocked_run.unlocked_by, self.user_principal_a.id)

        # 2. Verify score mutations now SUCCEED under UNLOCKED status
        updated = StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a1,
            score_id=score_1.id,
            exam_score=45,
        )
        self.assertEqual(updated.exam_score, 45)

        created = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_2.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=26,
            test_score=16,
            exam_score=42,
        )
        self.assertIsNotNone(created.id)

        bulk_saved = StudentSubjectScoreService.bulk_save_scores(
            calling_user=self.user_teacher_a1,
            class_subject_offering_id=self.offering_a1_mth.id,
            scores=[
                {"student_id": self.student_3.id, "ca_score": 28, "test_score": 18, "exam_score": 46},
            ],
        )
        self.assertEqual(len(bulk_saved), 1)

        # 3. Recompute results: old run becomes SUPERSEDED (is_active=False), new run is COMPUTED (is_active=True)
        new_run = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
        )
        self.assertEqual(new_run.status, ResultComputationRun.STATUS_COMPUTED)
        self.assertTrue(new_run.is_active)
        self.assertEqual(new_run.computation_version, 2)

        # Old run is superseded
        db.session.refresh(run)
        self.assertEqual(run.status, ResultComputationRun.STATUS_SUPERSEDED)
        self.assertFalse(run.is_active)

        # Scores are now locked again!
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score_1.id,
                exam_score=48,
            )

    # =========================================================================
    # Test 8: Unpublishing Alone Does NOT Unlock Score Entry
    # =========================================================================
    def test_08_unpublishing_alone_does_not_unlock_score_entry(self):
        """Unpublishing a run sets status to COMPUTED and does NOT permit score mutations."""
        self._delete_runs_and_scores()

        score_1 = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=20,
            test_score=15,
            exam_score=40,
        )

        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
            published_by=self.user_principal_a.id,
            published_at=datetime.now(timezone.utc),
        )
        db.session.add(run)
        db.session.commit()

        # Unpublish the run
        unpublished_run = ResultComputationService.unpublish_run(
            calling_user=self.user_principal_a,
            run_id=run.id,
        )
        self.assertEqual(unpublished_run.status, ResultComputationRun.STATUS_COMPUTED)

        # Attempting create, update, or bulk save is STILL strictly rejected
        with self.assertRaises(ValueError) as ctx_update:
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score_1.id,
                ca_score=25,
            )
        self.assertIn("computed", str(ctx_update.exception).lower())
        self.assertIn("locked", str(ctx_update.exception).lower())

        with self.assertRaises(ValueError) as ctx_create:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_2.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=20,
                test_score=15,
                exam_score=40,
            )
        self.assertIn("computed", str(ctx_create.exception).lower())

        with self.assertRaises(ValueError) as ctx_bulk:
            StudentSubjectScoreService.bulk_save_scores(
                calling_user=self.user_teacher_a1,
                class_subject_offering_id=self.offering_a1_mth.id,
                scores=[{"student_id": self.student_2.id, "ca_score": 20, "test_score": 15, "exam_score": 40}],
            )
        self.assertIn("computed", str(ctx_bulk.exception).lower())

    # =========================================================================
    # Test 9: Lock for Another Class or Term Does Not Block Current Scope
    # =========================================================================
    def test_09_lock_scoped_to_class_and_term_does_not_block_other_scopes(self):
        """A lock for Class A1 / Term 1 does NOT block score entry for Class A2 or Term 2."""
        self._delete_runs_and_scores()

        # Class A1 / Term 1 is COMPUTED and locked
        run_a1_t1 = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_a1_t1)
        db.session.commit()

        # Scope 1: Class A2 / Term 1 (different class) -> Teacher A2 entering score for student_a2
        score_a2 = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a2,
            student_id=self.student_a2.id,
            class_subject_offering_id=self.offering_a2_mth.id,
            ca_score=20,
            test_score=15,
            exam_score=40,
        )
        self.assertIsNotNone(score_a2.id)

        # Update and bulk save in Class A2 / Term 1 also succeed
        score_a2_updated = StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a2,
            score_id=score_a2.id,
            exam_score=45,
        )
        self.assertEqual(score_a2_updated.exam_score, 45)

        # Scope 2: Class A1 / Term 2 (different term) -> Teacher A1 entering score for student_1
        score_t2 = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth_t2.id,
            ca_score=22,
            test_score=16,
            exam_score=38,
        )
        self.assertIsNotNone(score_t2.id)

        # Scope 3: Class A1 / Term 1 remains strictly locked
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_1.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=25,
                test_score=15,
                exam_score=45,
            )

    # =========================================================================
    # Test 10: Multi-Tenant School Isolation
    # =========================================================================
    def test_10_school_isolation_another_school_run_does_not_affect_current_school(self):
        """Another school's computation run cannot lock or affect current school's scores."""
        self._delete_runs_and_scores()

        # School B has a locked COMPUTED run
        run_b = ResultComputationRun(
            school_id=self.school_b.id,
            academic_session_id=self.session_b.id,
            academic_term_id=self.term_b1.id,
            school_class_id=self.class_b1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=self.user_principal_b.id,
        )
        db.session.add(run_b)
        db.session.commit()

        # School A has no run -> Teacher A1 can freely create score in School A
        score_a = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=27,
            test_score=18,
            exam_score=45,
        )
        self.assertIsNotNone(score_a.id)

        # Cross-school security check: Teacher B cannot create scores for School A offering
        with self.assertRaises(PermissionError):
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_b,
                student_id=self.student_1.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=20,
                test_score=10,
                exam_score=30,
            )

        # School B's own scores are correctly blocked by School B's run
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_b,
                student_id=self.student_b1.id,
                class_subject_offering_id=self.offering_b1_mth.id,
                ca_score=20,
                test_score=10,
                exam_score=30,
            )

    # =========================================================================
    # Test 11: Existing Score-Entry Suspension & Teacher Assignment Checks Work
    # =========================================================================
    def test_11_existing_suspension_and_teacher_assignment_continue_to_work(self):
        """Existing suspension and teacher-assignment checks continue to enforce access rules."""
        self._delete_runs_and_scores()

        # 1. Unassigned teacher cannot enter score even when no computation lock exists
        with self.assertRaises(PermissionError) as ctx_teacher:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_unassigned,
                student_id=self.student_1.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=25,
                test_score=15,
                exam_score=40,
            )
        self.assertIn("not the assigned teacher", str(ctx_teacher.exception))

        # 2. Score entry suspension blocks mutation with suspension reason
        ScoreEntrySuspensionService.suspend_class_term(
            calling_user=self.user_principal_a,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a1.id,
            reason="Auditing continuous assessments",
        )

        with self.assertRaises(ValueError) as ctx_susp:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_1.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=25,
                test_score=15,
                exam_score=40,
            )
        self.assertIn("suspended", str(ctx_susp.exception))
        self.assertIn("Auditing continuous assessments", str(ctx_susp.exception))

        # Lift suspension
        ScoreEntrySuspensionService.lift_class_term(
            calling_user=self.user_principal_a,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a1.id,
        )

        # 3. Score range validation continues to enforce limits
        with self.assertRaises(ValueError) as ctx_range:
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_1.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=35,  # Exceeds max 30
                test_score=15,
                exam_score=40,
            )
        self.assertIn("ca_score must be between 0 and 30", str(ctx_range.exception))

    # =========================================================================
    # Test 12: Audit Records Integrity For Successful & Rejected Mutations
    # =========================================================================
    def test_12_audit_records_integrity_for_successful_and_rejected_mutations(self):
        """Score audit records are correctly created for successes, and rejected mutations create NO audit entries."""
        self._delete_runs_and_scores()

        # Initial successful create
        score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1.id,
            class_subject_offering_id=self.offering_a1_mth.id,
            ca_score=20,
            test_score=15,
            exam_score=40,
        )
        audits = StudentSubjectScoreAudit.query.filter_by(student_subject_score_id=score.id).all()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, StudentSubjectScoreAudit.ACTION_CREATE)
        self.assertEqual(audits[0].new_ca_score, 20)
        self.assertEqual(audits[0].new_test_score, 15)
        self.assertEqual(audits[0].new_exam_score, 40)
        self.assertIsNone(audits[0].old_ca_score)
        self.assertEqual(audits[0].changed_by, self.user_teacher_a1.id)

        # Lock the run
        run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        # Rejected update
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a1,
                score_id=score.id,
                ca_score=30,
            )

        # Rejected create
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.create_score(
                calling_user=self.user_teacher_a1,
                student_id=self.student_2.id,
                class_subject_offering_id=self.offering_a1_mth.id,
                ca_score=20,
                test_score=15,
                exam_score=40,
            )

        # Rejected bulk
        with self.assertRaises(ValueError):
            StudentSubjectScoreService.bulk_save_scores(
                calling_user=self.user_teacher_a1,
                class_subject_offering_id=self.offering_a1_mth.id,
                scores=[{"student_id": self.student_3.id, "ca_score": 25, "test_score": 15, "exam_score": 40}],
            )

        # Verify no new audit records were created
        all_audits = StudentSubjectScoreAudit.query.all()
        self.assertEqual(len(all_audits), 1)
        self.assertEqual(all_audits[0].student_subject_score_id, score.id)

    # =========================================================================
    # Test 13: Concurrent Initial Computation Versus Score Mutation Race
    # =========================================================================
    def test_13_concurrent_initial_computation_versus_score_mutation(self):
        """Simulate concurrent initial computation vs score mutation when NO run exists yet: SchoolClass lock serializes them."""
        self._delete_runs_and_scores()

        thread_errors = []
        mutation_rejected = []

        # Thread 1: Simulates compute_results holding SchoolClass lock before initial computation run is committed
        def compute_worker():
            with self.app.app_context():
                try:
                    # Lock SchoolClass FOR UPDATE
                    sc = (
                        db.session.query(SchoolClass)
                        .filter(SchoolClass.id == self.class_a1.id)
                        .with_for_update()
                        .first()
                    )
                    time.sleep(0.3)  # Hold lock while concurrent thread attempts mutation

                    # Commit initial COMPUTED run
                    run = ResultComputationRun(
                        school_id=self.school_a.id,
                        academic_session_id=self.session_a.id,
                        academic_term_id=self.term_a1.id,
                        school_class_id=self.class_a1.id,
                        computation_version=1,
                        status=ResultComputationRun.STATUS_COMPUTED,
                        is_active=True,
                        divisor=2,
                        student_count=3,
                        computed_by=self.user_principal_a.id,
                    )
                    db.session.add(run)
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Compute worker error: {str(e)}")

        # Thread 2: Simulates concurrent score mutation attempting to write score
        def score_worker():
            time.sleep(0.1)  # Let compute_worker acquire SchoolClass lock first
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a1,
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        ca_score=20,
                        test_score=15,
                        exam_score=40,
                    )
                except ValueError as e:
                    if "locked" in str(e).lower() or "computed" in str(e).lower():
                        mutation_rejected.append(True)
                    else:
                        thread_errors.append(f"Unexpected ValueError in score worker: {str(e)}")
                except Exception as e:
                    thread_errors.append(f"Score worker exception: {str(e)}")

        t1 = threading.Thread(target=compute_worker)
        t2 = threading.Thread(target=score_worker)

        t1.start()
        t2.start()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertTrue(
            mutation_rejected,
            "Score mutation was not properly rejected by the computation lock during concurrent initial computation."
        )

        # Verify no score was persisted for student_1
        persisted = StudentSubjectScore.query.filter_by(
            student_id=self.student_1_id,
            class_subject_offering_id=self.offering_a1_mth_id,
        ).first()
        self.assertIsNone(persisted)

    # =========================================================================
    # Test 14: Concurrent Unlock Versus Score Mutation
    # =========================================================================
    def test_14_concurrent_unlock_versus_score_mutation(self):
        """Simulate concurrent unlock vs score mutation: score mutation waits on SchoolClass lock and succeeds once unlocked."""
        self._delete_runs_and_scores()

        # Seed an existing score for student_1
        score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1_id,
            class_subject_offering_id=self.offering_a1_mth_id,
            ca_score=18,
            test_score=12,
            exam_score=30,
        )

        # Active COMPUTED run
        run = ResultComputationRun(
            school_id=self.school_a_id,
            academic_session_id=self.session_a_id,
            academic_term_id=self.term_a1_id,
            school_class_id=self.class_a1_id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run)
        db.session.commit()

        run_id = run.id
        score_id = score.id

        thread_errors = []
        mutation_succeeded = []

        # Thread 1: Simulates unlock_run holding SchoolClass lock and transitioning status to UNLOCKED
        def unlock_worker():
            with self.app.app_context():
                try:
                    # Lock SchoolClass FOR UPDATE
                    sc = (
                        db.session.query(SchoolClass)
                        .filter(SchoolClass.id == self.class_a1_id)
                        .with_for_update()
                        .first()
                    )
                    time.sleep(0.3)  # Hold lock while concurrent thread attempts update

                    # Unlock the run
                    r = db.session.get(ResultComputationRun, run_id)
                    r.status = ResultComputationRun.STATUS_UNLOCKED
                    r.unlocked_at = datetime.now(timezone.utc)
                    r.unlocked_by = self.user_principal_a.id
                    r.unlock_reason = "Concurrent test unlock"
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Unlock worker error: {str(e)}")

        # Thread 2: Concurrent score update waits on SchoolClass lock, then unblocks and succeeds
        def update_worker():
            time.sleep(0.1)  # Let unlock_worker acquire SchoolClass lock first
            with self.app.app_context():
                try:
                    updated = StudentSubjectScoreService.update_score(
                        calling_user=self.user_teacher_a1,
                        score_id=score_id,
                        exam_score=48,
                    )
                    if updated and updated.exam_score == 48:
                        mutation_succeeded.append(True)
                except Exception as e:
                    thread_errors.append(f"Update worker error: {str(e)}")

        t1 = threading.Thread(target=unlock_worker)
        t2 = threading.Thread(target=update_worker)

        t1.start()
        t2.start()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertTrue(mutation_succeeded, "Score update failed to succeed after unlock.")

        # Verify persisted state
        db.session.expire_all()
        refreshed = db.session.get(StudentSubjectScore, score_id)
        self.assertEqual(refreshed.exam_score, 48)

    # =========================================================================
    # Test 15: Concurrent suspend_global vs create_score (Suspension Commits First)
    # =========================================================================
    def test_15_concurrent_suspend_global_vs_create_score_suspension_first(self):
        """When suspend_global acquires School lock first and commits, concurrent create_score is rejected."""
        self._delete_runs_and_scores()

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []
        score_rejected = []

        def suspension_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a_id)
                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in suspension worker")
                        return

                    suspension = ScoreEntrySuspension(
                        school_id=self.school_a_id,
                        scope=ScoreEntrySuspension.SCOPE_GLOBAL,
                        is_active=True,
                        reason="Emergency Global Audit",
                        suspended_by=self.user_principal_a.id,
                        suspended_at=datetime.now(timezone.utc),
                    )
                    db.session.add(suspension)
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        def create_score_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in create score worker")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.create_score(
                        calling_user=self.user_teacher_a1,
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        ca_score=20,
                        test_score=15,
                        exam_score=40,
                    )
                except ValueError as e:
                    if "suspended globally" in str(e).lower():
                        score_rejected.append(True)
                    else:
                        thread_errors.append(f"Unexpected ValueError in score worker: {str(e)}")
                except Exception as e:
                    thread_errors.append(f"Create score worker error: {str(e)}")

        t1 = threading.Thread(target=suspension_worker)
        t2 = threading.Thread(target=create_score_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Lock was not acquired by suspension worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertTrue(score_rejected, "create_score was not rejected after global suspension committed")

        # Database assertions: zero score, zero audit, active global suspension
        db.session.expire_all()
        persisted_score = StudentSubjectScore.query.filter_by(
            student_id=self.student_1_id,
            class_subject_offering_id=self.offering_a1_mth_id,
        ).first()
        self.assertIsNone(persisted_score)

        audits = StudentSubjectScoreAudit.query.all()
        self.assertEqual(len(audits), 0)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Emergency Global Audit")

    # =========================================================================
    # Test 16: Concurrent suspend_global vs create_score (Score Mutation Commits First)
    # =========================================================================
    def test_16_concurrent_suspend_global_vs_create_score_mutation_first(self):
        """When create_score acquires School shared lock first and commits, suspend_global waits and succeeds afterward."""
        self._delete_runs_and_scores()

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []
        score_persisted_id = []

        def create_score_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_shared(self.school_a_id)
                    score = StudentSubjectScore(
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        ca_score=22,
                        test_score=16,
                        exam_score=44,
                        entered_by=self.user_teacher_a1.id,
                    )
                    db.session.add(score)
                    db.session.flush()
                    score_persisted_id.append(score.id)

                    audit = StudentSubjectScoreAudit(
                        school_id=self.school_a_id,
                        student_subject_score_id=score.id,
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        action=StudentSubjectScoreAudit.ACTION_CREATE,
                        changed_by=self.user_teacher_a1.id,
                        new_ca_score=22,
                        new_test_score=16,
                        new_exam_score=44,
                        source="SINGLE_ENTRY",
                    )
                    db.session.add(audit)

                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in score worker")
                        return

                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Create score worker error: {str(e)}")

        def suspension_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in suspension worker")
                return
            with self.app.app_context():
                try:
                    ScoreEntrySuspensionService.suspend_global(
                        calling_user=self.user_principal_a,
                        reason="Routine Global Maintenance",
                    )
                except Exception as e:
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        t1 = threading.Thread(target=create_score_worker)
        t2 = threading.Thread(target=suspension_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Shared lock was not acquired by score worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")

        # Assertions: score was persisted, audit was created, suspension was applied afterward
        db.session.expire_all()
        refreshed_score = db.session.get(StudentSubjectScore, score_persisted_id[0])
        self.assertIsNotNone(refreshed_score)
        self.assertEqual(refreshed_score.ca_score, 22)
        self.assertEqual(refreshed_score.exam_score, 44)

        audit = StudentSubjectScoreAudit.query.filter_by(student_subject_score_id=refreshed_score.id).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.action, StudentSubjectScoreAudit.ACTION_CREATE)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Routine Global Maintenance")

    # =========================================================================
    # Test 17: Concurrent suspend_global vs update_score (Suspension Commits First)
    # =========================================================================
    def test_17_concurrent_suspend_global_vs_update_score_suspension_first(self):
        """When suspend_global acquires School lock first and commits, concurrent update_score is rejected."""
        self._delete_runs_and_scores()

        initial_score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1_id,
            class_subject_offering_id=self.offering_a1_mth_id,
            ca_score=18,
            test_score=12,
            exam_score=30,
        )
        score_id = initial_score.id

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []
        update_rejected = []

        def suspension_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a_id)
                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in suspension worker")
                        return

                    suspension = ScoreEntrySuspension(
                        school_id=self.school_a_id,
                        scope=ScoreEntrySuspension.SCOPE_GLOBAL,
                        is_active=True,
                        reason="Lockdown for Exam Integrity",
                        suspended_by=self.user_principal_a.id,
                        suspended_at=datetime.now(timezone.utc),
                    )
                    db.session.add(suspension)
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        def update_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in update worker")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.update_score(
                        calling_user=self.user_teacher_a1,
                        score_id=score_id,
                        exam_score=48,
                    )
                except ValueError as e:
                    if "suspended globally" in str(e).lower():
                        update_rejected.append(True)
                    else:
                        thread_errors.append(f"Unexpected ValueError in update worker: {str(e)}")
                except Exception as e:
                    thread_errors.append(f"Update worker error: {str(e)}")

        t1 = threading.Thread(target=suspension_worker)
        t2 = threading.Thread(target=update_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Lock was not acquired by suspension worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertTrue(update_rejected, "update_score was not rejected after global suspension committed")

        # Database assertions: score unchanged at 30, no update audit, global suspension active
        db.session.expire_all()
        refreshed = db.session.get(StudentSubjectScore, score_id)
        self.assertEqual(refreshed.exam_score, 30)

        audits = StudentSubjectScoreAudit.query.filter_by(
            student_subject_score_id=score_id,
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
        ).all()
        self.assertEqual(len(audits), 0)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Lockdown for Exam Integrity")

    # =========================================================================
    # Test 18: Concurrent suspend_global vs update_score (Score Mutation Commits First)
    # =========================================================================
    def test_18_concurrent_suspend_global_vs_update_score_mutation_first(self):
        """When update_score acquires School shared lock first and commits, suspend_global waits and succeeds afterward."""
        self._delete_runs_and_scores()

        initial_score = StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a1,
            student_id=self.student_1_id,
            class_subject_offering_id=self.offering_a1_mth_id,
            ca_score=18,
            test_score=12,
            exam_score=30,
        )
        score_id = initial_score.id

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []

        def update_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_shared(self.school_a_id)
                    score = (
                        db.session.query(StudentSubjectScore)
                        .filter(StudentSubjectScore.id == score_id)
                        .with_for_update()
                        .first()
                    )
                    old_ca = score.ca_score
                    old_test = score.test_score
                    old_exam = score.exam_score
                    score.exam_score = 48
                    score.updated_by = self.user_teacher_a1.id

                    audit = StudentSubjectScoreAudit(
                        school_id=self.school_a_id,
                        student_subject_score_id=score.id,
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        action=StudentSubjectScoreAudit.ACTION_UPDATE,
                        changed_by=self.user_teacher_a1.id,
                        old_ca_score=old_ca,
                        old_test_score=old_test,
                        old_exam_score=old_exam,
                        new_ca_score=score.ca_score,
                        new_test_score=score.test_score,
                        new_exam_score=score.exam_score,
                        source="SINGLE_ENTRY",
                    )
                    db.session.add(audit)

                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in update worker")
                        return

                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Update worker error: {str(e)}")

        def suspension_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in suspension worker")
                return
            with self.app.app_context():
                try:
                    ScoreEntrySuspensionService.suspend_global(
                        calling_user=self.user_principal_a,
                        reason="Post-Grading Suspension",
                    )
                except Exception as e:
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        t1 = threading.Thread(target=update_worker)
        t2 = threading.Thread(target=suspension_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Shared lock was not acquired by update worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")

        # Assertions: score was updated to 48, audit exists, suspension was applied
        db.session.expire_all()
        refreshed = db.session.get(StudentSubjectScore, score_id)
        self.assertEqual(refreshed.exam_score, 48)

        audit = StudentSubjectScoreAudit.query.filter_by(
            student_subject_score_id=score_id,
            action=StudentSubjectScoreAudit.ACTION_UPDATE,
        ).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.new_exam_score, 48)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Post-Grading Suspension")

    # =========================================================================
    # Test 19: Concurrent suspend_global vs bulk_save_scores (Suspension Commits First)
    # =========================================================================
    def test_19_concurrent_suspend_global_vs_bulk_save_suspension_first(self):
        """When suspend_global acquires School lock first and commits, concurrent bulk_save_scores is rejected."""
        self._delete_runs_and_scores()

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []
        bulk_rejected = []

        def suspension_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_exclusive(self.school_a_id)
                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in suspension worker")
                        return

                    suspension = ScoreEntrySuspension(
                        school_id=self.school_a_id,
                        scope=ScoreEntrySuspension.SCOPE_GLOBAL,
                        is_active=True,
                        reason="Term-End Bulk Freezing",
                        suspended_by=self.user_principal_a.id,
                        suspended_at=datetime.now(timezone.utc),
                    )
                    db.session.add(suspension)
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        def bulk_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in bulk worker")
                return
            with self.app.app_context():
                try:
                    StudentSubjectScoreService.bulk_save_scores(
                        calling_user=self.user_teacher_a1,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        scores=[
                            {"student_id": self.student_1_id, "ca_score": 25, "test_score": 15, "exam_score": 40},
                            {"student_id": self.student_2_id, "ca_score": 20, "test_score": 18, "exam_score": 38},
                        ],
                    )
                except ValueError as e:
                    if "suspended globally" in str(e).lower():
                        bulk_rejected.append(True)
                    else:
                        thread_errors.append(f"Unexpected ValueError in bulk worker: {str(e)}")
                except Exception as e:
                    thread_errors.append(f"Bulk worker error: {str(e)}")

        t1 = threading.Thread(target=suspension_worker)
        t2 = threading.Thread(target=bulk_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Lock was not acquired by suspension worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")
        self.assertTrue(bulk_rejected, "bulk_save_scores was not rejected after global suspension committed")

        # Database assertions: zero scores for student 1 and 2, zero audits, global suspension active
        db.session.expire_all()
        scores = StudentSubjectScore.query.filter_by(class_subject_offering_id=self.offering_a1_mth_id).all()
        self.assertEqual(len(scores), 0)

        audits = StudentSubjectScoreAudit.query.all()
        self.assertEqual(len(audits), 0)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Term-End Bulk Freezing")

    # =========================================================================
    # Test 20: Concurrent suspend_global vs bulk_save_scores (Score Mutation Commits First)
    # =========================================================================
    def test_20_concurrent_suspend_global_vs_bulk_save_mutation_first(self):
        """When bulk_save_scores acquires School shared lock first and commits, suspend_global waits and succeeds afterward."""
        self._delete_runs_and_scores()

        lock_acquired = threading.Event()
        start_commit = threading.Event()
        thread_errors = []

        def bulk_worker():
            with self.app.app_context():
                try:
                    ScoreEntryControlLockService.lock_school_shared(self.school_a_id)
                    s1 = StudentSubjectScore(
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        ca_score=24,
                        test_score=16,
                        exam_score=42,
                        entered_by=self.user_teacher_a1.id,
                    )
                    s2 = StudentSubjectScore(
                        student_id=self.student_2_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        ca_score=21,
                        test_score=14,
                        exam_score=39,
                        entered_by=self.user_teacher_a1.id,
                    )
                    db.session.add_all([s1, s2])
                    db.session.flush()

                    a1 = StudentSubjectScoreAudit(
                        school_id=self.school_a_id,
                        student_subject_score_id=s1.id,
                        student_id=self.student_1_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        action=StudentSubjectScoreAudit.ACTION_CREATE,
                        changed_by=self.user_teacher_a1.id,
                        new_ca_score=24,
                        new_test_score=16,
                        new_exam_score=42,
                        source="BULK_ENTRY",
                    )
                    a2 = StudentSubjectScoreAudit(
                        school_id=self.school_a_id,
                        student_subject_score_id=s2.id,
                        student_id=self.student_2_id,
                        class_subject_offering_id=self.offering_a1_mth_id,
                        action=StudentSubjectScoreAudit.ACTION_CREATE,
                        changed_by=self.user_teacher_a1.id,
                        new_ca_score=21,
                        new_test_score=14,
                        new_exam_score=39,
                        source="BULK_ENTRY",
                    )
                    db.session.add_all([a1, a2])

                    lock_acquired.set()
                    if not start_commit.wait(timeout=5):
                        thread_errors.append("Timeout waiting for start_commit in bulk worker")
                        return

                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    thread_errors.append(f"Bulk worker error: {str(e)}")

        def suspension_worker():
            if not lock_acquired.wait(timeout=5):
                thread_errors.append("Timeout waiting for lock_acquired in suspension worker")
                return
            with self.app.app_context():
                try:
                    ScoreEntrySuspensionService.suspend_global(
                        calling_user=self.user_principal_a,
                        reason="Final Administrative Lock",
                    )
                except Exception as e:
                    thread_errors.append(f"Suspension worker error: {str(e)}")

        t1 = threading.Thread(target=bulk_worker)
        t2 = threading.Thread(target=suspension_worker)

        t1.start()
        self.assertTrue(lock_acquired.wait(timeout=5), "Shared lock was not acquired by bulk worker")
        t2.start()
        time.sleep(0.15)
        start_commit.set()

        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(thread_errors, [], f"Thread errors: {thread_errors}")

        # Assertions: both scores persisted, both audits persisted, global suspension active
        db.session.expire_all()
        persisted_scores = StudentSubjectScore.query.filter_by(class_subject_offering_id=self.offering_a1_mth_id).all()
        self.assertEqual(len(persisted_scores), 2)

        audits = StudentSubjectScoreAudit.query.all()
        self.assertEqual(len(audits), 2)

        susp = ScoreEntrySuspension.query.filter_by(
            school_id=self.school_a_id,
            scope=ScoreEntrySuspension.SCOPE_GLOBAL,
            is_active=True,
        ).first()
        self.assertIsNotNone(susp)
        self.assertEqual(susp.reason, "Final Administrative Lock")

    # =========================================================================
    # Test 21: Direct Validation of ScoreEntryControlLockService Helpers
    # =========================================================================
    def test_21_direct_lock_helpers_validation(self):
        """Validates lock_school_shared, lock_school_exclusive, and lock_school_and_class for invalid inputs, missing records, and scope mismatches."""
        # 1. lock_school_shared validations
        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_shared(None)
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_shared(-1)
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_shared(True)
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_shared(999999)
        self.assertIn("School with ID 999999 not found", str(ctx.exception))

        school_shared = ScoreEntryControlLockService.lock_school_shared(self.school_a_id)
        self.assertEqual(school_shared.id, self.school_a_id)

        # 2. lock_school_exclusive validations
        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_exclusive(0)
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_exclusive("invalid")
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_exclusive(999999)
        self.assertIn("School with ID 999999 not found", str(ctx.exception))

        school_exclusive = ScoreEntryControlLockService.lock_school_exclusive(self.school_a_id)
        self.assertEqual(school_exclusive.id, self.school_a_id)

        # 3. lock_school_and_class validations
        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(-5, self.class_a1_id)
        self.assertIn("valid school id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(self.school_a_id, 0)
        self.assertIn("valid school class id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(self.school_a_id, None)
        self.assertIn("valid school class id is required", str(ctx.exception).lower())

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(999999, self.class_a1_id)
        self.assertIn("School with ID 999999 not found", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(self.school_a_id, 999999)
        self.assertIn("School class with ID 999999 not found", str(ctx.exception))

        # Scope mismatch: class_b1 belongs to school_b, not school_a
        with self.assertRaises(ValueError) as ctx:
            ScoreEntryControlLockService.lock_school_and_class(self.school_a_id, self.class_b1_id)
        self.assertIn("does not belong to the authorized school", str(ctx.exception).lower())

        # Valid lock_school_and_class
        locked_class = ScoreEntryControlLockService.lock_school_and_class(self.school_a_id, self.class_a1_id)
        self.assertEqual(locked_class.id, self.class_a1_id)
        self.assertEqual(locked_class.school_id, self.school_a_id)


if __name__ == "__main__":
    unittest.main()
