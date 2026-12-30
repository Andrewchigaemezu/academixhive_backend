from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date
from decimal import Decimal
from werkzeug.security import generate_password_hash
from sqlalchemy import event

from app import create_app
from app.routes.result_routes import (
    serialize_result_computation_run,
    serialize_run_results,
)
from app.services.auth.auth_service import AuthService
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestResultAccessControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_res_ctrl")

        cls.test_password = "ResultAccessTestPass123!"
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
        required_perms = {
            "view_results": [cls.role_principal, cls.role_ict_admin, cls.role_teacher],
            "manage_result_computation": [cls.role_principal, cls.role_ict_admin],
            "publish_results": [cls.role_principal, cls.role_ict_admin],
            "unpublish_results": [cls.role_principal, cls.role_ict_admin],
        }

        for perm_name, roles in required_perms.items():
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                perm = Permission(name=perm_name, description=f"Test permission {perm_name}")
                db.session.add(perm)
                db.session.flush()
            for r in roles:
                rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first()
                if not rp:
                    new_rp = RolePermission(role_id=r.id, permission_id=perm.id)
                    db.session.add(new_rp)
                    db.session.flush()
                    cls.created_rp_ids.append(new_rp.id)

        # 2. Create platform SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Result Super Admin",
            email="super_admin_results@test.com",
            phone="08090000001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Result Access School A",
            email="result_access_a@test.com",
            phone="08091112222",
            address="1 Result Way, Lagos",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Result Access School B",
            email="result_access_b@test.com",
            phone="08093334444",
            address="2 Result Way, Abuja",
        )
        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound test users
        cls.user_principal_a = User(
            full_name="Result Principal A",
            email="principal_a_results@test.com",
            phone="08090000002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_a = User(
            full_name="Result ICT Admin A",
            email="ict_admin_a_results@test.com",
            phone="08090000003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_form_teacher_a = User(
            full_name="Result Form Teacher A",
            email="form_teacher_a_results@test.com",
            phone="08090000004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_subject_teacher_1_a = User(
            full_name="Result Subject Teacher 1 A",
            email="sub_teacher_1_a_results@test.com",
            phone="08090000005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_subject_teacher_multi_a = User(
            full_name="Result Subject Teacher Multi A",
            email="sub_teacher_multi_a_results@test.com",
            phone="08090000006",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_dual_teacher_a = User(
            full_name="Result Dual Teacher A",
            email="dual_teacher_a_results@test.com",
            phone="08090000007",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_unassigned_teacher_a = User(
            full_name="Result Unassigned Teacher A",
            email="unassigned_teacher_a_results@test.com",
            phone="08090000008",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_and_teacher_a = User(
            full_name="Result Principal And Teacher A",
            email="principal_teacher_a_results@test.com",
            phone="08090000009",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_inactive_form_teacher_a = User(
            full_name="Result Inactive Form Teacher A",
            email="inactive_form_teacher_a_results@test.com",
            phone="08090000010",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_inactive_sub_teacher_a = User(
            full_name="Result Inactive Sub Teacher A",
            email="inactive_sub_teacher_a_results@test.com",
            phone="08090000011",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_diff_class_teacher_a = User(
            full_name="Result Diff Class Teacher A",
            email="diff_class_teacher_a_results@test.com",
            phone="08090000012",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_diff_term_teacher_a = User(
            full_name="Result Diff Term Teacher A",
            email="diff_term_teacher_a_results@test.com",
            phone="08090000013",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Result Principal B",
            email="principal_b_results@test.com",
            phone="08090000014",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_b = User(
            full_name="Result Teacher B",
            email="teacher_b_results@test.com",
            phone="08090000015",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        school_users = [
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_form_teacher_a,
            cls.user_subject_teacher_1_a,
            cls.user_subject_teacher_multi_a,
            cls.user_dual_teacher_a,
            cls.user_unassigned_teacher_a,
            cls.user_principal_and_teacher_a,
            cls.user_inactive_form_teacher_a,
            cls.user_inactive_sub_teacher_a,
            cls.user_diff_class_teacher_a,
            cls.user_diff_term_teacher_a,
            cls.user_principal_b,
            cls.user_teacher_b,
        ]
        db.session.add_all(school_users)
        db.session.flush()
        cls.created_user_ids = [u.id for u in ([cls.user_super_admin] + school_users)]

        # Assign Roles
        role_assignments = [
            (cls.user_super_admin, cls.role_super_admin, None),
            (cls.user_principal_a, cls.role_principal, cls.school_a.id),
            (cls.user_ict_admin_a, cls.role_ict_admin, cls.school_a.id),
            (cls.user_form_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_subject_teacher_1_a, cls.role_teacher, cls.school_a.id),
            (cls.user_subject_teacher_multi_a, cls.role_teacher, cls.school_a.id),
            (cls.user_dual_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_unassigned_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_principal_and_teacher_a, cls.role_principal, cls.school_a.id),
            (cls.user_principal_and_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_inactive_form_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_inactive_sub_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_diff_class_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_diff_term_teacher_a, cls.role_teacher, cls.school_a.id),
            (cls.user_principal_b, cls.role_principal, cls.school_b.id),
            (cls.user_teacher_b, cls.role_teacher, cls.school_b.id),
        ]
        for user_obj, role_obj, sch_id in role_assignments:
            ur = UserRole(user_id=user_obj.id, role_id=role_obj.id, school_id=sch_id)
            db.session.add(ur)
        db.session.flush()

        # 4. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 Session",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_a)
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
        db.session.add_all([cls.term_a1, cls.term_a2])
        db.session.flush()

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

        # Subjects
        cls.subject_math = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH")
        cls.subject_eng = Subject(school_id=cls.school_a.id, name="English Language", code="ENG")
        cls.subject_phy = Subject(school_id=cls.school_a.id, name="Physics", code="PHY")
        cls.subject_chem = Subject(school_id=cls.school_a.id, name="Chemistry", code="CHM")
        db.session.add_all([cls.subject_math, cls.subject_eng, cls.subject_phy, cls.subject_chem])
        db.session.flush()

        # Offerings for Class A1 Term A1
        cls.offering_math = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_eng = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_eng.id,
            academic_term_id=cls.term_a1.id,
            display_order=2,
            is_active=True,
        )
        cls.offering_phy = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_phy.id,
            academic_term_id=cls.term_a1.id,
            display_order=3,
            is_active=True,
        )
        cls.offering_chem = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_chem.id,
            academic_term_id=cls.term_a1.id,
            display_order=4,
            is_active=True,
        )
        # Offering for Class A1 Term A2
        cls.offering_term2 = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a2.id,
            display_order=1,
            is_active=True,
        )
        # Offering for Class A2 Term A1
        cls.offering_class2 = ClassSubjectOffering(
            school_class_id=cls.class_a2.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([
            cls.offering_math,
            cls.offering_eng,
            cls.offering_phy,
            cls.offering_chem,
            cls.offering_term2,
            cls.offering_class2,
        ])
        db.session.flush()

        # 5. Students in Class A1
        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A1/001",
            surname="Adewale",
            first_name="Bisi",
            gender="Female",
            date_of_birth=date(2010, 5, 12),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/A1/002",
            surname="Chukwu",
            first_name="Amaka",
            gender="Female",
            date_of_birth=date(2010, 8, 20),
            is_active=True,
        )
        db.session.add_all([cls.student_1, cls.student_2])
        db.session.flush()

        cls.enr_1 = StudentEnrollment(
            student_id=cls.student_1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_2 = StudentEnrollment(
            student_id=cls.student_2.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([cls.enr_1, cls.enr_2])
        db.session.flush()

        cls.place_1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.place_2 = StudentTermPlacement(
            student_enrollment_id=cls.enr_2.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.place_1, cls.place_2])
        db.session.flush()

        # 6. Teacher Assignments (each active subject in Class A1 has exactly 1 active teacher assignment)
        # Form Teacher for Class A1 Term A1
        cls.assign_ft_a1 = FormTeacherAssignment(
            teacher_id=cls.user_form_teacher_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Subject Teacher 1: Chemistry in Class A1 Term A1
        cls.assign_st_chem = SubjectTeacherAssignment(
            teacher_id=cls.user_subject_teacher_1_a.id,
            subject_id=cls.subject_chem.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Subject Teacher Multi: Math and Eng in Class A1 Term A1
        cls.assign_st_multi_math = SubjectTeacherAssignment(
            teacher_id=cls.user_subject_teacher_multi_a.id,
            subject_id=cls.subject_math.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assign_st_multi_eng = SubjectTeacherAssignment(
            teacher_id=cls.user_subject_teacher_multi_a.id,
            subject_id=cls.subject_eng.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Dual Teacher: Form Teacher for Class A1 Term A1 + Subject Teacher for Physics
        cls.assign_dual_ft = FormTeacherAssignment(
            teacher_id=cls.user_dual_teacher_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assign_dual_st_phy = SubjectTeacherAssignment(
            teacher_id=cls.user_dual_teacher_a.id,
            subject_id=cls.subject_phy.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Inactive Form Teacher
        cls.assign_inactive_ft = FormTeacherAssignment(
            teacher_id=cls.user_inactive_form_teacher_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=False,
        )
        # Inactive Subject Teacher
        cls.assign_inactive_st = SubjectTeacherAssignment(
            teacher_id=cls.user_inactive_sub_teacher_a.id,
            subject_id=cls.subject_chem.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a1.id,
            is_active=False,
        )
        # Assigned to Different Class (Class A2)
        cls.assign_diff_class_ft = FormTeacherAssignment(
            teacher_id=cls.user_diff_class_teacher_a.id,
            school_class_id=cls.class_a2.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        # Assigned to Different Term (Term A2)
        cls.assign_diff_term_ft = FormTeacherAssignment(
            teacher_id=cls.user_diff_term_teacher_a.id,
            school_class_id=cls.class_a1.id,
            academic_term_id=cls.term_a2.id,
            is_active=True,
        )

        db.session.add_all([
            cls.assign_ft_a1,
            cls.assign_st_chem,
            cls.assign_st_multi_math,
            cls.assign_st_multi_eng,
            cls.assign_dual_ft,
            cls.assign_dual_st_phy,
            cls.assign_inactive_ft,
            cls.assign_inactive_st,
            cls.assign_diff_class_ft,
            cls.assign_diff_term_ft,
        ])
        db.session.flush()

        # 7. Create Computation Runs for Testing
        # Run 1: Active PUBLISHED run (Version 2) for Class A1, Term A1
        cls.run_published_active = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            computation_version=2,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=4,
            student_count=2,
            computed_by=cls.user_principal_a.id,
        )
        # Run 2: Active COMPUTED run for Class A2, Term A1
        cls.run_computed_active = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a2.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=0,
            computed_by=cls.user_principal_a.id,
        )
        # Run 3: Active UNLOCKED run for Class A1, Term A2
        cls.run_unlocked_active = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a2.id,
            school_class_id=cls.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_UNLOCKED,
            is_active=True,
            divisor=1,
            student_count=0,
            computed_by=cls.user_principal_a.id,
        )
        # Run 4: Inactive SUPERSEDED run (Version 1) for Class A1, Term A1
        cls.run_superseded_inactive = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_SUPERSEDED,
            is_active=False,
            divisor=4,
            student_count=2,
            computed_by=cls.user_principal_a.id,
        )

        db.session.add_all([
            cls.run_published_active,
            cls.run_computed_active,
            cls.run_unlocked_active,
            cls.run_superseded_inactive,
        ])
        db.session.flush()

        # Populate StudentTermResults and StudentSubjectResults for run_published_active
        cls.term_result_1 = StudentTermResult(
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_1.id,
            student_enrollment_id=cls.enr_1.id,
            student_term_placement_id=cls.place_1.id,
            total_score=330,
            divisor=4,
            average_score=Decimal("82.50"),
            position=1,
            class_size=2,
            is_access_blocked=False,
        )
        cls.term_result_2 = StudentTermResult(
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_2.id,
            student_enrollment_id=cls.enr_2.id,
            student_term_placement_id=cls.place_2.id,
            total_score=280,
            divisor=4,
            average_score=Decimal("70.00"),
            position=2,
            class_size=2,
            is_access_blocked=False,
        )
        db.session.add_all([cls.term_result_1, cls.term_result_2])
        db.session.flush()

        # Subject results for Student 1: Math (85), Eng (75), Phy (80), Chem (90)
        cls.sr_1_math = StudentSubjectResult(
            student_term_result_id=cls.term_result_1.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_1.id,
            class_subject_offering_id=cls.offering_math.id,
            subject_id=cls.subject_math.id,
            ca_score=40,
            exam_score=45,
            total_score=85,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )
        cls.sr_1_eng = StudentSubjectResult(
            student_term_result_id=cls.term_result_1.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_1.id,
            class_subject_offering_id=cls.offering_eng.id,
            subject_id=cls.subject_eng.id,
            ca_score=35,
            exam_score=40,
            total_score=75,
            is_score_missing=False,
            grade="B",
            remark="Very Good",
        )
        cls.sr_1_phy = StudentSubjectResult(
            student_term_result_id=cls.term_result_1.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_1.id,
            class_subject_offering_id=cls.offering_phy.id,
            subject_id=cls.subject_phy.id,
            ca_score=40,
            exam_score=40,
            total_score=80,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )
        cls.sr_1_chem = StudentSubjectResult(
            student_term_result_id=cls.term_result_1.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_1.id,
            class_subject_offering_id=cls.offering_chem.id,
            subject_id=cls.subject_chem.id,
            ca_score=35,
            exam_score=55,
            total_score=90,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )

        # Subject results for Student 2: Math (70), Eng (65), Phy (75), Chem (70)
        cls.sr_2_math = StudentSubjectResult(
            student_term_result_id=cls.term_result_2.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_2.id,
            class_subject_offering_id=cls.offering_math.id,
            subject_id=cls.subject_math.id,
            ca_score=35,
            exam_score=35,
            total_score=70,
            is_score_missing=False,
            grade="B",
            remark="Good",
        )
        cls.sr_2_eng = StudentSubjectResult(
            student_term_result_id=cls.term_result_2.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_2.id,
            class_subject_offering_id=cls.offering_eng.id,
            subject_id=cls.subject_eng.id,
            ca_score=35,
            exam_score=30,
            total_score=65,
            is_score_missing=False,
            grade="C",
            remark="Credit",
        )
        cls.sr_2_phy = StudentSubjectResult(
            student_term_result_id=cls.term_result_2.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_2.id,
            class_subject_offering_id=cls.offering_phy.id,
            subject_id=cls.subject_phy.id,
            ca_score=35,
            exam_score=40,
            total_score=75,
            is_score_missing=False,
            grade="B",
            remark="Very Good",
        )
        cls.sr_2_chem = StudentSubjectResult(
            student_term_result_id=cls.term_result_2.id,
            computation_run_id=cls.run_published_active.id,
            student_id=cls.student_2.id,
            class_subject_offering_id=cls.offering_chem.id,
            subject_id=cls.subject_chem.id,
            ca_score=35,
            exam_score=35,
            total_score=70,
            is_score_missing=False,
            grade="B",
            remark="Good",
        )

        db.session.add_all([
            cls.sr_1_math, cls.sr_1_eng, cls.sr_1_phy, cls.sr_1_chem,
            cls.sr_2_math, cls.sr_2_eng, cls.sr_2_phy, cls.sr_2_chem,
        ])
        for stu in (cls.student_1, cls.student_2):
            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=cls.school_a.id,
                student_id=stu.id,
                school_class_id=cls.class_a1.id,
                academic_session_id=cls.session_a.id,
                academic_term_id=cls.term_a1.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=cls.user_super_admin.id,
            ))
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def test_01_teacher_cannot_access_computed_run(self):
        """Teacher accessing COMPUTED run receives PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_form_teacher_a,
                run_id=self.run_computed_active.id,
            )
        self.assertIn("Results for this computation run have not been published.", str(ctx.exception))

    def test_02_teacher_cannot_access_unlocked_run(self):
        """Teacher accessing UNLOCKED run receives PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_form_teacher_a,
                run_id=self.run_unlocked_active.id,
            )
        self.assertIn("Results for this computation run have not been published.", str(ctx.exception))

    def test_03_teacher_cannot_access_superseded_run(self):
        """Teacher accessing SUPERSEDED / inactive run receives PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_form_teacher_a,
                run_id=self.run_superseded_inactive.id,
            )
        self.assertIn("Cannot access results: Computation run is no longer active.", str(ctx.exception))

    def test_04_teacher_can_access_active_published_run_when_assigned(self):
        """Teacher accessing active PUBLISHED run succeeds when valid assignment exists."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_form_teacher_a,
            run_id=self.run_published_active.id,
        )
        self.assertEqual(run.id, self.run_published_active.id)
        self.assertEqual(len(results_data), 2)

    # =========================================================================
    # B. Form Teacher Scope
    # =========================================================================

    def test_05_form_teacher_retrieves_full_class_result_all_subjects(self):
        """Active Form Teacher retrieves the complete class result with all subjects for all students."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_form_teacher_a,
            run_id=self.run_published_active.id,
        )
        self.assertEqual(len(results_data), 2)
        for term_res, subj_list in results_data:
            self.assertEqual(len(subj_list), 4)
            subj_ids = {s.subject_id for s in subj_list}
            self.assertEqual(
                subj_ids,
                {self.subject_math.id, self.subject_eng.id, self.subject_phy.id, self.subject_chem.id},
            )

    def test_06_form_teacher_with_subject_assignment_still_receives_full_class_result(self):
        """Form Teacher assignment takes precedence over SubjectTeacherAssignment, granting full class result."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_dual_teacher_a,
            run_id=self.run_published_active.id,
        )
        self.assertEqual(len(results_data), 2)
        for term_res, subj_list in results_data:
            self.assertEqual(len(subj_list), 4)
            subj_ids = {s.subject_id for s in subj_list}
            self.assertEqual(
                subj_ids,
                {self.subject_math.id, self.subject_eng.id, self.subject_phy.id, self.subject_chem.id},
            )

    # =========================================================================
    # C. Subject Teacher Scope
    # =========================================================================

    def test_07_subject_teacher_retrieves_only_assigned_subject(self):
        """Active Subject Teacher (not Form Teacher) sees only their assigned subject for each student."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_subject_teacher_1_a,
            run_id=self.run_published_active.id,
        )
        # All students in the run remain present
        self.assertEqual(len(results_data), 2)
        student_ids = [tr.student_id for tr, _ in results_data]
        self.assertEqual(student_ids, [self.student_1.id, self.student_2.id])

        # Only Chemistry is present in each student's subject results
        for term_res, subj_list in results_data:
            self.assertEqual(len(subj_list), 1)
            self.assertEqual(subj_list[0].subject_id, self.subject_chem.id)

    def test_08_subject_teacher_with_multiple_subjects_retrieves_union_of_assigned_subjects(self):
        """Subject Teacher assigned to multiple subjects sees the union of their assigned subjects."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_subject_teacher_multi_a,
            run_id=self.run_published_active.id,
        )
        self.assertEqual(len(results_data), 2)
        for term_res, subj_list in results_data:
            self.assertEqual(len(subj_list), 2)
            subj_ids = {s.subject_id for s in subj_list}
            self.assertEqual(subj_ids, {self.subject_math.id, self.subject_eng.id})

    def test_09_inactive_subject_teacher_assignment_denied(self):
        """Teacher with an inactive SubjectTeacherAssignment is denied access."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_inactive_sub_teacher_a,
                run_id=self.run_published_active.id,
            )
        self.assertIn(
            "User is not assigned to this class as a form teacher or subject teacher.",
            str(ctx.exception),
        )

    # =========================================================================
    # D. Assignment Denial
    # =========================================================================

    def test_10_unassigned_teacher_denied(self):
        """Teacher with view_results permission but no assignment to the class is denied."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_unassigned_teacher_a,
                run_id=self.run_published_active.id,
            )
        self.assertIn(
            "User is not assigned to this class as a form teacher or subject teacher.",
            str(ctx.exception),
        )

    # =========================================================================
    # E. Assignment Exactness
    # =========================================================================

    def test_11_teacher_assigned_to_different_class_denied(self):
        """Teacher assigned to a different class arm cannot access this class's results."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_diff_class_teacher_a,
                run_id=self.run_published_active.id,
            )
        self.assertIn(
            "User is not assigned to this class as a form teacher or subject teacher.",
            str(ctx.exception),
        )

    def test_12_teacher_assigned_to_different_term_denied(self):
        """Teacher assigned to a different academic term cannot access this term's results."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_diff_term_teacher_a,
                run_id=self.run_published_active.id,
            )
        self.assertIn(
            "User is not assigned to this class as a form teacher or subject teacher.",
            str(ctx.exception),
        )

    def test_13_inactive_form_teacher_assignment_denied(self):
        """Teacher with an inactive FormTeacherAssignment is denied access."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_inactive_form_teacher_a,
                run_id=self.run_published_active.id,
            )
        self.assertIn(
            "User is not assigned to this class as a form teacher or subject teacher.",
            str(ctx.exception),
        )

    # =========================================================================
    # F. Administrative Access
    # =========================================================================

    def test_14_principal_can_access_all_run_statuses(self):
        """Principal can access COMPUTED, UNLOCKED, PUBLISHED, and SUPERSEDED runs within their school."""
        runs_to_test = [
            self.run_computed_active,
            self.run_unlocked_active,
            self.run_published_active,
            self.run_superseded_inactive,
        ]
        for run_obj in runs_to_test:
            run, results_data = ResultComputationService.get_run_results(
                calling_user=self.user_principal_a,
                run_id=run_obj.id,
            )
            self.assertEqual(run.id, run_obj.id)
            self.assertIsInstance(results_data, list)

    def test_15_ict_admin_can_access_all_run_statuses(self):
        """ICT_ADMIN can access COMPUTED, UNLOCKED, PUBLISHED, and SUPERSEDED runs within their school."""
        runs_to_test = [
            self.run_computed_active,
            self.run_unlocked_active,
            self.run_published_active,
            self.run_superseded_inactive,
        ]
        for run_obj in runs_to_test:
            run, results_data = ResultComputationService.get_run_results(
                calling_user=self.user_ict_admin_a,
                run_id=run_obj.id,
            )
            self.assertEqual(run.id, run_obj.id)
            self.assertIsInstance(results_data, list)

    def test_16_super_admin_can_access_all_run_statuses(self):
        """SUPER_ADMIN can access COMPUTED, UNLOCKED, PUBLISHED, and SUPERSEDED runs across schools."""
        runs_to_test = [
            self.run_computed_active,
            self.run_unlocked_active,
            self.run_published_active,
            self.run_superseded_inactive,
        ]
        for run_obj in runs_to_test:
            run, results_data = ResultComputationService.get_run_results(
                calling_user=self.user_super_admin,
                run_id=run_obj.id,
            )
            self.assertEqual(run.id, run_obj.id)
            self.assertIsInstance(results_data, list)

    # =========================================================================
    # G. Role Precedence
    # =========================================================================

    def test_17_user_with_principal_and_teacher_roles_receives_admin_access(self):
        """A user holding both PRINCIPAL and TEACHER roles receives unrestricted administrative access."""
        # Has no FormTeacherAssignment or SubjectTeacherAssignment, but accesses COMPUTED and PUBLISHED
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_principal_and_teacher_a,
            run_id=self.run_computed_active.id,
        )
        self.assertEqual(run.id, self.run_computed_active.id)

        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_principal_and_teacher_a,
            run_id=self.run_published_active.id,
        )
        self.assertEqual(run.id, self.run_published_active.id)
        self.assertEqual(len(results_data), 2)
        for term_res, subj_list in results_data:
            self.assertEqual(len(subj_list), 4)

    # =========================================================================
    # H. Existing Response Contract & Ordering
    # =========================================================================

    def test_18_response_contract_structure_and_ordering(self):
        """Verify get_run_results return contract, student ordering, and subject ordering."""
        run, results_data = ResultComputationService.get_run_results(
            calling_user=self.user_principal_a,
            run_id=self.run_published_active.id,
        )
        self.assertIsInstance(run, ResultComputationRun)
        self.assertIsInstance(results_data, list)

        # Check tuple structure: (StudentTermResult, [StudentSubjectResult, ...])
        for item in results_data:
            self.assertIsInstance(item, tuple)
            self.assertEqual(len(item), 2)
            self.assertIsInstance(item[0], StudentTermResult)
            self.assertIsInstance(item[1], list)
            for sr in item[1]:
                self.assertIsInstance(sr, StudentSubjectResult)

        # Students ordered by surname ASC: "Adewale" (student_1) then "Chukwu" (student_2)
        self.assertEqual(results_data[0][0].student_id, self.student_1.id)
        self.assertEqual(results_data[1][0].student_id, self.student_2.id)

        # Subjects ordered by ClassSubjectOffering.display_order ASC:
        # offering_math (1), offering_eng (2), offering_phy (3), offering_chem (4)
        student_1_subjs = results_data[0][1]
        self.assertEqual(student_1_subjs[0].subject_id, self.subject_math.id)
        self.assertEqual(student_1_subjs[1].subject_id, self.subject_eng.id)
        self.assertEqual(student_1_subjs[2].subject_id, self.subject_phy.id)
        self.assertEqual(student_1_subjs[3].subject_id, self.subject_chem.id)

    # =========================================================================
    # I. Security & Tenant Isolation
    # =========================================================================

    def test_19_teacher_from_another_school_blocked(self):
        """Teacher from another school is blocked from accessing School A's computation run."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_teacher_b,
                run_id=self.run_published_active.id,
            )
        self.assertIn("User does not have permission to access resources from another school.", str(ctx.exception))

    def test_20_principal_from_another_school_blocked(self):
        """Principal from another school is blocked from accessing School A's computation run."""
        with self.assertRaises(PermissionError) as ctx:
            ResultComputationService.get_run_results(
                calling_user=self.user_principal_b,
                run_id=self.run_published_active.id,
            )
        self.assertIn("User does not have permission to access resources from another school.", str(ctx.exception))

    # =========================================================================
    # J. Lifecycle Actor Attribution & N+1 Query Tests
    # =========================================================================

    def test_21_serialize_run_includes_actor_names(self):
        """Serializer includes computed_by_name, published_by_name, and unlocked_by_name."""
        run = self.run_published_active
        run.published_by = self.user_ict_admin_a.id
        run.published_by_user = self.user_ict_admin_a
        run.unlocked_by = self.user_super_admin.id
        run.unlocked_by_user = self.user_super_admin
        db.session.flush()

        serialized = serialize_result_computation_run(run)
        self.assertEqual(serialized["computed_by"], self.user_principal_a.id)
        self.assertEqual(serialized["computed_by_name"], self.user_principal_a.full_name)
        self.assertEqual(serialized["published_by"], self.user_ict_admin_a.id)
        self.assertEqual(serialized["published_by_name"], self.user_ict_admin_a.full_name)
        self.assertEqual(serialized["unlocked_by"], self.user_super_admin.id)
        self.assertEqual(serialized["unlocked_by_name"], self.user_super_admin.full_name)

        # Reset published_by and unlocked_by to verify None handling
        run.published_by = None
        run.published_by_user = None
        run.unlocked_by = None
        run.unlocked_by_user = None
        db.session.flush()

        serialized_none = serialize_result_computation_run(run)
        self.assertIsNone(serialized_none["published_by"])
        self.assertIsNone(serialized_none["published_by_name"])
        self.assertIsNone(serialized_none["unlocked_by"])
        self.assertIsNone(serialized_none["unlocked_by_name"])

    def test_22_serialize_run_missing_actor_fallback(self):
        """Missing or unresolvable actors safely fallback to 'Unknown Staff' without raising."""
        dummy_run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=98,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=False,
            divisor=1,
            student_count=0,
            computed_by=999999,
            published_by=999998,
            unlocked_by=999997,
        )
        serialized = serialize_result_computation_run(dummy_run)
        self.assertEqual(serialized["computed_by_name"], "Unknown Staff")
        self.assertEqual(serialized["published_by_name"], "Unknown Staff")
        self.assertEqual(serialized["unlocked_by_name"], "Unknown Staff")

    def test_23_listing_runs_eager_loads_actor_relationships_avoiding_n_plus_one(self):
        """Listing computation runs eager-loads actor user relationships to prevent N+1 queries."""
        runs = ResultComputationService.list_runs(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
        )
        self.assertGreater(len(runs), 1)

        captured_queries = []
        def listener(conn, cursor, statement, parameters, context, executemany):
            captured_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", listener)
        try:
            for r in runs:
                _ = serialize_result_computation_run(r)
        finally:
            event.remove(db.engine, "before_cursor_execute", listener)

        user_queries = [
            q for q in captured_queries
            if "FROM users" in q and "JOIN users" not in q and "result_computation_runs" not in q
        ]
        self.assertEqual(len(user_queries), 0, f"Expected 0 lazy User queries, got {len(user_queries)}")

    def _auth_header(self, user_obj):
        token = AuthService.create_access_token(user_obj)
        return {"Authorization": f"Bearer {token}"}

    def test_24_route_run_students_enriches_student_and_subject_identity_preserving_contract(self):
        """GET /api/results/runs/<run_id>/students returns student & subject identity while keeping all existing fields intact."""
        res = self.client.get(
            f"/api/results/runs/{self.run_published_active.id}/students",
            headers=self._auth_header(self.user_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        payload = res.get_json()

        self.assertIn("run", payload)
        self.assertIn("results", payload)
        self.assertEqual(payload["run"]["id"], self.run_published_active.id)
        self.assertEqual(payload["run"]["status"], ResultComputationRun.STATUS_PUBLISHED)

        results = payload["results"]
        self.assertEqual(len(results), 2)

        # Student 1: Adewale Bisi (other_name=None)
        r1 = results[0]
        self.assertEqual(r1["id"], self.term_result_1.id)
        self.assertEqual(r1["student_id"], self.student_1.id)
        self.assertEqual(r1["registration_number"], "REG/A1/001")
        self.assertEqual(r1["surname"], "Adewale")
        self.assertEqual(r1["first_name"], "Bisi")
        self.assertIsNone(r1["other_name"])
        self.assertEqual(r1["full_name"], "Adewale Bisi")
        self.assertEqual(r1["total_score"], 330.0)
        self.assertEqual(r1["final_average"], 82.5)
        self.assertEqual(r1["position"], 1)
        self.assertEqual(r1["total_students"], 2)
        self.assertEqual(r1["subjects_offered"], 4)
        self.assertFalse(r1["is_access_blocked"])
        self.assertIsNotNone(r1["created_at"])

        # Subjects ordered by display_order: Math, Eng, Phy, Chem
        self.assertEqual(len(r1["subjects"]), 4)
        expected_subjects_1 = [
            (self.subject_math.id, self.offering_math.id, "Mathematics", "MTH", 40, 45, 85, "A", "Excellent", 77.5, 85, 70),
            (self.subject_eng.id, self.offering_eng.id, "English Language", "ENG", 35, 40, 75, "B", "Very Good", 70.0, 75, 65),
            (self.subject_phy.id, self.offering_phy.id, "Physics", "PHY", 40, 40, 80, "A", "Excellent", 77.5, 80, 75),
            (self.subject_chem.id, self.offering_chem.id, "Chemistry", "CHM", 35, 55, 90, "A", "Excellent", 80.0, 90, 70),
        ]
        for idx, exp in enumerate(expected_subjects_1):
            subj = r1["subjects"][idx]
            self.assertEqual(subj["subject_id"], exp[0])
            self.assertEqual(subj["class_subject_offering_id"], exp[1])
            self.assertEqual(subj["subject_name"], exp[2])
            self.assertEqual(subj["subject_code"], exp[3])
            self.assertEqual(subj["ca_score"], exp[4])
            self.assertEqual(subj["exam_score"], exp[5])
            self.assertEqual(subj["total_score"], exp[6])
            self.assertFalse(subj["is_score_missing"])
            self.assertEqual(subj["grade"], exp[7])
            self.assertEqual(subj["remark"], exp[8])
            self.assertEqual(subj["ca_weight"], 40)
            self.assertEqual(subj["exam_weight"], 60)
            self.assertEqual(subj["class_average"], exp[9])
            self.assertEqual(subj["class_highest"], exp[10])
            self.assertEqual(subj["class_lowest"], exp[11])

        # Student 2: Chukwu Amaka
        r2 = results[1]
        self.assertEqual(r2["id"], self.term_result_2.id)
        self.assertEqual(r2["student_id"], self.student_2.id)
        self.assertEqual(r2["registration_number"], "REG/A1/002")
        self.assertEqual(r2["surname"], "Chukwu")
        self.assertEqual(r2["first_name"], "Amaka")
        self.assertIsNone(r2["other_name"])
        self.assertEqual(r2["full_name"], "Chukwu Amaka")
        self.assertEqual(r2["total_score"], 280.0)
        self.assertEqual(r2["final_average"], 70.0)
        self.assertEqual(len(r2["subjects"]), 4)
        self.assertEqual([s["subject_code"] for s in r2["subjects"]], ["MTH", "ENG", "PHY", "CHM"])

    def test_25_route_run_students_handles_optional_names_and_nullable_subject_code(self):
        """Optional other_name and nullable subject_code serialize cleanly without fabricating missing identity values."""
        st_with_other = Student(
            school_id=self.school_a.id,
            registration_number="REG/A1/901",
            surname="Balogun",
            first_name="Tunde",
            other_name="Olu",
            gender="Male",
            date_of_birth=date(2010, 2, 14),
            is_active=True,
        )
        st_blank_other = Student(
            school_id=self.school_a.id,
            registration_number="REG/A1/902",
            surname="Danladi",
            first_name="Musa",
            other_name="   ",
            gender="Male",
            date_of_birth=date(2010, 3, 18),
            is_active=True,
        )
        subj_no_code = Subject(
            school_id=self.school_a.id,
            name="Civic Education",
            code=None,
        )
        db.session.add_all([st_with_other, st_blank_other, subj_no_code])
        db.session.flush()

        enr_other = StudentEnrollment(
            student_id=st_with_other.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        enr_blank = StudentEnrollment(
            student_id=st_blank_other.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        offering_no_code = ClassSubjectOffering(
            school_class_id=self.class_a1.id,
            subject_id=subj_no_code.id,
            academic_term_id=self.term_a1.id,
            display_order=10,
            is_active=True,
        )
        db.session.add_all([enr_other, enr_blank, offering_no_code])
        db.session.flush()

        place_other = StudentTermPlacement(
            student_enrollment_id=enr_other.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        place_blank = StudentTermPlacement(
            student_enrollment_id=enr_blank.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        custom_run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            computation_version=95,
            status=ResultComputationRun.STATUS_SUPERSEDED,
            is_active=False,
            divisor=1,
            student_count=2,
            computed_by=self.user_principal_a.id,
        )
        db.session.add_all([place_other, place_blank, custom_run])
        db.session.flush()

        tr_other = StudentTermResult(
            computation_run_id=custom_run.id,
            student_id=st_with_other.id,
            student_enrollment_id=enr_other.id,
            student_term_placement_id=place_other.id,
            total_score=78,
            divisor=1,
            average_score=Decimal("78.00"),
            position=None,
            class_size=2,
            is_access_blocked=False,
        )
        tr_blank = StudentTermResult(
            computation_run_id=custom_run.id,
            student_id=st_blank_other.id,
            student_enrollment_id=enr_blank.id,
            student_term_placement_id=place_blank.id,
            total_score=64,
            divisor=1,
            average_score=Decimal("64.00"),
            position=None,
            class_size=2,
            is_access_blocked=False,
        )
        db.session.add_all([tr_other, tr_blank])
        db.session.flush()

        sr_other = StudentSubjectResult(
            student_term_result_id=tr_other.id,
            computation_run_id=custom_run.id,
            student_id=st_with_other.id,
            class_subject_offering_id=offering_no_code.id,
            subject_id=subj_no_code.id,
            ca_score=30,
            exam_score=48,
            total_score=78,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )
        sr_blank = StudentSubjectResult(
            student_term_result_id=tr_blank.id,
            computation_run_id=custom_run.id,
            student_id=st_blank_other.id,
            class_subject_offering_id=offering_no_code.id,
            subject_id=subj_no_code.id,
            ca_score=24,
            exam_score=40,
            total_score=64,
            is_score_missing=False,
            grade="B",
            remark="Very Good",
        )
        db.session.add_all([sr_other, sr_blank])
        for stu in (st_with_other, st_blank_other):
            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=stu.id,
                school_class_id=self.class_a1.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))
        db.session.commit()

        res = self.client.get(
            f"/api/results/runs/{custom_run.id}/students",
            headers=self._auth_header(self.user_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        rows = res.get_json()["results"]
        self.assertEqual(len(rows), 2)

        self.assertEqual(rows[0]["surname"], "Balogun")
        self.assertEqual(rows[0]["first_name"], "Tunde")
        self.assertEqual(rows[0]["other_name"], "Olu")
        self.assertEqual(rows[0]["full_name"], "Balogun Tunde Olu")
        self.assertEqual(rows[0]["subjects"][0]["subject_name"], "Civic Education")
        self.assertIsNone(rows[0]["subjects"][0]["subject_code"])

        self.assertEqual(rows[1]["surname"], "Danladi")
        self.assertEqual(rows[1]["first_name"], "Musa")
        self.assertIsNone(rows[1]["other_name"])
        self.assertEqual(rows[1]["full_name"], "Danladi Musa")
        self.assertEqual(rows[1]["subjects"][0]["subject_name"], "Civic Education")
        self.assertIsNone(rows[1]["subjects"][0]["subject_code"])

        # Defensive check: missing student/subject relationships do not fabricate ID or registration_number
        detached_tr = StudentTermResult(
            id=888,
            computation_run_id=custom_run.id,
            student_id=777,
            student_enrollment_id=enr_other.id,
            student_term_placement_id=place_other.id,
            total_score=0,
            divisor=1,
            average_score=Decimal("0.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        detached_sr = StudentSubjectResult(
            id=999,
            student_term_result_id=888,
            computation_run_id=custom_run.id,
            student_id=777,
            class_subject_offering_id=offering_no_code.id,
            subject_id=subj_no_code.id,
            ca_score=0,
            exam_score=0,
            total_score=0,
            is_score_missing=True,
        )
        defensive = serialize_run_results(custom_run, [(detached_tr, [detached_sr])])
        self.assertIsNone(defensive["results"][0]["registration_number"])
        self.assertIsNone(defensive["results"][0]["full_name"])
        self.assertIsNone(defensive["results"][0]["subjects"][0]["subject_name"])
        self.assertIsNone(defensive["results"][0]["subjects"][0]["subject_code"])

    def test_26_route_run_students_historical_inactive_transferred_unlocked_and_superseded(self):
        """Inactive or transferred students remain identifiable in UNLOCKED and SUPERSEDED runs for admins, while teachers remain blocked."""
        hist_student = Student(
            school_id=self.school_a.id,
            registration_number="REG/A1/HIST01",
            surname="Okafor",
            first_name="Chidi",
            other_name="Kelechi",
            gender="Male",
            date_of_birth=date(2009, 11, 5),
            is_active=False,  # Deactivated after historical computation
        )
        db.session.add(hist_student)
        db.session.flush()

        hist_enr = StudentEnrollment(
            student_id=hist_student.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="transferred",
        )
        db.session.add(hist_enr)
        db.session.flush()

        hist_place_old = StudentTermPlacement(
            student_enrollment_id=hist_enr.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2025, 9, 1),
            is_current=False,  # Transferred out of class_a1 in term_a1
        )
        hist_place_term2 = StudentTermPlacement(
            student_enrollment_id=hist_enr.id,
            academic_term_id=self.term_a2.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2026, 1, 10),
            is_current=False,  # Historical/transferred placement in term_a2
        )
        db.session.add_all([hist_place_old, hist_place_term2])
        db.session.flush()

        self.run_superseded_inactive.student_count = 1
        self.run_unlocked_active.student_count = 1

        tr_sup = StudentTermResult(
            computation_run_id=self.run_superseded_inactive.id,
            student_id=hist_student.id,
            student_enrollment_id=hist_enr.id,
            student_term_placement_id=hist_place_old.id,
            total_score=70,
            divisor=4,
            average_score=Decimal("17.50"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_sup)
        db.session.flush()
        db.session.add(StudentSubjectResult(
            student_term_result_id=tr_sup.id,
            computation_run_id=self.run_superseded_inactive.id,
            student_id=hist_student.id,
            class_subject_offering_id=self.offering_math.id,
            subject_id=self.subject_math.id,
            ca_score=30,
            exam_score=40,
            total_score=70,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        ))

        tr_unl = StudentTermResult(
            computation_run_id=self.run_unlocked_active.id,
            student_id=hist_student.id,
            student_enrollment_id=hist_enr.id,
            student_term_placement_id=hist_place_term2.id,
            total_score=65,
            divisor=1,
            average_score=Decimal("65.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_unl)
        db.session.flush()
        db.session.add(StudentSubjectResult(
            student_term_result_id=tr_unl.id,
            computation_run_id=self.run_unlocked_active.id,
            student_id=hist_student.id,
            class_subject_offering_id=self.offering_term2.id,
            subject_id=self.subject_math.id,
            ca_score=25,
            exam_score=40,
            total_score=65,
            is_score_missing=False,
            grade="B",
            remark="Very Good",
        ))
        for term_obj in (self.term_a1, self.term_a2):
            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=hist_student.id,
                school_class_id=self.class_a1.id,
                academic_session_id=self.session_a.id,
                academic_term_id=term_obj.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))
        db.session.commit()

        for admin_user in (self.user_principal_a, self.user_ict_admin_a, self.user_super_admin):
            for run_id in (self.run_superseded_inactive.id, self.run_unlocked_active.id):
                res = self.client.get(
                    f"/api/results/runs/{run_id}/students",
                    headers=self._auth_header(admin_user),
                )
                self.assertEqual(res.status_code, 200)
                rows = res.get_json()["results"]
                matched = [r for r in rows if r["student_id"] == hist_student.id]
                self.assertEqual(len(matched), 1)
                self.assertEqual(matched[0]["registration_number"], "REG/A1/HIST01")
                self.assertEqual(matched[0]["full_name"], "Okafor Chidi Kelechi")
                self.assertEqual(matched[0]["subjects"][0]["subject_name"], "Mathematics")
                self.assertEqual(matched[0]["subjects"][0]["subject_code"], "MTH")

        # Teachers cannot inspect SUPERSEDED or UNLOCKED runs
        for run_id in (self.run_superseded_inactive.id, self.run_unlocked_active.id):
            res_teacher = self.client.get(
                f"/api/results/runs/{run_id}/students",
                headers=self._auth_header(self.user_form_teacher_a),
            )
            self.assertEqual(res_teacher.status_code, 403)

    def test_27_route_run_students_preserves_rbac_and_tenant_isolation(self):
        """HTTP route enforces teacher assignment scoping, cross-school denial, and SUPER_ADMIN ownership."""
        other_super = User(
            full_name="Other Unrelated Super Admin",
            email="other_super_ctrl@test.com",
            phone="08090009999",
            school_id=None,
            password_hash=generate_password_hash("OtherPass123!"),
            is_active=True,
        )
        db.session.add(other_super)
        db.session.flush()
        db.session.add(UserRole(user_id=other_super.id, role_id=self.role_super_admin.id, school_id=None))
        db.session.commit()

        # Form Teacher gets all 4 subjects with identity metadata on published run
        res_ft = self.client.get(
            f"/api/results/runs/{self.run_published_active.id}/students",
            headers=self._auth_header(self.user_form_teacher_a),
        )
        self.assertEqual(res_ft.status_code, 200)
        self.assertEqual(len(res_ft.get_json()["results"][0]["subjects"]), 4)
        self.assertEqual(res_ft.get_json()["results"][0]["full_name"], "Adewale Bisi")

        # Subject Teacher 1 sees only Chemistry with identity metadata
        res_st = self.client.get(
            f"/api/results/runs/{self.run_published_active.id}/students",
            headers=self._auth_header(self.user_subject_teacher_1_a),
        )
        self.assertEqual(res_st.status_code, 200)
        st_rows = res_st.get_json()["results"]
        self.assertEqual(len(st_rows), 2)
        for row in st_rows:
            self.assertEqual(len(row["subjects"]), 1)
            self.assertEqual(row["subjects"][0]["subject_name"], "Chemistry")
            self.assertEqual(row["subjects"][0]["subject_code"], "CHM")

        # Denied callers
        for denied_user in (
            self.user_unassigned_teacher_a,
            self.user_principal_b,
            self.user_teacher_b,
            other_super,
        ):
            res_denied = self.client.get(
                f"/api/results/runs/{self.run_published_active.id}/students",
                headers=self._auth_header(denied_user),
            )
            self.assertEqual(res_denied.status_code, 403)

    def test_28_get_run_results_eager_loads_student_and_subject_avoiding_n_plus_one(self):
        """get_run_results eager-loads Student and Subject so serializing many students & subjects emits zero N+1 queries."""
        db.session.expire_all()
        fetch_queries = []

        def fetch_listener(conn, cursor, statement, parameters, context, executemany):
            fetch_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", fetch_listener)
        try:
            run, results_data = ResultComputationService.get_run_results(
                calling_user=self.user_principal_a,
                run_id=self.run_published_active.id,
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", fetch_listener)

        self.assertEqual(len(results_data), 2)
        # Verify JOIN eager-loading happened on the main term & subject queries
        term_queries = [q for q in fetch_queries if "FROM student_term_results" in q]
        subj_queries = [q for q in fetch_queries if "FROM student_subject_results" in q]
        self.assertEqual(len(term_queries), 1)
        self.assertEqual(len(subj_queries), 1)
        self.assertIn("JOIN students", term_queries[0])
        self.assertIn("JOIN subjects", subj_queries[0])

        # Verify serialization triggers zero lazy queries for students or subjects
        serialize_queries = []

        def serialize_listener(conn, cursor, statement, parameters, context, executemany):
            serialize_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", serialize_listener)
        try:
            serialized = serialize_run_results(run, results_data)
        finally:
            event.remove(db.engine, "before_cursor_execute", serialize_listener)

        self.assertEqual(
            len(serialize_queries),
            0,
            f"Expected 0 lazy queries during serialization, got {len(serialize_queries)}: {serialize_queries}",
        )
        self.assertEqual(serialized["results"][0]["full_name"], "Adewale Bisi")
        self.assertEqual(serialized["results"][0]["subjects"][0]["subject_name"], "Mathematics")


if __name__ == "__main__":
    unittest.main()
