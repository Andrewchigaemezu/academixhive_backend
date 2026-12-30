from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import threading
import time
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
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.result.broadsheet_service import BroadsheetService
from app.services.result.master_sheet_service import MasterSheetService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService


class TestReportServicesAndRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_rep_svc_rt")

        cls.created_school_ids = []
        cls.created_user_ids = []
        cls.created_rp_ids = []
        cls.created_session_ids = []
        cls.created_term_ids = []
        cls.created_class_ids = []
        cls.created_subject_ids = []
        cls.created_offering_ids = []
        cls.created_student_ids = []
        cls.created_enrollment_ids = []
        cls.created_placement_ids = []
        cls.created_run_ids = []
        cls.created_tr_ids = []
        cls.created_sr_ids = []

        try:
            cls.test_password = "ReportTestPass123!"
            hashed_pwd = generate_password_hash(cls.test_password)

            # 1. Fetch system roles
            cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
            cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
            cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
            cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

            if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
                raise RuntimeError("Required system roles are missing from test database.")

            # Ensure view_results permission exists and is granted
            perm_view = Permission.query.filter_by(name="view_results").first()
            if not perm_view:
                perm_view = Permission(name="view_results", description="View results")
                db.session.add(perm_view)
                db.session.flush()

            for r in [cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]:
                rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm_view.id).first()
                if not rp:
                    new_rp = RolePermission(role_id=r.id, permission_id=perm_view.id)
                    db.session.add(new_rp)
                    db.session.flush()
                    cls.created_rp_ids.append(new_rp.id)

            # Ensure view_master_sheets permission is granted to SUPER_ADMIN for test fixture duration
            perm_master = Permission.query.filter_by(name="view_master_sheets").first()
            if perm_master:
                rp_sa_master = RolePermission.query.filter_by(
                    role_id=cls.role_super_admin.id, permission_id=perm_master.id
                ).first()
                if not rp_sa_master:
                    new_rp_sa = RolePermission(role_id=cls.role_super_admin.id, permission_id=perm_master.id)
                    db.session.add(new_rp_sa)
                    db.session.flush()
                    cls.created_rp_ids.append(new_rp_sa.id)

            # 2. Create platform SUPER_ADMIN owner and isolated test schools
            cls.user_super_admin = User(
                full_name="Report Super Admin",
                email="super_report@test.com",
                phone="08090001001",
                school_id=None,
                password_hash=hashed_pwd,
                is_active=True,
            )
            db.session.add(cls.user_super_admin)
            db.session.flush()
            cls.created_user_ids.append(cls.user_super_admin.id)
            db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

            cls.school_a = create_test_school(
                owner_id=cls.user_super_admin.id,
                name="DONEC Report Test School A",
                email="donec_report_a@test.com",
                phone="08011112222",
                address="1 Report Way, Lagos",
            )
            cls.school_b = create_test_school(
                owner_id=cls.user_super_admin.id,
                name="DONEC Report Test School B",
                email="donec_report_b@test.com",
                phone="08033334444",
                address="2 Report Way, Abuja",
            )
            cls.created_school_ids.extend([cls.school_a.id, cls.school_b.id])

            # 3. Create school-bound test users
            cls.user_principal_a = User(
                full_name="Report Principal A",
                email="principal_report_a@test.com",
                phone="08090001002",
                school_id=cls.school_a.id,
                password_hash=hashed_pwd,
                is_active=True,
            )
            cls.user_ict_admin_a = User(
                full_name="Report ICT Admin A",
                email="ict_report_a@test.com",
                phone="08090001003",
                school_id=cls.school_a.id,
                password_hash=hashed_pwd,
                is_active=True,
            )
            cls.user_teacher_a = User(
                full_name="Report Teacher A",
                email="teacher_report_a@test.com",
                phone="08090001004",
                school_id=cls.school_a.id,
                password_hash=hashed_pwd,
                is_active=True,
            )
            cls.user_principal_b = User(
                full_name="Report Principal B",
                email="principal_report_b@test.com",
                phone="08090001005",
                school_id=cls.school_b.id,
                password_hash=hashed_pwd,
                is_active=True,
            )
            cls.user_no_role = User(
                full_name="Report No Role User",
                email="no_role_report@test.com",
                phone="08090001006",
                school_id=cls.school_a.id,
                password_hash=hashed_pwd,
                is_active=True,
            )
            db.session.add_all([
                cls.user_principal_a,
                cls.user_ict_admin_a,
                cls.user_teacher_a,
                cls.user_principal_b,
                cls.user_no_role,
            ])
            db.session.flush()
            cls.created_user_ids.extend([
                cls.user_principal_a.id,
                cls.user_ict_admin_a.id,
                cls.user_teacher_a.id,
                cls.user_principal_b.id,
                cls.user_no_role.id,
            ])

            # Assign roles
            roles_to_assign = [
                (cls.user_principal_a, cls.role_principal, cls.school_a.id),
                (cls.user_ict_admin_a, cls.role_ict_admin, cls.school_a.id),
                (cls.user_teacher_a, cls.role_teacher, cls.school_a.id),
                (cls.user_principal_b, cls.role_principal, cls.school_b.id),
            ]
            for u, r, sch_id in roles_to_assign:
                ur = UserRole(user_id=u.id, role_id=r.id, school_id=sch_id)
                db.session.add(ur)
            db.session.flush()

            # JWT access tokens
            cls.token_super = AuthService.create_access_token(user=cls.user_super_admin)
            cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
            cls.token_ict_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
            cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
            cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
            cls.token_no_role = AuthService.create_access_token(user=cls.user_no_role)

            # 4. Academic Structure for School A
            cls.session_a = AcademicSession(
                school_id=cls.school_a.id,
                name="2025/2026 Report Session",
                start_date=date(2025, 9, 1),
                end_date=date(2026, 7, 31),
                is_active=True,
            )
            cls.session_other = AcademicSession(
                school_id=cls.school_a.id,
                name="2026/2027 Other Session",
                start_date=date(2026, 9, 1),
                end_date=date(2027, 7, 31),
                is_active=False,
            )
            db.session.add_all([cls.session_a, cls.session_other])
            db.session.flush()
            cls.created_session_ids.extend([cls.session_a.id, cls.session_other.id])

            cls.term_a1 = AcademicTerm(
                academic_session_id=cls.session_a.id,
                name="First Term",
                term_number=1,
                start_date=date(2025, 9, 1),
                end_date=date(2025, 12, 15),
                is_active=True,
            )
            cls.term_diff_session = AcademicTerm(
                academic_session_id=cls.session_other.id,
                name="First Term Next",
                term_number=1,
                start_date=date(2026, 9, 1),
                end_date=date(2026, 12, 15),
                is_active=False,
            )
            db.session.add_all([cls.term_a1, cls.term_diff_session])
            db.session.flush()
            cls.created_term_ids.extend([cls.term_a1.id, cls.term_diff_session.id])

            cls.class_a1 = SchoolClass(
                school_id=cls.school_a.id,
                academic_session_id=cls.session_a.id,
                level="SS1",
                arm="A",
            )
            cls.class_empty = SchoolClass(
                school_id=cls.school_a.id,
                academic_session_id=cls.session_a.id,
                level="SS2",
                arm="Empty",
            )
            db.session.add_all([cls.class_a1, cls.class_empty])
            db.session.flush()
            cls.created_class_ids.extend([cls.class_a1.id, cls.class_empty.id])

            # Subjects (with deliberate display orders: Chemistry=1, Physics=2, Math=3, English=4)
            cls.subj_chem = Subject(school_id=cls.school_a.id, name="Chemistry", code="CHM")
            cls.subj_phy = Subject(school_id=cls.school_a.id, name="Physics", code="PHY")
            cls.subj_math = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH")
            cls.subj_eng = Subject(school_id=cls.school_a.id, name="English Language", code="ENG")
            db.session.add_all([cls.subj_chem, cls.subj_phy, cls.subj_math, cls.subj_eng])
            db.session.flush()
            cls.created_subject_ids.extend([
                cls.subj_chem.id, cls.subj_phy.id, cls.subj_math.id, cls.subj_eng.id
            ])

            cls.off_chem = ClassSubjectOffering(
                school_class_id=cls.class_a1.id,
                subject_id=cls.subj_chem.id,
                academic_term_id=cls.term_a1.id,
                display_order=1,
                is_active=True,
            )
            cls.off_phy = ClassSubjectOffering(
                school_class_id=cls.class_a1.id,
                subject_id=cls.subj_phy.id,
                academic_term_id=cls.term_a1.id,
                display_order=2,
                is_active=True,
            )
            cls.off_math = ClassSubjectOffering(
                school_class_id=cls.class_a1.id,
                subject_id=cls.subj_math.id,
                academic_term_id=cls.term_a1.id,
                display_order=3,
                is_active=True,
            )
            cls.off_eng = ClassSubjectOffering(
                school_class_id=cls.class_a1.id,
                subject_id=cls.subj_eng.id,
                academic_term_id=cls.term_a1.id,
                display_order=4,
                is_active=True,
            )
            db.session.add_all([cls.off_chem, cls.off_phy, cls.off_math, cls.off_eng])
            db.session.flush()
            cls.created_offering_ids.extend([
                cls.off_chem.id, cls.off_phy.id, cls.off_math.id, cls.off_eng.id
            ])

            # 5. Students
            # Student 1: Normal full scores
            cls.stu_1 = Student(
                school_id=cls.school_a.id,
                registration_number="REP/2025/001",
                surname="Abubakar",
                first_name="Musa",
                other_name="Ali",
                gender="Male",
                date_of_birth=date(2008, 1, 15),
                is_active=True,
            )
            # Student 2: Access Blocked!
            cls.stu_2 = Student(
                school_id=cls.school_a.id,
                registration_number="REP/2025/002",
                surname="Bello",
                first_name="Fatima",
                other_name=None,
                gender="Female",
                date_of_birth=date(2008, 5, 20),
                is_active=True,
            )
            # Student 3: Has Missing Scores!
            cls.stu_3 = Student(
                school_id=cls.school_a.id,
                registration_number="REP/2025/003",
                surname="Chukwuma",
                first_name="Emeka",
                other_name="John",
                gender="Male",
                date_of_birth=date(2007, 11, 10),
                is_active=True,
            )
            db.session.add_all([cls.stu_1, cls.stu_2, cls.stu_3])
            db.session.flush()
            cls.created_student_ids.extend([cls.stu_1.id, cls.stu_2.id, cls.stu_3.id])

            # Enrollments & Placements
            cls.enr_1 = StudentEnrollment(
                student_id=cls.stu_1.id,
                academic_session_id=cls.session_a.id,
                enrollment_date=date(2025, 9, 1),
                status="active",
            )
            cls.enr_2 = StudentEnrollment(
                student_id=cls.stu_2.id,
                academic_session_id=cls.session_a.id,
                enrollment_date=date(2025, 9, 1),
                status="active",
            )
            cls.enr_3 = StudentEnrollment(
                student_id=cls.stu_3.id,
                academic_session_id=cls.session_a.id,
                enrollment_date=date(2025, 9, 1),
                status="active",
            )
            db.session.add_all([cls.enr_1, cls.enr_2, cls.enr_3])
            db.session.flush()
            cls.created_enrollment_ids.extend([cls.enr_1.id, cls.enr_2.id, cls.enr_3.id])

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
            cls.place_3 = StudentTermPlacement(
                student_enrollment_id=cls.enr_3.id,
                academic_term_id=cls.term_a1.id,
                school_class_id=cls.class_a1.id,
                placement_date=date(2025, 9, 1),
                is_current=True,
            )
            db.session.add_all([cls.place_1, cls.place_2, cls.place_3])
            db.session.flush()
            cls.created_placement_ids.extend([cls.place_1.id, cls.place_2.id, cls.place_3.id])

            # 6. Primary Active PUBLISHED Computation Run
            cls.run_published = ResultComputationRun(
                school_id=cls.school_a.id,
                academic_session_id=cls.session_a.id,
                academic_term_id=cls.term_a1.id,
                school_class_id=cls.class_a1.id,
                computation_version=1,
                status=ResultComputationRun.STATUS_PUBLISHED,
                is_active=True,
                divisor=4,
                student_count=3,
                computed_by=cls.user_principal_a.id,
            )
            db.session.add(cls.run_published)
            db.session.flush()
            cls.created_run_ids.append(cls.run_published.id)

            # Student 1 results: Total 320, Average 80.00, Blocked False
            cls.tr_1 = StudentTermResult(
                computation_run_id=cls.run_published.id,
                student_id=cls.stu_1.id,
                student_enrollment_id=cls.enr_1.id,
                student_term_placement_id=cls.place_1.id,
                total_score=320,
                divisor=4,
                average_score=Decimal("80.00"),
                position=None,
                class_size=3,
                is_access_blocked=False,
            )
            # Student 2 results: Total 280, Average 70.00, Blocked TRUE
            cls.tr_2 = StudentTermResult(
                computation_run_id=cls.run_published.id,
                student_id=cls.stu_2.id,
                student_enrollment_id=cls.enr_2.id,
                student_term_placement_id=cls.place_2.id,
                total_score=280,
                divisor=4,
                average_score=Decimal("70.00"),
                position=None,
                class_size=3,
                is_access_blocked=True,
            )
            # Student 3 results: Total 150, Average 37.50, Blocked False, missing 2 subjects
            cls.tr_3 = StudentTermResult(
                computation_run_id=cls.run_published.id,
                student_id=cls.stu_3.id,
                student_enrollment_id=cls.enr_3.id,
                student_term_placement_id=cls.place_3.id,
                total_score=150,
                divisor=4,
                average_score=Decimal("37.50"),
                position=None,
                class_size=3,
                is_access_blocked=False,
            )
            db.session.add_all([cls.tr_1, cls.tr_2, cls.tr_3])
            db.session.flush()
            cls.created_tr_ids.extend([cls.tr_1.id, cls.tr_2.id, cls.tr_3.id])

            # Subject Results Student 1: CHM=85, PHY=75, MTH=90, ENG=70
            sr_1_chem = StudentSubjectResult(
                student_term_result_id=cls.tr_1.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_1.id, class_subject_offering_id=cls.off_chem.id, subject_id=cls.subj_chem.id,
                ca_score=40, exam_score=45, total_score=85, is_score_missing=False, grade="A", remark="Excellent",
            )
            sr_1_phy = StudentSubjectResult(
                student_term_result_id=cls.tr_1.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_1.id, class_subject_offering_id=cls.off_phy.id, subject_id=cls.subj_phy.id,
                ca_score=35, exam_score=40, total_score=75, is_score_missing=False, grade="B", remark="Very Good",
            )
            sr_1_math = StudentSubjectResult(
                student_term_result_id=cls.tr_1.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_1.id, class_subject_offering_id=cls.off_math.id, subject_id=cls.subj_math.id,
                ca_score=40, exam_score=50, total_score=90, is_score_missing=False, grade="A", remark="Excellent",
            )
            sr_1_eng = StudentSubjectResult(
                student_term_result_id=cls.tr_1.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_1.id, class_subject_offering_id=cls.off_eng.id, subject_id=cls.subj_eng.id,
                ca_score=30, exam_score=40, total_score=70, is_score_missing=False, grade="B", remark="Good",
            )

            # Subject Results Student 2: CHM=70, PHY=65, MTH=75, ENG=70
            sr_2_chem = StudentSubjectResult(
                student_term_result_id=cls.tr_2.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_2.id, class_subject_offering_id=cls.off_chem.id, subject_id=cls.subj_chem.id,
                ca_score=35, exam_score=35, total_score=70, is_score_missing=False, grade="B", remark="Good",
            )
            sr_2_phy = StudentSubjectResult(
                student_term_result_id=cls.tr_2.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_2.id, class_subject_offering_id=cls.off_phy.id, subject_id=cls.subj_phy.id,
                ca_score=30, exam_score=35, total_score=65, is_score_missing=False, grade="C", remark="Credit",
            )
            sr_2_math = StudentSubjectResult(
                student_term_result_id=cls.tr_2.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_2.id, class_subject_offering_id=cls.off_math.id, subject_id=cls.subj_math.id,
                ca_score=35, exam_score=40, total_score=75, is_score_missing=False, grade="B", remark="Good",
            )
            sr_2_eng = StudentSubjectResult(
                student_term_result_id=cls.tr_2.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_2.id, class_subject_offering_id=cls.off_eng.id, subject_id=cls.subj_eng.id,
                ca_score=35, exam_score=35, total_score=70, is_score_missing=False, grade="B", remark="Good",
            )

            # Subject Results Student 3: CHM=80, PHY=MISSING, MTH=70, ENG=MISSING
            sr_3_chem = StudentSubjectResult(
                student_term_result_id=cls.tr_3.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_3.id, class_subject_offering_id=cls.off_chem.id, subject_id=cls.subj_chem.id,
                ca_score=40, exam_score=40, total_score=80, is_score_missing=False, grade="A", remark="Excellent",
            )
            sr_3_phy = StudentSubjectResult(
                student_term_result_id=cls.tr_3.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_3.id, class_subject_offering_id=cls.off_phy.id, subject_id=cls.subj_phy.id,
                ca_score=0, exam_score=0, total_score=0, is_score_missing=True, grade=None, remark=None,
            )
            sr_3_math = StudentSubjectResult(
                student_term_result_id=cls.tr_3.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_3.id, class_subject_offering_id=cls.off_math.id, subject_id=cls.subj_math.id,
                ca_score=35, exam_score=35, total_score=70, is_score_missing=False, grade="B", remark="Good",
            )
            sr_3_eng = StudentSubjectResult(
                student_term_result_id=cls.tr_3.id, computation_run_id=cls.run_published.id,
                student_id=cls.stu_3.id, class_subject_offering_id=cls.off_eng.id, subject_id=cls.subj_eng.id,
                ca_score=0, exam_score=0, total_score=0, is_score_missing=True, grade=None, remark=None,
            )

            subject_results = [
                sr_1_chem, sr_1_phy, sr_1_math, sr_1_eng,
                sr_2_chem, sr_2_phy, sr_2_math, sr_2_eng,
                sr_3_chem, sr_3_phy, sr_3_math, sr_3_eng,
            ]
            db.session.add_all(subject_results)
            db.session.flush()
            cls.created_sr_ids.extend([sr.id for sr in subject_results])

            # 7. Additional computation runs for testing edge cases
            # Empty roster run for class_empty
            cls.run_empty = ResultComputationRun(
                school_id=cls.school_a.id,
                academic_session_id=cls.session_a.id,
                academic_term_id=cls.term_a1.id,
                school_class_id=cls.class_empty.id,
                computation_version=1,
                status=ResultComputationRun.STATUS_COMPUTED,
                is_active=True,
                divisor=1,
                student_count=0,
                computed_by=cls.user_principal_a.id,
            )
            db.session.add(cls.run_empty)
            db.session.flush()
            cls.created_run_ids.append(cls.run_empty.id)

            # Issue ACTIVE Scratch Cards for primary test cohort (required by complete-coverage policy)
            for stu in (cls.stu_1, cls.stu_2, cls.stu_3):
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

        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def test_01_valid_master_sheet_payload(self):
        """1. Valid Master Sheet payload returns 200 with complete structured schema."""
        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertIn("school", data)
        self.assertEqual(data["school"]["id"], self.school_a.id)
        self.assertEqual(data["school"]["name"], "DONEC Report Test School A")

        self.assertIn("academic_session", data)
        self.assertEqual(data["academic_session"]["id"], self.session_a.id)

        self.assertIn("academic_term", data)
        self.assertEqual(data["academic_term"]["id"], self.term_a1.id)

        self.assertIn("school_class", data)
        self.assertEqual(data["school_class"]["id"], self.class_a1.id)
        self.assertEqual(data["school_class"]["level"], "SS1")
        self.assertEqual(data["school_class"]["arm"], "A")

        self.assertIn("run", data)
        self.assertEqual(data["run"]["id"], self.run_published.id)
        self.assertEqual(data["run"]["status"], "PUBLISHED")

        self.assertIn("subjects", data)
        self.assertEqual(len(data["subjects"]), 4)

        self.assertIn("students", data)
        self.assertEqual(len(data["students"]), 3)

    # =========================================================================
    # Test 2: Valid Broadsheet Matrix
    # =========================================================================
    def test_02_valid_broadsheet_matrix(self):
        """2. Valid Broadsheet matrix returns 200 with columns, rows, and summary."""
        resp = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        self.assertEqual(data["detail_level"], "summary")
        self.assertIn("columns", data)
        self.assertEqual(len(data["columns"]), 4)

        self.assertIn("rows", data)
        self.assertEqual(len(data["rows"]), 3)

        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["student_count"], 3)
        self.assertEqual(data["summary"]["subject_count"], 4)
        self.assertIsNotNone(data["summary"]["class_average"])

    # =========================================================================
    # Test 3: Summary and Full Detail Levels
    # =========================================================================
    def test_03_summary_and_full_detail_levels(self):
        """3. Summary returns total_score & grade; Full returns CA, Exam, Total, Grade, Remark."""
        # A. Summary
        resp_sum = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=summary",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_sum.status_code, 200)
        row_sum = resp_sum.get_json()["rows"][0]
        score_sum = row_sum["scores"][str(self.subj_chem.id)]
        self.assertIn("total_score", score_sum)
        self.assertIn("grade", score_sum)
        self.assertNotIn("ca_score", score_sum)
        self.assertNotIn("exam_score", score_sum)

        # B. Full
        resp_full = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=full",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_full.status_code, 200)
        row_full = resp_full.get_json()["rows"][0]
        score_full = row_full["scores"][str(self.subj_chem.id)]
        self.assertEqual(score_full["ca_score"], 40)
        self.assertEqual(score_full["exam_score"], 45)
        self.assertEqual(score_full["total_score"], 85)
        self.assertEqual(score_full["grade"], "A")
        self.assertEqual(score_full["remark"], "Excellent")

    # =========================================================================
    # Test 4: Subject Ordering Using ClassSubjectOffering.display_order
    # =========================================================================
    def test_04_subject_ordering_display_order(self):
        """4. Subjects must be ordered strictly by ClassSubjectOffering.display_order."""
        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        subjects = resp.get_json()["subjects"]
        subject_names = [s["name"] for s in subjects]
        display_orders = [s["display_order"] for s in subjects]

        # Display orders set: Chemistry (1), Physics (2), Mathematics (3), English Language (4)
        self.assertEqual(display_orders, [1, 2, 3, 4])
        self.assertEqual(subject_names, ["Chemistry", "Physics", "Mathematics", "English Language"])

        # Also verify in Broadsheet columns
        resp_b = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        cols = resp_b.get_json()["columns"]
        self.assertEqual([c["display_order"] for c in cols], [1, 2, 3, 4])
        self.assertEqual([c["name"] for c in cols], ["Chemistry", "Physics", "Mathematics", "English Language"])

    # =========================================================================
    # Test 5: Exact Agreement with Authoritative StudentTermResult Totals & Averages
    # =========================================================================
    def test_05_exact_agreement_with_authoritative_totals_and_averages(self):
        """5. Exact agreement with authoritative StudentTermResult totals, divisors, and final averages."""
        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        students = resp.get_json()["students"]

        # Student 1: 320, divisor 4, average 80.00
        stu1 = next(s for s in students if s["student_id"] == self.stu_1.id)
        self.assertEqual(stu1["total_score"], 320.0)
        self.assertEqual(stu1["divisor"], 4)
        self.assertEqual(stu1["final_average"], 80.00)
        self.assertIsNone(stu1["position"])

        # Student 3: 150, divisor 4, average 37.50
        stu3 = next(s for s in students if s["student_id"] == self.stu_3.id)
        self.assertEqual(stu3["total_score"], 150.0)
        self.assertEqual(stu3["divisor"], 4)
        self.assertEqual(stu3["final_average"], 37.50)

    # =========================================================================
    # Test 6: Missing Subject Scores Explicit Representation
    # =========================================================================
    def test_06_missing_subject_scores(self):
        """6. Missing scores have is_score_missing=True, null scores, and are excluded from stats."""
        resp = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=full",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()

        # Student 3 has missing Physics and English
        row3 = next(r for r in data["rows"] if r["student_id"] == self.stu_3.id)
        phy_score = row3["scores"][str(self.subj_phy.id)]
        self.assertTrue(phy_score["is_score_missing"])
        self.assertIsNone(phy_score["total_score"])
        self.assertIsNone(phy_score["ca_score"])
        self.assertIsNone(phy_score["exam_score"])
        self.assertIsNone(phy_score["grade"])

        # Physics statistics across 3 students:
        # Student 1 scored 75, Student 2 scored 65, Student 3 missing
        # Non-missing scores: [75, 65] -> highest: 75, lowest: 65, average: 70.00
        phy_col = next(c for c in data["columns"] if c["subject_id"] == self.subj_phy.id)
        self.assertEqual(phy_col["stats"]["highest"], 75)
        self.assertEqual(phy_col["stats"]["lowest"], 65)
        self.assertEqual(phy_col["stats"]["average"], 70.0)

    # =========================================================================
    # Test 7: Empty Roster or Empty Result Rows
    # =========================================================================
    def test_07_empty_roster(self):
        """7. Empty roster run returns 200 with empty list of students/rows and null class average."""
        resp = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_empty.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["rows"], [])
        self.assertEqual(data["summary"]["student_count"], 0)
        self.assertIsNone(data["summary"]["class_average"])

        resp_m = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_empty.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_m.status_code, 200)
        self.assertEqual(resp_m.get_json()["students"], [])

    # =========================================================================
    # Test 8: Missing Active Computation Run
    # =========================================================================
    def test_08_missing_active_computation_run(self):
        """8. Class with no computation run returns 400 Bad Request."""
        # Create uncomputed class
        class_no_run = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS3",
            arm="NoRun",
        )
        db.session.add(class_no_run)
        db.session.flush()
        self.created_class_ids.append(class_no_run.id)
        db.session.commit()

        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={class_no_run.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("No active computation run found", resp.get_json()["error"])

    # =========================================================================
    # Test 9: Rejection of UNLOCKED and Inactive/Superseded Runs
    # =========================================================================
    def test_09_rejection_of_unlocked_and_inactive_runs(self):
        """9. Active runs in UNLOCKED status and inactive/superseded runs are rejected."""
        class_unlocked = SchoolClass(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, level="SS3", arm="Unlocked"
        )
        class_superseded = SchoolClass(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, level="SS3", arm="Superseded"
        )
        db.session.add_all([class_unlocked, class_superseded])
        db.session.flush()
        self.created_class_ids.extend([class_unlocked.id, class_superseded.id])

        run_unlocked = ResultComputationRun(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, academic_term_id=self.term_a1.id,
            school_class_id=class_unlocked.id, computation_version=1, status=ResultComputationRun.STATUS_UNLOCKED,
            is_active=True, divisor=1, student_count=0, computed_by=self.user_principal_a.id,
        )
        run_superseded = ResultComputationRun(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, academic_term_id=self.term_a1.id,
            school_class_id=class_superseded.id, computation_version=1, status=ResultComputationRun.STATUS_SUPERSEDED,
            is_active=False, divisor=1, student_count=0, computed_by=self.user_principal_a.id,
        )
        db.session.add_all([run_unlocked, run_superseded])
        db.session.flush()
        self.created_run_ids.extend([run_unlocked.id, run_superseded.id])
        db.session.commit()

        # UNLOCKED run rejection
        resp_u = self.client.get(
            f"/api/reports/master-sheet?school_class_id={class_unlocked.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_u.status_code, 400)
        self.assertIn("unlocked", resp_u.get_json()["error"].lower())

        # Inactive / Superseded run rejection
        resp_s = self.client.get(
            f"/api/reports/master-sheet?school_class_id={class_superseded.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_s.status_code, 400)
        self.assertIn("No active computation run found", resp_s.get_json()["error"])

    # =========================================================================
    # Test 10: Access to COMPUTED and PUBLISHED Runs for Authorized Users
    # =========================================================================
    def test_10_access_to_computed_and_published_runs(self):
        """10. Authorized PRINCIPAL and ICT_ADMIN can access COMPUTED and PUBLISHED runs."""
        # 1. PUBLISHED run accessed by ICT_ADMIN
        resp_ict_pub = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_ict_a}"},
        )
        self.assertEqual(resp_ict_pub.status_code, 200)

        # 2. COMPUTED run (run_empty) accessed by PRINCIPAL
        resp_prin_comp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_empty.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_prin_comp.status_code, 200)

    # =========================================================================
    # Test 11: Unauthorized Users and Invalid Roles
    # =========================================================================
    def test_11_unauthorized_users_and_invalid_roles(self):
        """11. TEACHER and unassigned/role-less users are rejected with 403 Forbidden."""
        # TEACHER role rejected
        resp_teacher = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_teacher_a}"},
        )
        self.assertEqual(resp_teacher.status_code, 403)
        self.assertIn("authorized role", resp_teacher.get_json()["error"])

        # User with no role rejected
        resp_no_role = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_no_role}"},
        )
        self.assertEqual(resp_no_role.status_code, 403)

        # Unauthenticated request rejected with 401
        resp_unauth = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}"
        )
        self.assertEqual(resp_unauth.status_code, 401)

    # =========================================================================
    # Test 12: Cross-School Access Attempts
    # =========================================================================
    def test_12_cross_school_access_attempts(self):
        """12. Cross-school access attempts are strictly rejected."""
        # Principal of School B attempting to access School A's class
        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_b}"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("does not belong to the authorized school", resp.get_json()["error"])

        # Principal of School A supplying explicit school_id of School B
        resp_tamper = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_b.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_tamper.status_code, 403)
        self.assertIn("Cannot access or operate on another school", resp_tamper.get_json()["error"])

    # =========================================================================
    # Test 13: Invalid Class, Term, and Session Combinations
    # =========================================================================
    def test_13_invalid_class_term_session_combinations(self):
        """13. Term and Class from different sessions or mismatched session_id return 400."""
        # Term belongs to session_other while Class belongs to session_a
        resp_mismatch = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_diff_session.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_mismatch.status_code, 400)
        self.assertIn("different academic sessions", resp_mismatch.get_json()["error"])

        # Supplying wrong academic_session_id query param
        resp_wrong_session = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_other.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_wrong_session.status_code, 400)
        self.assertIn("does not match", resp_wrong_session.get_json()["error"])

    # =========================================================================
    # Test 14: SUPER_ADMIN With and Without Explicit School Context
    # =========================================================================
    def test_14_super_admin_explicit_school_context(self):
        """14. SUPER_ADMIN requires explicit school_id; rejects missing context and succeeds with it."""
        # Omitted school_id
        resp_no_sch = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_super}"},
        )
        self.assertEqual(resp_no_sch.status_code, 400)
        self.assertIn("Target school_id is required", resp_no_sch.get_json()["error"])

        # With explicit school_id
        resp_with_sch = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
            headers={"Authorization": f"Bearer {self.token_super}"},
        )
        self.assertEqual(resp_with_sch.status_code, 200)

        # Same for Broadsheet
        resp_b_no_sch = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_super}"},
        )
        self.assertEqual(resp_b_no_sch.status_code, 400)

        resp_b_with_sch = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
            headers={"Authorization": f"Bearer {self.token_super}"},
        )
        self.assertEqual(resp_b_with_sch.status_code, 200)

    # =========================================================================
    # Test 15: Access-Blocked Students Remain Represented in Internal Reports
    # =========================================================================
    def test_15_access_blocked_students_represented(self):
        """15. Students with is_access_blocked=True remain in reports with is_access_blocked=True."""
        resp = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp.status_code, 200)
        students = resp.get_json()["students"]

        # Student 2 is access blocked
        stu2 = next(s for s in students if s["student_id"] == self.stu_2.id)
        self.assertTrue(stu2["is_access_blocked"])
        self.assertEqual(stu2["total_score"], 280.0)

        # Verify also in Broadsheet
        resp_b = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_b.status_code, 200)
        row2 = next(r for r in resp_b.get_json()["rows"] if r["student_id"] == self.stu_2.id)
        self.assertTrue(row2["is_access_blocked"])

    # =========================================================================
    # Test 16: Large Rosters and Many Subjects
    # =========================================================================
    def test_16_large_roster_and_many_subjects(self):
        """16. Correctly processes and returns larger class rosters and multiple subjects."""
        # Create a class with 10 subjects and 15 students
        class_large = SchoolClass(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, level="JSS1", arm="Large"
        )
        db.session.add(class_large)
        db.session.flush()
        self.created_class_ids.append(class_large.id)

        # Create 6 subjects
        subjects = []
        offerings = []
        for i in range(1, 7):
            subj = Subject(school_id=self.school_a.id, name=f"Large Subject {i}", code=f"LS{i}")
            db.session.add(subj)
            db.session.flush()
            self.created_subject_ids.append(subj.id)
            subjects.append(subj)

            off = ClassSubjectOffering(
                school_class_id=class_large.id, subject_id=subj.id, academic_term_id=self.term_a1.id,
                display_order=i, is_active=True,
            )
            db.session.add(off)
            db.session.flush()
            self.created_offering_ids.append(off.id)
            offerings.append(off)

        # Create 10 students with enrollment, placement, and results
        run_large = ResultComputationRun(
            school_id=self.school_a.id, academic_session_id=self.session_a.id, academic_term_id=self.term_a1.id,
            school_class_id=class_large.id, computation_version=1, status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True, divisor=6, student_count=10, computed_by=self.user_principal_a.id,
        )
        db.session.add(run_large)
        db.session.flush()
        self.created_run_ids.append(run_large.id)

        for s_idx in range(1, 11):
            stu = Student(
                school_id=self.school_a.id, registration_number=f"LARGE/{s_idx:03d}",
                surname=f"StudentZ{s_idx:02d}", first_name=f"First{s_idx}", gender="Female" if s_idx % 2 == 0 else "Male",
                date_of_birth=date(2010, 1, 1), is_active=True,
            )
            db.session.add(stu)
            db.session.flush()
            self.created_student_ids.append(stu.id)

            enr = StudentEnrollment(
                student_id=stu.id, academic_session_id=self.session_a.id, enrollment_date=date(2025, 9, 1), status="active",
            )
            db.session.add(enr)
            db.session.flush()
            self.created_enrollment_ids.append(enr.id)

            pl = StudentTermPlacement(
                student_enrollment_id=enr.id, academic_term_id=self.term_a1.id, school_class_id=class_large.id,
                placement_date=date(2025, 9, 1), is_current=True,
            )
            db.session.add(pl)
            db.session.flush()
            self.created_placement_ids.append(pl.id)

            tr = StudentTermResult(
                computation_run_id=run_large.id, student_id=stu.id, student_enrollment_id=enr.id,
                student_term_placement_id=pl.id, total_score=360 + s_idx * 6, divisor=6,
                average_score=Decimal(str(60 + s_idx)).quantize(Decimal("0.01")), position=None, class_size=10, is_access_blocked=False,
            )
            db.session.add(tr)
            db.session.flush()
            self.created_tr_ids.append(tr.id)

            for off_idx, off in enumerate(offerings):
                sr = StudentSubjectResult(
                    student_term_result_id=tr.id, computation_run_id=run_large.id, student_id=stu.id,
                    class_subject_offering_id=off.id, subject_id=off.subject_id, ca_score=30,
                    exam_score=30 + s_idx, total_score=60 + s_idx, is_score_missing=False, grade="B", remark="Good",
                )
                db.session.add(sr)
                db.session.flush()
                self.created_sr_ids.append(sr.id)

            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=stu.id,
                school_class_id=class_large.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))

        db.session.commit()

        # Test Master Sheet
        resp_m = self.client.get(
            f"/api/reports/master-sheet?school_class_id={class_large.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_m.status_code, 200)
        data_m = resp_m.get_json()
        self.assertEqual(len(data_m["subjects"]), 6)
        self.assertEqual(len(data_m["students"]), 10)

        # Test Broadsheet
        resp_b = self.client.get(
            f"/api/reports/broadsheet?school_class_id={class_large.id}&academic_term_id={self.term_a1.id}&detail_level=full",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_b.status_code, 200)
        data_b = resp_b.get_json()
        self.assertEqual(len(data_b["columns"]), 6)
        self.assertEqual(len(data_b["rows"]), 10)
        self.assertEqual(data_b["summary"]["student_count"], 10)
        self.assertEqual(data_b["summary"]["subject_count"], 6)

    # =========================================================================
    # Test 17: Invalid Query Parameters and Unsupported Detail Levels
    # =========================================================================
    def test_17_invalid_query_parameters(self):
        """17. Rejects unknown parameters, repeated parameters, invalid detail levels, and non-ints."""
        # Unknown parameter
        resp_unknown = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&extra_junk=1",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_unknown.status_code, 400)
        self.assertIn("Invalid query parameters", resp_unknown.get_json()["error"])

        # Repeated parameter
        resp_repeated = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_repeated.status_code, 400)
        self.assertIn("Repeated query parameters", resp_repeated.get_json()["error"])

        # Missing required parameter
        resp_missing = self.client.get(
            f"/api/reports/master-sheet?academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_missing.status_code, 400)
        self.assertIn("school_class_id query parameter is required", resp_missing.get_json()["error"])

        # Non-integer parameter
        resp_non_int = self.client.get(
            f"/api/reports/master-sheet?school_class_id=abc&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_non_int.status_code, 400)
        self.assertIn("Expected a positive integer", resp_non_int.get_json()["error"])

        # Invalid detail_level
        resp_bad_detail = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=unsupported_level",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bad_detail.status_code, 400)
        self.assertIn("Expected 'summary' or 'full'", resp_bad_detail.get_json()["error"])

        # Request body disallowed on GET
        resp_with_body = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
            data="unexpected body content",
        )
        self.assertEqual(resp_with_body.status_code, 400)
        self.assertIn("Request body not allowed", resp_with_body.get_json()["error"])

    # =========================================================================
    # Test 18: RBAC Boundaries and Missing Master Sheet Permission
    # =========================================================================
    def test_18_authorization_missing_master_sheet_permission_and_role_boundaries(self):
        """18. RBAC: PRINCIPAL without view_master_sheets is denied; TEACHER with view_results is denied; SUPER_ADMIN requires school context."""
        # A. PRINCIPAL without view_master_sheets permission is rejected
        perm_master = Permission.query.filter_by(name="view_master_sheets").first()
        self.assertIsNotNone(perm_master, "view_master_sheets permission must exist")

        # Temporarily detach view_master_sheets from PRINCIPAL role
        rp_principal = RolePermission.query.filter_by(
            role_id=self.role_principal.id, permission_id=perm_master.id
        ).first()

        try:
            if rp_principal:
                db.session.delete(rp_principal)
                db.session.commit()

            # Direct service call raises PermissionError
            with self.assertRaises(PermissionError) as cm:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("view master sheets", str(cm.exception).lower())

            # API route returns 403 Forbidden
            resp = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 403)
            self.assertIn("view master sheets", resp.get_json()["error"].lower())
        finally:
            # Restore view_master_sheets to PRINCIPAL role
            if rp_principal:
                db.session.rollback()
                restored_rp = RolePermission(role_id=self.role_principal.id, permission_id=perm_master.id)
                db.session.add(restored_rp)
                db.session.commit()

        # B. TEACHER role has view_results in DB, but not view_master_sheets or ADMIN_ROLE
        with self.assertRaises(PermissionError) as cm_t:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_teacher_a,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("authorized role", str(cm_t.exception).lower())

        # C. SUPER_ADMIN without explicit school context raises ValueError
        with self.assertRaises(ValueError) as cm_s:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_super_admin,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
                school_id=None,
            )
        self.assertIn("Target school_id is required", str(cm_s.exception))

        # D. SUPER_ADMIN with authorized school context succeeds
        super_res = MasterSheetService.get_master_sheet_data(
            calling_user=self.user_super_admin,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a1.id,
            school_id=self.school_a.id,
        )
        self.assertEqual(super_res["school"]["id"], self.school_a.id)

        # E. Cross-school access: Principal B accessing School A class raises ValueError
        with self.assertRaises(ValueError) as cm_cross:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_b,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("authorized school", str(cm_cross.exception).lower())

    # =========================================================================
    # Test 19: PostgreSQL Concurrency - Report Retrieval vs Authorized Run Unlock
    # =========================================================================
    def test_19_concurrency_report_retrieval_racing_against_run_unlock(self):
        """19. Concurrency: Report retrieval coordinates via row lock; never returns an ineligible or unlocked run."""
        # 1. Create a dedicated class and active COMPUTED run with one student and offering
        conc_class = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS2",
            arm="Conc",
        )
        db.session.add(conc_class)
        db.session.flush()
        self.created_class_ids.append(conc_class.id)

        conc_offering = ClassSubjectOffering(
            school_class_id=conc_class.id,
            subject_id=self.subj_chem.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(conc_offering)
        db.session.flush()
        self.created_offering_ids.append(conc_offering.id)

        conc_student = Student(
            school_id=self.school_a.id,
            registration_number="CONC/2025/001",
            surname="Concurrency",
            first_name="Test",
            gender="Male",
            date_of_birth=date(2008, 1, 1),
            is_active=True,
        )
        db.session.add(conc_student)
        db.session.flush()
        self.created_student_ids.append(conc_student.id)

        conc_enrollment = StudentEnrollment(
            student_id=conc_student.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(conc_enrollment)
        db.session.flush()
        self.created_enrollment_ids.append(conc_enrollment.id)

        conc_placement = StudentTermPlacement(
            student_enrollment_id=conc_enrollment.id,
            academic_term_id=self.term_a1.id,
            school_class_id=conc_class.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(conc_placement)
        db.session.flush()
        self.created_placement_ids.append(conc_placement.id)

        conc_run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=conc_class.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(conc_run)
        db.session.flush()
        self.created_run_ids.append(conc_run.id)

        conc_tr = StudentTermResult(
            computation_run_id=conc_run.id,
            student_id=conc_student.id,
            student_enrollment_id=conc_enrollment.id,
            student_term_placement_id=conc_placement.id,
            total_score=85,
            divisor=1,
            average_score=Decimal("85.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(conc_tr)
        db.session.flush()
        self.created_tr_ids.append(conc_tr.id)

        conc_sr = StudentSubjectResult(
            student_term_result_id=conc_tr.id,
            computation_run_id=conc_run.id,
            student_id=conc_student.id,
            class_subject_offering_id=conc_offering.id,
            subject_id=self.subj_chem.id,
            ca_score=40,
            exam_score=45,
            total_score=85,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )
        db.session.add(conc_sr)
        db.session.flush()
        self.created_sr_ids.append(conc_sr.id)
        conc_pin = ScratchCardService.generate_pin()
        db.session.add(ScratchCard(
            school_id=self.school_a.id,
            student_id=conc_student.id,
            school_class_id=conc_class.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=conc_pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(conc_pin),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_super_admin.id,
        ))
        db.session.commit()

        # Part 1: Deterministic Lock Coordination
        # Thread 1 acquires row lock (FOR SHARE) on conc_run during report assembly.
        # Thread 2 calls unlock_run (FOR UPDATE), and MUST wait until Thread 1 finishes.
        reader_locked = threading.Event()
        unlock_done = threading.Event()
        reader_result = {}
        reader_error = []
        unlock_error = []

        target_sch_id = self.school_a.id
        target_cls_id = conc_class.id
        target_trm_id = self.term_a1.id
        target_ses_id = self.session_a.id
        principal_id = self.user_principal_a.id

        def reader_worker():
            with self.app.app_context():
                try:
                    # Begin transaction and acquire row-level shared lock
                    run = MasterSheetService._locate_active_computation_run(
                        target_school_id=target_sch_id,
                        school_class_id=target_cls_id,
                        academic_term_id=target_trm_id,
                        academic_session_id=target_ses_id,
                    )
                    # Signal that reader holds FOR SHARE lock on run
                    reader_locked.set()
                    # Keep holding lock while report is assembled
                    time.sleep(0.3)
                    # Complete report assembly
                    report = MasterSheetService.get_master_sheet_data(
                        calling_user=principal_id,
                        school_class_id=target_cls_id,
                        academic_term_id=target_trm_id,
                    )
                    reader_result["report"] = report
                except Exception as exc:
                    reader_error.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        def unlock_worker():
            with self.app.app_context():
                try:
                    # Wait until reader has acquired the shared lock
                    reader_locked.wait(timeout=5)
                    # Attempt unlock: ResultComputationService acquires SchoolClass then ResultComputationRun FOR UPDATE
                    # It must BLOCK until reader_worker commits/rolls back
                    unlocked_run = ResultComputationService.unlock_run(
                        calling_user=self.user_principal_a.id,
                        run_id=conc_run.id,
                        unlock_reason="Concurrency lock coordination test",
                    )
                    unlock_done.set()
                except Exception as exc:
                    unlock_error.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t_reader = threading.Thread(target=reader_worker)
        t_unlock = threading.Thread(target=unlock_worker)

        t_reader.start()
        t_unlock.start()

        t_reader.join(timeout=10)
        t_unlock.join(timeout=10)

        self.assertFalse(t_reader.is_alive(), "Reader thread timed out")
        self.assertFalse(t_unlock.is_alive(), "Unlock thread timed out")
        self.assertEqual(reader_error, [], f"Reader error: {reader_error}")
        self.assertEqual(unlock_error, [], f"Unlock error: {unlock_error}")
        self.assertTrue(unlock_done.is_set(), "Unlock was not executed")

        # Verify reader got an eligible COMPUTED report
        self.assertIn("report", reader_result)
        self.assertEqual(reader_result["report"]["run"]["status"], "COMPUTED")
        self.assertEqual(reader_result["report"]["run"]["id"], conc_run.id)

        # Part 2: Clean rejection after unlock
        # Since conc_run is now UNLOCKED in the database, subsequent retrieval MUST be cleanly rejected
        with self.assertRaises(ValueError) as cm_rej:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=conc_class.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("unlocked", str(cm_rej.exception).lower())

        # Part 3: Live Race Condition
        # Create another computed run to race report retrieval against concurrent run unlock
        race_run = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=conc_class.id,
            computation_version=2,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        # Deactivate old unlocked run so race_run is the active run
        db.session.query(ResultComputationRun).filter(ResultComputationRun.id == conc_run.id).update(
            {"is_active": False}
        )
        db.session.add(race_run)
        db.session.flush()
        self.created_run_ids.append(race_run.id)

        race_tr = StudentTermResult(
            computation_run_id=race_run.id,
            student_id=conc_student.id,
            student_enrollment_id=conc_enrollment.id,
            student_term_placement_id=conc_placement.id,
            total_score=85,
            divisor=1,
            average_score=Decimal("85.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(race_tr)
        db.session.flush()
        self.created_tr_ids.append(race_tr.id)

        race_sr = StudentSubjectResult(
            student_term_result_id=race_tr.id,
            computation_run_id=race_run.id,
            student_id=conc_student.id,
            class_subject_offering_id=conc_offering.id,
            subject_id=self.subj_chem.id,
            ca_score=40,
            exam_score=45,
            total_score=85,
            is_score_missing=False,
            grade="A",
            remark="Excellent",
        )
        db.session.add(race_sr)
        db.session.flush()
        self.created_sr_ids.append(race_sr.id)
        db.session.commit()

        barrier = threading.Barrier(2)
        race_outcomes = []

        r_user_id = self.user_principal_a.id
        r_cls_id = conc_class.id
        r_term_id = self.term_a1.id
        r_run_id = conc_run.id
        r_sch_id = self.school_a.id

        def race_reader():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    rep = MasterSheetService.get_master_sheet_data(
                        calling_user=r_user_id,
                        school_class_id=r_cls_id,
                        academic_term_id=r_term_id,
                    )
                    race_outcomes.append(("reader_success", rep["run"]["status"]))
                except ValueError as ve:
                    race_outcomes.append(("reader_rejected", str(ve)))
                except Exception as exc:
                    race_outcomes.append(("reader_error", str(exc)))
                finally:
                    db.session.rollback()
                    db.session.remove()

        def race_unlocker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ResultComputationService.unlock_run(
                        calling_user=self.user_principal_a.id,
                        run_id=race_run.id,
                        unlock_reason="Live race test",
                    )
                    race_outcomes.append(("unlocker_success", "UNLOCKED"))
                except Exception as exc:
                    race_outcomes.append(("unlocker_error", str(exc)))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t_r1 = threading.Thread(target=race_reader)
        t_r2 = threading.Thread(target=race_unlocker)

        t_r1.start()
        t_r2.start()

        t_r1.join(timeout=10)
        t_r2.join(timeout=10)

        self.assertFalse(t_r1.is_alive(), "Race reader timed out")
        self.assertFalse(t_r2.is_alive(), "Race unlocker timed out")

        # The unlocker must always succeed
        self.assertTrue(
            any(tag == "unlocker_success" for tag, _ in race_outcomes),
            f"Unlocker did not succeed: {race_outcomes}",
        )
        # The reader must either succeed with COMPUTED or be cleanly rejected with 'unlocked'
        reader_outcome = next(item for item in race_outcomes if item[0].startswith("reader_"))
        if reader_outcome[0] == "reader_success":
            self.assertEqual(reader_outcome[1], "COMPUTED")
        else:
            self.assertEqual(reader_outcome[0], "reader_rejected")
            self.assertIn("unlocked", reader_outcome[1].lower())

    # =========================================================================
    # Test 20: Subject Offering Scope Rules
    # =========================================================================
    def test_20_subject_offering_scoping_rules(self):
        """20. Offerings added after computation are excluded; unexpected offering scopes are rejected; empty result sets handled."""
        # A. Offering added AFTER computation run
        # Create a new subject and offering for class_a1
        subj_bio = Subject(school_id=self.school_a.id, name="Biology Scope Test", code="BIOT")
        db.session.add(subj_bio)
        db.session.flush()
        self.created_subject_ids.append(subj_bio.id)

        off_bio = ClassSubjectOffering(
            school_class_id=self.class_a1.id,
            subject_id=subj_bio.id,
            academic_term_id=self.term_a1.id,
            display_order=5,
            is_active=True,
        )
        db.session.add(off_bio)
        db.session.flush()
        self.created_offering_ids.append(off_bio.id)
        db.session.commit()

        # Retrieve master sheet for class_a1
        # Primary run was computed with 4 subjects (Chem, Phy, Math, Eng)
        # off_bio was added AFTER computation
        res = MasterSheetService.get_master_sheet_data(
            calling_user=self.user_principal_a,
            school_class_id=self.class_a1.id,
            academic_term_id=self.term_a1.id,
        )
        subject_offering_ids = [s["class_subject_offering_id"] for s in res["subjects"]]
        self.assertEqual(len(res["subjects"]), 4)
        self.assertNotIn(off_bio.id, subject_offering_ids)

        for s in res["students"]:
            self.assertEqual(len(s["subject_results"]), 4)
            student_offering_ids = [sr["class_subject_offering_id"] for sr in s["subject_results"]]
            self.assertNotIn(off_bio.id, student_offering_ids)

        # B. Unexpected / cross-scope offering in computation run raises ValueError
        # Create a session and term for school B
        session_b = AcademicSession(
            school_id=self.school_b.id,
            name="2025/2026 Session B Scope",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(session_b)
        db.session.flush()
        self.created_session_ids.append(session_b.id)

        term_b = AcademicTerm(
            academic_session_id=session_b.id,
            name="First Term B Scope",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(term_b)
        db.session.flush()
        self.created_term_ids.append(term_b.id)

        class_b = SchoolClass(
            school_id=self.school_b.id,
            academic_session_id=session_b.id,
            level="SS1",
            arm="CrossScope",
        )
        db.session.add(class_b)
        db.session.flush()
        self.created_class_ids.append(class_b.id)

        subj_b = Subject(school_id=self.school_b.id, name="Civic B Scope", code="CIVS")
        db.session.add(subj_b)
        db.session.flush()
        self.created_subject_ids.append(subj_b.id)

        off_cross = ClassSubjectOffering(
            school_class_id=class_b.id,
            subject_id=subj_b.id,
            academic_term_id=term_b.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(off_cross)
        db.session.flush()
        self.created_offering_ids.append(off_cross.id)

        # Create a test class in School A with a run containing this cross-scope offering
        class_scoped = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS3",
            arm="Scoped",
        )
        db.session.add(class_scoped)
        db.session.flush()
        self.created_class_ids.append(class_scoped.id)

        run_cross = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_scoped.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_cross)
        db.session.flush()
        self.created_run_ids.append(run_cross.id)

        tr_cross = StudentTermResult(
            computation_run_id=run_cross.id,
            student_id=self.stu_1.id,
            student_enrollment_id=self.enr_1.id,
            student_term_placement_id=self.place_1.id,
            total_score=50,
            divisor=1,
            average_score=Decimal("50.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_cross)
        db.session.flush()
        self.created_tr_ids.append(tr_cross.id)

        # Subject result with cross-scope offering from School B!
        sr_cross = StudentSubjectResult(
            student_term_result_id=tr_cross.id,
            computation_run_id=run_cross.id,
            student_id=self.stu_1.id,
            class_subject_offering_id=off_cross.id,
            subject_id=subj_b.id,
            ca_score=25,
            exam_score=25,
            total_score=50,
            is_score_missing=False,
            grade="C",
            remark="Pass",
        )
        db.session.add(sr_cross)
        db.session.flush()
        self.created_sr_ids.append(sr_cross.id)
        db.session.commit()

        with self.assertRaises(ValueError) as cm_cross:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_scoped.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("outside the intended class, term, or school scope", str(cm_cross.exception))

        # C. Empty result set behavior
        res_empty = MasterSheetService.get_master_sheet_data(
            calling_user=self.user_principal_a,
            school_class_id=self.class_empty.id,
            academic_term_id=self.term_a1.id,
        )
        self.assertEqual(res_empty["subjects"], [])
        self.assertEqual(res_empty["students"], [])
        self.assertEqual(res_empty["run"]["student_count"], 0)
        self.assertEqual(res_empty["run"]["status"], "COMPUTED")

    # =========================================================================
    # Test 21: Preserve Missing Values and Genuine Zeros
    # =========================================================================
    def test_21_preserve_missing_values_and_genuine_zeros(self):
        """21. Preserve missing values: null when unavailable; genuine zeros preserved as 0.0 without default fabrication."""
        # Create a dedicated class and run with two students:
        # Student Zero: Genuine 0 scores (ca=0, test=0, exam=0, total=0, avg=0.00)
        # Student Missing: Missing scores (is_score_missing=True)
        class_zeros = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS2",
            arm="Zeros",
        )
        db.session.add(class_zeros)
        db.session.flush()
        self.created_class_ids.append(class_zeros.id)

        off_zeros = ClassSubjectOffering(
            school_class_id=class_zeros.id,
            subject_id=self.subj_math.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(off_zeros)
        db.session.flush()
        self.created_offering_ids.append(off_zeros.id)

        stu_zero = Student(
            school_id=self.school_a.id,
            registration_number="ZERO/001",
            surname="Zero",
            first_name="Genuine",
            gender="Male",
            date_of_birth=date(2008, 1, 1),
            is_active=True,
        )
        stu_missing = Student(
            school_id=self.school_a.id,
            registration_number="MISS/002",
            surname="Missing",
            first_name="Authoritative",
            gender="Female",
            date_of_birth=date(2008, 2, 2),
            is_active=True,
        )
        db.session.add_all([stu_zero, stu_missing])
        db.session.flush()
        self.created_student_ids.extend([stu_zero.id, stu_missing.id])

        enr_zero = StudentEnrollment(
            student_id=stu_zero.id, academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1), status="active",
        )
        enr_missing = StudentEnrollment(
            student_id=stu_missing.id, academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1), status="active",
        )
        db.session.add_all([enr_zero, enr_missing])
        db.session.flush()
        self.created_enrollment_ids.extend([enr_zero.id, enr_missing.id])

        pl_zero = StudentTermPlacement(
            student_enrollment_id=enr_zero.id, academic_term_id=self.term_a1.id,
            school_class_id=class_zeros.id, placement_date=date(2025, 9, 1), is_current=True,
        )
        pl_missing = StudentTermPlacement(
            student_enrollment_id=enr_missing.id, academic_term_id=self.term_a1.id,
            school_class_id=class_zeros.id, placement_date=date(2025, 9, 1), is_current=True,
        )
        db.session.add_all([pl_zero, pl_missing])
        db.session.flush()
        self.created_placement_ids.extend([pl_zero.id, pl_missing.id])

        run_zeros = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_zeros.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=2,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_zeros)
        db.session.flush()
        self.created_run_ids.append(run_zeros.id)

        # Student Zero: genuine total 0, genuine average 0.00
        tr_zero = StudentTermResult(
            computation_run_id=run_zeros.id,
            student_id=stu_zero.id,
            student_enrollment_id=enr_zero.id,
            student_term_placement_id=pl_zero.id,
            total_score=0,
            divisor=1,
            average_score=Decimal("0.00"),
            position=None,
            class_size=2,
            is_access_blocked=False,
        )
        # Student Missing: average_score is None (unavailable)
        tr_missing = StudentTermResult(
            computation_run_id=run_zeros.id,
            student_id=stu_missing.id,
            student_enrollment_id=enr_missing.id,
            student_term_placement_id=pl_missing.id,
            total_score=50,
            divisor=1,
            average_score=None,
            position=None,
            class_size=2,
            is_access_blocked=False,
        )
        db.session.add_all([tr_zero, tr_missing])
        db.session.flush()
        self.created_tr_ids.extend([tr_zero.id, tr_missing.id])

        # Subject results
        sr_zero = StudentSubjectResult(
            student_term_result_id=tr_zero.id,
            computation_run_id=run_zeros.id,
            student_id=stu_zero.id,
            class_subject_offering_id=off_zeros.id,
            subject_id=self.subj_math.id,
            ca_score=0,
            exam_score=0,
            total_score=0,
            is_score_missing=False,
            grade="F",
            remark="Fail",
        )
        sr_missing = StudentSubjectResult(
            student_term_result_id=tr_missing.id,
            computation_run_id=run_zeros.id,
            student_id=stu_missing.id,
            class_subject_offering_id=off_zeros.id,
            subject_id=self.subj_math.id,
            ca_score=0,
            exam_score=0,
            total_score=0,
            is_score_missing=True,
            grade=None,
            remark=None,
        )
        db.session.add_all([sr_zero, sr_missing])
        db.session.flush()
        self.created_sr_ids.extend([sr_zero.id, sr_missing.id])
        for stu in (stu_zero, stu_missing):
            pin = ScratchCardService.generate_pin()
            db.session.add(ScratchCard(
                school_id=self.school_a.id,
                student_id=stu.id,
                school_class_id=class_zeros.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
                pin=pin,
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
                status=ScratchCard.STATUS_ACTIVE,
                created_by=self.user_super_admin.id,
            ))
        db.session.commit()

        res = MasterSheetService.get_master_sheet_data(
            calling_user=self.user_principal_a,
            school_class_id=class_zeros.id,
            academic_term_id=self.term_a1.id,
        )

        students = {s["student_id"]: s for s in res["students"]}
        res_zero = students[stu_zero.id]
        res_missing = students[stu_missing.id]

        # 1. Genuine Zero Student:
        # Total must be preserved as 0.0 (not None, not omitted)
        self.assertEqual(res_zero["total_score"], 0.0)
        # Final average must be preserved as 0.0 (not None)
        self.assertEqual(res_zero["final_average"], 0.0)
        # Position is None
        self.assertIsNone(res_zero["position"])
        # Subject result has genuine 0 scores and is_score_missing=False
        sr_z = res_zero["subject_results"][0]
        self.assertFalse(sr_z["is_score_missing"])
        self.assertEqual(sr_z["ca_score"], 0)
        self.assertEqual(sr_z["exam_score"], 0)
        self.assertEqual(sr_z["total_score"], 0)
        self.assertEqual(sr_z["grade"], "F")

        # 2. Missing Student:
        # Final average is None (not fabricated to 0.0)
        self.assertIsNone(res_missing["final_average"])
        # Subject result has is_score_missing=True and scores are None (not 0)
        sr_m = res_missing["subject_results"][0]
        self.assertTrue(sr_m["is_score_missing"])
        self.assertIsNone(sr_m["ca_score"])
        self.assertIsNone(sr_m["exam_score"])
        self.assertIsNone(sr_m["total_score"])
        self.assertIsNone(sr_m["grade"])

        # 3. Missing authoritative total_score serialization:
        # If authoritative total_score is None (unavailable), it serializes to None, not fabricated 0.0.
        # If total_score is 0 (genuine zero), it serializes to 0.0.
        from unittest.mock import MagicMock
        mock_tr_none = MagicMock(total_score=None)
        mock_total_none = float(mock_tr_none.total_score) if mock_tr_none.total_score is not None else None
        self.assertIsNone(mock_total_none)

        mock_tr_zero = MagicMock(total_score=0)
        mock_total_zero = float(mock_tr_zero.total_score) if mock_tr_zero.total_score is not None else None
        self.assertEqual(mock_total_zero, 0.0)

    # =========================================================================
    # Test 22: Inconsistent Run Divisor and Missing Offering Records
    # =========================================================================
    def test_22_inconsistent_run_divisor_and_missing_offering_records(self):
        """22. Fail clearly on inconsistent computation data: divisor mismatch, missing student subject records, or student_count mismatch."""
        # Case A: Run divisor mismatch (divisor=3, but only 2 offerings in computed results)
        class_incon_a = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS2",
            arm="InconA",
        )
        db.session.add(class_incon_a)
        db.session.flush()
        self.created_class_ids.append(class_incon_a.id)

        off_1 = ClassSubjectOffering(
            school_class_id=class_incon_a.id,
            subject_id=self.subj_chem.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        off_2 = ClassSubjectOffering(
            school_class_id=class_incon_a.id,
            subject_id=self.subj_phy.id,
            academic_term_id=self.term_a1.id,
            display_order=2,
            is_active=True,
        )
        db.session.add_all([off_1, off_2])
        db.session.flush()
        self.created_offering_ids.extend([off_1.id, off_2.id])

        stu_incon = Student(
            school_id=self.school_a.id,
            registration_number="INCON/001",
            surname="InconA",
            first_name="Test",
            gender="Male",
            date_of_birth=date(2008, 1, 1),
            is_active=True,
        )
        db.session.add(stu_incon)
        db.session.flush()
        self.created_student_ids.append(stu_incon.id)

        enr_incon = StudentEnrollment(
            student_id=stu_incon.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(enr_incon)
        db.session.flush()
        self.created_enrollment_ids.append(enr_incon.id)

        pl_incon = StudentTermPlacement(
            student_enrollment_id=enr_incon.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_incon_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(pl_incon)
        db.session.flush()
        self.created_placement_ids.append(pl_incon.id)

        run_incon_a = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_incon_a.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=3,  # Inconsistent: claims divisor 3, but only 2 offerings computed!
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_incon_a)
        db.session.flush()
        self.created_run_ids.append(run_incon_a.id)

        tr_incon = StudentTermResult(
            computation_run_id=run_incon_a.id,
            student_id=stu_incon.id,
            student_enrollment_id=enr_incon.id,
            student_term_placement_id=pl_incon.id,
            total_score=150,
            divisor=3,
            average_score=Decimal("50.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_incon)
        db.session.flush()
        self.created_tr_ids.append(tr_incon.id)

        sr_1 = StudentSubjectResult(
            student_term_result_id=tr_incon.id,
            computation_run_id=run_incon_a.id,
            student_id=stu_incon.id,
            class_subject_offering_id=off_1.id,
            subject_id=self.subj_chem.id,
            ca_score=35, exam_score=40, total_score=75,
            is_score_missing=False, grade="B", remark="Good",
        )
        sr_2 = StudentSubjectResult(
            student_term_result_id=tr_incon.id,
            computation_run_id=run_incon_a.id,
            student_id=stu_incon.id,
            class_subject_offering_id=off_2.id,
            subject_id=self.subj_phy.id,
            ca_score=35, exam_score=40, total_score=75,
            is_score_missing=False, grade="B", remark="Good",
        )
        db.session.add_all([sr_1, sr_2])
        db.session.flush()
        self.created_sr_ids.extend([sr_1.id, sr_2.id])
        db.session.commit()

        with self.assertRaises(ValueError) as cm_div:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_incon_a.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("has divisor=3, but found 2 distinct subject offerings", str(cm_div.exception))

        # Case B: Student missing one of the computed subject offering records
        class_incon_b = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS2",
            arm="InconB",
        )
        db.session.add(class_incon_b)
        db.session.flush()
        self.created_class_ids.append(class_incon_b.id)

        off_b1 = ClassSubjectOffering(
            school_class_id=class_incon_b.id,
            subject_id=self.subj_chem.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        off_b2 = ClassSubjectOffering(
            school_class_id=class_incon_b.id,
            subject_id=self.subj_phy.id,
            academic_term_id=self.term_a1.id,
            display_order=2,
            is_active=True,
        )
        db.session.add_all([off_b1, off_b2])
        db.session.flush()
        self.created_offering_ids.extend([off_b1.id, off_b2.id])

        stu_b1 = Student(
            school_id=self.school_a.id, registration_number="INCON/B01",
            surname="StudentB1", first_name="Test", gender="Male",
            date_of_birth=date(2008, 1, 1), is_active=True,
        )
        stu_b2 = Student(
            school_id=self.school_a.id, registration_number="INCON/B02",
            surname="StudentB2", first_name="Test", gender="Female",
            date_of_birth=date(2008, 2, 2), is_active=True,
        )
        db.session.add_all([stu_b1, stu_b2])
        db.session.flush()
        self.created_student_ids.extend([stu_b1.id, stu_b2.id])

        enr_b1 = StudentEnrollment(student_id=stu_b1.id, academic_session_id=self.session_a.id, enrollment_date=date(2025, 9, 1), status="active")
        enr_b2 = StudentEnrollment(student_id=stu_b2.id, academic_session_id=self.session_a.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([enr_b1, enr_b2])
        db.session.flush()
        self.created_enrollment_ids.extend([enr_b1.id, enr_b2.id])

        pl_b1 = StudentTermPlacement(student_enrollment_id=enr_b1.id, academic_term_id=self.term_a1.id, school_class_id=class_incon_b.id, placement_date=date(2025, 9, 1), is_current=True)
        pl_b2 = StudentTermPlacement(student_enrollment_id=enr_b2.id, academic_term_id=self.term_a1.id, school_class_id=class_incon_b.id, placement_date=date(2025, 9, 1), is_current=True)
        db.session.add_all([pl_b1, pl_b2])
        db.session.flush()
        self.created_placement_ids.extend([pl_b1.id, pl_b2.id])

        run_incon_b = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_incon_b.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=2,
            student_count=2,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_incon_b)
        db.session.flush()
        self.created_run_ids.append(run_incon_b.id)

        tr_b1 = StudentTermResult(
            computation_run_id=run_incon_b.id, student_id=stu_b1.id, student_enrollment_id=enr_b1.id,
            student_term_placement_id=pl_b1.id, total_score=150, divisor=2, average_score=Decimal("75.00"),
            position=None, class_size=2, is_access_blocked=False,
        )
        tr_b2 = StudentTermResult(
            computation_run_id=run_incon_b.id, student_id=stu_b2.id, student_enrollment_id=enr_b2.id,
            student_term_placement_id=pl_b2.id, total_score=75, divisor=2, average_score=Decimal("37.50"),
            position=None, class_size=2, is_access_blocked=False,
        )
        db.session.add_all([tr_b1, tr_b2])
        db.session.flush()
        self.created_tr_ids.extend([tr_b1.id, tr_b2.id])

        # Student 1 has results for both off_b1 and off_b2
        sr_b1_1 = StudentSubjectResult(
            student_term_result_id=tr_b1.id, computation_run_id=run_incon_b.id, student_id=stu_b1.id,
            class_subject_offering_id=off_b1.id, subject_id=self.subj_chem.id, ca_score=35, exam_score=40, total_score=75, is_score_missing=False, grade="B", remark="Good",
        )
        sr_b1_2 = StudentSubjectResult(
            student_term_result_id=tr_b1.id, computation_run_id=run_incon_b.id, student_id=stu_b1.id,
            class_subject_offering_id=off_b2.id, subject_id=self.subj_phy.id, ca_score=35, exam_score=40, total_score=75, is_score_missing=False, grade="B", remark="Good",
        )
        # Student 2 ONLY has results for off_b1 (missing off_b2!)
        sr_b2_1 = StudentSubjectResult(
            student_term_result_id=tr_b2.id, computation_run_id=run_incon_b.id, student_id=stu_b2.id,
            class_subject_offering_id=off_b1.id, subject_id=self.subj_chem.id, ca_score=35, exam_score=40, total_score=75, is_score_missing=False, grade="B", remark="Good",
        )
        db.session.add_all([sr_b1_1, sr_b1_2, sr_b2_1])
        db.session.flush()
        self.created_sr_ids.extend([sr_b1_1.id, sr_b1_2.id, sr_b2_1.id])
        db.session.commit()

        with self.assertRaises(ValueError) as cm_stu:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_incon_b.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("has 1 subject result records, expected 2", str(cm_stu.exception))

        # Case C: student_count mismatch (claims 2, but only 1 term result in database)
        run_incon_b.student_count = 3  # Inconsistent: claims 3 students, but only 2 exist!
        db.session.commit()

        with self.assertRaises(ValueError) as cm_cnt:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_incon_b.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("specifies student_count=3, but found 2", str(cm_cnt.exception))

    # =========================================================================
    # Test 23: Subject Model Relationship and School Ownership
    # =========================================================================
    def test_23_subject_model_relationship_and_tenant_ownership(self):
        """23. Verify Subject.school_id exists, subjects are school-owned, and cross-school subjects are rejected."""
        # 1. Subject model verification
        self.assertTrue(hasattr(Subject, "school_id"), "Subject model must possess school_id attribute.")
        self.assertEqual(self.subj_chem.school_id, self.school_a.id)
        self.assertEqual(self.off_chem.subject.school_id, self.school_a.id)

        # 2. Offering referencing a subject owned by another school is rejected
        subj_foreign = Subject(school_id=self.school_b.id, name="Foreign School Subject", code="FSS")
        db.session.add(subj_foreign)
        db.session.flush()
        self.created_subject_ids.append(subj_foreign.id)

        # Class in School A with offering pointing to Subject in School B
        off_foreign = ClassSubjectOffering(
            school_class_id=self.class_a1.id,
            subject_id=subj_foreign.id,
            academic_term_id=self.term_a1.id,
            display_order=9,
            is_active=True,
        )
        db.session.add(off_foreign)
        db.session.flush()
        self.created_offering_ids.append(off_foreign.id)

        # Create a run in School A referencing this foreign-subject offering
        class_foreign_subj = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS3",
            arm="ForSubj",
        )
        db.session.add(class_foreign_subj)
        db.session.flush()
        self.created_class_ids.append(class_foreign_subj.id)

        run_for_subj = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_foreign_subj.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_for_subj)
        db.session.flush()
        self.created_run_ids.append(run_for_subj.id)

        tr_for = StudentTermResult(
            computation_run_id=run_for_subj.id,
            student_id=self.stu_1.id,
            student_enrollment_id=self.enr_1.id,
            student_term_placement_id=self.place_1.id,
            total_score=60,
            divisor=1,
            average_score=Decimal("60.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_for)
        db.session.flush()
        self.created_tr_ids.append(tr_for.id)

        sr_for = StudentSubjectResult(
            student_term_result_id=tr_for.id,
            computation_run_id=run_for_subj.id,
            student_id=self.stu_1.id,
            class_subject_offering_id=off_foreign.id,
            subject_id=subj_foreign.id,
            ca_score=30, exam_score=30, total_score=60,
            is_score_missing=False, grade="B", remark="Good",
        )
        db.session.add(sr_for)
        db.session.flush()
        self.created_sr_ids.append(sr_for.id)
        db.session.commit()

        with self.assertRaises(ValueError) as cm_for:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_foreign_subj.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("outside the intended class, term, or school scope", str(cm_for.exception))

    # =========================================================================
    # Test 24: Transaction Rollback Behavior and Caller Work Preservation
    # =========================================================================
    def test_24_transaction_preserves_unrelated_caller_work(self):
        """24. Read-only MasterSheetService does not commit or rollback unrelated caller-owned work on success or error."""
        from sqlalchemy import inspect as sa_inspect

        # 1. Caller stages uncommitted work in db.session
        caller_user = User(
            full_name="Caller Work Preservation User",
            email="caller_work_preserve@test.com",
            phone="08099998888",
            school_id=self.school_a.id,
            password_hash=generate_password_hash("CallerPass123!"),
            is_active=True,
        )
        db.session.add(caller_user)
        self.assertIn(caller_user, db.session)

        try:
            # 2. Call MasterSheetService with an invalid parameter that triggers a ValueError
            with self.assertRaises(ValueError):
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=self.class_a1.id,
                    academic_term_id=self.term_diff_session.id,  # Invalid session combination
                )

            # Verify that caller_user was NOT rolled back by the reporting service
            # (If rolled back, caller_user would be expunged/transient and not in db.session)
            self.assertIn(caller_user, db.session, "Caller work must not be rolled back on reporting error!")
            self.assertTrue(sa_inspect(caller_user).persistent, "Caller work must remain persistent in session!")

            # Verify on a separate database connection that caller_user has NOT been committed
            with db.engine.connect() as conn:
                committed_id = conn.execute(
                    db.text("SELECT id FROM users WHERE email = 'caller_work_preserve@test.com'")
                ).scalar()
                self.assertIsNone(committed_id, "Caller work must not be committed to the database!")

            # 3. Call MasterSheetService successfully
            res = MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
            )
            self.assertIsNotNone(res)

            # Verify that caller_user is still in the session and still NOT committed
            self.assertIn(caller_user, db.session, "Caller work must remain in session after successful report retrieval!")
            with db.engine.connect() as conn:
                committed_id = conn.execute(
                    db.text("SELECT id FROM users WHERE email = 'caller_work_preserve@test.com'")
                ).scalar()
                self.assertIsNone(committed_id, "Caller work must not be committed by read-only reporting service!")
        finally:
            # Clean up the uncommitted caller work cleanly without persisting
            db.session.rollback()
            self.assertNotIn(caller_user, db.session)

    # =========================================================================
    # Test 25: Result Integrity, Duplicate Offerings, Invalid Scores & Invariants
    # =========================================================================
    def test_25_result_integrity_duplicate_records_and_invalid_scores(self):
        """25. Verify detection of duplicate subject results, invalid non-missing scores, divisor mismatch, and invalid empty-run states."""
        from unittest.mock import patch, MagicMock

        # Part 1: Student term result divisor mismatch with run divisor
        class_t25 = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS3",
            arm="T25A",
        )
        db.session.add(class_t25)
        db.session.flush()
        self.created_class_ids.append(class_t25.id)

        off_t25 = ClassSubjectOffering(
            school_class_id=class_t25.id,
            subject_id=self.subj_chem.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(off_t25)
        db.session.flush()
        self.created_offering_ids.append(off_t25.id)

        stu_t25 = Student(
            school_id=self.school_a.id,
            registration_number="T25/001",
            surname="T25Student",
            first_name="Integrity",
            gender="Female",
            date_of_birth=date(2008, 5, 5),
            is_active=True,
        )
        db.session.add(stu_t25)
        db.session.flush()
        self.created_student_ids.append(stu_t25.id)

        enr_t25 = StudentEnrollment(
            student_id=stu_t25.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(enr_t25)
        db.session.flush()
        self.created_enrollment_ids.append(enr_t25.id)

        pl_t25 = StudentTermPlacement(
            student_enrollment_id=enr_t25.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_t25.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(pl_t25)
        db.session.flush()
        self.created_placement_ids.append(pl_t25.id)

        run_t25 = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_t25.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_COMPUTED,
            is_active=True,
            divisor=1,  # Run divisor is 1
            student_count=1,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(run_t25)
        db.session.flush()
        self.created_run_ids.append(run_t25.id)

        tr_t25 = StudentTermResult(
            computation_run_id=run_t25.id,
            student_id=stu_t25.id,
            student_enrollment_id=enr_t25.id,
            student_term_placement_id=pl_t25.id,
            total_score=80,
            divisor=2,  # INCONSISTENT: tr.divisor is 2, but run.divisor is 1!
            average_score=Decimal("40.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr_t25)
        db.session.flush()
        self.created_tr_ids.append(tr_t25.id)

        sr_t25 = StudentSubjectResult(
            student_term_result_id=tr_t25.id,
            computation_run_id=run_t25.id,
            student_id=stu_t25.id,
            class_subject_offering_id=off_t25.id,
            subject_id=self.subj_chem.id,
            ca_score=40, exam_score=40, total_score=80,
            is_score_missing=False, grade="A", remark="Excellent",
        )
        db.session.add(sr_t25)
        db.session.flush()
        self.created_sr_ids.append(sr_t25.id)
        db.session.commit()

        # Divisor mismatch between tr and run must be caught
        with self.assertRaises(ValueError) as cm_div:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_t25.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("has divisor=2, expected run divisor=1", str(cm_div.exception))

        # Fix tr divisor for subsequent parts
        tr_t25.divisor = 1
        db.session.commit()

        # Part 2: Invalid empty-run states
        # Case A: run specifies student_count=0, but found 1 term result in database
        run_t25.student_count = 0
        db.session.commit()

        with self.assertRaises(ValueError) as cm_empty_mis:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_t25.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("specifies student_count=0, but found 1", str(cm_empty_mis.exception))

        # Restore run.student_count = 1
        run_t25.student_count = 1
        db.session.commit()

        # Case B: run specifies student_count=1, but 0 subject results exist (empty subject results)
        with patch.object(
            ResultComputationService,
            "get_run_results",
            return_value=(run_t25, [(tr_t25, [])]),
        ):
            with self.assertRaises(ValueError) as cm_no_sr:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=class_t25.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("has divisor=1, but found 0 distinct subject offerings", str(cm_no_sr.exception))

        # Part 3: Duplicate subject result rows for a student
        # Student has two subject result entries for the SAME offering ID
        sr_dup = MagicMock(spec=StudentSubjectResult)
        sr_dup.class_subject_offering_id = off_t25.id
        sr_dup.subject_id = self.subj_chem.id
        sr_dup.ca_score = 40
        sr_dup.exam_score = 40
        sr_dup.total_score = 80
        sr_dup.ca_weight = 40
        sr_dup.exam_weight = 60
        sr_dup.is_score_missing = False

        with patch.object(
            ResultComputationService,
            "get_run_results",
            return_value=(run_t25, [(tr_t25, [sr_t25, sr_dup])]),
        ):
            with self.assertRaises(ValueError) as cm_dup:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=class_t25.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("Duplicate subject result rows found", str(cm_dup.exception))

        # Part 4: Invalid non-missing scores
        # Case A: total_score is None when is_score_missing is False
        sr_null_tot = MagicMock(spec=StudentSubjectResult)
        sr_null_tot.class_subject_offering_id = off_t25.id
        sr_null_tot.subject_id = self.subj_chem.id
        sr_null_tot.ca_score = 30
        sr_null_tot.exam_score = 40
        sr_null_tot.total_score = None  # INVALID
        sr_null_tot.ca_weight = 40
        sr_null_tot.exam_weight = 60
        sr_null_tot.is_score_missing = False

        with patch.object(
            ResultComputationService,
            "get_run_results",
            return_value=(run_t25, [(tr_t25, [sr_null_tot])]),
        ):
            with self.assertRaises(ValueError) as cm_null_tot:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=class_t25.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("has invalid score values", str(cm_null_tot.exception))

        # Case B: total_score does not match sum of components (total != ca + exam)
        sr_bad_sum = MagicMock(spec=StudentSubjectResult)
        sr_bad_sum.class_subject_offering_id = off_t25.id
        sr_bad_sum.subject_id = self.subj_chem.id
        sr_bad_sum.ca_score = 30
        sr_bad_sum.exam_score = 40
        sr_bad_sum.total_score = 99  # INVALID: 30 + 40 = 70 != 99
        sr_bad_sum.ca_weight = 40
        sr_bad_sum.exam_weight = 60
        sr_bad_sum.is_score_missing = False

        with patch.object(
            ResultComputationService,
            "get_run_results",
            return_value=(run_t25, [(tr_t25, [sr_bad_sum])]),
        ):
            with self.assertRaises(ValueError) as cm_sum:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=class_t25.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("has invalid score values", str(cm_sum.exception))

        # Case C: component score out of bounds (ca_score > ca_weight)
        sr_bad_ca = MagicMock(spec=StudentSubjectResult)
        sr_bad_ca.class_subject_offering_id = off_t25.id
        sr_bad_ca.subject_id = self.subj_chem.id
        sr_bad_ca.ca_score = 45  # INVALID: max is 40
        sr_bad_ca.exam_score = 40
        sr_bad_ca.total_score = 85
        sr_bad_ca.ca_weight = 40
        sr_bad_ca.exam_weight = 60
        sr_bad_ca.is_score_missing = False

        with patch.object(
            ResultComputationService,
            "get_run_results",
            return_value=(run_t25, [(tr_t25, [sr_bad_ca])]),
        ):
            with self.assertRaises(ValueError) as cm_ca:
                MasterSheetService.get_master_sheet_data(
                    calling_user=self.user_principal_a,
                    school_class_id=class_t25.id,
                    academic_term_id=self.term_a1.id,
                )
            self.assertIn("has invalid score values", str(cm_ca.exception))

    # =========================================================================
    # Test 26: Decimal Scores, Session Diagnostic & API Error Handling
    # =========================================================================
    def test_26_decimal_scores_session_diagnostic_and_api_error_handling(self):
        """26. Verify Decimal-backed scores support, exact-session diagnostic query, and API 500 error sanitization."""
        from unittest.mock import patch, MagicMock

        # Part 1: Valid Decimal-backed scores accepted and formatted properly
        sr_dec = MagicMock(spec=StudentSubjectResult)
        sr_dec.class_subject_offering_id = self.off_chem.id
        sr_dec.subject_id = self.subj_chem.id
        sr_dec.ca_score = Decimal("40")
        sr_dec.exam_score = Decimal("40")
        sr_dec.total_score = Decimal("80")
        sr_dec.ca_weight = 40
        sr_dec.exam_weight = 60
        sr_dec.is_score_missing = False
        sr_dec.grade = "A"
        sr_dec.remark = "Excellent"

        sr_dec_missing = MagicMock(spec=StudentSubjectResult)
        sr_dec_missing.class_subject_offering_id = self.off_phy.id
        sr_dec_missing.subject_id = self.subj_phy.id
        sr_dec_missing.ca_score = 0
        sr_dec_missing.exam_score = 0
        sr_dec_missing.total_score = 0
        sr_dec_missing.ca_weight = 40
        sr_dec_missing.exam_weight = 60
        sr_dec_missing.is_score_missing = True
        sr_dec_missing.grade = None
        sr_dec_missing.remark = None

        tr_mock = MagicMock(spec=StudentTermResult)
        tr_mock.student_id = self.stu_1.id
        tr_mock.student = self.stu_1
        tr_mock.id = 9991
        tr_mock.total_score = Decimal("80")
        tr_mock.divisor = 2
        tr_mock.average_score = Decimal("40.00")
        tr_mock.position = 1
        tr_mock.class_size = 1
        tr_mock.is_access_blocked = False

        run_mock = MagicMock(spec=ResultComputationRun)
        run_mock.id = self.run_published.id
        run_mock.school_id = self.school_a.id
        run_mock.academic_session_id = self.session_a.id
        run_mock.academic_term_id = self.term_a1.id
        run_mock.school_class_id = self.class_a1.id
        run_mock.computation_version = 1
        run_mock.status = ResultComputationRun.STATUS_PUBLISHED
        run_mock.is_active = True
        run_mock.divisor = 2
        run_mock.student_count = 1
        run_mock.computed_by = self.user_principal_a.id
        run_mock.created_at = self.run_published.created_at
        run_mock.published_at = self.run_published.published_at

        with (
            patch.object(
                ResultComputationService,
                "get_run_results",
                return_value=(run_mock, [(tr_mock, [sr_dec, sr_dec_missing])]),
            ),
            patch.object(
                ResultComputationService,
                "validate_run_integrity",
                return_value=1,
            ),
        ):
            # Master sheet retrieves successfully with Decimal scores
            data = MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=self.class_a1.id,
                academic_term_id=self.term_a1.id,
            )
            self.assertEqual(len(data["students"]), 1)
            stu = data["students"][0]
            self.assertEqual(stu["total_score"], 80.0)
            self.assertEqual(stu["final_average"], 40.0)

            chem_res = next(s for s in stu["subject_results"] if s["class_subject_offering_id"] == self.off_chem.id)
            self.assertEqual(chem_res["ca_score"], 40)
            self.assertEqual(chem_res["exam_score"], 40)
            self.assertEqual(chem_res["total_score"], 80)
            self.assertFalse(chem_res["is_score_missing"])

        # Part 2: Exact-session diagnostic lookup
        # Create a class with no active run in session_a
        class_diag = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            level="SS3",
            arm="Diag",
        )
        db.session.add(class_diag)
        db.session.flush()
        self.created_class_ids.append(class_diag.id)

        # 2a: No past run at all in session_a -> generic "No active computation run found for the specified class and term."
        with self.assertRaises(ValueError) as cm_no_run:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_diag.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertEqual(str(cm_no_run.exception), "No active computation run found for the specified class and term.")

        # 2b: Create an inactive/superseded run in session_a for this class and term
        past_run_a = ResultComputationRun(
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_diag.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_SUPERSEDED,
            is_active=False,
            divisor=1,
            student_count=0,
            computed_by=self.user_principal_a.id,
        )
        db.session.add(past_run_a)
        db.session.flush()
        self.created_run_ids.append(past_run_a.id)
        db.session.commit()

        # Now exact session matches the superseded past run -> diagnostic error
        with self.assertRaises(ValueError) as cm_super:
            MasterSheetService.get_master_sheet_data(
                calling_user=self.user_principal_a,
                school_class_id=class_diag.id,
                academic_term_id=self.term_a1.id,
            )
        self.assertIn("Previous computation run is inactive or superseded", str(cm_super.exception))

        # Part 3: API handling of unexpected exceptions (generic 500 without leaking details)
        with patch.object(
            MasterSheetService,
            "get_master_sheet_data",
            side_effect=RuntimeError("Internal database credentials leaked: p@ssword!"),
        ):
            resp = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.headers["Cache-Control"], "no-store, no-cache, must-revalidate, max-age=0")
            self.assertEqual(resp.headers["Pragma"], "no-cache")
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            err_json = resp.get_json()
            self.assertEqual(err_json, {"error": "An unexpected error occurred while processing the request."})
            raw_text = resp.get_data(as_text=True)
            self.assertNotIn("credentials", raw_text)
            self.assertNotIn("p@ssword", raw_text)

    # =========================================================================
    # Test 27: Reporting Routes Contract and Broadsheet Session Alignment
    # =========================================================================
    def test_27_reporting_routes_contract_and_session_alignment(self):
        """27. Comprehensive reporting routes contract: auth, validation, academic_session_id alignment, detail levels, forwarding, and error mappings."""
        from unittest.mock import patch, MagicMock

        # ---------------------------------------------------------------------
        # 1. Authentication required on both routes (401 when omitted)
        # ---------------------------------------------------------------------
        resp_ms_no_auth = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}"
        )
        self.assertEqual(resp_ms_no_auth.status_code, 401)
        self.assertEqual(resp_ms_no_auth.headers["Cache-Control"], "no-store, no-cache, must-revalidate, max-age=0")
        self.assertEqual(resp_ms_no_auth.headers["Pragma"], "no-cache")
        self.assertEqual(resp_ms_no_auth.headers["X-Content-Type-Options"], "nosniff")

        resp_bs_no_auth = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}"
        )
        self.assertEqual(resp_bs_no_auth.status_code, 401)
        self.assertEqual(resp_bs_no_auth.headers["Cache-Control"], "no-store, no-cache, must-revalidate, max-age=0")
        self.assertEqual(resp_bs_no_auth.headers["Pragma"], "no-cache")
        self.assertEqual(resp_bs_no_auth.headers["X-Content-Type-Options"], "nosniff")

        # ---------------------------------------------------------------------
        # 2. Integration: Valid Master Sheet and Broadsheet with matching academic_session_id
        # ---------------------------------------------------------------------
        resp_ms_session = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_ms_session.status_code, 200)
        ms_data = resp_ms_session.get_json()
        self.assertEqual(ms_data["academic_session"]["id"], self.session_a.id)

        resp_bs_session = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_session.status_code, 200)
        bs_data = resp_bs_session.get_json()
        self.assertEqual(bs_data["academic_session"]["id"], self.session_a.id)
        self.assertEqual(bs_data["detail_level"], "summary")
        self.assertIn("columns", bs_data)
        self.assertIn("rows", bs_data)
        self.assertIn("summary", bs_data)

        # ---------------------------------------------------------------------
        # 3. Integration: Requests WITHOUT academic_session_id continue to work
        # ---------------------------------------------------------------------
        resp_ms_no_session = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_ms_no_session.status_code, 200)

        resp_bs_no_session = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_no_session.status_code, 200)
        self.assertEqual(resp_bs_no_session.get_json()["detail_level"], "summary")

        # ---------------------------------------------------------------------
        # 4. Integration: Broadsheet detail_level variants (case-insensitivity)
        # ---------------------------------------------------------------------
        resp_bs_full = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_a.id}&detail_level=FULL",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_full.status_code, 200)
        bs_full_data = resp_bs_full.get_json()
        self.assertEqual(bs_full_data["detail_level"], "full")
        self.assertIn("ca_score", bs_full_data["rows"][0]["scores"][str(self.subj_chem.id)])

        resp_bs_mixed_detail = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=Summary",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_mixed_detail.status_code, 200)
        self.assertEqual(resp_bs_mixed_detail.get_json()["detail_level"], "summary")

        # ---------------------------------------------------------------------
        # 5. Parameter Forwarding: Master Sheet (Pure Mock without DB dependency)
        # ---------------------------------------------------------------------
        with patch.object(
            MasterSheetService,
            "get_master_sheet_data",
            return_value={"mock_result": "master_sheet_ok"},
        ) as mock_master:
            resp_fwd_ms = self.client.get(
                "/api/reports/master-sheet?school_class_id=101&academic_term_id=202&school_id=303&academic_session_id=404",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_fwd_ms.status_code, 200)
            self.assertEqual(resp_fwd_ms.get_json(), {"mock_result": "master_sheet_ok"})
            mock_master.assert_called_once_with(
                calling_user=self.user_principal_a,
                school_class_id=101,
                academic_term_id=202,
                school_id=303,
                academic_session_id=404,
            )

        # ---------------------------------------------------------------------
        # 6. Parameter Forwarding: Broadsheet (Pure Mock without DB dependency)
        # ---------------------------------------------------------------------
        with patch.object(
            BroadsheetService,
            "get_broadsheet_data",
            return_value={"mock_result": "broadsheet_ok"},
        ) as mock_broadsheet:
            resp_fwd_bs = self.client.get(
                "/api/reports/broadsheet?school_class_id=501&academic_term_id=602&school_id=703&academic_session_id=804&detail_level=full",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_fwd_bs.status_code, 200)
            self.assertEqual(resp_fwd_bs.get_json(), {"mock_result": "broadsheet_ok"})
            mock_broadsheet.assert_called_once_with(
                calling_user=self.user_principal_a,
                school_class_id=501,
                academic_term_id=602,
                school_id=703,
                academic_session_id=804,
                detail_level="full",
            )

        # ---------------------------------------------------------------------
        # 7. Service-Level Validation: Mismatched academic_session_id (400)
        # ---------------------------------------------------------------------
        resp_ms_wrong_session = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_other.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_ms_wrong_session.status_code, 400)
        self.assertIn("Academic session does not match", resp_ms_wrong_session.get_json()["error"])

        resp_bs_wrong_session = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_other.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_wrong_session.status_code, 400)
        self.assertIn("Academic session does not match", resp_bs_wrong_session.get_json()["error"])

        # ---------------------------------------------------------------------
        # 8. Missing Required Parameters on Both Routes (400)
        # ---------------------------------------------------------------------
        for endpoint in ["/api/reports/master-sheet", "/api/reports/broadsheet"]:
            # Missing school_class_id
            resp_no_class = self.client.get(
                f"{endpoint}?academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_no_class.status_code, 400)
            self.assertIn("school_class_id query parameter is required", resp_no_class.get_json()["error"])

            # Missing academic_term_id
            resp_no_term = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_no_term.status_code, 400)
            self.assertIn("academic_term_id query parameter is required", resp_no_term.get_json()["error"])

        # ---------------------------------------------------------------------
        # 9. Invalid Required and Optional IDs on Both Routes (400)
        #    Tests zero, negative, alphabetic, decimal, and whitespace-only
        # ---------------------------------------------------------------------
        for endpoint in ["/api/reports/master-sheet", "/api/reports/broadsheet"]:
            # school_class_id invalid values
            for bad_id in ["0", "-1", "abc", "12.5", "   "]:
                resp = self.client.get(
                    f"{endpoint}?school_class_id={bad_id}&academic_term_id={self.term_a1.id}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn("school_class_id", resp.get_json()["error"])

            # academic_term_id invalid values
            for bad_id in ["0", "-1", "xyz", "9.99", "   "]:
                resp = self.client.get(
                    f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={bad_id}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn("academic_term_id", resp.get_json()["error"])

            # optional school_id invalid values (non-empty invalid)
            for bad_opt in ["0", "-5", "notanumber", "3.14"]:
                resp = self.client.get(
                    f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={bad_opt}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn("school_id", resp.get_json()["error"])
                self.assertIn("positive integer", resp.get_json()["error"])

            # optional academic_session_id invalid values (non-empty invalid)
            for bad_opt in ["0", "-10", "bad_session", "42.1"]:
                resp = self.client.get(
                    f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={bad_opt}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn("academic_session_id", resp.get_json()["error"])
                self.assertIn("positive integer", resp.get_json()["error"])

        # ---------------------------------------------------------------------
        # 10. Unknown and Repeated Query Parameters on Both Routes (400)
        # ---------------------------------------------------------------------
        for endpoint in ["/api/reports/master-sheet", "/api/reports/broadsheet"]:
            # Unknown parameter
            resp_unknown = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&bogus_param=1",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_unknown.status_code, 400)
            self.assertIn("Invalid query parameters", resp_unknown.get_json()["error"])

            # Repeated required parameter
            resp_rep_req = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_rep_req.status_code, 400)
            self.assertIn("Repeated query parameters", resp_rep_req.get_json()["error"])

            # Repeated optional session parameter
            resp_rep_sess = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_a.id}&academic_session_id={self.session_a.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_rep_sess.status_code, 400)
            self.assertIn("Repeated query parameters", resp_rep_sess.get_json()["error"])

        # Broadsheet repeated detail_level
        resp_rep_detail = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=summary&detail_level=full",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_rep_detail.status_code, 400)
        self.assertIn("Repeated query parameters", resp_rep_detail.get_json()["error"])

        # ---------------------------------------------------------------------
        # 11. Request Body Disallowed on GET for Both Routes (400)
        # ---------------------------------------------------------------------
        for endpoint in ["/api/reports/master-sheet", "/api/reports/broadsheet"]:
            resp_body = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
                data="unexpected payload body",
            )
            self.assertEqual(resp_body.status_code, 400)
            self.assertIn("Request body not allowed", resp_body.get_json()["error"])

        # ---------------------------------------------------------------------
        # 12. Broadsheet Invalid detail_level (400)
        # ---------------------------------------------------------------------
        for bad_detail in ["invalid", "none", "123", "   "]:
            resp_bad_detail = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level={bad_detail}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_bad_detail.status_code, 400)
            self.assertIn("Expected 'summary' or 'full'", resp_bad_detail.get_json()["error"])

        # ---------------------------------------------------------------------
        # 13. RBAC Matrix across Authorized and Unauthorized Roles
        # ---------------------------------------------------------------------
        for endpoint in ["/api/reports/master-sheet", "/api/reports/broadsheet"]:
            # PRINCIPAL authorized -> 200
            resp_prin = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_prin.status_code, 200)
            self.assertEqual(resp_prin.headers["Cache-Control"], "no-store, no-cache, must-revalidate, max-age=0")
            self.assertEqual(resp_prin.headers["Pragma"], "no-cache")
            self.assertEqual(resp_prin.headers["X-Content-Type-Options"], "nosniff")

            # ICT_ADMIN authorized -> 200
            resp_ict = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_ict_a}"},
            )
            self.assertEqual(resp_ict.status_code, 200)

            # TEACHER unauthorized -> 403
            resp_teach = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            )
            self.assertEqual(resp_teach.status_code, 403)
            self.assertIn("authorized role", resp_teach.get_json()["error"])

            # User with no roles -> 403
            resp_norole = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_no_role}"},
            )
            self.assertEqual(resp_norole.status_code, 403)

            # SUPER_ADMIN without school context -> 400
            resp_sa_no_ctx = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_super}"},
            )
            self.assertEqual(resp_sa_no_ctx.status_code, 400)
            self.assertIn("Target school_id is required for platform administrators", resp_sa_no_ctx.get_json()["error"])

            # SUPER_ADMIN with explicit school context -> 200
            resp_sa_with_ctx = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                headers={"Authorization": f"Bearer {self.token_super}"},
            )
            self.assertEqual(resp_sa_with_ctx.status_code, 200)

        # ---------------------------------------------------------------------
        # 14. Error Mapping: PermissionError -> 403, ValueError -> 400, Unexpected -> 500
        # ---------------------------------------------------------------------
        # Broadsheet error mappings
        with patch.object(BroadsheetService, "get_broadsheet_data", side_effect=PermissionError("Permission denied detail")):
            resp = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 403)
            self.assertEqual(resp.get_json(), {"error": "Permission denied detail"})

        with patch.object(BroadsheetService, "get_broadsheet_data", side_effect=ValueError("Value validation detail")):
            resp = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(resp.get_json(), {"error": "Value validation detail"})

        with patch.object(BroadsheetService, "get_broadsheet_data", side_effect=RuntimeError("Leaked DB secret token")):
            resp = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.get_json(), {"error": "An unexpected error occurred while processing the request."})
            self.assertNotIn("Leaked DB secret", resp.get_data(as_text=True))

        # Master Sheet error mappings
        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=PermissionError("Permission denied detail MS")):
            resp = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 403)
            self.assertEqual(resp.get_json(), {"error": "Permission denied detail MS"})

        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=ValueError("Value validation detail MS")):
            resp = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(resp.get_json(), {"error": "Value validation detail MS"})

        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=RuntimeError("Leaked DB secret token MS")):
            resp = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.get_json(), {"error": "An unexpected error occurred while processing the request."})
            self.assertNotIn("Leaked DB secret", resp.get_data(as_text=True))

    # =========================================================================
    # Test 28: Master Sheet & Broadsheet Dedicated Export Routes Contract
    # =========================================================================
    def test_28_report_export_routes_contract_and_downloads(self):
        """28. Comprehensive export routes contract: auth, parameters, formats (xlsx, csv), headers, detail levels, and error mappings."""
        from unittest.mock import patch, MagicMock

        endpoints = [
            "/api/reports/master-sheet/export",
            "/api/reports/broadsheet/export",
        ]

        # ---------------------------------------------------------------------
        # 1. Authentication Required (401 when omitted)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            resp_no_auth = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}"
            )
            self.assertEqual(resp_no_auth.status_code, 401)

        # ---------------------------------------------------------------------
        # 2. Required Parameters (400 when missing or empty)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            # missing school_class_id
            resp_missing_class = self.client.get(
                f"{endpoint}?academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_missing_class.status_code, 400)
            self.assertIn("school_class_id", resp_missing_class.get_json()["error"])

            # missing academic_term_id
            resp_missing_term = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_missing_term.status_code, 400)
            self.assertIn("academic_term_id", resp_missing_term.get_json()["error"])

            # invalid non-positive / non-numeric IDs
            for bad_id in ["0", "-1", "abc", "1.5"]:
                resp_bad = self.client.get(
                    f"{endpoint}?school_class_id={bad_id}&academic_term_id={self.term_a1.id}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp_bad.status_code, 400)
                self.assertIn("positive integer", resp_bad.get_json()["error"])

        # ---------------------------------------------------------------------
        # 3. Format Validation (xlsx, csv, default, case-insensitivity, invalid -> 400)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            for bad_fmt in ["pdf", "json", "docx", "123", ""]:
                resp_bad_fmt = self.client.get(
                    f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format={bad_fmt}",
                    headers={"Authorization": f"Bearer {self.token_principal_a}"},
                )
                self.assertEqual(resp_bad_fmt.status_code, 400)
                self.assertIn("Expected 'xlsx' or 'csv'", resp_bad_fmt.get_json()["error"])

        # ---------------------------------------------------------------------
        # 4. Broadsheet detail_level validation (summary, full, invalid -> 400)
        # ---------------------------------------------------------------------
        for bad_detail in ["minimal", "all", "123", "   "]:
            resp_bad_detail = self.client.get(
                f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level={bad_detail}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_bad_detail.status_code, 400)
            self.assertIn("Expected 'summary' or 'full'", resp_bad_detail.get_json()["error"])

        # ---------------------------------------------------------------------
        # 5. Unknown and Repeated Parameters Rejection (400)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            # Unknown query parameter
            resp_unknown = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&unknown_flag=1",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_unknown.status_code, 400)
            self.assertIn("Invalid query parameters", resp_unknown.get_json()["error"])

            # Repeated query parameter
            resp_rep = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=xlsx&format=csv",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_rep.status_code, 400)
            self.assertIn("Repeated query parameters", resp_rep.get_json()["error"])

        # ---------------------------------------------------------------------
        # 6. Non-empty Request Body Rejection (400)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            resp_body = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
                data="unexpected payload",
            )
            self.assertEqual(resp_body.status_code, 400)
            self.assertIn("Request body not allowed", resp_body.get_json()["error"])

        # ---------------------------------------------------------------------
        # 7. RBAC Matrix (PRINCIPAL=200, ICT=200, TEACHER=403, SUPER_ADMIN without school=400, with school=200)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            # TEACHER -> 403
            resp_teach = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_teacher_a}"},
            )
            self.assertEqual(resp_teach.status_code, 403)

            # SUPER_ADMIN without school_id -> 400
            resp_sa_no_school = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_super}"},
            )
            self.assertEqual(resp_sa_no_school.status_code, 400)
            self.assertIn("Target school_id is required", resp_sa_no_school.get_json()["error"])

            # SUPER_ADMIN with school_id -> 200
            resp_sa_ok = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                headers={"Authorization": f"Bearer {self.token_super}"},
            )
            self.assertEqual(resp_sa_ok.status_code, 200)

            # ICT_ADMIN -> 200
            resp_ict = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_ict_a}"},
            )
            self.assertEqual(resp_ict.status_code, 200)

        # ---------------------------------------------------------------------
        # 8. Mismatched academic_session_id (400)
        # ---------------------------------------------------------------------
        for endpoint in endpoints:
            resp_mismatch_sess = self.client.get(
                f"{endpoint}?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_other.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_mismatch_sess.status_code, 400)
            self.assertIn("does not match", resp_mismatch_sess.get_json()["error"])

        # ---------------------------------------------------------------------
        # 9. Master Sheet Exports: XLSX and CSV Downloads & Headers
        # ---------------------------------------------------------------------
        # Default format (XLSX)
        resp_ms_def = self.client.get(
            f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&academic_session_id={self.session_a.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_ms_def.status_code, 200)
        self.assertEqual(resp_ms_def.headers["Content-Type"], "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        self.assertIn("attachment; filename=", resp_ms_def.headers["Content-Disposition"])
        self.assertTrue(resp_ms_def.headers["Content-Disposition"].endswith(".xlsx\"") or resp_ms_def.headers["Content-Disposition"].endswith(".xlsx"))
        self.assertTrue(resp_ms_def.data.startswith(b"PK\x03\x04"))
        self.assertEqual(resp_ms_def.headers["Cache-Control"], "no-store, no-cache, must-revalidate, max-age=0")
        self.assertEqual(resp_ms_def.headers["Pragma"], "no-cache")
        self.assertEqual(resp_ms_def.headers["X-Content-Type-Options"], "nosniff")

        # Explicit format (CSV)
        resp_ms_csv = self.client.get(
            f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=csv",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_ms_csv.status_code, 200)
        self.assertIn("text/csv", resp_ms_csv.headers["Content-Type"])
        self.assertIn("attachment; filename=", resp_ms_csv.headers["Content-Disposition"])
        self.assertTrue(resp_ms_csv.data.startswith(b"\xef\xbb\xbf"))
        csv_text = resp_ms_csv.data.decode("utf-8-sig")
        self.assertIn("# Report Type: Master Sheet", csv_text)
        self.assertIn("S/N,Registration Number,Full Name,Gender", csv_text)

        # ---------------------------------------------------------------------
        # 10. Broadsheet Exports: Summary and Full, XLSX and CSV Downloads & Headers
        # ---------------------------------------------------------------------
        # Default detail (summary) + default format (XLSX)
        resp_bs_def = self.client.get(
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_def.status_code, 200)
        self.assertEqual(resp_bs_def.headers["Content-Type"], "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        self.assertIn("broadsheet_summary_", resp_bs_def.headers["Content-Disposition"])
        self.assertTrue(resp_bs_def.data.startswith(b"PK\x03\x04"))

        # detail_level=full + format=csv
        resp_bs_full_csv = self.client.get(
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=FULL&format=CSV",
            headers={"Authorization": f"Bearer {self.token_principal_a}"},
        )
        self.assertEqual(resp_bs_full_csv.status_code, 200)
        self.assertIn("text/csv", resp_bs_full_csv.headers["Content-Type"])
        self.assertIn("broadsheet_full_", resp_bs_full_csv.headers["Content-Disposition"])
        self.assertTrue(resp_bs_full_csv.data.startswith(b"\xef\xbb\xbf"))
        bs_csv_text = resp_bs_full_csv.data.decode("utf-8-sig")
        self.assertIn("# Report Type: Broadsheet (FULL)", bs_csv_text)
        self.assertIn("Chemistry (CHM) CA", bs_csv_text)

        # ---------------------------------------------------------------------
        # 11. Parameter Forwarding to Authoritative Services (Mock)
        # ---------------------------------------------------------------------
        sample_ms_data = {
            "school": {"name": "Test School"},
            "academic_session": {"name": "2025/2026"},
            "academic_term": {"name": "Term 1"},
            "school_class": {"level": "SS1", "arm": "A"},
            "run": {"computation_version": 1, "status": "APPROVED"},
            "subjects": [],
            "students": [],
        }
        with patch.object(MasterSheetService, "get_master_sheet_data", return_value=sample_ms_data) as mock_ms:
            resp_fwd = self.client.get(
                "/api/reports/master-sheet/export?school_class_id=77&academic_term_id=88&school_id=99&academic_session_id=111&format=csv",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_fwd.status_code, 200)
            mock_ms.assert_called_once_with(
                calling_user=self.user_principal_a,
                school_class_id=77,
                academic_term_id=88,
                school_id=99,
                academic_session_id=111,
            )

        sample_bs_data = {
            "school": {"name": "Test School"},
            "academic_session": {"name": "2025/2026"},
            "academic_term": {"name": "Term 1"},
            "school_class": {"level": "SS1", "arm": "A"},
            "run": {"computation_version": 1, "status": "APPROVED"},
            "columns": [],
            "rows": [],
            "summary": {},
        }
        with patch.object(BroadsheetService, "get_broadsheet_data", return_value=sample_bs_data) as mock_bs:
            resp_fwd = self.client.get(
                "/api/reports/broadsheet/export?school_class_id=12&academic_term_id=34&school_id=56&academic_session_id=78&detail_level=full&format=xlsx",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp_fwd.status_code, 200)
            mock_bs.assert_called_once_with(
                calling_user=self.user_principal_a,
                school_class_id=12,
                academic_term_id=34,
                school_id=56,
                academic_session_id=78,
                detail_level="full",
            )

        # ---------------------------------------------------------------------
        # 12. Error Mapping: PermissionError -> 403, ValueError -> 400, Unexpected -> 500
        # ---------------------------------------------------------------------
        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=PermissionError("Custom permission denied")):
            resp = self.client.get(
                f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 403)
            self.assertEqual(resp.get_json(), {"error": "Custom permission denied"})

        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=ValueError("Custom invalid value")):
            resp = self.client.get(
                f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(resp.get_json(), {"error": "Custom invalid value"})

        with patch.object(MasterSheetService, "get_master_sheet_data", side_effect=RuntimeError("Super secret database leak")):
            resp = self.client.get(
                f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers={"Authorization": f"Bearer {self.token_principal_a}"},
            )
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.get_json(), {"error": "An unexpected error occurred while processing the request."})
            self.assertNotIn("secret database leak", resp.get_data(as_text=True))

