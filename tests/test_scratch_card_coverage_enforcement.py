from contextlib import contextmanager
from datetime import date, datetime, timezone
from decimal import Decimal
import threading
import unittest
from sqlalchemy import event, text
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.result_computation_run_grading_band import ResultComputationRunGradingBand
from app.models.result_grading_band import ResultGradingBand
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
from app.services.auth.auth_service import AuthService
from app.services.result.broadsheet_service import BroadsheetService
from app.services.result.master_sheet_service import MasterSheetService
from app.services.result.public_result_service import PublicResultService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import (
    IncompleteScratchCardCoverageError,
    ScratchCardService,
)
from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)


@contextmanager
def temporary_role_permission_removed(role_name: str, permission_name: str):
    role = Role.query.filter_by(name=role_name).first()
    perm = Permission.query.filter_by(name=permission_name).first()
    if not role or not perm:
        raise RuntimeError(f"Role '{role_name}' or permission '{permission_name}' not found.")

    existing = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first()
    saved_id = existing.id if existing else None
    RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).delete(
        synchronize_session=False
    )
    db.session.commit()
    try:
        yield
    finally:
        db.session.rollback()
        if not RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first():
            if saved_id is not None:
                db.session.execute(
                    text(
                        "INSERT INTO role_permissions (id, role_id, permission_id) "
                        "VALUES (:id, :role_id, :permission_id)"
                    ),
                    {"id": saved_id, "role_id": role.id, "permission_id": perm.id},
                )
            else:
                db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))
            db.session.commit()


class TestScratchCardCoverageEnforcement(unittest.TestCase):
    """
    Comprehensive regression suite verifying complete Scratch Card coverage enforcement
    across Master Sheet, Broadsheet, exports (XLSX/CSV), and /api/results/runs/<id>/students,
    as well as the restricted /api/results/runs/<id>/access-block-students endpoint.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_cov")
        hashed_pwd = generate_password_hash("CoverageTestPass123!")

        cls.role_super = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super, cls.role_principal, cls.role_ict, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        cls.user_super_a = User(
            full_name="Coverage Super A",
            email="cov_super_a@test.com",
            phone="08010002001",
            school_id=None,
            password_hash=hashed_pwd,
            is_active=True,
        )
        cls.user_super_other = User(
            full_name="Coverage Super Other",
            email="cov_super_other@test.com",
            phone="08010002002",
            school_id=None,
            password_hash=hashed_pwd,
            is_active=True,
        )
        db.session.add_all([cls.user_super_a, cls.user_super_other])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.user_super_a.id, role_id=cls.role_super.id, school_id=None),
            UserRole(user_id=cls.user_super_other.id, role_id=cls.role_super.id, school_id=None),
        ])

        cls.school_a = create_test_school(
            owner_id=cls.user_super_a.id,
            name="Coverage Academy A",
            email="cov_school_a@test.com",
            phone="08020001001",
            address="10 Coverage Way",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_other.id,
            name="Coverage Academy B",
            email="cov_school_b@test.com",
            phone="08020001002",
            address="20 Other Way",
        )

        cls.user_principal_a = User(
            full_name="Cov Principal A",
            email="cov_principal_a@test.com",
            phone="08010002003",
            school_id=cls.school_a.id,
            password_hash=hashed_pwd,
            is_active=True,
        )
        cls.user_ict_a = User(
            full_name="Cov ICT A",
            email="cov_ict_a@test.com",
            phone="08010002004",
            school_id=cls.school_a.id,
            password_hash=hashed_pwd,
            is_active=True,
        )
        cls.user_form_teacher_a = User(
            full_name="Cov Form Teacher A",
            email="cov_ft_a@test.com",
            phone="08010002005",
            school_id=cls.school_a.id,
            password_hash=hashed_pwd,
            is_active=True,
        )
        cls.user_subj_teacher_a = User(
            full_name="Cov Subject Teacher A",
            email="cov_st_a@test.com",
            phone="08010002006",
            school_id=cls.school_a.id,
            password_hash=hashed_pwd,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Cov Principal B",
            email="cov_principal_b@test.com",
            phone="08010002007",
            school_id=cls.school_b.id,
            password_hash=hashed_pwd,
            is_active=True,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_ict_a,
            cls.user_form_teacher_a,
            cls.user_subj_teacher_a,
            cls.user_principal_b,
        ])
        db.session.flush()
        db.session.add_all([
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_a.id, role_id=cls.role_ict.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_form_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_subj_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
        ])

        cls.session_a1 = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 Session",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_a2 = AcademicSession(
            school_id=cls.school_a.id,
            name="2024/2025 Session",
            start_date=date(2024, 9, 1),
            end_date=date(2025, 7, 31),
            is_active=False,
        )
        cls.session_b1 = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 School B",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.session_a1, cls.session_a2, cls.session_b1])
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a1.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a1.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 10),
            is_active=False,
        )
        cls.term_a_prev_sess = AcademicTerm(
            academic_session_id=cls.session_a2.id,
            name="Term 1 Prev",
            term_number=1,
            start_date=date(2024, 9, 1),
            end_date=date(2024, 12, 15),
            is_active=False,
        )
        cls.term_b1 = AcademicTerm(
            academic_session_id=cls.session_b1.id,
            name="First Term B",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a1, cls.term_a2, cls.term_a_prev_sess, cls.term_b1])
        db.session.flush()

        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a1.id,
            level="SS1",
            arm="Alpha",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a1.id,
            level="SS1",
            arm="Beta",
        )
        cls.class_a_empty = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a1.id,
            level="SS2",
            arm="Empty",
        )
        cls.class_b1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b1.id,
            level="SS1",
            arm="B1",
        )
        db.session.add_all([cls.class_a1, cls.class_a2, cls.class_a_empty, cls.class_b1])
        db.session.flush()

        cls.subj_math = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH")
        cls.subj_eng = Subject(school_id=cls.school_a.id, name="English", code="ENG")
        cls.subj_b_math = Subject(school_id=cls.school_b.id, name="Mathematics B", code="MTHB")
        db.session.add_all([cls.subj_math, cls.subj_eng, cls.subj_b_math])
        db.session.flush()

        cls.off_math = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subj_math.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        cls.off_eng = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subj_eng.id,
            academic_term_id=cls.term_a1.id,
            display_order=2,
            is_active=True,
        )
        cls.off_b = ClassSubjectOffering(
            school_class_id=cls.class_b1.id,
            subject_id=cls.subj_b_math.id,
            academic_term_id=cls.term_b1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([cls.off_math, cls.off_eng, cls.off_b])
        db.session.flush()

        db.session.add_all([
            FormTeacherAssignment(
                teacher_id=cls.user_form_teacher_a.id,
                school_class_id=cls.class_a1.id,
                academic_term_id=cls.term_a1.id,
                is_active=True,
            ),
            SubjectTeacherAssignment(
                teacher_id=cls.user_subj_teacher_a.id,
                school_class_id=cls.class_a1.id,
                subject_id=cls.subj_math.id,
                academic_term_id=cls.term_a1.id,
                is_active=True,
            ),
        ])

        cls.band_a = ResultGradingBand(
            school_id=cls.school_a.id,
            min_score=70,
            max_score=100,
            grade="A",
            remark="Excellent",
            display_order=1,
        )
        cls.band_c = ResultGradingBand(
            school_id=cls.school_a.id,
            min_score=0,
            max_score=69,
            grade="C",
            remark="Credit",
            display_order=2,
        )
        db.session.add_all([cls.band_a, cls.band_c])
        db.session.flush()

        cls.stu_1 = Student(
            school_id=cls.school_a.id,
            registration_number="COV/A/001",
            surname="Adeleke",
            first_name="Sade",
            gender="Female",
            date_of_birth=date(2009, 1, 10),
            is_active=True,
        )
        cls.stu_2 = Student(
            school_id=cls.school_a.id,
            registration_number="COV/A/002",
            surname="Bello",
            first_name="Musa",
            gender="Male",
            date_of_birth=date(2009, 3, 15),
            is_active=True,
        )
        cls.stu_3 = Student(
            school_id=cls.school_a.id,
            registration_number="COV/A/003",
            surname="Chukwu",
            first_name="Ngozi",
            gender="Female",
            date_of_birth=date(2009, 5, 20),
            is_active=True,
        )
        cls.stu_b = Student(
            school_id=cls.school_b.id,
            registration_number="COV/B/001",
            surname="Danjuma",
            first_name="Ibrahim",
            gender="Male",
            date_of_birth=date(2009, 7, 1),
            is_active=True,
        )
        db.session.add_all([cls.stu_1, cls.stu_2, cls.stu_3, cls.stu_b])
        db.session.flush()

        cls.enr_1 = StudentEnrollment(student_id=cls.stu_1.id, academic_session_id=cls.session_a1.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_2 = StudentEnrollment(student_id=cls.stu_2.id, academic_session_id=cls.session_a1.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_3 = StudentEnrollment(student_id=cls.stu_3.id, academic_session_id=cls.session_a1.id, enrollment_date=date(2025, 9, 1), status="active")
        cls.enr_b = StudentEnrollment(student_id=cls.stu_b.id, academic_session_id=cls.session_b1.id, enrollment_date=date(2025, 9, 1), status="active")
        db.session.add_all([cls.enr_1, cls.enr_2, cls.enr_3, cls.enr_b])
        db.session.flush()

        cls.pl_1 = StudentTermPlacement(student_enrollment_id=cls.enr_1.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2025, 9, 1), is_current=True)
        cls.pl_2 = StudentTermPlacement(student_enrollment_id=cls.enr_2.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2025, 9, 1), is_current=True)
        cls.pl_3 = StudentTermPlacement(student_enrollment_id=cls.enr_3.id, academic_term_id=cls.term_a1.id, school_class_id=cls.class_a1.id, placement_date=date(2025, 9, 1), is_current=True)
        cls.pl_b = StudentTermPlacement(student_enrollment_id=cls.enr_b.id, academic_term_id=cls.term_b1.id, school_class_id=cls.class_b1.id, placement_date=date(2025, 9, 1), is_current=True)
        db.session.add_all([cls.pl_1, cls.pl_2, cls.pl_3, cls.pl_b])
        db.session.flush()

        cls.run_a_pub = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=2,
            student_count=3,
            computed_by=cls.user_principal_a.id,
        )
        cls.run_a_empty = ResultComputationRun(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_empty.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=1,
            student_count=0,
            computed_by=cls.user_principal_a.id,
        )
        cls.run_b_pub = ResultComputationRun(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b1.id,
            academic_term_id=cls.term_b1.id,
            school_class_id=cls.class_b1.id,
            computation_version=1,
            status=ResultComputationRun.STATUS_PUBLISHED,
            is_active=True,
            divisor=1,
            student_count=1,
            computed_by=cls.user_principal_b.id,
        )
        db.session.add_all([cls.run_a_pub, cls.run_a_empty, cls.run_b_pub])
        db.session.flush()

        db.session.add_all([
            ResultComputationRunGradingBand(
                computation_run_id=cls.run_a_pub.id,
                source_grading_band_id=cls.band_a.id,
                grade="A",
                min_score=70,
                max_score=100,
                remark="Excellent",
                display_order=1,
            ),
            ResultComputationRunGradingBand(
                computation_run_id=cls.run_a_pub.id,
                source_grading_band_id=cls.band_c.id,
                grade="C",
                min_score=0,
                max_score=69,
                remark="Credit",
                display_order=2,
            ),
        ])

        cls.tr_1 = StudentTermResult(
            computation_run_id=cls.run_a_pub.id,
            student_id=cls.stu_1.id,
            student_enrollment_id=cls.enr_1.id,
            student_term_placement_id=cls.pl_1.id,
            total_score=165,
            divisor=2,
            average_score=Decimal("82.50"),
            position=None,
            class_size=3,
            is_access_blocked=False,
        )
        cls.tr_2 = StudentTermResult(
            computation_run_id=cls.run_a_pub.id,
            student_id=cls.stu_2.id,
            student_enrollment_id=cls.enr_2.id,
            student_term_placement_id=cls.pl_2.id,
            total_score=140,
            divisor=2,
            average_score=Decimal("70.00"),
            position=None,
            class_size=3,
            is_access_blocked=False,
        )
        cls.tr_3 = StudentTermResult(
            computation_run_id=cls.run_a_pub.id,
            student_id=cls.stu_3.id,
            student_enrollment_id=cls.enr_3.id,
            student_term_placement_id=cls.pl_3.id,
            total_score=130,
            divisor=2,
            average_score=Decimal("65.00"),
            position=None,
            class_size=3,
            is_access_blocked=True,  # Explicitly access-blocked student included in coverage
        )
        cls.tr_b = StudentTermResult(
            computation_run_id=cls.run_b_pub.id,
            student_id=cls.stu_b.id,
            student_enrollment_id=cls.enr_b.id,
            student_term_placement_id=cls.pl_b.id,
            total_score=75,
            divisor=1,
            average_score=Decimal("75.00"),
            position=None,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add_all([cls.tr_1, cls.tr_2, cls.tr_3, cls.tr_b])
        db.session.flush()

        for tr, math_tot, eng_tot in (
            (cls.tr_1, 85, 80),
            (cls.tr_2, 75, 65),
            (cls.tr_3, 70, 60),
        ):
            db.session.add_all([
                StudentSubjectResult(
                    student_term_result_id=tr.id,
                    computation_run_id=cls.run_a_pub.id,
                    student_id=tr.student_id,
                    class_subject_offering_id=cls.off_math.id,
                    subject_id=cls.subj_math.id,
                    ca_score=35,
                    exam_score=math_tot - 35,
                    total_score=math_tot,
                    is_score_missing=False,
                    grade="A" if math_tot >= 70 else "C",
                    remark="Excellent" if math_tot >= 70 else "Credit",
                ),
                StudentSubjectResult(
                    student_term_result_id=tr.id,
                    computation_run_id=cls.run_a_pub.id,
                    student_id=tr.student_id,
                    class_subject_offering_id=cls.off_eng.id,
                    subject_id=cls.subj_eng.id,
                    ca_score=30,
                    exam_score=eng_tot - 30,
                    total_score=eng_tot,
                    is_score_missing=False,
                    grade="A" if eng_tot >= 70 else "C",
                    remark="Excellent" if eng_tot >= 70 else "Credit",
                ),
            ])
        db.session.add(
            StudentSubjectResult(
                student_term_result_id=cls.tr_b.id,
                computation_run_id=cls.run_b_pub.id,
                student_id=cls.stu_b.id,
                class_subject_offering_id=cls.off_b.id,
                subject_id=cls.subj_b_math.id,
                ca_score=35,
                exam_score=40,
                total_score=75,
                is_score_missing=False,
                grade="A",
                remark="Excellent",
            )
        )
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Clean scratch cards in isolation between test methods
        db.session.rollback()
        db.session.query(ScratchCard).delete(synchronize_session=False)
        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    def _headers(self, user_obj):
        return {"Authorization": f"Bearer {AuthService.create_access_token(user_obj)}"}

    def _make_card(
        self,
        student_id: int,
        school_id: int = None,
        school_class_id: int = None,
        academic_session_id: int = None,
        academic_term_id: int = None,
        status: str = ScratchCard.STATUS_ACTIVE,
    ) -> ScratchCard:
        pin = ScratchCardService.generate_pin()
        now = datetime.now(timezone.utc)
        card = ScratchCard(
            school_id=school_id or self.school_a.id,
            student_id=student_id,
            school_class_id=school_class_id or self.class_a1.id,
            academic_session_id=academic_session_id or self.session_a1.id,
            academic_term_id=academic_term_id or self.term_a1.id,
            pin=pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin),
            status=status,
            created_at=now,
            revoked_at=None if status == ScratchCard.STATUS_ACTIVE else now,
            created_by=self.user_super_a.id,
        )
        db.session.add(card)
        return card

    def _protected_urls_for_a(self):
        return [
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=xlsx",
            f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=csv",
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=summary",
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=full",
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=summary&format=xlsx",
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=full&format=csv",
            f"/api/results/runs/{self.run_a_pub.id}/students",
        ]

    def _assert_coverage_denied(self, resp, expected_covered: int, expected_missing: int):
        self.assertEqual(resp.status_code, 403, f"Expected 403, got {resp.status_code}: {resp.data}")
        body = resp.get_json()
        self.assertIsInstance(body, dict)
        self.assertEqual(body.get("code"), "SCRATCH_CARD_COVERAGE_INCOMPLETE")
        self.assertEqual(
            body.get("coverage"),
            {
                "total_students": 3,
                "covered_students": expected_covered,
                "missing_students": expected_missing,
            },
        )
        raw = resp.get_data(as_text=True)
        for sensitive in ("Adeleke", "Bello", "Chukwu", "COV/A/001", "COV/A/002", "COV/A/003", "PK\x03\x04"):
            self.assertNotIn(sensitive, raw)

    # =========================================================================
    # A & B. Complete vs Incomplete Coverage Across All 5 Endpoints
    # =========================================================================

    def test_01_zero_one_and_multiple_missing_cards_deny_all_endpoints(self):
        # Case 1: 0 of 3 students covered
        for url in self._protected_urls_for_a():
            resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            self._assert_coverage_denied(resp, expected_covered=0, expected_missing=3)

        # Case 2: 1 of 3 covered (multiple missing)
        self._make_card(self.stu_1.id)
        db.session.commit()
        for url in self._protected_urls_for_a():
            resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            self._assert_coverage_denied(resp, expected_covered=1, expected_missing=2)

        # Case 3: 2 of 3 covered (access-blocked stu_3 lacks card -> entire request still denied!)
        self._make_card(self.stu_2.id)
        db.session.commit()
        for url in self._protected_urls_for_a():
            resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            self._assert_coverage_denied(resp, expected_covered=2, expected_missing=1)

    def test_02_complete_coverage_unused_and_redeemed_active_cards_unlocks_all_endpoints(self):
        c1 = self._make_card(self.stu_1.id)  # will be redeemed via public workflow
        self._make_card(self.stu_2.id)       # unused ACTIVE card (usage_count == 0)
        self._make_card(self.stu_3.id)       # access-blocked student with ACTIVE card
        db.session.commit()

        # Redeem card 1 so usage_count > 0, first_used_at & last_used_at set, status stays ACTIVE
        redeem_out = PublicResultService.redeem_scratch_card(
            school_id=self.school_a.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a1.id,
            registration_number=self.stu_1.registration_number,
            pin=c1.pin,
        )
        self.assertIn("report_card", redeem_out)

        # All protected endpoints now succeed with full unchanged cohort (all 3 students)
        for url in self._protected_urls_for_a():
            resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            self.assertEqual(resp.status_code, 200, f"Expected 200 for {url}, got {resp.status_code}")

        ms_json = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers(self.user_principal_a),
        ).get_json()
        self.assertEqual(len(ms_json["students"]), 3)
        stu3_row = next(s for s in ms_json["students"] if s["student_id"] == self.stu_3.id)
        self.assertTrue(stu3_row["is_access_blocked"])

        bs_json = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&detail_level=full",
            headers=self._headers(self.user_principal_a),
        ).get_json()
        self.assertEqual(len(bs_json["rows"]), 3)
        self.assertEqual(bs_json["summary"]["student_count"], 3)

        # Check binary/CSV exports contain all 3 students when covered
        xlsx_resp = self.client.get(
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=xlsx",
            headers=self._headers(self.user_principal_a),
        )
        self.assertTrue(xlsx_resp.data.startswith(b"PK\x03\x04"))
        csv_resp = self.client.get(
            f"/api/reports/master-sheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=csv",
            headers=self._headers(self.user_principal_a),
        )
        csv_text = csv_resp.data.decode("utf-8-sig")
        self.assertIn("COV/A/001", csv_text)
        self.assertIn("COV/A/002", csv_text)
        self.assertIn("COV/A/003", csv_text)

    def test_03_mismatched_status_or_context_cards_never_qualify(self):
        self._make_card(self.stu_1.id)
        self._make_card(self.stu_2.id)

        # A. REVOKED card for stu_3 -> denied
        self._make_card(self.stu_3.id, status=ScratchCard.STATUS_REVOKED)
        db.session.commit()
        for url in self._protected_urls_for_a():
            self._assert_coverage_denied(
                self.client.get(url, headers=self._headers(self.user_principal_a)),
                expected_covered=2,
                expected_missing=1,
            )

        # B. Card for stu_3 in DIFFERENT class (class_a2) -> denied
        db.session.query(ScratchCard).filter(ScratchCard.student_id == self.stu_3.id).delete()
        self._make_card(self.stu_3.id, school_class_id=self.class_a2.id)
        db.session.commit()
        self._assert_coverage_denied(
            self.client.get(self._protected_urls_for_a()[0], headers=self._headers(self.user_principal_a)),
            expected_covered=2,
            expected_missing=1,
        )

        # C. Card for stu_3 in DIFFERENT term (term_a2) -> denied
        db.session.query(ScratchCard).filter(ScratchCard.student_id == self.stu_3.id).delete()
        self._make_card(self.stu_3.id, academic_term_id=self.term_a2.id)
        db.session.commit()
        self._assert_coverage_denied(
            self.client.get(self._protected_urls_for_a()[3], headers=self._headers(self.user_principal_a)),
            expected_covered=2,
            expected_missing=1,
        )

        # D. Card for stu_3 in DIFFERENT session (session_a2 + term_a_prev_sess) -> denied
        db.session.query(ScratchCard).filter(ScratchCard.student_id == self.stu_3.id).delete()
        self._make_card(
            self.stu_3.id,
            academic_session_id=self.session_a2.id,
            academic_term_id=self.term_a_prev_sess.id,
        )
        db.session.commit()
        self._assert_coverage_denied(
            self.client.get(self._protected_urls_for_a()[-1], headers=self._headers(self.user_principal_a)),
            expected_covered=2,
            expected_missing=1,
        )

        # E. Cross-school card (stu_b card for school_b) cannot cover stu_3 in school_a
        self._make_card(
            self.stu_b.id,
            school_id=self.school_b.id,
            school_class_id=self.class_b1.id,
            academic_session_id=self.session_b1.id,
            academic_term_id=self.term_b1.id,
        )
        db.session.commit()
        self._assert_coverage_denied(
            self.client.get(self._protected_urls_for_a()[0], headers=self._headers(self.user_principal_a)),
            expected_covered=2,
            expected_missing=1,
        )

    def test_04_empty_run_preserves_empty_run_semantics(self):
        resp_ms = self.client.get(
            f"/api/reports/master-sheet?school_class_id={self.class_a_empty.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers(self.user_principal_a),
        )
        self.assertEqual(resp_ms.status_code, 200)
        self.assertEqual(resp_ms.get_json()["students"], [])

        resp_bs = self.client.get(
            f"/api/reports/broadsheet?school_class_id={self.class_a_empty.id}&academic_term_id={self.term_a1.id}",
            headers=self._headers(self.user_principal_a),
        )
        self.assertEqual(resp_bs.status_code, 200)
        self.assertEqual(resp_bs.get_json()["rows"], [])

    # =========================================================================
    # C. All 4 Roles, Broadsheet vs Mastersheet Permissions, and Tenant Scope
    # =========================================================================

    def test_05_all_four_roles_gated_and_authorized_behavior_preserved(self):
        self._make_card(self.stu_1.id)
        self._make_card(self.stu_2.id)
        db.session.commit()

        # Incomplete coverage denies ALL 4 roles (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN, Form/Subject TEACHER)
        self._assert_coverage_denied(
            self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                headers=self._headers(self.user_super_a),
            ),
            expected_covered=2,
            expected_missing=1,
        )
        for user_obj in (
            self.user_super_a,
            self.user_principal_a,
            self.user_ict_a,
            self.user_form_teacher_a,
            self.user_subj_teacher_a,
        ):
            self._assert_coverage_denied(
                self.client.get(
                    f"/api/results/runs/{self.run_a_pub.id}/students",
                    headers=self._headers(user_obj),
                ),
                expected_covered=2,
                expected_missing=1,
            )

        # Complete coverage grants role-appropriate views while keeping isolation intact
        self._make_card(self.stu_3.id)
        db.session.commit()

        # Owning SUPER_ADMIN succeeds across reports and /students
        self.assertEqual(
            self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                headers=self._headers(self.user_super_a),
            ).status_code,
            200,
        )
        # Non-owning SUPER_ADMIN remains denied (403 ownership)
        self.assertEqual(
            self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                headers=self._headers(self.user_super_other),
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/students",
                headers=self._headers(self.user_super_other),
            ).status_code,
            403,
        )
        # Cross-school Principal denied even with complete School A coverage
        self.assertEqual(
            self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/students",
                headers=self._headers(self.user_principal_b),
            ).status_code,
            403,
        )

        # Form Teacher gets all 2 subjects for all 3 students; Subject Teacher gets only Mathematics
        ft_data = self.client.get(
            f"/api/results/runs/{self.run_a_pub.id}/students",
            headers=self._headers(self.user_form_teacher_a),
        ).get_json()
        self.assertEqual(len(ft_data["results"]), 3)
        self.assertEqual(len(ft_data["results"][0]["subjects"]), 2)

        st_data = self.client.get(
            f"/api/results/runs/{self.run_a_pub.id}/students",
            headers=self._headers(self.user_subj_teacher_a),
        ).get_json()
        self.assertEqual(len(st_data["results"]), 3)
        for row in st_data["results"]:
            self.assertEqual([s["subject_id"] for s in row["subjects"]], [self.subj_math.id])

        # Scratch Card generation remains strictly SUPER_ADMIN only (PRINCIPAL/ICT_ADMIN still denied)
        for admin_user in (self.user_principal_a, self.user_ict_a):
            with self.assertRaises(PermissionError):
                ScratchCardService.generate_scratch_card(
                    calling_user=admin_user,
                    school_id=self.school_a.id,
                    student_id=self.stu_1.id,
                    academic_session_id=self.session_a1.id,
                    academic_term_id=self.term_a1.id,
                )

    def test_06_broadsheet_and_mastersheet_enforce_independent_permissions(self):
        self._make_card(self.stu_1.id)
        self._make_card(self.stu_2.id)
        self._make_card(self.stu_3.id)
        db.session.commit()

        # 1. Remove view_broadsheets from PRINCIPAL -> MasterSheet allowed, Broadsheet & Export 403
        with temporary_role_permission_removed("PRINCIPAL", "view_broadsheets"):
            self.assertEqual(
                self.client.get(
                    f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                200,
            )
            bs_denied = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers(self.user_principal_a),
            )
            self.assertEqual(bs_denied.status_code, 403)
            self.assertIn("view broadsheets", bs_denied.get_json()["error"].lower())
            self.assertEqual(
                self.client.get(
                    f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=csv",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                403,
            )

        # 2. Remove view_master_sheets from PRINCIPAL -> Broadsheet allowed, MasterSheet & Export 403
        with temporary_role_permission_removed("PRINCIPAL", "view_master_sheets"):
            self.assertEqual(
                self.client.get(
                    f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                200,
            )
            self.assertEqual(
                self.client.get(
                    f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=xlsx",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                200,
            )
            ms_denied = self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers(self.user_principal_a),
            )
            self.assertEqual(ms_denied.status_code, 403)
            self.assertIn("view master sheets", ms_denied.get_json()["error"].lower())

        # 3. SUPER_ADMIN has view_broadsheets from migration m5b6c7d8e9f0; removing it denies Broadsheet
        with temporary_role_permission_removed("SUPER_ADMIN", "view_broadsheets"):
            self.assertEqual(
                self.client.get(
                    f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                    headers=self._headers(self.user_super_a),
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.get(
                    f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
                    headers=self._headers(self.user_super_a),
                ).status_code,
                200,
            )

    # =========================================================================
    # D. Restricted Access-Blocking Endpoint
    # =========================================================================

    def test_07_restricted_access_block_endpoint_works_without_cards_and_omits_scores(self):
        from app.routes.result_routes import serialize_access_block_students

        # ZERO scratch cards exist in database!
        for admin_user in (self.user_principal_a, self.user_ict_a, self.user_super_a):
            resp = self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                headers=self._headers(admin_user),
            )
            self.assertEqual(resp.status_code, 200)
            payload = resp.get_json()
            self.assertEqual(set(payload.keys()), {"students"})
            self.assertEqual(len(payload["students"]), 3)

            allowed_keys = {
                "student_term_result_id",
                "student_id",
                "name",
                "registration_number",
                "is_access_blocked",
            }
            forbidden_keys = {
                "id",
                "run",
                "surname",
                "first_name",
                "other_name",
                "full_name",
                "total_score",
                "final_average",
                "average_score",
                "position",
                "total_students",
                "subjects_offered",
                "subjects",
                "grade",
                "remark",
                "ca_score",
                "exam_score",
            }
            for item in payload["students"]:
                self.assertEqual(set(item.keys()), allowed_keys)
                self.assertTrue(allowed_keys.isdisjoint(forbidden_keys))

            names_by_sid = {item["student_id"]: item["name"] for item in payload["students"]}
            self.assertEqual(names_by_sid[self.stu_1.id], "Adeleke Sade")

        # Blocking & restoring via PATCH using returned student_term_result_id continues to work
        stu1_before = next(
            s
            for s in self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                headers=self._headers(self.user_principal_a),
            ).get_json()["students"]
            if s["student_id"] == self.stu_1.id
        )
        patch_resp = self.client.patch(
            f"/api/results/term-results/{stu1_before['student_term_result_id']}/access-block",
            headers=self._headers(self.user_principal_a),
            json={"is_access_blocked": True},
        )
        self.assertEqual(patch_resp.status_code, 200)
        refetched = self.client.get(
            f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
            headers=self._headers(self.user_principal_a),
        ).get_json()
        self.assertEqual(set(refetched.keys()), {"students"})
        stu1_item = next(s for s in refetched["students"] if s["student_id"] == self.stu_1.id)
        self.assertTrue(stu1_item["is_access_blocked"])

        # Restore back to False using student_term_result_id
        unblock_resp = self.client.patch(
            f"/api/results/term-results/{stu1_item['student_term_result_id']}/access-block",
            headers=self._headers(self.user_principal_a),
            json={"is_access_blocked": False},
        )
        self.assertEqual(unblock_resp.status_code, 200)
        restored = self.client.get(
            f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
            headers=self._headers(self.user_principal_a),
        ).get_json()
        stu1_restored = next(s for s in restored["students"] if s["student_id"] == self.stu_1.id)
        self.assertFalse(stu1_restored["is_access_blocked"])

        # Missing/blank/partial student name components & detached student serialize safely
        tr_other = StudentTermResult(id=9101, student_id=5101, is_access_blocked=False)
        tr_other.student = Student(
            id=5101,
            registration_number="REG/NAME/01",
            surname="Balogun",
            first_name="Tunde",
            other_name="  Olu  ",
        )
        tr_blank_other = StudentTermResult(id=9102, student_id=5102, is_access_blocked=True)
        tr_blank_other.student = Student(
            id=5102,
            registration_number="REG/NAME/02",
            surname="Danladi",
            first_name="Musa",
            other_name="   ",
        )
        tr_only_surname = StudentTermResult(id=9103, student_id=5103, is_access_blocked=False)
        tr_only_surname.student = Student(
            id=5103,
            registration_number="REG/NAME/03",
            surname="Okafor",
            first_name="   ",
            other_name=None,
        )
        tr_all_blank = StudentTermResult(id=9104, student_id=5104, is_access_blocked=False)
        tr_all_blank.student = Student(
            id=5104,
            registration_number="REG/NAME/04",
            surname=" ",
            first_name="",
            other_name=None,
        )
        tr_detached = StudentTermResult(id=9105, student_id=5105, is_access_blocked=False)
        tr_detached.student = None

        serialized_edge = serialize_access_block_students(
            [tr_other, tr_blank_other, tr_only_surname, tr_all_blank, tr_detached]
        )
        self.assertEqual(set(serialized_edge.keys()), {"students"})
        self.assertEqual(
            [item["name"] for item in serialized_edge["students"]],
            ["Balogun Tunde Olu", "Danladi Musa", "Okafor", None, None],
        )
        self.assertIsNone(serialized_edge["students"][-1]["registration_number"])
        for item in serialized_edge["students"]:
            self.assertEqual(
                set(item.keys()),
                {"student_term_result_id", "student_id", "name", "registration_number", "is_access_blocked"},
            )

        # Teachers, cross-school admins, non-owning Super Admins, and missing permissions denied
        for denied_user in (
            self.user_form_teacher_a,
            self.user_subj_teacher_a,
            self.user_principal_b,
            self.user_super_other,
        ):
            self.assertEqual(
                self.client.get(
                    f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                    headers=self._headers(denied_user),
                ).status_code,
                403,
            )

        with temporary_role_permission_removed("PRINCIPAL", "block_result_access"):
            self.assertEqual(
                self.client.get(
                    f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                403,
            )

        with temporary_role_permission_removed("PRINCIPAL", "view_results"):
            self.assertEqual(
                self.client.get(
                    f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                    headers=self._headers(self.user_principal_a),
                ).status_code,
                403,
            )

    # =========================================================================
    # E & F. Integrity Order and Set-Based Query Instrumentation
    # =========================================================================

    def test_08_integrity_checks_execute_before_coverage_and_queries_are_set_based(self):
        # 1. With ZERO Scratch Cards, corrupted run divisor triggers 400 ValueError (integrity BEFORE coverage)
        original_divisor = self.run_a_pub.divisor
        self.run_a_pub.divisor = 99
        db.session.commit()
        try:
            resp_bad = self.client.get(
                f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers(self.user_principal_a),
            )
            self.assertEqual(resp_bad.status_code, 400)
            self.assertIn("divisor", resp_bad.get_json()["error"].lower())
        finally:
            self.run_a_pub.divisor = original_divisor
            db.session.commit()

        # 2. Instrument SQL statements on complete coverage across all endpoints
        self._make_card(self.stu_1.id)
        self._make_card(self.stu_2.id)
        self._make_card(self.stu_3.id)
        db.session.commit()

        for url in (
            f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
            f"/api/reports/broadsheet/export?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}&format=csv",
            f"/api/results/runs/{self.run_a_pub.id}/students",
        ):
            db.session.expire_all()
            executed = []

            def listener(conn, cursor, statement, parameters, context, executemany):
                executed.append(statement)

            event.listen(db.engine, "before_cursor_execute", listener)
            try:
                resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            finally:
                event.remove(db.engine, "before_cursor_execute", listener)

            self.assertEqual(resp.status_code, 200)
            scratch_queries = [q for q in executed if "scratch_cards" in q]
            self.assertEqual(
                len(scratch_queries),
                1,
                f"Expected exactly 1 set-based scratch_cards coverage query for {url}, got {len(scratch_queries)}",
            )
            sq = scratch_queries[0]
            self.assertIn("EXISTS", sq.upper())
            self.assertNotIn("pin_fingerprint", sq)
            self.assertNotIn("scratch_cards.pin", sq)
            self.assertNotIn("FOR UPDATE", sq.upper())
            self.assertNotIn("FOR SHARE", sq.upper())

    # =========================================================================
    # G. Revocation, Replacement, Concurrency & Raw Score Entry Preservation
    # =========================================================================

    def test_09_revocation_replacement_and_concurrent_revocation_vs_report_access(self):
        c1 = self._make_card(self.stu_1.id)
        c2 = self._make_card(self.stu_2.id)
        c3 = self._make_card(self.stu_3.id)
        db.session.commit()

        # Confirm access succeeds before revocation
        self.assertEqual(
            self.client.get(
                self._protected_urls_for_a()[0],
                headers=self._headers(self.user_principal_a),
            ).status_code,
            200,
        )

        # Concurrent revocation vs report retrieval in real PostgreSQL threads
        barrier = threading.Barrier(2)
        outcomes = []
        card_id_to_revoke = c3.id
        super_id = self.user_super_a.id
        principal_id = self.user_principal_a.id
        class_id = self.class_a1.id
        term_id = self.term_a1.id

        def revoker():
            from app import create_app
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ScratchCardService.revoke_scratch_card(
                        calling_user=super_id,
                        card_id=card_id_to_revoke,
                    )
                    outcomes.append(("revoke_ok", None))
                except Exception as exc:
                    outcomes.append(("revoke_err", repr(exc)))
                finally:
                    db.session.rollback()
                    db.session.remove()

        def reader():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    bs = BroadsheetService.get_broadsheet_data(
                        calling_user=principal_id,
                        school_class_id=class_id,
                        academic_term_id=term_id,
                    )
                    outcomes.append(("read_ok", len(bs["rows"])))
                except IncompleteScratchCardCoverageError:
                    outcomes.append(("read_denied", 403))
                except Exception as exc:
                    outcomes.append(("read_err", repr(exc)))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=revoker)
        t2 = threading.Thread(target=reader)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertIn(("revoke_ok", None), outcomes)
        read_outcome = next(o for o in outcomes if o[0].startswith("read_"))
        self.assertIn(read_outcome, {("read_ok", 3), ("read_denied", 403)})

        # Every protected endpoint MUST deny immediately after revocation commit
        for url in self._protected_urls_for_a():
            self._assert_coverage_denied(
                self.client.get(url, headers=self._headers(self.user_principal_a)),
                expected_covered=2,
                expected_missing=1,
            )

        # Replace revoked card -> restores 200 OK across all endpoints
        ScratchCardService.replace_scratch_card(
            calling_user=self.user_super_a,
            card_id=card_id_to_revoke,
        )
        for url in self._protected_urls_for_a():
            self.assertEqual(
                self.client.get(url, headers=self._headers(self.user_principal_a)).status_code,
                200,
            )

    def test_10_raw_score_sheet_endpoint_unaffected_without_scratch_cards(self):
        # ZERO Scratch Cards exist, raw score sheet retrieval remains available
        resp = self.client.get(
            f"/api/student-subject-scores/score-sheet?class_subject_offering_id={self.off_math.id}",
            headers=self._headers(self.user_subj_teacher_a),
        )
        self.assertEqual(resp.status_code, 200)

    def test_11_large_run_constant_coverage_query_and_computation_unaffected(self):
        from app.models.student_subject_score import StudentSubjectScore

        # Create a 12-student class + offering + raw scores and compute results with ZERO cards
        class_large = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=self.session_a1.id,
            level="SS2",
            arm="Large",
        )
        db.session.add(class_large)
        db.session.flush()

        off_large = ClassSubjectOffering(
            school_class_id=class_large.id,
            subject_id=self.subj_math.id,
            academic_term_id=self.term_a1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(off_large)
        db.session.flush()

        large_students = []
        for idx in range(12):
            stu = Student(
                school_id=self.school_a.id,
                registration_number=f"COV/LRG/{idx + 1:03d}",
                surname=f"Large{idx + 1:02d}",
                first_name="Student",
                gender="Female" if idx % 2 == 0 else "Male",
                date_of_birth=date(2009, 2, 1),
                is_active=True,
            )
            db.session.add(stu)
            db.session.flush()
            enr = StudentEnrollment(
                student_id=stu.id,
                academic_session_id=self.session_a1.id,
                enrollment_date=date(2025, 9, 1),
                status="active",
            )
            db.session.add(enr)
            db.session.flush()
            db.session.add(
                StudentTermPlacement(
                    student_enrollment_id=enr.id,
                    academic_term_id=self.term_a1.id,
                    school_class_id=class_large.id,
                    placement_date=date(2025, 9, 1),
                    is_current=True,
                )
            )
            db.session.add(
                StudentSubjectScore(
                    student_id=stu.id,
                    class_subject_offering_id=off_large.id,
                    ca_score=35,
                    exam_score=40,
                    entered_by=self.user_principal_a.id,
                )
            )
            large_students.append(stu)
        db.session.commit()

        # Compute results with ZERO scratch cards: computation + persistence are unaffected
        run_large = ResultComputationService.compute_results(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a1.id,
            academic_term_id=self.term_a1.id,
            school_class_id=class_large.id,
        )
        self.assertEqual(run_large.student_count, 12)
        persisted_totals = [
            tr.total_score
            for tr in StudentTermResult.query.filter_by(computation_run_id=run_large.id).all()
        ]
        self.assertEqual(persisted_totals, [75] * 12)

        # Protected endpoints deny cleanly without mutating persisted results
        resp_denied = self.client.get(
            f"/api/results/runs/{run_large.id}/students",
            headers=self._headers(self.user_principal_a),
        )
        self.assertEqual(resp_denied.status_code, 403)
        self.assertEqual(
            resp_denied.get_json()["coverage"],
            {"total_students": 12, "covered_students": 0, "missing_students": 12},
        )
        self.assertEqual(
            [
                tr.total_score
                for tr in StudentTermResult.query.filter_by(computation_run_id=run_large.id).all()
            ],
            [75] * 12,
        )

        # Issue cards for N=3 (class_a1) and N=12 (class_large) and assert constant 1 scratch_cards query
        for stu in (self.stu_1, self.stu_2, self.stu_3):
            self._make_card(stu.id, school_class_id=self.class_a1.id)
        for stu in large_students:
            self._make_card(stu.id, school_class_id=class_large.id)
        db.session.commit()

        counts_by_size = {}
        for size_label, url in (
            ("N=3", f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}"),
            ("N=12", f"/api/reports/broadsheet?school_class_id={class_large.id}&academic_term_id={self.term_a1.id}"),
            ("N=12_students", f"/api/results/runs/{run_large.id}/students"),
        ):
            db.session.expire_all()
            executed = []

            def listener(conn, cursor, statement, parameters, context, executemany):
                executed.append(statement)

            event.listen(db.engine, "before_cursor_execute", listener)
            try:
                resp = self.client.get(url, headers=self._headers(self.user_principal_a))
            finally:
                event.remove(db.engine, "before_cursor_execute", listener)

            self.assertEqual(resp.status_code, 200)
            counts_by_size[size_label] = len([q for q in executed if "scratch_cards" in q])

        self.assertEqual(counts_by_size["N=3"], 1)
        self.assertEqual(counts_by_size["N=12"], 1)
        self.assertEqual(counts_by_size["N=12_students"], 1)

    def test_12_run_student_placement_integrity_validation(self):
        # 1. Baseline valid placements + complete coverage succeed (and empty run succeeds)
        for stu in (self.stu_1, self.stu_2, self.stu_3):
            self._make_card(stu.id)
        db.session.commit()

        self.assertEqual(
            self.client.get(
                self._protected_urls_for_a()[0],
                headers=self._headers(self.user_principal_a),
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                f"/api/reports/master-sheet?school_class_id={self.class_a_empty.id}&academic_term_id={self.term_a1.id}",
                headers=self._headers(self.user_principal_a),
            ).status_code,
            200,
        )

        # Create auxiliary inconsistent records within isolated schema
        pl_wrong_class = StudentTermPlacement(
            student_enrollment_id=self.enr_3.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a2.id,
            placement_date=date(2025, 9, 1),
            is_current=False,
        )
        pl_wrong_term = StudentTermPlacement(
            student_enrollment_id=self.enr_3.id,
            academic_term_id=self.term_a2.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2026, 1, 10),
            is_current=False,
        )
        enr_wrong_sess = StudentEnrollment(
            student_id=self.stu_3.id,
            academic_session_id=self.session_a2.id,
            enrollment_date=date(2024, 9, 1),
            status="active",
        )
        db.session.add_all([pl_wrong_class, pl_wrong_term, enr_wrong_sess])
        db.session.flush()
        pl_wrong_sess = StudentTermPlacement(
            student_enrollment_id=enr_wrong_sess.id,
            academic_term_id=self.term_a_prev_sess.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2024, 9, 1),
            is_current=False,
        )
        db.session.add(pl_wrong_sess)
        db.session.commit()

        orig_enr_id = self.tr_3.student_enrollment_id
        orig_pl_id = self.tr_3.student_term_placement_id

        scenarios = [
            ("student_mismatch", self.enr_2.id, orig_pl_id),
            ("enrollment_mismatch", orig_enr_id, self.pl_2.id),
            ("wrong_class", orig_enr_id, pl_wrong_class.id),
            ("wrong_term", orig_enr_id, pl_wrong_term.id),
            ("wrong_session", enr_wrong_sess.id, pl_wrong_sess.id),
            ("wrong_school", self.enr_b.id, self.pl_b.id),
        ]

        try:
            # Verify both with complete coverage AND with zero coverage (proving
            # placement integrity runs BEFORE Scratch Card coverage enforcement).
            for with_cards in (True, False):
                if not with_cards:
                    db.session.query(ScratchCard).delete(synchronize_session=False)
                    db.session.commit()

                for _label, bad_enr_id, bad_pl_id in scenarios:
                    self.tr_3.student_enrollment_id = bad_enr_id
                    self.tr_3.student_term_placement_id = bad_pl_id
                    db.session.commit()

                    for report_url in (
                        f"/api/reports/master-sheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                        f"/api/reports/broadsheet?school_class_id={self.class_a1.id}&academic_term_id={self.term_a1.id}",
                    ):
                        resp = self.client.get(
                            report_url,
                            headers=self._headers(self.user_principal_a),
                        )
                        self.assertEqual(resp.status_code, 400, f"Expected 400 for {_label} (cards={with_cards})")
                        err_text = resp.get_json()["error"]
                        self.assertIn("inconsistent student, enrollment, or placement scope", err_text.lower())
                        for pii in ("Adeleke", "Bello", "Chukwu", "COV/A/001", "COV/A/002", "COV/A/003"):
                            self.assertNotIn(pii, err_text)
        finally:
            self.tr_3.student_enrollment_id = orig_enr_id
            self.tr_3.student_term_placement_id = orig_pl_id
            db.session.query(StudentTermPlacement).filter(
                StudentTermPlacement.id.in_([pl_wrong_class.id, pl_wrong_term.id, pl_wrong_sess.id])
            ).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).filter(
                StudentEnrollment.id == enr_wrong_sess.id
            ).delete(synchronize_session=False)
            db.session.commit()

        # Restoring tr_3 and issuing complete cards restores 200 OK cleanly with 1 set-based placement query
        for stu in (self.stu_1, self.stu_2, self.stu_3):
            self._make_card(stu.id)
        db.session.commit()

        db.session.expire_all()
        executed = []

        def listener(conn, cursor, statement, parameters, context, executemany):
            executed.append(statement)

        event.listen(db.engine, "before_cursor_execute", listener)
        try:
            resp_ok = self.client.get(
                self._protected_urls_for_a()[0],
                headers=self._headers(self.user_principal_a),
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", listener)

        self.assertEqual(resp_ok.status_code, 200)
        placement_queries = [q for q in executed if "student_term_placements" in q]
        self.assertEqual(len(placement_queries), 1)

    def test_13_protected_run_results_integrity_before_coverage_and_trusted_internal_path(self):
        # 1. Trusted internal get_run_results() succeeds without Scratch Cards
        run_internal, rows_internal = ResultComputationService.get_run_results(
            calling_user=self.user_principal_a,
            run_id=self.run_a_pub.id,
        )
        self.assertEqual(run_internal.id, self.run_a_pub.id)
        self.assertEqual(len(rows_internal), 3)

        # Access-blocking endpoint also works without Scratch Cards
        self.assertEqual(
            self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/access-block-students",
                headers=self._headers(self.user_principal_a),
            ).status_code,
            200,
        )

        # 2. Subject Teacher with partial cards (2/3) is denied by coverage (403)
        self._make_card(self.stu_1.id)
        self._make_card(self.stu_2.id)
        db.session.commit()
        self._assert_coverage_denied(
            self.client.get(
                f"/api/results/runs/{self.run_a_pub.id}/students",
                headers=self._headers(self.user_subj_teacher_a),
            ),
            expected_covered=2,
            expected_missing=1,
        )

        # With all 3 cards, Subject Teacher sees only assigned Math subject across all 3 students
        self._make_card(self.stu_3.id)
        db.session.commit()
        resp_st = self.client.get(
            f"/api/results/runs/{self.run_a_pub.id}/students",
            headers=self._headers(self.user_subj_teacher_a),
        )
        self.assertEqual(resp_st.status_code, 200)
        for row in resp_st.get_json()["results"]:
            self.assertEqual([s["subject_id"] for s in row["subjects"]], [self.subj_math.id])

        # 3. Empty-run integrity checks: consistent empty run succeeds; inconsistent metadata/count fails 400
        self.assertEqual(
            self.client.get(
                f"/api/results/runs/{self.run_a_empty.id}/students",
                headers=self._headers(self.user_principal_a),
            ).status_code,
            200,
        )
        orig_empty_count = self.run_a_empty.student_count
        orig_empty_term = self.run_a_empty.academic_term_id
        try:
            self.run_a_empty.student_count = 1
            db.session.commit()
            resp_empty_cnt = self.client.get(
                f"/api/results/runs/{self.run_a_empty.id}/students",
                headers=self._headers(self.user_principal_a),
            )
            self.assertEqual(resp_empty_cnt.status_code, 400)
            self.assertIn("student_count", resp_empty_cnt.get_json()["error"].lower())

            self.run_a_empty.student_count = 0
            self.run_a_empty.academic_term_id = self.term_a_prev_sess.id
            db.session.commit()
            resp_empty_meta = self.client.get(
                f"/api/results/runs/{self.run_a_empty.id}/students",
                headers=self._headers(self.user_principal_a),
            )
            self.assertEqual(resp_empty_meta.status_code, 400)
            self.assertIn("academic hierarchy", resp_empty_meta.get_json()["error"].lower())
        finally:
            self.run_a_empty.student_count = orig_empty_count
            self.run_a_empty.academic_term_id = orig_empty_term
            db.session.commit()

        # 4. Run-population integrity failures on /students execute BEFORE Scratch Card coverage
        pl_wrong_class = StudentTermPlacement(
            student_enrollment_id=self.enr_3.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a2.id,
            placement_date=date(2025, 9, 1),
            is_current=False,
        )
        pl_wrong_term = StudentTermPlacement(
            student_enrollment_id=self.enr_3.id,
            academic_term_id=self.term_a2.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2026, 1, 10),
            is_current=False,
        )
        enr_wrong_sess = StudentEnrollment(
            student_id=self.stu_3.id,
            academic_session_id=self.session_a2.id,
            enrollment_date=date(2024, 9, 1),
            status="active",
        )
        db.session.add_all([pl_wrong_class, pl_wrong_term, enr_wrong_sess])
        db.session.flush()
        pl_wrong_sess = StudentTermPlacement(
            student_enrollment_id=enr_wrong_sess.id,
            academic_term_id=self.term_a_prev_sess.id,
            school_class_id=self.class_a1.id,
            placement_date=date(2024, 9, 1),
            is_current=False,
        )
        db.session.add(pl_wrong_sess)
        db.session.commit()

        orig_stu_id = self.tr_3.student_id
        orig_enr_id = self.tr_3.student_enrollment_id
        orig_pl_id = self.tr_3.student_term_placement_id
        orig_run_count = self.run_a_pub.student_count
        orig_run_sess = self.run_a_pub.academic_session_id

        # Clear all cards to prove integrity check runs BEFORE coverage check
        db.session.query(ScratchCard).delete(synchronize_session=False)
        db.session.commit()

        corruption_cases = [
            ("wrong_student_school", {"student_id": self.stu_b.id, "student_enrollment_id": orig_enr_id, "student_term_placement_id": orig_pl_id}),
            ("wrong_enrollment_student", {"student_id": orig_stu_id, "student_enrollment_id": self.enr_2.id, "student_term_placement_id": orig_pl_id}),
            ("wrong_enrollment_session", {"student_id": orig_stu_id, "student_enrollment_id": enr_wrong_sess.id, "student_term_placement_id": pl_wrong_sess.id}),
            ("wrong_placement_enrollment", {"student_id": orig_stu_id, "student_enrollment_id": orig_enr_id, "student_term_placement_id": self.pl_2.id}),
            ("wrong_placement_class", {"student_id": orig_stu_id, "student_enrollment_id": orig_enr_id, "student_term_placement_id": pl_wrong_class.id}),
            ("wrong_placement_term", {"student_id": orig_stu_id, "student_enrollment_id": orig_enr_id, "student_term_placement_id": pl_wrong_term.id}),
            ("run_student_count_mismatch", {"run_student_count": 2}),
            ("run_metadata_inconsistent", {"run_academic_session_id": self.session_a2.id}),
        ]

        try:
            for label, patch_fields in corruption_cases:
                if "student_id" in patch_fields:
                    self.tr_3.student_id = patch_fields["student_id"]
                if "student_enrollment_id" in patch_fields:
                    self.tr_3.student_enrollment_id = patch_fields["student_enrollment_id"]
                if "student_term_placement_id" in patch_fields:
                    self.tr_3.student_term_placement_id = patch_fields["student_term_placement_id"]
                if "run_student_count" in patch_fields:
                    self.run_a_pub.student_count = patch_fields["run_student_count"]
                if "run_academic_session_id" in patch_fields:
                    self.run_a_pub.academic_session_id = patch_fields["run_academic_session_id"]
                db.session.commit()

                # Both Principal and Subject Teacher (even when filtered to Math only) must get 400
                for caller in (self.user_principal_a, self.user_subj_teacher_a):
                    resp_bad = self.client.get(
                        f"/api/results/runs/{self.run_a_pub.id}/students",
                        headers=self._headers(caller),
                    )
                    self.assertEqual(resp_bad.status_code, 400, f"Expected 400 for {label} (caller={caller.id})")
                    err_msg = resp_bad.get_json()["error"]
                    for pii in ("Adeleke", "Bello", "Chukwu", "Danjuma", "COV/A/001", "COV/A/002", "COV/A/003"):
                        self.assertNotIn(pii, err_msg)

                # Reset before next case
                self.tr_3.student_id = orig_stu_id
                self.tr_3.student_enrollment_id = orig_enr_id
                self.tr_3.student_term_placement_id = orig_pl_id
                self.run_a_pub.student_count = orig_run_count
                self.run_a_pub.academic_session_id = orig_run_sess
                db.session.commit()
        finally:
            self.tr_3.student_id = orig_stu_id
            self.tr_3.student_enrollment_id = orig_enr_id
            self.tr_3.student_term_placement_id = orig_pl_id
            self.run_a_pub.student_count = orig_run_count
            self.run_a_pub.academic_session_id = orig_run_sess
            db.session.query(StudentTermPlacement).filter(
                StudentTermPlacement.id.in_([pl_wrong_class.id, pl_wrong_term.id, pl_wrong_sess.id])
            ).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).filter(
                StudentEnrollment.id == enr_wrong_sess.id
            ).delete(synchronize_session=False)
            db.session.commit()


if __name__ == "__main__":
    unittest.main()
