from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date, datetime, timezone
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_service import StudentService
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.auth.auth_service import AuthService
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_token_service import ReportCardTokenService
from app.services.result.result_computation_service import ResultComputationService
from app.services.result.scratch_card_service import ScratchCardService
from app.services.result.student_psychomotor_evaluation_service import StudentPsychomotorEvaluationService


class TestStudentLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_stud_lc")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        cls.created_user_ids = []

        # 2. Create SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Student Lifecycle SuperAdmin",
            email="superadmin_student_lifecycle@test.com",
            phone="08089998001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="StudentLifecycle Academy A",
            email="school_a_student_lifecycle@test.com",
            phone="08081112001",
            address="1 School A Way",
            is_active=True,
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="StudentLifecycle Academy B",
            email="school_b_student_lifecycle@test.com",
            phone="08081112002",
            address="2 School B Way",
            is_active=True,
        )

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound users
        # ICT Admin for School A (holds edit_students)
        cls.user_ict_a = User(
            full_name="Student Lifecycle ICT A",
            email="ict_a_student_lifecycle@test.com",
            phone="08089998002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_a.id)
        db.session.add(UserRole(user_id=cls.user_ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # ICT Admin for School B
        cls.user_ict_b = User(
            full_name="Student Lifecycle ICT B",
            email="ict_b_student_lifecycle@test.com",
            phone="08089998003",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_b.id)
        db.session.add(UserRole(user_id=cls.user_ict_b.id, role_id=cls.role_ict_admin.id, school_id=cls.school_b.id))

        # Teacher for School A
        cls.user_teacher_a = User(
            full_name="Student Lifecycle Teacher A",
            email="teacher_a_student_lifecycle@test.com",
            phone="08089998004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # 4. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 18),
            is_active=True,
        )
        db.session.add(cls.term_a)
        db.session.flush()

        cls.class_jss1a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        cls.class_jss1b = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="B",
        )
        db.session.add_all([cls.class_jss1a, cls.class_jss1b])
        db.session.flush()

        # Subject and ClassSubjectOffering
        cls.subject_math = Subject(
            school_id=cls.school_a.id,
            name="Mathematics Lifecycle",
            code="MTH-LC",
            is_active=True,
        )
        db.session.add(cls.subject_math)
        db.session.flush()

        cls.offering_math = ClassSubjectOffering(
            school_class_id=cls.class_jss1a.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_math)
        db.session.flush()

        # Teacher assignments
        db.session.add(SubjectTeacherAssignment(
            school_class_id=cls.class_jss1a.id,
            subject_id=cls.subject_math.id,
            academic_term_id=cls.term_a.id,
            teacher_id=cls.user_teacher_a.id,
            is_active=True,
        ))
        db.session.add(FormTeacherAssignment(
            school_class_id=cls.class_jss1a.id,
            academic_term_id=cls.term_a.id,
            teacher_id=cls.user_teacher_a.id,
            is_active=True,
        ))

        # Psychomotor skill
        cls.skill_punctuality = PsychomotorSkill(
            school_id=cls.school_a.id,
            name="Punctuality Lifecycle",
            is_active=True,
        )
        db.session.add(cls.skill_punctuality)
        db.session.flush()

        # Result Configuration and Grading Bands for School A
        cls.config_a = SchoolResultConfiguration(
            school_id=cls.school_a.id,
            ca_weight=40,
            exam_weight=60,
        )
        db.session.add(cls.config_a)
        db.session.add_all([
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
        ])
        db.session.flush()

        # 5. Students in School A
        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/LC/001",
            surname="Adeyemi",
            first_name="Kehinde",
            gender="Male",
            date_of_birth=date(2012, 5, 14),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/LC/002",
            surname="Balogun",
            first_name="Zainab",
            gender="Female",
            date_of_birth=date(2012, 8, 20),
            is_active=True,
        )
        cls.student_3 = Student(
            school_id=cls.school_a.id,
            registration_number="REG/LC/003",
            surname="Chukwuma",
            first_name="Emeka",
            gender="Male",
            date_of_birth=date(2012, 11, 2),
            is_active=True,
        )

        # Student in School B
        cls.student_b = Student(
            school_id=cls.school_b.id,
            registration_number="REG/LC/B01",
            surname="Danladi",
            first_name="Musa",
            gender="Male",
            date_of_birth=date(2012, 3, 10),
            is_active=True,
        )

        db.session.add_all([cls.student_1, cls.student_2, cls.student_3, cls.student_b])
        db.session.flush()

        # Enrollments and Placements for School A students
        for st in [cls.student_1, cls.student_2, cls.student_3]:
            enr = StudentEnrollment(
                student_id=st.id,
                academic_session_id=cls.session_a.id,
                enrollment_date=date(2026, 9, 1),
                status="active",
            )
            db.session.add(enr)
            db.session.flush()
            plc = StudentTermPlacement(
                student_enrollment_id=enr.id,
                academic_term_id=cls.term_a.id,
                school_class_id=cls.class_jss1a.id,
                placement_date=date(2026, 9, 1),
                is_current=True,
            )
            db.session.add(plc)

        db.session.commit()

        # JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_ict_a = AuthService.create_access_token(user=cls.user_ict_a)
        cls.token_ict_b = AuthService.create_access_token(user=cls.user_ict_b)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # =========================================================================
    # 1. Single Student Deactivation & Reactivation
    # =========================================================================

    def test_01_single_student_deactivate_and_reactivate(self):
        """Single student deactivation and reactivation via service and endpoint."""
        # Deactivate via endpoint
        resp_deact = self.client.post(
            f"/api/academic/students/{self.student_1.id}/deactivate",
            headers=self._headers(self.token_ict_a),
        )
        self.assertEqual(resp_deact.status_code, 200)
        self.assertFalse(resp_deact.get_json()["is_active"])

        fresh_student = db.session.get(Student, self.student_1.id)
        self.assertFalse(fresh_student.is_active)

        # Reactivate via endpoint
        resp_react = self.client.post(
            f"/api/academic/students/{self.student_1.id}/reactivate",
            headers=self._headers(self.token_ict_a),
        )
        self.assertEqual(resp_react.status_code, 200)
        self.assertTrue(resp_react.get_json()["is_active"])

        fresh_student_react = db.session.get(Student, self.student_1.id)
        self.assertTrue(fresh_student_react.is_active)

    # =========================================================================
    # 2. Bulk Student Deactivation & Reactivation
    # =========================================================================

    def test_02_bulk_deactivate_and_reactivate_students(self):
        """Bulk deactivation and reactivation atomically mutates target students."""
        target_ids = [self.student_1.id, self.student_2.id]

        # Bulk deactivate
        resp_bulk_deact = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": target_ids},
        )
        self.assertEqual(resp_bulk_deact.status_code, 200)
        data = resp_bulk_deact.get_json()
        self.assertEqual(len(data), 2)
        for s in data:
            self.assertFalse(s["is_active"])

        # Bulk reactivate
        resp_bulk_react = self.client.post(
            "/api/academic/students/bulk-reactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": target_ids},
        )
        self.assertEqual(resp_bulk_react.status_code, 200)
        data_react = resp_bulk_react.get_json()
        self.assertEqual(len(data_react), 2)
        for s in data_react:
            self.assertTrue(s["is_active"])

    def test_03_bulk_operations_validation_empty_duplicates_upper_bound(self):
        """Bulk operations validate empty payload, duplicates, and 100 limit."""
        # Empty list
        resp_empty = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": []},
        )
        self.assertEqual(resp_empty.status_code, 400)

        # Duplicate IDs
        resp_dup = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": [self.student_1.id, self.student_1.id]},
        )
        self.assertEqual(resp_dup.status_code, 400)
        self.assertIn("Duplicate", resp_dup.get_json().get("error", ""))

        # Exceeding 100 limit
        resp_over = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": list(range(1, 102))},
        )
        self.assertEqual(resp_over.status_code, 400)
        self.assertIn("Cannot process more than 100", resp_over.get_json().get("error", ""))

    def test_04_bulk_operations_atomic_failure_on_nonexistent_or_cross_school(self):
        """Bulk operations fail atomically if any ID is missing or belongs to another school."""
        # Cross-school student in payload
        resp_cross = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": [self.student_1.id, self.student_b.id]},
        )
        self.assertEqual(resp_cross.status_code, 400)

        # None of the students should have been deactivated (atomic rollback)
        s1 = db.session.get(Student, self.student_1.id)
        self.assertTrue(s1.is_active)

        # Nonexistent student ID
        resp_missing = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_ict_a),
            json={"student_ids": [self.student_1.id, 9999999]},
        )
        self.assertEqual(resp_missing.status_code, 400)
        self.assertIn("not found", resp_missing.get_json().get("error", ""))

    # =========================================================================
    # 3. Authorization & Tenant Isolation
    # =========================================================================

    def test_05_teacher_denied_from_student_lifecycle(self):
        """Teachers cannot deactivate or reactivate students (403)."""
        resp_single = self.client.post(
            f"/api/academic/students/{self.student_1.id}/deactivate",
            headers=self._headers(self.token_teacher_a),
        )
        self.assertEqual(resp_single.status_code, 403)

        resp_bulk = self.client.post(
            "/api/academic/students/bulk-deactivate",
            headers=self._headers(self.token_teacher_a),
            json={"student_ids": [self.student_1.id]},
        )
        self.assertEqual(resp_bulk.status_code, 403)

    def test_06_tenant_isolation_cross_school_deactivation_denied(self):
        """ICT Admin for School B cannot deactivate a student from School A."""
        resp = self.client.post(
            f"/api/academic/students/{self.student_1.id}/deactivate",
            headers=self._headers(self.token_ict_b),
        )
        self.assertEqual(resp.status_code, 403)

    def test_07_super_admin_can_manage_students_across_schools(self):
        """Super Admin can deactivate and reactivate students in any school."""
        resp_deact = self.client.post(
            f"/api/academic/students/{self.student_b.id}/deactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_deact.status_code, 200)
        self.assertFalse(resp_deact.get_json()["is_active"])

        resp_react = self.client.post(
            f"/api/academic/students/{self.student_b.id}/reactivate",
            headers=self._headers(self.token_super_admin),
        )
        self.assertEqual(resp_react.status_code, 200)
        self.assertTrue(resp_react.get_json()["is_active"])

    # =========================================================================
    # 4. Student Listing Filters Inactive Students
    # =========================================================================

    def test_08_student_listing_excludes_inactive_by_default(self):
        """GET /api/academic/students defaults to returning active students only."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            resp = self.client.get(
                "/api/academic/students",
                headers=self._headers(self.token_ict_a),
            )
            self.assertEqual(resp.status_code, 200)
            students = resp.get_json()
            returned_ids = [s["id"] for s in students]

            self.assertIn(self.student_1.id, returned_ids)
            self.assertIn(self.student_2.id, returned_ids)
            self.assertNotIn(self.student_3.id, returned_ids)

            # Querying is_active=false explicitly returns inactive students for admin
            resp_inactive = self.client.get(
                "/api/academic/students?is_active=false",
                headers=self._headers(self.token_ict_a),
            )
            self.assertEqual(resp_inactive.status_code, 200)
            inactive_students = resp_inactive.get_json()
            inactive_ids = [s["id"] for s in inactive_students]
            self.assertIn(self.student_3.id, inactive_ids)
            self.assertNotIn(self.student_1.id, inactive_ids)

            # Teachers cannot view inactive students (PermissionError / 403)
            resp_teacher_inactive = self.client.get(
                "/api/academic/students?is_active=false",
                headers=self._headers(self.token_teacher_a),
            )
            self.assertEqual(resp_teacher_inactive.status_code, 403)
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    # =========================================================================
    # 5. Operational Workflows Exclude Inactive Students
    # =========================================================================

    def test_09_inactive_student_rejected_from_profile_update(self):
        """Updating an inactive student's profile via PATCH is rejected (ValueError / 400)."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            resp = self.client.patch(
                f"/api/academic/students/{self.student_3.id}",
                headers=self._headers(self.token_ict_a),
                json={"surname": "NewSurname"},
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn("inactive student", resp.get_json().get("error", "").lower())
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    def test_10_inactive_student_rejected_from_class_transfer(self):
        """bulk_transfer_students rejects inactive students."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            with self.assertRaises(ValueError) as ctx:
                StudentPlacementService.bulk_transfer_students(
                    calling_user=self.user_ict_a,
                    source_academic_session_id=self.session_a.id,
                    source_academic_term_id=self.term_a.id,
                    source_school_class_id=self.class_jss1a.id,
                    destination_academic_session_id=self.session_a.id,
                    destination_academic_term_id=self.term_a.id,
                    destination_school_class_id=self.class_jss1b.id,
                    student_ids=[self.student_3.id],
                )
            self.assertIn("inactive student", str(ctx.exception).lower())
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    def test_11_inactive_student_rejected_from_score_entry(self):
        """Score entry (single & bulk) rejects inactive students."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            # Single score entry
            with self.assertRaises(ValueError) as ctx:
                StudentSubjectScoreService.create_score(
                    calling_user=self.user_teacher_a,
                    student_id=self.student_3.id,
                    class_subject_offering_id=self.offering_math.id,
                    ca_score=20,
                    exam_score=40,
                )
            self.assertIn("inactive student", str(ctx.exception).lower())

            # Bulk score entry
            with self.assertRaises(ValueError) as ctx:
                StudentSubjectScoreService.bulk_save_scores(
                    calling_user=self.user_teacher_a,
                    class_subject_offering_id=self.offering_math.id,
                    scores=[{
                        "student_id": self.student_3.id,
                        "ca_score": 20,
                        "exam_score": 40,
                    }],
                )
            self.assertIn("inactive student", str(ctx.exception).lower())
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    def test_12_score_sheet_excludes_inactive_students(self):
        """get_score_sheet excludes inactive students from roster."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            sheet = StudentSubjectScoreService.get_score_sheet(
                calling_user=self.user_teacher_a,
                class_subject_offering_id=self.offering_math.id,
            )
            roster_student_ids = [row["student"].id for row in sheet["students"]]
            self.assertIn(self.student_1.id, roster_student_ids)
            self.assertIn(self.student_2.id, roster_student_ids)
            self.assertNotIn(self.student_3.id, roster_student_ids)
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    def test_13_result_computation_roster_excludes_inactive_students(self):
        """compute_results excludes inactive students from class computation roster."""
        # Enter scores for student 1 and 2
        StudentSubjectScoreService.bulk_save_scores(
            calling_user=self.user_teacher_a,
            class_subject_offering_id=self.offering_math.id,
            scores=[
                {"student_id": self.student_1.id, "ca_score": 40, "exam_score": 45},
                {"student_id": self.student_2.id, "ca_score": 30, "exam_score": 35},
            ],
        )

        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            run = ResultComputationService.compute_results(
                calling_user=self.user_ict_a,
                school_id=self.school_a.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a.id,
                school_class_id=self.class_jss1a.id,
            )
            # Divisor / student_count in computation run should be 2, not 3
            self.assertEqual(run.student_count, 2)
            computed_student_ids = [tr.student_id for tr in run.student_term_results]
            self.assertIn(self.student_1.id, computed_student_ids)
            self.assertIn(self.student_2.id, computed_student_ids)
            self.assertNotIn(self.student_3.id, computed_student_ids)
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    def test_14_psychomotor_evaluation_excludes_and_rejects_inactive_students(self):
        """Psychomotor sheet excludes inactive students and save rejects them."""
        StudentService.deactivate_student(self.user_ict_a, self.student_3.id)
        try:
            # Sheet excludes inactive student
            sheet = StudentPsychomotorEvaluationService.get_psychomotor_evaluation_sheet(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
                school_class_id=self.class_jss1a.id,
                academic_term_id=self.term_a.id,
            )
            sheet_student_ids = [row["student"].id for row in sheet["students"]]
            self.assertIn(self.student_1.id, sheet_student_ids)
            self.assertNotIn(self.student_3.id, sheet_student_ids)

            # Evaluation entry rejects inactive student
            with self.assertRaises(ValueError) as ctx:
                StudentPsychomotorEvaluationService.bulk_save_psychomotor_evaluations(
                    calling_user=self.user_teacher_a,
                    school_id=self.school_a.id,
                    school_class_id=self.class_jss1a.id,
                    academic_term_id=self.term_a.id,
                    evaluations=[{
                        "student_id": self.student_3.id,
                        "psychomotor_skill_id": self.skill_punctuality.id,
                        "rating": 4,
                    }],
                )
            self.assertIn("inactive student", str(ctx.exception).lower())
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_3.id)

    # =========================================================================
    # 6. Preservation of Published Results for Inactive Students
    # =========================================================================

    def test_15_inactive_student_can_access_published_result_and_download_pdf(self):
        """Inactive student retains access to redeem scratch card and generate report card token."""
        # 1. Ensure student 1 is active, compute and publish results
        # Clear existing run if any
        runs = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_a.id,
        ).all()
        run_ids = [r.id for r in runs]
        if run_ids:
            StudentSubjectResult.query.filter(
                StudentSubjectResult.computation_run_id.in_(run_ids)
            ).delete(synchronize_session=False)
            StudentTermResult.query.filter(
                StudentTermResult.computation_run_id.in_(run_ids)
            ).delete(synchronize_session=False)
            ResultComputationRun.query.filter(
                ResultComputationRun.id.in_(run_ids)
            ).delete(synchronize_session=False)
        db.session.commit()

        run = ResultComputationService.compute_results(
            calling_user=self.user_ict_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_jss1a.id,
        )
        run.status = ResultComputationRun.STATUS_PUBLISHED
        db.session.commit()

        # Find term result for student 1
        term_result = StudentTermResult.query.filter_by(
            computation_run_id=run.id,
            student_id=self.student_1.id,
        ).first()
        self.assertIsNotNone(term_result)

        # Generate scratch card for student 1
        test_pin = "123456789012"
        card = ScratchCard(
            school_id=self.school_a.id,
            pin=test_pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(test_pin),
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_jss1a.id,
            student_id=self.student_1.id,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_ict_a.id,
        )
        db.session.add(card)
        db.session.commit()

        # 2. Deactivate student 1
        StudentService.deactivate_student(self.user_ict_a, self.student_1.id)
        try:
            # 3. Student 1 redeems scratch card for published result
            result_data = PublicResultService.redeem_scratch_card(
                school_id=self.school_a.id,
                academic_term_id=self.term_a.id,
                school_class_id=self.class_jss1a.id,
                registration_number=self.student_1.registration_number,
                pin=test_pin,
            )
            self.assertIsNotNone(result_data)
            self.assertEqual(
                result_data["report_card"]["student"]["registration_number"],
                self.student_1.registration_number,
            )

            # 4. Student 1 generates report card download token
            tc = result_data["token_context"]
            download_token = ReportCardTokenService.create_download_token(
                school_id=tc["school_id"],
                student_id=tc["student_id"],
                school_class_id=tc["school_class_id"],
                academic_session_id=tc["academic_session_id"],
                academic_term_id=tc["academic_term_id"],
                student_term_result_id=tc["student_term_result_id"],
                scratch_card_id=tc["scratch_card_id"],
            )
            token_claims = ReportCardTokenService.verify_download_token(download_token)
            self.assertEqual(token_claims["student_id"], self.student_1.id)
            self.assertEqual(token_claims["school_id"], self.school_a.id)
            self.assertEqual(token_claims["school_class_id"], self.class_jss1a.id)

            # 5. Inactive student can retrieve report card for download using verified claims
            download_payload = PublicResultService.get_report_card_for_download(
                school_id=token_claims["school_id"],
                student_id=token_claims["student_id"],
                school_class_id=token_claims["school_class_id"],
                academic_session_id=token_claims["academic_session_id"],
                academic_term_id=token_claims["academic_term_id"],
                student_term_result_id=token_claims["student_term_result_id"],
                scratch_card_id=token_claims["scratch_card_id"],
            )
            self.assertIsNotNone(download_payload)
            self.assertEqual(
                download_payload["student"]["registration_number"],
                self.student_1.registration_number,
            )
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_1.id)
            ScratchCard.query.filter_by(
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(test_pin)
            ).delete()
            db.session.commit()

    def test_16_inactive_student_cannot_access_unpublished_result(self):
        """Inactive student is rejected when attempting to access an unpublished result."""
        # Create uncompleted/draft run
        runs = ResultComputationRun.query.filter_by(
            school_id=self.school_a.id,
            school_class_id=self.class_jss1a.id,
            academic_term_id=self.term_a.id,
        ).all()
        run_ids = [r.id for r in runs]
        if run_ids:
            StudentSubjectResult.query.filter(
                StudentSubjectResult.computation_run_id.in_(run_ids)
            ).delete(synchronize_session=False)
            StudentTermResult.query.filter(
                StudentTermResult.computation_run_id.in_(run_ids)
            ).delete(synchronize_session=False)
            ResultComputationRun.query.filter(
                ResultComputationRun.id.in_(run_ids)
            ).delete(synchronize_session=False)
        db.session.commit()

        run = ResultComputationService.compute_results(
            calling_user=self.user_ict_a,
            school_id=self.school_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_jss1a.id,
        )
        # Leave status as COMPUTED (unpublished)
        run.status = ResultComputationRun.STATUS_COMPUTED
        db.session.commit()

        test_pin = "999888777666"
        card = ScratchCard(
            school_id=self.school_a.id,
            pin=test_pin,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(test_pin),
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a.id,
            school_class_id=self.class_jss1a.id,
            student_id=self.student_2.id,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_ict_a.id,
        )
        db.session.add(card)
        db.session.commit()

        StudentService.deactivate_student(self.user_ict_a, self.student_2.id)
        try:
            with self.assertRaises(ValueError) as ctx:
                PublicResultService.redeem_scratch_card(
                    school_id=self.school_a.id,
                    academic_term_id=self.term_a.id,
                    school_class_id=self.class_jss1a.id,
                    registration_number=self.student_2.registration_number,
                    pin=test_pin,
                )
            self.assertEqual(str(ctx.exception), PublicResultService.UNPUBLISHED_RESULT_ERROR)
        finally:
            StudentService.reactivate_student(self.user_ict_a, self.student_2.id)
            ScratchCard.query.filter_by(
                pin_fingerprint=ScratchCardService.generate_pin_fingerprint(test_pin)
            ).delete()
            db.session.commit()
