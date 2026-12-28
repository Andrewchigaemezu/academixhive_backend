from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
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
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_subject_score_audit import StudentSubjectScoreAudit
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.student_subject_score_service import StudentSubjectScoreService
from app.services.auth.auth_service import AuthService


class TestStudentSubjectScoreHistoryRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_score_hist")

        cls.test_password = "ScoreAuditPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure required permissions exist and are assigned
        cls.created_rp_ids = []
        required_perms = {
            "view_score_history": [cls.role_principal, cls.role_ict_admin, cls.role_teacher],
            "enter_scores": [cls.role_teacher],
            "edit_scores": [cls.role_teacher],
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

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Score Audit Test School A",
            email="score_audit_school_a@test.com",
            phone="08051111222",
            address="1 Score Audit Way, Lagos",
        )
        cls.school_b = School(
            name="Score Audit Test School B",
            email="score_audit_school_b@test.com",
            phone="08052222333",
            address="2 Score Audit Way, Abuja",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create test users
        cls.user_super_admin = User(
            full_name="Score Super Admin",
            email="superadmin_score_audit@test.com",
            phone="08081110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_a = User(
            full_name="Score Principal School A",
            email="principal_a_score_audit@test.com",
            phone="08081110002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_a = User(
            full_name="Score ICT Admin School A",
            email="ictadmin_a_score_audit@test.com",
            phone="08081110003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="Score Teacher Math School A",
            email="teacher_math_a_score_audit@test.com",
            phone="08081110004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_other_teacher_a = User(
            full_name="Score Other Teacher School A",
            email="teacher_other_a_score_audit@test.com",
            phone="08081110005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_form_teacher_a = User(
            full_name="Score Form Teacher School A",
            email="formteacher_a_score_audit@test.com",
            phone="08081110006",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Score Principal School B",
            email="principal_b_score_audit@test.com",
            phone="08081110007",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_b = User(
            full_name="Score ICT Admin School B",
            email="ictadmin_b_score_audit@test.com",
            phone="08081110008",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_b = User(
            full_name="Score Teacher School B",
            email="teacher_b_score_audit@test.com",
            phone="08081110009",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        db.session.add_all([
            cls.user_super_admin,
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_a,
            cls.user_other_teacher_a,
            cls.user_form_teacher_a,
            cls.user_principal_b,
            cls.user_ict_admin_b,
            cls.user_teacher_b,
        ])
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()

        cls.created_user_ids = [
            cls.user_super_admin.id,
            cls.user_principal_a.id,
            cls.user_ict_admin_a.id,
            cls.user_teacher_a.id,
            cls.user_other_teacher_a.id,
            cls.user_form_teacher_a.id,
            cls.user_principal_b.id,
            cls.user_ict_admin_b.id,
            cls.user_teacher_b.id,
        ]

        # Assign user roles
        db.session.add_all([
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_other_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_form_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
            UserRole(user_id=cls.user_ict_admin_b.id, role_id=cls.role_ict_admin.id, school_id=cls.school_b.id),
            UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
        ])
        db.session.flush()

        # 4. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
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
        db.session.add(cls.term_a1)
        db.session.flush()

        cls.class_a_1a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add(cls.class_a_1a)
        db.session.flush()

        cls.subject_math_a = Subject(
            school_id=cls.school_a.id,
            name="Mathematics A",
            code="MTH_A_101",
            is_active=True,
        )
        cls.subject_eng_a = Subject(
            school_id=cls.school_a.id,
            name="English A",
            code="ENG_A_101",
            is_active=True,
        )
        db.session.add_all([cls.subject_math_a, cls.subject_eng_a])
        db.session.flush()

        cls.offering_math_a1 = ClassSubjectOffering(
            school_class_id=cls.class_a_1a.id,
            subject_id=cls.subject_math_a.id,
            academic_term_id=cls.term_a1.id,
            display_order=1,
            is_active=True,
        )
        cls.offering_eng_a1 = ClassSubjectOffering(
            school_class_id=cls.class_a_1a.id,
            subject_id=cls.subject_eng_a.id,
            academic_term_id=cls.term_a1.id,
            display_order=2,
            is_active=True,
        )
        db.session.add_all([cls.offering_math_a1, cls.offering_eng_a1])
        db.session.flush()

        cls.assignment_math_a = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_a.id,
            school_class_id=cls.class_a_1a.id,
            subject_id=cls.subject_math_a.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.assignment_eng_a = SubjectTeacherAssignment(
            teacher_id=cls.user_other_teacher_a.id,
            school_class_id=cls.class_a_1a.id,
            subject_id=cls.subject_eng_a.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        cls.ft_assignment_a1 = FormTeacherAssignment(
            teacher_id=cls.user_form_teacher_a.id,
            school_class_id=cls.class_a_1a.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        db.session.add_all([cls.assignment_math_a, cls.assignment_eng_a, cls.ft_assignment_a1])
        db.session.flush()

        cls.student_a1 = Student(
            school_id=cls.school_a.id,
            registration_number="STU/AUD/001",
            surname="Auditor",
            first_name="Alice",
            other_name="Joy",
            gender="Female",
            date_of_birth=date(2011, 4, 12),
            is_active=True,
        )
        db.session.add(cls.student_a1)
        db.session.flush()

        cls.enr_a1 = StudentEnrollment(
            student_id=cls.student_a1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(cls.enr_a1)
        db.session.flush()

        cls.place_a1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(cls.place_a1)
        db.session.flush()

        # 5. Academic Structure for School B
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

        cls.class_b_1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add(cls.class_b_1)
        db.session.flush()

        cls.subject_b = Subject(
            school_id=cls.school_b.id,
            name="Mathematics B",
            code="MTH_B_101",
            is_active=True,
        )
        db.session.add(cls.subject_b)
        db.session.flush()

        cls.offering_b = ClassSubjectOffering(
            school_class_id=cls.class_b_1.id,
            subject_id=cls.subject_b.id,
            academic_term_id=cls.term_b1.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_b)
        db.session.flush()

        cls.assignment_b = SubjectTeacherAssignment(
            teacher_id=cls.user_teacher_b.id,
            school_class_id=cls.class_b_1.id,
            subject_id=cls.subject_b.id,
            academic_term_id=cls.term_b1.id,
            is_active=True,
        )
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="STU/AUD/002",
            surname="AuditorB",
            first_name="Bob",
            gender="Male",
            date_of_birth=date(2011, 5, 10),
            is_active=True,
        )
        db.session.add_all([cls.assignment_b, cls.student_b1])
        db.session.flush()

        cls.enr_b1 = StudentEnrollment(
            student_id=cls.student_b1.id,
            academic_session_id=cls.session_b.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add(cls.enr_b1)
        db.session.flush()

        cls.place_b1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_b1.id,
            academic_term_id=cls.term_b1.id,
            school_class_id=cls.class_b_1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add(cls.place_b1)
        db.session.commit()

        # Auth tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_other_teacher_a = AuthService.create_access_token(user=cls.user_other_teacher_a)
        cls.token_form_teacher_a = AuthService.create_access_token(user=cls.user_form_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
        cls.token_ict_admin_b = AuthService.create_access_token(user=cls.user_ict_admin_b)
        cls.token_teacher_b = AuthService.create_access_token(user=cls.user_teacher_b)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Reset mutable score and audit rows between tests
        StudentSubjectScoreAudit.query.filter(
            StudentSubjectScoreAudit.school_id.in_(self.created_school_ids)
        ).delete(synchronize_session=False)
        StudentSubjectScore.query.filter(
            StudentSubjectScore.student_id.in_([self.student_a1.id, self.student_b1.id])
        ).delete(synchronize_session=False)
        db.session.commit()

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def _create_score_a(self, ca=20, test=15, exam=40) -> StudentSubjectScore:
        return StudentSubjectScoreService.create_score(
            calling_user=self.user_teacher_a,
            student_id=self.student_a1.id,
            class_subject_offering_id=self.offering_math_a1.id,
            ca_score=ca,
            test_score=test,
            exam_score=exam,
        )

    # =========================================================================
    # A. BASIC HTTP / VALIDATION
    # =========================================================================

    def test_01_unauthenticated_request_returns_401(self):
        """Unauthenticated request to GET score history returns 401."""
        res = self.client.get("/api/student-subject-score-history/1")
        self.assertEqual(res.status_code, 401)
        self.assertIn("error", res.get_json())

    def test_02_invalid_score_id_non_integer_returns_400(self):
        """Non-integer score_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/abc",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Valid score ID is required.")

    def test_03_invalid_score_id_zero_returns_400(self):
        """Zero score_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/0",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Valid score ID is required.")

    def test_04_invalid_score_id_negative_returns_400(self):
        """Negative score_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/-5",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Valid score ID is required.")

    def test_05_unknown_query_parameter_returns_400(self):
        """Disallowed query parameter returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/1?foo=bar",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters: foo", res.get_json()["error"])

    def test_06_invalid_school_id_empty_returns_400(self):
        """Empty school_id query parameter returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/1?school_id=",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_id query parameter", res.get_json()["error"])

    def test_07_invalid_school_id_zero_returns_400(self):
        """Zero school_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/1?school_id=0",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_id query parameter", res.get_json()["error"])

    def test_08_invalid_school_id_negative_returns_400(self):
        """Negative school_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/1?school_id=-1",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_id query parameter", res.get_json()["error"])

    def test_09_invalid_school_id_non_integer_returns_400(self):
        """Non-integer school_id returns 400."""
        res = self.client.get(
            "/api/student-subject-score-history/1?school_id=abc",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_id query parameter", res.get_json()["error"])

    def test_10_invalid_school_id_boolean_returns_400(self):
        """Boolean-like string school_id returns 400."""
        for val in ("true", "false", "True", "False"):
            res = self.client.get(
                f"/api/student-subject-score-history/1?school_id={val}",
                headers=self._auth_header(self.token_teacher_a),
            )
            self.assertEqual(res.status_code, 400)
            self.assertIn("Invalid value for school_id query parameter", res.get_json()["error"])

    def test_11_nonexistent_score_id_returns_400(self):
        """Nonexistent score ID returns 400 with not found message."""
        res = self.client.get(
            "/api/student-subject-score-history/999999",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "Student subject score with ID 999999 not found.")

    def test_12_existing_score_with_no_audit_history_returns_empty_list(self):
        """Score existing without audit records returns HTTP 200 with empty history list."""
        score = StudentSubjectScore(
            student_id=self.student_a1.id,
            class_subject_offering_id=self.offering_math_a1.id,
            ca_score=20,
            test_score=15,
            exam_score=40,
            entered_by=self.user_teacher_a.id,
        )
        db.session.add(score)
        db.session.commit()

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["score_id"], score.id)
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["history"], [])

    # =========================================================================
    # B. HISTORY CREATION / CONTENT
    # =========================================================================

    def test_13_create_and_update_score_generates_full_audit_history(self):
        """Creating and updating score produces CREATE and UPDATE audit records in chronological order."""
        score = self._create_score_a(ca=20, test=15, exam=40)
        updated_score = StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a,
            score_id=score.id,
            ca_score=25,
            test_score=18,
            exam_score=45,
        )

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["score_id"], score.id)
        self.assertEqual(len(data["history"]), 2)

        # 1st record: CREATE
        create_audit = data["history"][0]
        self.assertEqual(create_audit["action"], "CREATE")
        self.assertIsNone(create_audit["old_ca_score"])
        self.assertIsNone(create_audit["old_test_score"])
        self.assertIsNone(create_audit["old_exam_score"])
        self.assertEqual(create_audit["new_ca_score"], 20)
        self.assertEqual(create_audit["new_test_score"], 15)
        self.assertEqual(create_audit["new_exam_score"], 40)
        self.assertEqual(create_audit["changed_by"], self.user_teacher_a.id)
        self.assertEqual(create_audit["source"], "SINGLE_ENTRY")
        self.assertIsNotNone(create_audit["changed_at"])

        # 2nd record: UPDATE
        update_audit = data["history"][1]
        self.assertEqual(update_audit["action"], "UPDATE")
        self.assertEqual(update_audit["old_ca_score"], 20)
        self.assertEqual(update_audit["old_test_score"], 15)
        self.assertEqual(update_audit["old_exam_score"], 40)
        self.assertEqual(update_audit["new_ca_score"], 25)
        self.assertEqual(update_audit["new_test_score"], 18)
        self.assertEqual(update_audit["new_exam_score"], 45)
        self.assertEqual(update_audit["changed_by"], self.user_teacher_a.id)
        self.assertEqual(update_audit["source"], "SINGLE_ENTRY")
        self.assertIsNotNone(update_audit["changed_at"])

        # Chronological ordering check
        self.assertLessEqual(create_audit["changed_at"], update_audit["changed_at"])

    # =========================================================================
    # C. NO-OP UPDATE
    # =========================================================================

    def test_14_noop_update_creates_no_additional_audit_record(self):
        """Updating a score with identical values succeeds but produces 0 additional audit records."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        # First verify 1 record (CREATE)
        res1 = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(len(res1.get_json()["history"]), 1)

        # Perform no-op update with identical scores
        StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a,
            score_id=score.id,
            ca_score=20,
            test_score=15,
            exam_score=40,
        )

        # Verify still exactly 1 record
        res2 = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(len(res2.get_json()["history"]), 1)

    # =========================================================================
    # D. SINGLE VS BULK SOURCE
    # =========================================================================

    def test_15_single_vs_bulk_source_recorded_correctly(self):
        """Single entry and bulk sheet sources are accurately recorded and exposed."""
        score = self._create_score_a(ca=18, test=14, exam=38)

        # Mutate via bulk save
        StudentSubjectScoreService.bulk_save_scores(
            calling_user=self.user_teacher_a,
            class_subject_offering_id=self.offering_math_a1.id,
            scores=[{
                "student_id": self.student_a1.id,
                "ca_score": 22,
                "test_score": 16,
                "exam_score": 42,
            }],
        )

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        history = res.get_json()["history"]
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["source"], "SINGLE_ENTRY")
        self.assertEqual(history[1]["source"], "BULK_SHEET")

    # =========================================================================
    # E. PRINCIPAL ACCESS
    # =========================================================================

    def test_16_principal_can_view_school_score_history(self):
        """Principal has school-wide access to view score history in their school."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["score_id"], score.id)
        self.assertEqual(len(data["history"]), 1)

    # =========================================================================
    # F. ICT ADMIN ACCESS
    # =========================================================================

    def test_17_ict_admin_can_view_school_score_history(self):
        """ICT Admin has school-wide access to view score history in their school."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_ict_admin_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["score_id"], score.id)
        self.assertEqual(len(data["history"]), 1)

    # =========================================================================
    # G. TEACHER ACCESS — CORRECT ASSIGNMENT
    # =========================================================================

    def test_18_assigned_teacher_can_view_score_history(self):
        """Teacher with active SubjectTeacherAssignment for offering can view score history."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["score_id"], score.id)

    # =========================================================================
    # H. TEACHER ACCESS — WRONG ASSIGNMENT
    # =========================================================================

    def test_19_unassigned_teacher_forbidden_returns_403(self):
        """Teacher without active assignment for the specific subject offering is forbidden (403)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        # user_other_teacher_a teaches English, not Math
        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_other_teacher_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "User does not have permission to view score history for this score.",
        )

    # =========================================================================
    # I. FORM TEACHER ONLY
    # =========================================================================

    def test_20_form_teacher_without_subject_assignment_returns_403(self):
        """Form teacher without SubjectTeacherAssignment cannot access score history (403)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        # user_form_teacher_a is Form Teacher of Class 1A, but not Subject Teacher of Math
        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "User does not have permission to view score history for this score.",
        )

    # =========================================================================
    # J. SUPER_ADMIN ACCESS
    # =========================================================================

    def test_21_super_admin_with_school_id_returns_200(self):
        """SUPER_ADMIN with explicit target school_id can view score history."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}?school_id={self.school_a.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["score_id"], score.id)

    def test_22_super_admin_without_school_id_returns_400(self):
        """SUPER_ADMIN without explicit school_id returns 400."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(
            res.get_json()["error"],
            "Target school_id is required for platform administrators.",
        )

    def test_23_super_admin_with_wrong_school_id_returns_400(self):
        """SUPER_ADMIN with different school_id returns 400 not found (privacy preserving)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(
            res.get_json()["error"],
            f"Student subject score with ID {score.id} not found.",
        )

    # =========================================================================
    # K. CROSS-SCHOOL ISOLATION
    # =========================================================================

    def test_24_principal_school_b_cannot_access_school_a_score_history(self):
        """Principal from School B cannot access School A score history (403)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_principal_b),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "User does not have access to scores from another school.",
        )

    def test_25_ict_admin_school_b_cannot_access_school_a_score_history(self):
        """ICT Admin from School B cannot access School A score history (403)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_ict_admin_b),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "User does not have access to scores from another school.",
        )

    def test_26_teacher_school_b_cannot_access_school_a_score_history(self):
        """Teacher from School B cannot access School A score history (403)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_b),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "User does not have access to scores from another school.",
        )

    # =========================================================================
    # L. EXPLICIT school_id FOR TENANT USERS
    # =========================================================================

    def test_27_tenant_user_with_own_school_id_succeeds(self):
        """Tenant user providing their own school_id succeeds (200)."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}?school_id={self.school_a.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)

    def test_28_tenant_user_with_different_school_id_returns_403(self):
        """Tenant user providing a different school_id is rejected with 403."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(
            res.get_json()["error"],
            "Cannot access or operate on another school.",
        )

    # =========================================================================
    # M. RESPONSE STRUCTURE
    # =========================================================================

    def test_29_audit_item_contains_all_approved_fields(self):
        """Serialized audit object contains exactly the approved schema fields."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        item = res.get_json()["history"][0]

        expected_fields = {
            "id",
            "school_id",
            "student_subject_score_id",
            "student_id",
            "class_subject_offering_id",
            "action",
            "old_ca_score",
            "old_test_score",
            "old_exam_score",
            "new_ca_score",
            "new_test_score",
            "new_exam_score",
            "changed_by",
            "changed_by_name",
            "changed_at",
            "source",
        }
        self.assertEqual(set(item.keys()), expected_fields)
        self.assertEqual(item["student_subject_score_id"], score.id)
        self.assertEqual(item["student_id"], self.student_a1.id)
        self.assertEqual(item["class_subject_offering_id"], self.offering_math_a1.id)

    # =========================================================================
    # N. HISTORY ORDERING
    # =========================================================================

    def test_30_history_ordered_chronologically(self):
        """Multiple score mutations return audit history strictly in chronological order."""
        score = self._create_score_a(ca=10, test=10, exam=20)
        StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a,
            score_id=score.id,
            ca_score=15,
            test_score=12,
            exam_score=25,
        )
        StudentSubjectScoreService.update_score(
            calling_user=self.user_teacher_a,
            score_id=score.id,
            ca_score=20,
            test_score=15,
            exam_score=35,
        )

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        history = res.get_json()["history"]
        self.assertEqual(len(history), 3)

        for i in range(len(history) - 1):
            self.assertLessEqual(history[i]["changed_at"], history[i + 1]["changed_at"])
            if history[i]["changed_at"] == history[i + 1]["changed_at"]:
                self.assertLess(history[i]["id"], history[i + 1]["id"])

    # =========================================================================
    # O. DATABASE / TRANSACTION INTEGRITY
    # =========================================================================

    def test_31_score_and_audit_persisted_atomically(self):
        """Successful score mutations and audit records are persisted together in the database."""
        score = self._create_score_a(ca=20, test=15, exam=40)

        persisted_score = db.session.get(StudentSubjectScore, score.id)
        self.assertIsNotNone(persisted_score)

        audits = StudentSubjectScoreAudit.query.filter_by(
            student_subject_score_id=score.id
        ).all()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0].action, "CREATE")
        self.assertEqual(audits[0].student_subject_score_id, persisted_score.id)
        self.assertEqual(audits[0].school_id, self.school_a.id)

    # =========================================================================
    # P. ACTOR ATTRIBUTION & N+1 OPTIMIZATION
    # =========================================================================

    def test_32_audit_item_includes_actor_full_name_and_numeric_id(self):
        """History records contain the actor's full name in changed_by_name alongside changed_by numeric ID."""
        score = self._create_score_a(ca=18, test=14, exam=38)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        history = res.get_json()["history"]
        self.assertEqual(len(history), 1)

        item = history[0]
        self.assertEqual(item["changed_by"], self.user_teacher_a.id)
        self.assertEqual(item["changed_by_name"], self.user_teacher_a.full_name)
        self.assertEqual(item["action"], "CREATE")

    def test_33_initial_score_entry_action_is_create(self):
        """Initial score creation serializes action as CREATE rather than INSERT."""
        score = self._create_score_a(ca=25, test=18, exam=42)

        res = self.client.get(
            f"/api/student-subject-score-history/{score.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        history = res.get_json()["history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["action"], "CREATE")

    def test_34_deactivated_actor_historical_name_is_preserved(self):
        """A deactivated staff actor's historical name remains accessible and correctly attributed."""
        score = self._create_score_a(ca=22, test=16, exam=44)

        # Deactivate teacher
        teacher = db.session.get(User, self.user_teacher_a.id)
        original_status = teacher.is_active
        teacher.is_active = False
        db.session.commit()

        try:
            # Query history via Principal (who has school-wide view_score_history permission)
            res = self.client.get(
                f"/api/student-subject-score-history/{score.id}",
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res.status_code, 200)
            history = res.get_json()["history"]
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["changed_by"], self.user_teacher_a.id)
            self.assertEqual(history[0]["changed_by_name"], self.user_teacher_a.full_name)
        finally:
            teacher = db.session.get(User, self.user_teacher_a.id)
            teacher.is_active = original_status
            db.session.commit()

    def test_35_missing_actor_relationship_handled_safely_with_fallback(self):
        """When an audit record has no resolvable user relationship, serializer outputs fallback 'Unknown Staff'."""
        from app.routes.student_subject_score_history_routes import _serialize_audit

        score = self._create_score_a(ca=15, test=10, exam=30)
        audit = StudentSubjectScoreAudit.query.filter_by(student_subject_score_id=score.id).first()

        # Mock audit object without changed_by_user relationship
        class MockAudit:
            id = 9999
            school_id = 1
            student_subject_score_id = score.id
            student_id = 1
            class_subject_offering_id = 1
            action = "CREATE"
            old_ca_score = None
            old_test_score = None
            old_exam_score = None
            new_ca_score = 15
            new_test_score = 10
            new_exam_score = 30
            changed_by = 999999  # non-existent user ID
            changed_by_user = None
            changed_at = audit.changed_at
            source = "MOCK"

        serialized = _serialize_audit(MockAudit())
        self.assertEqual(serialized["changed_by"], 999999)
        self.assertEqual(serialized["changed_by_name"], "Unknown Staff")

    def test_36_eager_loading_avoids_n_plus_one_queries(self):
        """Querying score history with multiple records uses joinedload to avoid N+1 query loop."""
        from sqlalchemy import event

        score = self._create_score_a(ca=10, test=10, exam=20)
        for i in range(1, 4):
            StudentSubjectScoreService.update_score(
                calling_user=self.user_teacher_a,
                score_id=score.id,
                ca_score=10 + i,
                test_score=10 + i,
                exam_score=20 + i,
            )

        captured_queries = []

        def capture(conn, cursor, statement, parameters, context, executemany):
            captured_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", capture)
        try:
            res = self.client.get(
                f"/api/student-subject-score-history/{score.id}",
                headers=self._auth_header(self.token_teacher_a),
            )
        finally:
            event.remove(db.engine, "before_cursor_execute", capture)

        self.assertEqual(res.status_code, 200)
        history = res.get_json()["history"]
        self.assertEqual(len(history), 4)

        # Confirm all 4 items have actor name
        for item in history:
            self.assertEqual(item["changed_by_name"], self.user_teacher_a.full_name)

        # Confirm that there are no individual SELECT queries per audit record for users
        # The joinedload query fetches audits JOIN users in a single statement
        user_queries = [
            q for q in captured_queries
            if "FROM users" in q and "JOIN users" not in q and "student_subject_score_audits" not in q
        ]
        # Only the auth_required decorator should query user once for caller authentication
        # There should NOT be 4 separate user queries for each audit record
        self.assertLessEqual(len(user_queries), 1)


if __name__ == "__main__":
    unittest.main()
