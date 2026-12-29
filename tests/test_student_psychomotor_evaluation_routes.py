from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import hashlib
import unittest
from datetime import date, datetime, timezone
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService


class TestStudentPsychomotorEvaluationRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_psych_eval")

        cls.test_password = "PsychomotorPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure enter_psychomotor_scores permission exists and is assigned to TEACHER
        cls.perm_enter = Permission.query.filter_by(name="enter_psychomotor_scores").first()
        if not cls.perm_enter:
            raise RuntimeError("Required permission 'enter_psychomotor_scores' is missing from database.")

        cls.created_rp_ids = []
        rp_teacher = RolePermission.query.filter_by(
            role_id=cls.role_teacher.id, permission_id=cls.perm_enter.id
        ).first()
        if not rp_teacher:
            rp_t = RolePermission(role_id=cls.role_teacher.id, permission_id=cls.perm_enter.id)
            db.session.add(rp_t)
            db.session.flush()
            cls.created_rp_ids.append(rp_t.id)

        # 2. Create SUPER_ADMIN owner and isolated test schools with access codes
        cls.user_super_admin = User(
            full_name="PsyEval Super Admin",
            email="superadmin_psyeval@test.com",
            phone="08091110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-PEVA",
            code_hash=hashlib.sha256(b"PSYEVAL_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-PEVB",
            code_hash=hashlib.sha256(b"PSYEVAL_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Psychomotor Evaluation School A",
            email="psy_eval_school_a@test.com",
            phone="08031111222",
            address="1 Evaluation Way, Lagos",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Psychomotor Evaluation School B",
            email="psy_eval_school_b@test.com",
            phone="08032222333",
            address="2 Evaluation Way, Abuja",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]
        cls.created_user_ids = []

        # 3. Create school-bound test users
        # Form Teacher School A
        cls.user_form_teacher_a = User(
            full_name="PsyEval Form Teacher A",
            email="formteacher_a_psyeval@test.com",
            phone="08091110002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Other Teacher School A (not assigned to Class 1A)
        cls.user_other_teacher_a = User(
            full_name="PsyEval Other Teacher A",
            email="otherteacher_a_psyeval@test.com",
            phone="08091110003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Principal School A
        cls.user_principal_a = User(
            full_name="PsyEval Principal School A",
            email="principal_a_psyeval@test.com",
            phone="08091110004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # ICT Admin School A
        cls.user_ict_admin_a = User(
            full_name="PsyEval ICT Admin School A",
            email="ictadmin_a_psyeval@test.com",
            phone="08091110005",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        # Teacher School B
        cls.user_teacher_b = User(
            full_name="PsyEval Teacher School B",
            email="teacher_b_psyeval@test.com",
            phone="08091110006",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        db.session.add_all([
            cls.user_form_teacher_a,
            cls.user_other_teacher_a,
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_b,
        ])
        db.session.flush()

        cls.created_user_ids = [
            cls.user_super_admin.id,
            cls.user_form_teacher_a.id,
            cls.user_other_teacher_a.id,
            cls.user_principal_a.id,
            cls.user_ict_admin_a.id,
            cls.user_teacher_b.id,
        ]

        # Assign user roles
        db.session.add_all([
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_form_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_other_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_b.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
        ])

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
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_a1, cls.term_a2])
        db.session.flush()

        cls.class_a_1a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        cls.class_a_1b = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="B",
        )
        db.session.add_all([cls.class_a_1a, cls.class_a_1b])
        db.session.flush()

        # 5. Form Teacher Assignment for user_form_teacher_a -> Class 1A, Term 1
        cls.ft_assignment_a1 = FormTeacherAssignment(
            teacher_id=cls.user_form_teacher_a.id,
            school_class_id=cls.class_a_1a.id,
            academic_term_id=cls.term_a1.id,
            is_active=True,
        )
        db.session.add(cls.ft_assignment_a1)

        # 6. Academic Structure for School B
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
        cls.class_b_1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add_all([cls.term_b1, cls.class_b_1])
        db.session.flush()

        # 7. Psychomotor Skills
        cls.skill_a1 = PsychomotorSkill(
            school_id=cls.school_a.id,
            name="Handwriting",
            is_active=True,
        )
        cls.skill_a2 = PsychomotorSkill(
            school_id=cls.school_a.id,
            name="Sports & Athletics",
            is_active=True,
        )
        cls.skill_a_inactive = PsychomotorSkill(
            school_id=cls.school_a.id,
            name="Needlework (Inactive)",
            is_active=False,
        )
        cls.skill_b1 = PsychomotorSkill(
            school_id=cls.school_b.id,
            name="Drawing School B",
            is_active=True,
        )
        db.session.add_all([cls.skill_a1, cls.skill_a2, cls.skill_a_inactive, cls.skill_b1])
        db.session.flush()

        # 8. Students in School A
        # Student 1: Placed in Class 1A, Term 1
        cls.student_a1 = Student(
            school_id=cls.school_a.id,
            registration_number="STU/A/001",
            surname="Adewale",
            first_name="Bimbo",
            other_name="Joy",
            gender="Female",
            date_of_birth=date(2011, 4, 12),
            is_active=True,
        )
        # Student 2: Placed in Class 1A, Term 1
        cls.student_a2 = Student(
            school_id=cls.school_a.id,
            registration_number="STU/A/002",
            surname="Chukwuma",
            first_name="Emeka",
            other_name="Paul",
            gender="Male",
            date_of_birth=date(2011, 8, 20),
            is_active=True,
        )
        # Student 3: Placed in Class 1B, Term 1 (different class)
        cls.student_a3 = Student(
            school_id=cls.school_a.id,
            registration_number="STU/A/003",
            surname="Bello",
            first_name="Fatima",
            gender="Female",
            date_of_birth=date(2011, 1, 15),
            is_active=True,
        )
        # Student 4: Enrolled in Session A, but NO placement in Term 1
        cls.student_a4 = Student(
            school_id=cls.school_a.id,
            registration_number="STU/A/004",
            surname="Danjuma",
            first_name="Aliyu",
            gender="Male",
            date_of_birth=date(2011, 2, 28),
            is_active=True,
        )
        # Student in School B
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="STU/B/001",
            surname="Okoro",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 6, 10),
            is_active=True,
        )

        db.session.add_all([
            cls.student_a1,
            cls.student_a2,
            cls.student_a3,
            cls.student_a4,
            cls.student_b1,
        ])
        db.session.flush()

        # Enrollments
        cls.enr_a1 = StudentEnrollment(
            student_id=cls.student_a1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_a2 = StudentEnrollment(
            student_id=cls.student_a2.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_a3 = StudentEnrollment(
            student_id=cls.student_a3.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_a4 = StudentEnrollment(
            student_id=cls.student_a4.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enr_b1 = StudentEnrollment(
            student_id=cls.student_b1.id,
            academic_session_id=cls.session_b.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )

        db.session.add_all([cls.enr_a1, cls.enr_a2, cls.enr_a3, cls.enr_a4, cls.enr_b1])
        db.session.flush()

        # Placements
        # Student 1 placed in Class 1A, Term 1
        cls.place_a1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        # Student 2 placed in Class 1A, Term 1
        cls.place_a2 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a2.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        # Student 3 placed in Class 1B, Term 1
        cls.place_a3 = StudentTermPlacement(
            student_enrollment_id=cls.enr_a3.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1b.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        # Student in School B placed in Class B, Term B
        cls.place_b1 = StudentTermPlacement(
            student_enrollment_id=cls.enr_b1.id,
            academic_term_id=cls.term_b1.id,
            school_class_id=cls.class_b_1.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.place_a1, cls.place_a2, cls.place_a3, cls.place_b1])

        db.session.commit()

        # Auth tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_form_teacher_a = AuthService.create_access_token(user=cls.user_form_teacher_a)
        cls.token_other_teacher_a = AuthService.create_access_token(user=cls.user_other_teacher_a)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_b = AuthService.create_access_token(user=cls.user_teacher_b)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Reset any psychomotor evaluation records between tests
        StudentPsychomotorEvaluation.query.filter(
            StudentPsychomotorEvaluation.school_id.in_(self.created_school_ids)
        ).delete(synchronize_session=False)
        db.session.commit()

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. GET Evaluation Sheet Endpoint Tests
    # =========================================================================

    def test_01_get_sheet_unauthenticated_returns_401(self):
        """Unauthenticated request to GET evaluation sheet returns 401."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}"
        )
        self.assertEqual(res.status_code, 401)
        self.assertIn("error", res.get_json())

    def test_02_get_sheet_missing_school_class_id_returns_400(self):
        """Missing school_class_id returns 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "school_class_id is required.")

    def test_03_get_sheet_missing_academic_term_id_returns_400(self):
        """Missing academic_term_id returns 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "academic_term_id is required.")

    def test_04_get_sheet_invalid_school_class_id_returns_400(self):
        """Non-positive or non-integer school_class_id returns 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id=abc&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_class_id", res.get_json()["error"])

        res2 = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id=-1&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res2.status_code, 400)

    def test_05_get_sheet_invalid_academic_term_id_returns_400(self):
        """Non-positive or non-integer academic_term_id returns 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id=0",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for academic_term_id", res.get_json()["error"])

    def test_06_get_sheet_invalid_school_id_returns_400(self):
        """Invalid optional school_id returns 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}&school_id=xyz",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid value for school_id", res.get_json()["error"])

    def test_07_get_sheet_unknown_query_param_returns_400(self):
        """Unknown query parameters are rejected with 400."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}&unexpected_param=1",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

    def test_08_get_sheet_valid_form_teacher_returns_200(self):
        """Active assigned Form Teacher retrieves the class evaluation sheet with 200."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["school_class_id"], self.class_a_1a.id)
        self.assertEqual(data["academic_term_id"], self.term_a1.id)
        self.assertIsInstance(data["skills"], list)
        self.assertIsInstance(data["students"], list)

    def test_09_get_sheet_unassigned_teacher_returns_403(self):
        """Teacher without active FormTeacherAssignment for that class/term receives 403."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_other_teacher_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("not the active form teacher", res.get_json()["error"])

    def test_10_get_sheet_principal_returns_403(self):
        """Principal cannot retrieve the evaluation sheet (403)."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_11_get_sheet_ict_admin_returns_403(self):
        """ICT_ADMIN cannot retrieve the evaluation sheet (403)."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_ict_admin_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_12_get_sheet_super_admin_returns_403(self):
        """SUPER_ADMIN cannot retrieve the evaluation sheet (403)."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}&school_id={self.school_a.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Platform administrators are not permitted", res.get_json()["error"])

    def test_13_get_sheet_teacher_cannot_use_foreign_school_id_returns_403(self):
        """Teacher cannot use another school's school_id (403)."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}&school_id={self.school_b.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Cannot access or operate on another school", res.get_json()["error"])

    def test_14_get_sheet_class_from_another_school_returns_error(self):
        """Class belonging to another school is rejected with error."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_b_1.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertIn(res.status_code, [400, 403])
        self.assertIn("error", res.get_json())

    def test_15_get_sheet_response_structure_and_serialization(self):
        """Verify the complete response structure, placed students, ratings, and null placeholders."""
        # Pre-seed one evaluation for Student 1 and Skill 1
        eval_pre = StudentPsychomotorEvaluation(
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a_1a.id,
            psychomotor_skill_id=self.skill_a1.id,
            rating=3,
            entered_by=self.user_form_teacher_a.id,
            updated_by=None,
        )
        db.session.add(eval_pre)
        db.session.commit()

        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        # Top-level context
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["school_class_id"], self.class_a_1a.id)
        self.assertEqual(data["class_level"], "JSS 1")
        self.assertEqual(data["class_arm"], "A")
        self.assertEqual(data["academic_term_id"], self.term_a1.id)
        self.assertEqual(data["term_name"], "First Term")

        # Active skills catalog
        skill_ids = [s["id"] for s in data["skills"]]
        self.assertIn(self.skill_a1.id, skill_ids)
        self.assertIn(self.skill_a2.id, skill_ids)
        self.assertNotIn(self.skill_a_inactive.id, skill_ids)  # Inactive skill hidden

        # Placed students in Class 1A
        student_rows = data["students"]
        student_ids = [sr["student"]["id"] for sr in student_rows]
        self.assertIn(self.student_a1.id, student_ids)
        self.assertIn(self.student_a2.id, student_ids)
        self.assertNotIn(self.student_a3.id, student_ids)  # Class 1B student excluded

        # Find Student 1 row
        s1_row = next(sr for sr in student_rows if sr["student"]["id"] == self.student_a1.id)
        self.assertEqual(s1_row["student"]["surname"], "Adewale")
        self.assertEqual(s1_row["student"]["first_name"], "Bimbo")
        self.assertEqual(s1_row["student"]["registration_number"], "STU/A/001")

        # Student 1 evaluations
        s1_eval_map = {e["psychomotor_skill_id"]: e for e in s1_row["evaluations"]}
        # Skill A1 has an existing evaluation
        self.assertEqual(s1_eval_map[self.skill_a1.id]["rating"], 3)
        self.assertIsNotNone(s1_eval_map[self.skill_a1.id]["evaluation"])
        self.assertEqual(s1_eval_map[self.skill_a1.id]["evaluation"]["rating"], 3)
        self.assertEqual(s1_eval_map[self.skill_a1.id]["evaluation"]["entered_by"], self.user_form_teacher_a.id)
        # Skill A2 has no evaluation
        self.assertIsNone(s1_eval_map[self.skill_a2.id]["rating"])
        self.assertIsNone(s1_eval_map[self.skill_a2.id]["evaluation"])

        # Find Student 2 row (no evaluations yet)
        s2_row = next(sr for sr in student_rows if sr["student"]["id"] == self.student_a2.id)
        for e in s2_row["evaluations"]:
            self.assertIsNone(e["rating"])
            self.assertIsNone(e["evaluation"])

    def test_16_get_sheet_inactive_skills_not_exposed(self):
        """Verifies that inactive psychomotor skills are never exposed on the sheet."""
        res = self.client.get(
            f"/api/student-psychomotor-evaluations/evaluation-sheet?school_class_id={self.class_a_1a.id}&academic_term_id={self.term_a1.id}",
            headers=self._auth_header(self.token_form_teacher_a),
        )
        self.assertEqual(res.status_code, 200)
        skills = res.get_json()["skills"]
        skill_names = [s["name"] for s in skills]
        self.assertNotIn("Needlework (Inactive)", skill_names)

    # =========================================================================
    # 2. POST Bulk Evaluations Endpoint Tests
    # =========================================================================

    def test_17_bulk_save_unauthenticated_returns_401(self):
        """Unauthenticated POST request returns 401."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 401)
        self.assertIn("error", res.get_json())

    def test_18_bulk_save_missing_school_class_id_returns_400(self):
        """Missing school_class_id returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "school_class_id is required.")

    def test_19_bulk_save_null_school_class_id_returns_400(self):
        """school_class_id null returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": None,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "school_class_id cannot be null.")

    def test_20_bulk_save_missing_academic_term_id_returns_400(self):
        """Missing academic_term_id returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "academic_term_id is required.")

    def test_21_bulk_save_null_academic_term_id_returns_400(self):
        """academic_term_id null returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": None,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.get_json()["error"], "academic_term_id cannot be null.")

    def test_22_bulk_save_missing_evaluations_returns_400(self):
        """Missing evaluations field returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("evaluations must be a non-empty list", res.get_json()["error"])

    def test_23_bulk_save_empty_evaluations_returns_400(self):
        """Empty evaluations list returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("evaluations must be a non-empty list", res.get_json()["error"])

    def test_24_bulk_save_malformed_json_returns_400(self):
        """Malformed JSON body returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers={**self._auth_header(self.token_form_teacher_a), "Content-Type": "application/json"},
            data="Not valid json {",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("error", res.get_json())

    def test_25_bulk_save_non_object_json_returns_400(self):
        """Non-object JSON body returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json=["not", "a", "dict"],
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", res.get_json()["error"])

    def test_26_bulk_save_unknown_body_field_returns_400(self):
        """Unknown body field returns 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
                "extra_field": "disallowed",
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed", res.get_json()["error"])

    def test_27_bulk_save_query_params_rejected_returns_400(self):
        """Query parameters on POST are rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk?some_param=1",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

    def test_28_bulk_save_form_teacher_can_save_evaluations(self):
        """Assigned Form Teacher can save evaluations and receives 200."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3},
                    {"student_id": self.student_a2.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 4},
                ],
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["school_class_id"], self.class_a_1a.id)
        self.assertEqual(data["academic_term_id"], self.term_a1.id)
        self.assertEqual(len(data["evaluations"]), 2)

    def test_29_bulk_save_unassigned_teacher_returns_403(self):
        """Teacher without active FormTeacherAssignment receives 403."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_other_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("not the active form teacher", res.get_json()["error"])

    def test_30_bulk_save_principal_returns_403(self):
        """Principal cannot save psychomotor evaluations (403)."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_principal_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_31_bulk_save_ict_admin_returns_403(self):
        """ICT_ADMIN cannot save psychomotor evaluations (403)."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_ict_admin_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("error", res.get_json())

    def test_32_bulk_save_super_admin_returns_403(self):
        """SUPER_ADMIN cannot save psychomotor evaluations (403)."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_super_admin),
            json={
                "school_id": self.school_a.id,
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Platform administrators are not permitted", res.get_json()["error"])

    def test_33_bulk_save_foreign_school_id_returns_403(self):
        """Submitting another school's school_id returns 403."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_id": self.school_b.id,
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn("Cannot access or operate on another school", res.get_json()["error"])

    def test_34_bulk_save_foreign_student_rejected_returns_400(self):
        """Student from another school is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_b1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("does not belong to this school", res.get_json()["error"])

    def test_35_bulk_save_foreign_skill_rejected_returns_400(self):
        """Skill from another school is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_b1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("does not belong to this school", res.get_json()["error"])

    def test_36_bulk_save_invalid_student_id_rejected_returns_400(self):
        """Nonexistent or invalid student ID is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": 999999, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Student with ID 999999 not found", res.get_json()["error"])

    def test_37_bulk_save_invalid_skill_id_rejected_returns_400(self):
        """Nonexistent psychomotor skill ID is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": 999999, "rating": 3}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Psychomotor skill with ID 999999 not found", res.get_json()["error"])

    def test_38_bulk_save_rating_below_min_rejected_returns_400(self):
        """Rating below 1 is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 0}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("rating must be between 1 and 4", res.get_json()["error"])

    def test_39_bulk_save_rating_above_max_rejected_returns_400(self):
        """Rating above 4 is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 5}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("rating must be between 1 and 4", res.get_json()["error"])

    def test_40_bulk_save_non_integer_rating_rejected_returns_400(self):
        """Non-integer rating (boolean, string, float) is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": True}],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("rating must be an integer between 1 and 4", res.get_json()["error"])

        res2 = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [{"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": "3"}],
            },
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("rating must be an integer between 1 and 4", res2.get_json()["error"])

    def test_41_bulk_save_inactive_skill_rejected_returns_400(self):
        """Inactive psychomotor skill is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a_inactive.id, "rating": 3}
                ],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("is inactive", res.get_json()["error"])

    def test_42_bulk_save_student_without_placement_rejected_returns_400(self):
        """Student without active placement in this term is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a4.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}
                ],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("does not have a current term placement", res.get_json()["error"])

    def test_43_bulk_save_student_placed_in_another_class_rejected_returns_400(self):
        """Student placed in another class (1B instead of 1A) is rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a3.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3}
                ],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("current class placement does not match the specified school class", res.get_json()["error"])

    def test_44_bulk_save_duplicate_entries_in_batch_rejected_returns_400(self):
        """Duplicate student_id + skill_id pairs in the same batch are rejected with 400."""
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 3},
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 4},
                ],
            },
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Duplicate evaluation entry", res.get_json()["error"])

    def test_45_bulk_save_successful_creation_flow(self):
        """Submitting multiple valid evaluations creates records in DB and returns 200."""
        payload = {
            "school_class_id": self.class_a_1a.id,
            "academic_term_id": self.term_a1.id,
            "evaluations": [
                {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 2},
                {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a2.id, "rating": 3},
                {"student_id": self.student_a2.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 4},
            ],
        }
        res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json=payload,
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["school_id"], self.school_a.id)
        self.assertEqual(data["school_class_id"], self.class_a_1a.id)
        self.assertEqual(data["academic_term_id"], self.term_a1.id)
        self.assertEqual(len(data["evaluations"]), 3)

        # Check DB records
        evals_db = StudentPsychomotorEvaluation.query.filter_by(
            school_class_id=self.class_a_1a.id, academic_term_id=self.term_a1.id
        ).all()
        self.assertEqual(len(evals_db), 3)

        # Check audit fields
        for e in evals_db:
            self.assertEqual(e.entered_by, self.user_form_teacher_a.id)
            self.assertIsNone(e.updated_by)

    def test_46_bulk_save_successful_update_preserves_audit_fields(self):
        """Submitting an update for an existing evaluation updates rating, preserves entered_by, and sets updated_by."""
        # 1. Create initial evaluation
        initial_res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 2},
                ],
            },
        )
        self.assertEqual(initial_res.status_code, 200)

        record_initial = StudentPsychomotorEvaluation.query.filter_by(
            student_id=self.student_a1.id,
            academic_term_id=self.term_a1.id,
            psychomotor_skill_id=self.skill_a1.id,
        ).first()
        self.assertIsNotNone(record_initial)
        self.assertEqual(record_initial.rating, 2)
        initial_entered_by = record_initial.entered_by
        initial_id = record_initial.id

        # 2. Update with new rating 4
        update_res = self.client.post(
            "/api/student-psychomotor-evaluations/bulk",
            headers=self._auth_header(self.token_form_teacher_a),
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_term_id": self.term_a1.id,
                "evaluations": [
                    {"student_id": self.student_a1.id, "psychomotor_skill_id": self.skill_a1.id, "rating": 4},
                ],
            },
        )
        self.assertEqual(update_res.status_code, 200)

        # Verify only one database evaluation exists for this student/term/skill
        records_after = StudentPsychomotorEvaluation.query.filter_by(
            student_id=self.student_a1.id,
            academic_term_id=self.term_a1.id,
            psychomotor_skill_id=self.skill_a1.id,
        ).all()
        self.assertEqual(len(records_after), 1)

        updated_record = records_after[0]
        self.assertEqual(updated_record.id, initial_id)
        self.assertEqual(updated_record.rating, 4)
        self.assertEqual(updated_record.entered_by, initial_entered_by)  # entered_by preserved
        self.assertEqual(updated_record.updated_by, self.user_form_teacher_a.id)  # updated_by set
        self.assertIsNotNone(updated_record.updated_at)


if __name__ == "__main__":
    unittest.main()
