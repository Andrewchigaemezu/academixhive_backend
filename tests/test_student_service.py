import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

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
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_subject_result import StudentSubjectResult
from app.models.student_subject_score import StudentSubjectScore
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.student_placement_service import StudentPlacementService
from app.services.academic.student_service import StudentService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestStudentService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for StudentService.
    Covers:
    - Inactive school restrictions and deactivation race protection
    - Platform SUPER_ADMIN ownership and cross-admin denial
    - Cross-school isolation (including stale foreign roles)
    - Registration-number case-insensitive uniqueness under concurrent creation
    - Form-teacher assignment revocation/transfer races during creation and update
    - Deterministic bulk deactivation/reactivation ordering & all-or-nothing rollback
    - Historical record preservation across deactivation/reactivation
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_stud_svc")

        hashed_pw = generate_password_hash("SecureStudentPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        for perm_name in (
            "create_students",
            "view_students",
            "edit_students",
            "assign_form_teachers",
            "move_students",
        ):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                raise RuntimeError(f"Required permission '{perm_name}' is missing.")
            if not RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id, permission_id=perm.id
            ).first():
                db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.flush()

        cls.sa_a = User(
            full_name="STS Super Admin Alpha",
            email="sa_alpha_sts@test.com",
            phone="08021000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="STS Super Admin Beta",
            email="sa_beta_sts@test.com",
            phone="08021000002",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.sa_a, cls.sa_b])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.sa_a.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.sa_b.id, role_id=cls.role_super_admin.id, school_id=None),
            ]
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-STSA",
            code_hash=hashlib.sha256(b"STS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-STSB",
            code_hash=hashlib.sha256(b"STS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="STS School Alpha",
            email="school_a_sts@test.com",
            phone="08022000001",
            address="10 Alpha Crescent",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="STS School Beta",
            email="school_b_sts@test.com",
            phone="08022000002",
            address="20 Beta Crescent",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="STS Principal Alpha",
            email="principal_a_sts@test.com",
            phone="08023000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="STS Principal Beta",
            email="principal_b_sts@test.com",
            phone="08023000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_stale_role = User(
            full_name="STS Principal Beta StaleRole",
            email="principal_b_stale_sts@test.com",
            phone="08023000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.form_teacher_a = User(
            full_name="STS Form Teacher Alpha",
            email="ft_a_sts@test.com",
            phone="08023000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.subj_teacher_a = User(
            full_name="STS Subject Teacher Alpha",
            email="st_a_sts@test.com",
            phone="08023000005",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all(
            [
                cls.principal_a,
                cls.principal_b,
                cls.principal_b_stale_role,
                cls.form_teacher_a,
                cls.subj_teacher_a,
            ]
        )
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                UserRole(
                    user_id=cls.principal_b_stale_role.id,
                    role_id=cls.role_principal.id,
                    school_id=cls.school_a.id,
                ),
                UserRole(user_id=cls.form_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.subj_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            ]
        )

        cls.sess_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 STS Session A",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        cls.sess_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 STS Session B",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.sess_a, cls.sess_b])
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.sess_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.sess_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.term_b])
        db.session.flush()

        cls.class_a1 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_a.id,
            level="JS 1",
            arm="A",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_a.id,
            level="JS 1",
            arm="B",
        )
        cls.class_b1 = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.sess_b.id,
            level="JS 1",
            arm="Beta",
        )
        db.session.add_all([cls.class_a1, cls.class_a2, cls.class_b1])
        db.session.flush()

        cls.subject_a = Subject(
            school_id=cls.school_a.id, name="English Studies", code="ENG-STS", is_active=True
        )
        db.session.add(cls.subject_a)
        db.session.flush()

        cls.offering_a1 = ClassSubjectOffering(
            school_class_id=cls.class_a1.id,
            subject_id=cls.subject_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.offering_a1)
        db.session.flush()

        # Assign subj_teacher_a ONLY as SubjectTeacherAssignment (must NOT grant student management)
        db.session.add(
            SubjectTeacherAssignment(
                teacher_id=cls.subj_teacher_a.id,
                subject_id=cls.subject_a.id,
                school_class_id=cls.class_a1.id,
                academic_term_id=cls.term_a.id,
                is_active=True,
            )
        )
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_stale_role.id
        cls.ft_a_id = cls.form_teacher_a.id
        cls.st_a_id = cls.subj_teacher_a.id
        cls.sess_a_id = cls.sess_a.id
        cls.sess_b_id = cls.sess_b.id
        cls.term_a_id = cls.term_a.id
        cls.term_b_id = cls.term_b.id
        cls.class_a1_id = cls.class_a1.id
        cls.class_a2_id = cls.class_a2.id
        cls.class_b1_id = cls.class_b1.id
        cls.subject_a_id = cls.subject_a.id
        cls.offering_a1_id = cls.offering_a1.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(StudentSubjectResult).delete(synchronize_session=False)
            db.session.query(StudentTermResult).delete(synchronize_session=False)
            db.session.query(ResultComputationRun).delete(synchronize_session=False)
            db.session.query(StudentSubjectScore).delete(synchronize_session=False)
            db.session.query(StudentTermPlacement).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).delete(synchronize_session=False)
            db.session.query(Student).delete(synchronize_session=False)
            db.session.query(FormTeacherAssignment).delete(synchronize_session=False)
            school_a = db.session.get(School, self.school_a_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def _create_sample_student(self, reg="REG/STS/001", actor_id=None, school_id=None, class_id=None, sess_id=None, term_id=None):
        return StudentService.create_student(
            calling_user=actor_id or self.principal_a_id,
            school_id=school_id or self.school_a_id,
            registration_number=reg,
            surname="Adeleke",
            first_name="Seyi",
            other_name=None,
            gender="Male",
            date_of_birth="2012-02-02",
            academic_session_id=sess_id or self.sess_a_id,
            academic_term_id=term_id or self.term_a_id,
            school_class_id=class_id or self.class_a1_id,
        )

    # =========================================================================
    # 1. Inactive-School Restrictions & SUPER_ADMIN Ownership & Cross-School
    # =========================================================================

    def test_01_inactive_school_blocks_tenant_users_and_preserves_owning_super_admin(self):
        """
        School-bound Principal A is denied across all 8 StudentService methods when School A is
        deactivated (including stale identity-map School), while owning SUPER_ADMIN retains access.
        """
        st = self._create_sample_student("REG/STS/INACT1")
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: self._create_sample_student("REG/STS/INACT2", actor_id=self.principal_a_id),
                lambda: StudentService.list_students(self.principal_a_id, self.school_a_id),
                lambda: StudentService.get_student(self.principal_a_id, st.id),
                lambda: StudentService.update_student(self.principal_a_id, st.id, surname="Blocked"),
                lambda: StudentService.deactivate_student(self.principal_a_id, st.id),
                lambda: StudentService.reactivate_student(self.principal_a_id, st.id),
                lambda: StudentService.bulk_deactivate_students(self.principal_a_id, [st.id]),
                lambda: StudentService.bulk_reactivate_students(self.principal_a_id, [st.id]),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            # Owning SUPER_ADMIN retains full access on owned inactive school
            sa_st = self._create_sample_student("REG/STS/SA_INACT", actor_id=self.sa_a_id)
            self.assertGreaterEqual(len(StudentService.list_students(self.sa_a_id, self.school_a_id)), 2)
            self.assertEqual(StudentService.update_student(self.sa_a_id, sa_st.id, first_name="Updated").first_name, "Updated")
            self.assertFalse(StudentService.deactivate_student(self.sa_a_id, sa_st.id).is_active)
            self.assertTrue(StudentService.reactivate_student(self.sa_a_id, sa_st.id).is_active)
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

    def test_02_super_admin_ownership_and_cross_school_isolation(self):
        """
        - Non-owning SUPER_ADMIN (sa_b) is rejected on School A across all methods.
        - Foreign Principal B (including stale School A role) and ordinary subject teacher
          (subj_teacher_a) are rejected across student management methods.
        """
        st_a = self._create_sample_student("REG/STS/ISO_A")

        for bad_actor in (self.sa_b_id, self.principal_b_id, self.principal_b_stale_id, self.st_a_id):
            for fn in (
                lambda u=bad_actor: self._create_sample_student("REG/STS/ISO_TRY", actor_id=u),
                lambda u=bad_actor: StudentService.list_students(u, self.school_a_id),
                lambda u=bad_actor: StudentService.get_student(u, st_a.id),
                lambda u=bad_actor: StudentService.update_student(u, st_a.id, surname="CrossSchool"),
            ):
                with self.assertRaises(PermissionError):
                    fn()

        for non_admin in (self.sa_b_id, self.principal_b_id, self.principal_b_stale_id, self.st_a_id, self.ft_a_id):
            with self.assertRaises(PermissionError):
                StudentService.deactivate_student(non_admin, st_a.id)
            with self.assertRaises(PermissionError):
                StudentService.bulk_deactivate_students(non_admin, [st_a.id], school_id=self.school_a_id)

    def test_03_school_deactivation_race_aborts_student_writes(self):
        """
        When SchoolService.deactivate_school() commits between pre-lock authorization and
        ScoreEntryControlLockService lock acquisition, writes abort cleanly with PermissionError.
        """
        st = self._create_sample_student("REG/STS/RACE1")

        def run_race(lock_method_name, op_fn):
            entered = threading.Event()
            deactivated = threading.Event()
            orig_lock = getattr(ScoreEntryControlLockService, lock_method_name)
            flag = {"done": False}

            def wrapped_lock(school_id):
                if not flag["done"]:
                    flag["done"] = True
                    entered.set()
                    self.assertTrue(deactivated.wait(timeout=5))
                return orig_lock(school_id)

            errs = []
            with patch.object(ScoreEntryControlLockService, lock_method_name, side_effect=wrapped_lock):
                def w_op():
                    with self.app.app_context():
                        try:
                            op_fn()
                        except Exception as exc:
                            errs.append(exc)

                def w_deact():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
                        deactivated.set()

                t1 = threading.Thread(target=w_op)
                t2 = threading.Thread(target=w_deact)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs), 1)
            self.assertIsInstance(errs[0], PermissionError)
            self.assertIn("School is deactivated", str(errs[0]))

        run_race(
            "lock_school_exclusive",
            lambda: self._create_sample_student("REG/STS/RACE_CREATE"),
        )
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            "lock_school_shared",
            lambda: StudentService.update_student(self.principal_a_id, st.id, surname="BlockedRace"),
        )
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            "lock_school_shared",
            lambda: StudentService.bulk_deactivate_students(self.principal_a_id, [st.id]),
        )
        db.session.expire_all()
        self.assertTrue(db.session.get(Student, st.id).is_active)

    # =========================================================================
    # 2. Registration-Number Case-Insensitive & Concurrent Uniqueness
    # =========================================================================

    def test_04_case_insensitive_registration_number_uniqueness_sequential_and_concurrent(self):
        """
        - Sequential create_student with differing case ('reg/ci/001' after 'REG/CI/001') raises ValueError.
        - Two concurrent create_student calls with matching case-insensitive registration numbers
          serialize under School FOR UPDATE: exactly one succeeds and the other raises ValueError.
        - Defense-in-depth IntegrityError translation handles uq_student_school_registration_number cleanly.
        """
        self._create_sample_student("REG/CI/001")
        with self.assertRaises(ValueError) as ctx_seq:
            self._create_sample_student("reg/ci/001")
        self.assertIn("already exists", str(ctx_seq.exception))

        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(reg_str):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    created = self._create_sample_student(reg=reg_str)
                    successes.append(created.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=("REG/CONC/999",))
        t2 = threading.Thread(target=worker, args=("reg/conc/999",))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already exists", str(errors[0]))

        # IntegrityError translation unit check
        class FakeDiag:
            sqlstate = "23505"
            constraint_name = "uq_student_school_registration_number"

        class FakeOrig:
            pgcode = "23505"
            diag = FakeDiag()

        dup_exc = IntegrityError("INSERT", {}, FakeOrig())
        with patch.object(db.session, "commit", side_effect=dup_exc):
            with self.assertRaises(ValueError) as ctx_ie:
                self._create_sample_student("REG/STS/IE_TEST")
            self.assertIn("already exists", str(ctx_ie.exception))

    # =========================================================================
    # 3. Form-Teacher Assignment Revocation & Transfer Races
    # =========================================================================

    def test_05_form_teacher_assignment_revocation_and_transfer_races(self):
        """
        - Active FormTeacherAssignment allows create_student, list_students, get_student, update_student.
        - If FormTeacherAssignment is removed between pre-lock authorization and lock acquisition
          in create_student() or update_student(), the mutation aborts with PermissionError.
        - If student is transferred out of the form teacher's class before update_student() acquires locks,
          update_student() aborts with PermissionError.
        """
        ft_assign = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.ft_a_id, self.class_a1_id, self.term_a_id, is_portfolio=True
        )
        st = self._create_sample_student("REG/STS/FT_01", actor_id=self.ft_a_id)

        # Form teacher can view and list own class student
        self.assertEqual(StudentService.get_student(self.ft_a_id, st.id).id, st.id)
        self.assertEqual([s.id for s in StudentService.list_students(self.ft_a_id, self.school_a_id)], [st.id])

        # Race A: remove_form_teacher_assignment commits while create_student awaits lock
        entered = threading.Event()
        revoked = threading.Event()
        orig_lock_excl = ScoreEntryControlLockService.lock_school_exclusive
        flag_a = {"once": False}

        def hook_excl(school_id):
            if not flag_a["once"]:
                flag_a["once"] = True
                entered.set()
                self.assertTrue(revoked.wait(timeout=5))
            return orig_lock_excl(school_id)

        errs_create = []
        with patch.object(ScoreEntryControlLockService, "lock_school_exclusive", side_effect=hook_excl):
            def w_create():
                with self.app.app_context():
                    try:
                        self._create_sample_student("REG/STS/FT_RACE_NEW", actor_id=self.ft_a_id)
                    except Exception as exc:
                        errs_create.append(exc)

            def w_revoke():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    FormTeacherService.remove_form_teacher_assignment(self.principal_a_id, ft_assign.id)
                    revoked.set()

            t1 = threading.Thread(target=w_create)
            t2 = threading.Thread(target=w_revoke)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_create), 1)
        self.assertIsInstance(errs_create[0], PermissionError)
        self.assertIsNone(
            Student.query.filter_by(school_id=self.school_a_id, registration_number="REG/STS/FT_RACE_NEW").first()
        )

        # Reactivate assignment, then Race B: remove assignment while update_student awaits lock
        FormTeacherService.update_form_teacher_assignment(self.principal_a_id, ft_assign.id, is_active=True)
        entered.clear()
        revoked.clear()
        orig_lock_shared = ScoreEntryControlLockService.lock_school_shared
        flag_b = {"once": False}

        def hook_shared(school_id):
            if not flag_b["once"]:
                flag_b["once"] = True
                entered.set()
                self.assertTrue(revoked.wait(timeout=5))
            return orig_lock_shared(school_id)

        errs_upd = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_shared):
            def w_upd():
                with self.app.app_context():
                    try:
                        StudentService.update_student(self.ft_a_id, st.id, surname="RaceRevoked")
                    except Exception as exc:
                        errs_upd.append(exc)

            def w_revoke_b():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    FormTeacherService.remove_form_teacher_assignment(self.principal_a_id, ft_assign.id)
                    revoked.set()

            t1 = threading.Thread(target=w_upd)
            t2 = threading.Thread(target=w_revoke_b)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_upd), 1)
        self.assertIsInstance(errs_upd[0], PermissionError)
        db.session.expire_all()
        self.assertEqual(db.session.get(Student, st.id).surname, "Adeleke")

        # Reactivate assignment, then Race C: student transferred to class_a2 while update_student awaits lock
        FormTeacherService.update_form_teacher_assignment(self.principal_a_id, ft_assign.id, is_active=True)
        entered.clear()
        revoked.clear()
        flag_c = {"once": False}

        def hook_shared_transfer(school_id):
            if not flag_c["once"]:
                flag_c["once"] = True
                entered.set()
                self.assertTrue(revoked.wait(timeout=5))
            return orig_lock_shared(school_id)

        errs_xfer = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_shared_transfer):
            def w_upd_c():
                with self.app.app_context():
                    try:
                        StudentService.update_student(self.ft_a_id, st.id, surname="AfterTransfer")
                    except Exception as exc:
                        errs_xfer.append(exc)

            def w_transfer():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    StudentPlacementService.bulk_transfer_students(
                        self.principal_a_id,
                        self.sess_a_id,
                        self.term_a_id,
                        self.class_a1_id,
                        self.sess_a_id,
                        self.term_a_id,
                        self.class_a2_id,
                        [st.id],
                    )
                    revoked.set()

            t1 = threading.Thread(target=w_upd_c)
            t2 = threading.Thread(target=w_transfer)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_xfer), 1)
        self.assertIsInstance(errs_xfer[0], PermissionError)
        db.session.expire_all()
        self.assertEqual(db.session.get(Student, st.id).surname, "Adeleke")

    # =========================================================================
    # 4. Concurrent Bulk Deactivation/Reactivation & Historical Preservation
    # =========================================================================

    def test_06_concurrent_bulk_operations_deterministic_and_preserves_history(self):
        """
        - Overlapping bulk_deactivate_students and bulk_reactivate_students with reverse input
          ID orders complete without deadlocks, preserve caller requested ordering, and enforce
          all-or-nothing atomicity on cross-school IDs.
        - Historical placements, enrollments, scores, and results are preserved intact.
        """
        s1 = self._create_sample_student("REG/STS/BLK1")
        s2 = self._create_sample_student("REG/STS/BLK2")
        s3_b = self._create_sample_student(
            "REG/STS/BLK3_B",
            actor_id=self.principal_b_id,
            school_id=self.school_b_id,
            class_id=self.class_b1_id,
            sess_id=self.sess_b_id,
            term_id=self.term_b_id,
        )

        # Attach score and historical result records to s1
        enr1 = StudentEnrollment.query.filter_by(student_id=s1.id, academic_session_id=self.sess_a_id).first()
        pl1 = StudentTermPlacement.query.filter_by(student_enrollment_id=enr1.id).first()
        sc1 = StudentSubjectScore(
            student_id=s1.id,
            class_subject_offering_id=self.offering_a1_id,
            ca_score=30,
            exam_score=55,
            entered_by=self.st_a_id,
        )
        run1 = ResultComputationRun(
            school_id=self.school_a_id,
            academic_session_id=self.sess_a_id,
            academic_term_id=self.term_a_id,
            school_class_id=self.class_a1_id,
            computation_version=1,
            divisor=1,
            student_count=1,
            computed_by=self.principal_a_id,
            is_active=True,
            status=ResultComputationRun.STATUS_COMPUTED,
        )
        db.session.add_all([sc1, run1])
        db.session.flush()
        tr1 = StudentTermResult(
            computation_run_id=run1.id,
            student_id=s1.id,
            student_enrollment_id=enr1.id,
            student_term_placement_id=pl1.id,
            total_score=85,
            divisor=1,
            average_score=Decimal("85.00"),
            position=1,
            class_size=1,
            is_access_blocked=False,
        )
        db.session.add(tr1)
        db.session.commit()
        s1_id, s2_id, s3_b_id = s1.id, s2.id, s3_b.id

        # All-or-nothing check: mixing valid School A student with School B student rolls back completely
        with self.assertRaises(ValueError):
            StudentService.bulk_deactivate_students(self.principal_a_id, [s1_id, s3_b_id])
        db.session.expire_all()
        self.assertTrue(db.session.get(Student, s1_id).is_active)

        # Concurrent bulk calls in opposite input orders [s2, s1] vs [s1, s2]
        barrier = threading.Barrier(2)
        errs = []
        orders = {}

        def w_deact(label, ids):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = StudentService.bulk_deactivate_students(self.principal_a_id, ids)
                    orders[label] = [s.id for s in res]
                except Exception as exc:
                    errs.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_deact, args=("rev", [s2_id, s1_id]))
        t2 = threading.Thread(target=w_deact, args=("fwd", [s1_id, s2_id]))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(errs, [], f"Concurrent bulk deactivation failed: {errs}")
        self.assertEqual(orders["rev"], [s2_id, s1_id])
        self.assertEqual(orders["fwd"], [s1_id, s2_id])

        # Historical records preserved while students are deactivated
        db.session.expire_all()
        self.assertFalse(db.session.get(Student, s1_id).is_active)
        self.assertFalse(db.session.get(Student, s2_id).is_active)
        self.assertIsNotNone(StudentEnrollment.query.filter_by(student_id=s1_id).first())
        self.assertIsNotNone(StudentTermPlacement.query.filter_by(student_enrollment_id=enr1.id).first())
        self.assertIsNotNone(StudentSubjectScore.query.filter_by(student_id=s1_id).first())
        self.assertIsNotNone(StudentTermResult.query.filter_by(student_id=s1_id).first())

        # Bulk reactivate in requested order preserves historical records and restores active status
        reactivated = StudentService.bulk_reactivate_students(self.principal_a_id, [s2_id, s1_id])
        self.assertEqual([s.id for s in reactivated], [s2_id, s1_id])
        self.assertTrue(all(s.is_active for s in reactivated))

    def test_07_form_teacher_role_revocation_races(self):
        """
        If a form teacher's school-scoped TEACHER role is revoked (even while their
        FormTeacherAssignment and student placement remain active) between initial authorization
        and lock acquisition in create_student() or update_student(), the mutation aborts with
        PermissionError.
        """
        FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.ft_a_id, self.class_a1_id, self.term_a_id, is_portfolio=True
        )
        st = self._create_sample_student("REG/STS/ROLE_RACE_BASE", actor_id=self.ft_a_id)

        try:
            # Race A: revoke TEACHER UserRole while create_student awaits lock
            entered = threading.Event()
            revoked = threading.Event()
            orig_lock_excl = ScoreEntryControlLockService.lock_school_exclusive
            flag_a = {"once": False}

            def hook_excl(school_id):
                if not flag_a["once"]:
                    flag_a["once"] = True
                    entered.set()
                    self.assertTrue(revoked.wait(timeout=5))
                return orig_lock_excl(school_id)

            errs_create = []
            with patch.object(ScoreEntryControlLockService, "lock_school_exclusive", side_effect=hook_excl):
                def w_create():
                    with self.app.app_context():
                        try:
                            self._create_sample_student("REG/STS/ROLE_RACE_NEW", actor_id=self.ft_a_id)
                        except Exception as exc:
                            errs_create.append(exc)

                def w_revoke_role_create():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.query(UserRole).filter_by(
                            user_id=self.ft_a_id,
                            role_id=self.role_teacher.id,
                            school_id=self.school_a_id,
                        ).delete(synchronize_session=False)
                        db.session.commit()
                        revoked.set()

                t1 = threading.Thread(target=w_create)
                t2 = threading.Thread(target=w_revoke_role_create)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_create), 1)
            self.assertIsInstance(errs_create[0], PermissionError)
            self.assertIsNone(
                Student.query.filter_by(
                    school_id=self.school_a_id, registration_number="REG/STS/ROLE_RACE_NEW"
                ).first()
            )

            # Restore TEACHER role, then Race B: revoke TEACHER UserRole while update_student awaits lock
            db.session.add(
                UserRole(
                    user_id=self.ft_a_id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a_id,
                )
            )
            db.session.commit()

            entered.clear()
            revoked.clear()
            orig_lock_shared = ScoreEntryControlLockService.lock_school_shared
            flag_b = {"once": False}

            def hook_shared(school_id):
                if not flag_b["once"]:
                    flag_b["once"] = True
                    entered.set()
                    self.assertTrue(revoked.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_upd = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_shared):
                def w_upd():
                    with self.app.app_context():
                        try:
                            StudentService.update_student(self.ft_a_id, st.id, surname="RoleRevokedUpdate")
                        except Exception as exc:
                            errs_upd.append(exc)

                def w_revoke_role_upd():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.query(UserRole).filter_by(
                            user_id=self.ft_a_id,
                            role_id=self.role_teacher.id,
                            school_id=self.school_a_id,
                        ).delete(synchronize_session=False)
                        db.session.commit()
                        revoked.set()

                t1 = threading.Thread(target=w_upd)
                t2 = threading.Thread(target=w_revoke_role_upd)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_upd), 1)
            self.assertIsInstance(errs_upd[0], PermissionError)
            db.session.expire_all()
            self.assertEqual(db.session.get(Student, st.id).surname, "Adeleke")

            # Restore TEACHER role, then Race C: deactivate caller during create_student
            db.session.add(
                UserRole(
                    user_id=self.ft_a_id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a_id,
                )
            )
            db.session.commit()

            entered.clear()
            revoked.clear()
            flag_c = {"once": False}

            def hook_excl_deact(school_id):
                if not flag_c["once"]:
                    flag_c["once"] = True
                    entered.set()
                    self.assertTrue(revoked.wait(timeout=5))
                return orig_lock_excl(school_id)

            errs_deact = []
            with patch.object(ScoreEntryControlLockService, "lock_school_exclusive", side_effect=hook_excl_deact):
                def w_create_deact():
                    with self.app.app_context():
                        try:
                            self._create_sample_student("REG/STS/DEACT_RACE_NEW", actor_id=self.ft_a_id)
                        except Exception as exc:
                            errs_deact.append(exc)

                def w_deact_caller():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        caller = db.session.get(User, self.ft_a_id)
                        caller.is_active = False
                        db.session.commit()
                        revoked.set()

                t1 = threading.Thread(target=w_create_deact)
                t2 = threading.Thread(target=w_deact_caller)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_deact), 1)
            self.assertIsInstance(errs_deact[0], PermissionError)

            # Restore active status, then Race D: move caller to another school during update_student
            caller = db.session.get(User, self.ft_a_id)
            caller.is_active = True
            db.session.commit()

            entered.clear()
            revoked.clear()
            flag_d = {"once": False}

            def hook_shared_school_move(school_id):
                if not flag_d["once"]:
                    flag_d["once"] = True
                    entered.set()
                    self.assertTrue(revoked.wait(timeout=5))
                return orig_lock_shared(school_id)

            errs_move = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_shared_school_move):
                def w_upd_move():
                    with self.app.app_context():
                        try:
                            StudentService.update_student(self.ft_a_id, st.id, surname="MovedCallerUpdate")
                        except Exception as exc:
                            errs_move.append(exc)

                def w_move_caller():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        moved_caller = db.session.get(User, self.ft_a_id)
                        moved_caller.school_id = self.school_b_id
                        db.session.commit()
                        revoked.set()

                t1 = threading.Thread(target=w_upd_move)
                t2 = threading.Thread(target=w_move_caller)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_move), 1)
            self.assertIsInstance(errs_move[0], PermissionError)
            db.session.expire_all()
            self.assertEqual(db.session.get(Student, st.id).surname, "Adeleke")
        finally:
            caller_reset = db.session.get(User, self.ft_a_id)
            if caller_reset:
                caller_reset.is_active = True
                caller_reset.school_id = self.school_a_id
            existing_role = (
                db.session.query(UserRole)
                .filter_by(
                    user_id=self.ft_a_id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a_id,
                )
                .first()
            )
            if not existing_role:
                db.session.add(
                    UserRole(
                        user_id=self.ft_a_id,
                        role_id=self.role_teacher.id,
                        school_id=self.school_a_id,
                    )
                )
            db.session.commit()
