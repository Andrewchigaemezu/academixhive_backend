import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.session_service import AcademicSessionService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestAcademicSessionService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for AcademicSessionService.
    Covers:
    - Platform SUPER_ADMIN ownership restrictions & inactive-school allowance on owned schools
    - School-bound tenant isolation (including stale foreign UserRole rejection)
    - Inactive-school access denial for school-bound users & deactivation races
    - Concurrent case-insensitive session creation and renaming serialization
    - Rollback handling in activate_session() and deactivate_session()
    - Deletion checks across all 5 direct FK dependencies and IntegrityError translation
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sess_svc")

        hashed_pw = generate_password_hash("SecureSessionPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        perm = Permission.query.filter_by(name="manage_academic_sessions").first()
        if not perm:
            raise RuntimeError("Required permission 'manage_academic_sessions' is missing.")
        if not RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id, permission_id=perm.id
        ).first():
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
            db.session.flush()

        cls.sa_a = User(
            full_name="Session Super Admin Alpha",
            email="sa_alpha_sess@test.com",
            phone="08041000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="Session Super Admin Beta",
            email="sa_beta_sess@test.com",
            phone="08041000002",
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
            code_prefix="ACX-ASSA",
            code_hash=hashlib.sha256(b"ASS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-ASSB",
            code_hash=hashlib.sha256(b"ASS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="ASS School Alpha",
            email="school_a_sess@test.com",
            phone="08042000001",
            address="10 Alpha Rd",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="ASS School Beta",
            email="school_b_sess@test.com",
            phone="08042000002",
            address="20 Beta Rd",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="ASS Principal Alpha",
            email="principal_a_sess@test.com",
            phone="08043000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="ASS Principal Beta",
            email="principal_b_sess@test.com",
            phone="08043000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_stale_role = User(
            full_name="ASS Principal Beta StaleRole",
            email="principal_b_stale_sess@test.com",
            phone="08043000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a = User(
            full_name="ASS Teacher Alpha",
            email="teacher_a_sess@test.com",
            phone="08043000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.inactive_user = User(
            full_name="ASS Inactive User",
            email="inactive_sess@test.com",
            phone="08043000005",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=False,
        )
        db.session.add_all(
            [
                cls.principal_a,
                cls.principal_b,
                cls.principal_b_stale_role,
                cls.teacher_a,
                cls.inactive_user,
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
                UserRole(user_id=cls.teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.inactive_user.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            ]
        )

        # Anchor session/term/class/student for dependent deletion tests (only created on demand per test or cleaned in tearDown)
        cls.student_a = Student(
            school_id=cls.school_a.id,
            registration_number="REG/SESS/001",
            surname="Bello",
            first_name="Amina",
            gender="Female",
            date_of_birth=date(2011, 4, 12),
            is_active=True,
        )
        db.session.add(cls.student_a)
        db.session.flush()

        # Create a separate anchor session in School B for FK tests if needed, plus scratch card term anchor
        cls.anchor_sess_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 Anchor B",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=False,
        )
        db.session.add(cls.anchor_sess_b)
        db.session.flush()

        cls.anchor_term_b = AcademicTerm(
            academic_session_id=cls.anchor_sess_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=False,
        )
        cls.anchor_class_b = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.anchor_sess_b.id,
            level="JS 1",
            arm="Anchor",
        )
        db.session.add_all([cls.anchor_term_b, cls.anchor_class_b])
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_stale_role.id
        cls.teacher_a_id = cls.teacher_a.id
        cls.inactive_user_id = cls.inactive_user.id
        cls.student_a_id = cls.student_a.id
        cls.anchor_term_b_id = cls.anchor_term_b.id
        cls.anchor_class_b_id = cls.anchor_class_b.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(ScratchCard).delete(synchronize_session=False)
            db.session.query(ResultComputationRun).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).delete(synchronize_session=False)
            db.session.query(SchoolClass).filter(SchoolClass.school_id == self.school_a_id).delete(
                synchronize_session=False
            )
            sess_a_ids = [
                s.id for s in AcademicSession.query.filter_by(school_id=self.school_a_id).all()
            ]
            if sess_a_ids:
                db.session.query(AcademicTerm).filter(
                    AcademicTerm.academic_session_id.in_(sess_a_ids)
                ).delete(synchronize_session=False)
            db.session.query(AcademicSession).filter(
                AcademicSession.school_id == self.school_a_id
            ).delete(synchronize_session=False)
            school_a = db.session.get(School, self.school_a_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    # =========================================================================
    # 1. SUPER_ADMIN Ownership & School-Bound Tenant Isolation
    # =========================================================================

    def test_01_super_admin_ownership_and_tenant_isolation_across_all_methods(self):
        """
        - Owning SUPER_ADMIN can create, list, get, update, activate, deactivate, delete.
        - Non-owning SUPER_ADMIN is denied across all 7 methods.
        - Foreign school-bound user (even with stale foreign UserRole) and unauthorized
          Teacher are denied across all 7 methods.
        """
        sess = AcademicSessionService.create_session(
            self.sa_a_id, self.school_a_id, "2026/2027 Session", "2026-09-01", "2027-07-31"
        )
        self.assertEqual(len(AcademicSessionService.list_sessions(self.sa_a_id, self.school_a_id)), 1)
        self.assertEqual(AcademicSessionService.get_session(self.sa_a_id, sess.id).id, sess.id)
        updated = AcademicSessionService.update_session(self.sa_a_id, sess.id, name="2026/2027 Updated")
        self.assertEqual(updated.name, "2026/2027 Updated")
        self.assertTrue(AcademicSessionService.activate_session(self.sa_a_id, sess.id).is_active)
        self.assertFalse(AcademicSessionService.deactivate_session(self.sa_a_id, sess.id).is_active)

        for bad_actor in (self.sa_b_id, self.principal_b_id, self.principal_b_stale_id, self.teacher_a_id):
            for fn in (
                lambda u=bad_actor: AcademicSessionService.create_session(
                    u, self.school_a_id, "2029/2030 Blocked", "2029-09-01", "2030-07-31"
                ),
                lambda u=bad_actor: AcademicSessionService.list_sessions(u, self.school_a_id),
                lambda u=bad_actor: AcademicSessionService.get_session(u, sess.id),
                lambda u=bad_actor: AcademicSessionService.update_session(u, sess.id, name="Hijacked"),
                lambda u=bad_actor: AcademicSessionService.activate_session(u, sess.id),
                lambda u=bad_actor: AcademicSessionService.deactivate_session(u, sess.id),
                lambda u=bad_actor: AcademicSessionService.delete_session(u, sess.id),
            ):
                with self.assertRaises(PermissionError):
                    fn()

        self.assertTrue(AcademicSessionService.delete_session(self.sa_a_id, sess.id))

    # =========================================================================
    # 2. Inactive-School Restrictions & Concurrent Deactivation Race
    # =========================================================================

    def test_02_inactive_school_blocks_tenant_users_and_preserves_owning_super_admin(self):
        """
        Deactivated school blocks school-bound Principal A across all 7 methods (even when
        School is cached in identity map), while owning SUPER_ADMIN retains access.
        """
        sess = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2026/2027 Active", "2026-09-01", "2027-07-31"
        )
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: AcademicSessionService.create_session(
                    self.principal_a_id, self.school_a_id, "2027/2028 Blocked", "2027-09-01", "2028-07-31"
                ),
                lambda: AcademicSessionService.list_sessions(self.principal_a_id, self.school_a_id),
                lambda: AcademicSessionService.get_session(self.principal_a_id, sess.id),
                lambda: AcademicSessionService.update_session(self.principal_a_id, sess.id, name="BlockedRename"),
                lambda: AcademicSessionService.activate_session(self.principal_a_id, sess.id),
                lambda: AcademicSessionService.deactivate_session(self.principal_a_id, sess.id),
                lambda: AcademicSessionService.delete_session(self.principal_a_id, sess.id),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            # Owning SUPER_ADMIN can still manage sessions on inactive owned school
            sa_created = AcademicSessionService.create_session(
                self.sa_a_id, self.school_a_id, "2027/2028 SA Inactive", "2027-09-01", "2028-07-31"
            )
            self.assertTrue(AcademicSessionService.activate_session(self.sa_a_id, sa_created.id).is_active)
            self.assertFalse(AcademicSessionService.deactivate_session(self.sa_a_id, sa_created.id).is_active)
            self.assertTrue(AcademicSessionService.delete_session(self.sa_a_id, sa_created.id))
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        self.assertEqual(AcademicSessionService.get_session(self.principal_a_id, sess.id).id, sess.id)

    def test_03_deactivation_race_aborts_create_update_activate_deactivate_delete(self):
        """
        Verify post-lock _enforce_school_access catches deactivation committed between
        initial authorization and lock acquisition across all 5 mutating operations.
        """
        sess = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2026/2027 RaceAnchor", "2026-09-01", "2027-07-31"
        )

        def run_race(lock_method_name, operation_fn):
            entered_lock = threading.Event()
            deactivated = threading.Event()
            orig_lock = getattr(ScoreEntryControlLockService, lock_method_name)
            triggered = {"done": False}

            def wrapped_lock(school_id):
                if not triggered["done"]:
                    triggered["done"] = True
                    entered_lock.set()
                    self.assertTrue(deactivated.wait(timeout=5))
                return orig_lock(school_id)

            op_errors = []

            def op_worker():
                with self.app.app_context():
                    try:
                        operation_fn()
                    except Exception as exc:
                        op_errors.append(exc)

            def deact_worker():
                with self.app.app_context():
                    self.assertTrue(entered_lock.wait(timeout=5))
                    SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
                    deactivated.set()

            with patch.object(ScoreEntryControlLockService, lock_method_name, side_effect=wrapped_lock):
                t_op = threading.Thread(target=op_worker)
                t_deact = threading.Thread(target=deact_worker)
                t_op.start()
                t_deact.start()
                t_op.join(timeout=10)
                t_deact.join(timeout=10)

            self.assertEqual(len(op_errors), 1, f"Expected PermissionError, got {op_errors}")
            self.assertIsInstance(op_errors[0], PermissionError)
            self.assertIn("School is deactivated", str(op_errors[0]))

        run_race(
            "lock_school_exclusive",
            lambda: AcademicSessionService.create_session(
                self.principal_a_id, self.school_a_id, "2028/2029 ShouldFail", "2028-09-01", "2029-07-31"
            ),
        )
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        run_race(
            "lock_school_exclusive",
            lambda: AcademicSessionService.update_session(
                self.principal_a_id, sess.id, name="ShouldNotRename"
            ),
        )
        db.session.expire_all()
        self.assertEqual(db.session.get(AcademicSession, sess.id).name, "2026/2027 RaceAnchor")

        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            "lock_school_exclusive",
            lambda: AcademicSessionService.activate_session(self.principal_a_id, sess.id),
        )
        db.session.expire_all()
        self.assertFalse(db.session.get(AcademicSession, sess.id).is_active)

        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        AcademicSessionService.activate_session(self.principal_a_id, sess.id)
        run_race(
            "lock_school_exclusive",
            lambda: AcademicSessionService.deactivate_session(self.principal_a_id, sess.id),
        )
        db.session.expire_all()
        self.assertTrue(db.session.get(AcademicSession, sess.id).is_active)

        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        AcademicSessionService.deactivate_session(self.principal_a_id, sess.id)
        run_race(
            "lock_school_shared",
            lambda: AcademicSessionService.delete_session(self.principal_a_id, sess.id),
        )
        db.session.expire_all()
        self.assertIsNotNone(db.session.get(AcademicSession, sess.id))

    # =========================================================================
    # 3. Concurrent Case-Insensitive Session-Name Uniqueness
    # =========================================================================

    def test_04_concurrent_create_identical_case_insensitive_names_serializes(self):
        """
        Two concurrent create_session() requests with matching case-insensitive names
        ('2028/2029 Alpha' vs '2028/2029 alpha') serialize under School FOR UPDATE:
        exactly one succeeds and the other raises ValueError.
        """
        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(session_name):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = AcademicSessionService.create_session(
                        self.principal_a_id,
                        self.school_a_id,
                        session_name,
                        "2028-09-01",
                        "2029-07-31",
                    )
                    successes.append(res.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=("2028/2029 Alpha",))
        t2 = threading.Thread(target=worker, args=("2028/2029 alpha",))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already exists", str(errors[0]))

        db.session.expire_all()
        rows = AcademicSession.query.filter_by(school_id=self.school_a_id).all()
        self.assertEqual(len(rows), 1)

    def test_05_concurrent_renaming_to_same_case_insensitive_name_serializes(self):
        """
        Two concurrent update_session() calls renaming two different sessions in the same
        school to '2030/2031 Unified' and '2030/2031 unified' serialize under School FOR UPDATE:
        exactly one succeeds and one raises ValueError.
        """
        s1 = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2028/2029 Original 1", "2028-09-01", "2029-07-31"
        )
        s2 = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2029/2030 Original 2", "2029-09-01", "2030-07-31"
        )

        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(sess_id, target_name):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = AcademicSessionService.update_session(
                        self.principal_a_id, sess_id, name=target_name
                    )
                    successes.append(res.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=(s1.id, "2030/2031 Unified"))
        t2 = threading.Thread(target=worker, args=(s2.id, "2030/2031 unified"))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already exists", str(errors[0]))

    # =========================================================================
    # 4. Transaction Rollback on Failure in activate_session / deactivate_session
    # =========================================================================

    def test_06_activate_and_deactivate_roll_back_on_commit_or_flush_failure(self):
        """
        Verify activate_session() and deactivate_session() roll back cleanly if
        flush or commit raises, leaving existing database states untouched.
        """
        s1 = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2026/2027 S1", "2026-09-01", "2027-07-31"
        )
        s2 = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2027/2028 S2", "2027-09-01", "2028-07-31"
        )
        AcademicSessionService.activate_session(self.principal_a_id, s1.id)

        # Fail during flush in activate_session(s2): s1 must remain active, s2 must remain inactive
        with patch.object(db.session, "flush", side_effect=RuntimeError("Simulated flush failure")):
            with self.assertRaises(RuntimeError):
                AcademicSessionService.activate_session(self.principal_a_id, s2.id)

        db.session.expire_all()
        self.assertTrue(db.session.get(AcademicSession, s1.id).is_active)
        self.assertFalse(db.session.get(AcademicSession, s2.id).is_active)

        # Fail during commit in deactivate_session(s1): s1 must remain active
        with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated commit failure")):
            with self.assertRaises(RuntimeError):
                AcademicSessionService.deactivate_session(self.principal_a_id, s1.id)

        db.session.expire_all()
        self.assertTrue(db.session.get(AcademicSession, s1.id).is_active)

    # =========================================================================
    # 5. Deletion Integrity Across Every Actual FK Dependency
    # =========================================================================

    def test_07_delete_session_rejects_every_actual_dependent_record_type(self):
        """
        Verify delete_session() protects against all 5 direct FK dependencies:
        AcademicTerm, StudentEnrollment, SchoolClass, ResultComputationRun, and ScratchCard.
        """
        # 1. AcademicTerm dependency
        s_term = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2026/2027 TermDep", "2026-09-01", "2027-07-31"
        )
        term = AcademicTerm(
            academic_session_id=s_term.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=False,
        )
        db.session.add(term)
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_t:
            AcademicSessionService.delete_session(self.principal_a_id, s_term.id)
        self.assertIn("academic terms", str(ctx_t.exception))

        # 2. StudentEnrollment dependency
        s_enr = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2027/2028 EnrDep", "2027-09-01", "2028-07-31"
        )
        enr = StudentEnrollment(
            student_id=self.student_a_id,
            academic_session_id=s_enr.id,
            enrollment_date=date(2027, 9, 1),
            status="active",
        )
        db.session.add(enr)
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_e:
            AcademicSessionService.delete_session(self.principal_a_id, s_enr.id)
        self.assertIn("student enrollments", str(ctx_e.exception))

        # 3. SchoolClass dependency
        s_cls = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2028/2029 ClsDep", "2028-09-01", "2029-07-31"
        )
        sc = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=s_cls.id,
            level="JS 1",
            arm="Dep",
        )
        db.session.add(sc)
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_c:
            AcademicSessionService.delete_session(self.principal_a_id, s_cls.id)
        self.assertIn("school classes", str(ctx_c.exception))

        # 4. ResultComputationRun dependency (referencing s_run directly on academic_session_id)
        s_run = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2029/2030 RunDep", "2029-09-01", "2030-07-31"
        )
        run = ResultComputationRun(
            school_id=self.school_a_id,
            academic_session_id=s_run.id,
            academic_term_id=term.id,
            school_class_id=sc.id,
            computation_version=1,
            divisor=1,
            student_count=0,
            computed_by=self.principal_a_id,
            is_active=True,
            status=ResultComputationRun.STATUS_COMPUTED,
        )
        db.session.add(run)
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_r:
            AcademicSessionService.delete_session(self.principal_a_id, s_run.id)
        self.assertIn("result computation runs", str(ctx_r.exception))

        # 5. ScratchCard dependency (referencing s_card directly on academic_session_id)
        s_card = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2030/2031 CardDep", "2030-09-01", "2031-07-31"
        )
        card = ScratchCard(
            school_id=self.school_a_id,
            student_id=self.student_a_id,
            school_class_id=sc.id,
            academic_session_id=s_card.id,
            academic_term_id=term.id,
            pin="123456789012",
            pin_fingerprint=hashlib.sha256(b"SESS_DEP_PIN").hexdigest(),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.principal_a_id,
        )
        db.session.add(card)
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_sc:
            AcademicSessionService.delete_session(self.principal_a_id, s_card.id)
        self.assertIn("scratch cards", str(ctx_sc.exception))

    def test_08_fk_violation_translation_and_unrelated_integrity_error_preservation(self):
        """
        Verify _is_dependent_fk_violation recognizes all 6 DEPENDENT_FK_CONSTRAINTS (including
        scratch_cards_academic_session_id_fkey), translates commit-time FK IntegrityError into ValueError,
        and re-raises unrelated IntegrityErrors untouched.
        """
        class FakeDiag:
            def __init__(self, sqlstate, constraint_name):
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name

        class FakeOrig:
            def __init__(self, sqlstate, constraint_name):
                self.pgcode = sqlstate
                self.diag = FakeDiag(sqlstate, constraint_name)

        for fk_name in AcademicSessionService.DEPENDENT_FK_CONSTRAINTS:
            err = IntegrityError("DELETE", {}, FakeOrig("23503", fk_name))
            self.assertTrue(AcademicSessionService._is_dependent_fk_violation(err))

        unrelated_fk = IntegrityError("DELETE", {}, FakeOrig("23503", "some_other_table_fkey"))
        self.assertFalse(AcademicSessionService._is_dependent_fk_violation(unrelated_fk))

        unique_err = IntegrityError("DELETE", {}, FakeOrig("23505", AcademicSessionService.DEPENDENT_FK_CONSTRAINTS[0]))
        self.assertFalse(AcademicSessionService._is_dependent_fk_violation(unique_err))

        sess = AcademicSessionService.create_session(
            self.principal_a_id, self.school_a_id, "2031/2032 FKCommit", "2031-09-01", "2032-07-31"
        )
        fk_exc = IntegrityError("DELETE", {}, FakeOrig("23503", "scratch_cards_academic_session_id_fkey"))
        with patch.object(db.session, "commit", side_effect=fk_exc):
            with self.assertRaises(ValueError) as ctx_fk:
                AcademicSessionService.delete_session(self.principal_a_id, sess.id)
            self.assertIn("dependent records exist", str(ctx_fk.exception))

        other_exc = IntegrityError("DELETE", {}, FakeOrig("23505", "unrelated_unique_idx"))
        with patch.object(db.session, "commit", side_effect=other_exc):
            with self.assertRaises(IntegrityError):
                AcademicSessionService.delete_session(self.principal_a_id, sess.id)
