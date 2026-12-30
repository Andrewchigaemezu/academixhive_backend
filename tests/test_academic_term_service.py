import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.scratch_card import ScratchCard
from app.models.student_enrollment import StudentEnrollment
from app.models.student import Student
from app.models.student_psychomotor_evaluation import StudentPsychomotorEvaluation
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.term_service import AcademicTermService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestAcademicTermService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for AcademicTermService.
    Covers:
    - Platform SUPER_ADMIN ownership and cross-admin denial across all 7 methods
    - School-bound tenant isolation, stale foreign UserRole rejection, invalid callers
    - Inactive school restrictions and concurrent deactivation races
    - Canonical lock ordering: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE)
    - Post-lock session.school_id and term.academic_session_id mutation rejection
    - Preserved term numbering (1..3), case-insensitive uniqueness, single active term concurrency, and delete protection
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_ats")

        hashed_pw = generate_password_hash("SecureATSPassword123!")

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
            full_name="ATS Super Admin Alpha",
            email="sa_alpha_at@test.com",
            phone="08041000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="ATS Super Admin Beta",
            email="sa_beta_at@test.com",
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
            code_prefix="ACX-ATS1",
            code_hash=hashlib.sha256(b"AT_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-ATS2",
            code_hash=hashlib.sha256(b"AT_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="ATS School Alpha",
            email="school_a_at@test.com",
            phone="08042000001",
            address="10 Term Crescent",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="ATS School Beta",
            email="school_b_at@test.com",
            phone="08042000002",
            address="20 Term Crescent",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="ATS Principal Alpha",
            email="principal_a_at@test.com",
            phone="08043000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="ATS Principal Beta",
            email="principal_b_at@test.com",
            phone="08043000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_stale = User(
            full_name="ATS Principal Beta StaleRole",
            email="principal_b_stale_at@test.com",
            phone="08043000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a = User(
            full_name="ATS Teacher Alpha",
            email="teacher_a_at@test.com",
            phone="08043000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all(
            [cls.principal_a, cls.principal_b, cls.principal_b_stale, cls.teacher_a]
        )
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                UserRole(user_id=cls.principal_b_stale.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            ]
        )

        cls.sess_a1 = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 ATS Session A1",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        cls.sess_a2 = AcademicSession(
            school_id=cls.school_a.id,
            name="2027/2028 ATS Session A2",
            start_date=date(2027, 9, 1),
            end_date=date(2028, 7, 31),
            is_active=False,
        )
        cls.sess_b1 = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 ATS Session B1",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.sess_a1, cls.sess_a2, cls.sess_b1])
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_stale.id
        cls.teacher_a_id = cls.teacher_a.id
        cls.sess_a1_id = cls.sess_a1.id
        cls.sess_a2_id = cls.sess_a2.id
        cls.sess_b1_id = cls.sess_b1.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(ScratchCard).delete(synchronize_session=False)
            db.session.query(StudentPsychomotorEvaluation).delete(synchronize_session=False)
            db.session.query(FormTeacherAssignment).delete(synchronize_session=False)
            db.session.query(SubjectTeacherAssignment).delete(synchronize_session=False)
            db.session.query(ClassSubjectOffering).delete(synchronize_session=False)
            db.session.query(ResultComputationRun).delete(synchronize_session=False)
            db.session.query(ScoreEntrySuspension).delete(synchronize_session=False)
            db.session.query(StudentTermPlacement).delete(synchronize_session=False)
            db.session.query(StudentEnrollment).delete(synchronize_session=False)
            db.session.query(Student).delete(synchronize_session=False)
            db.session.query(SchoolClass).delete(synchronize_session=False)
            db.session.query(AcademicTerm).delete(synchronize_session=False)
            for sess_id in (self.sess_a1_id, self.sess_a2_id):
                sess = db.session.get(AcademicSession, sess_id)
                if sess and sess.school_id != self.school_a_id:
                    sess.school_id = self.school_a_id
            sc_a = db.session.get(School, self.school_a_id)
            if sc_a and not sc_a.is_active:
                sc_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise

    def test_01_authoritative_school_authorization_and_tenant_isolation(self):
        """
        - Owning SUPER_ADMIN (sa_a) succeeds across create/list/get/update/activate/deactivate/delete.
        - Non-owning SUPER_ADMIN (sa_b), foreign Principal B, stale-role Principal B, and Teacher A are denied.
        - Invalid callers (None, booleans, non-positive IDs) are rejected with ValueError.
        """
        term = AcademicTermService.create_term(
            self.sa_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
        )
        self.assertFalse(term.is_active)
        self.assertEqual([t.id for t in AcademicTermService.list_terms(self.sa_a_id, self.sess_a1_id)], [term.id])
        self.assertEqual(AcademicTermService.get_term(self.sa_a_id, term.id).id, term.id)

        for bad_actor in (self.sa_b_id, self.principal_b_id, self.principal_b_stale_id, self.teacher_a_id):
            for fn in (
                lambda u=bad_actor: AcademicTermService.create_term(
                    u, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
                ),
                lambda u=bad_actor: AcademicTermService.list_terms(u, self.sess_a1_id),
                lambda u=bad_actor: AcademicTermService.get_term(u, term.id),
                lambda u=bad_actor: AcademicTermService.update_term(u, term.id, name="Hijacked"),
                lambda u=bad_actor: AcademicTermService.activate_term(u, term.id),
                lambda u=bad_actor: AcademicTermService.deactivate_term(u, term.id),
                lambda u=bad_actor: AcademicTermService.delete_term(u, term.id),
            ):
                with self.assertRaises(PermissionError):
                    fn()

        for bad_caller in (None, True, False, 0, -3):
            with self.assertRaises(ValueError):
                AcademicTermService.list_terms(bad_caller, self.sess_a1_id)

        self.assertTrue(AcademicTermService.delete_term(self.sa_a_id, term.id))

    def test_02_inactive_school_blocks_tenant_users_and_deactivation_races_abort_writes(self):
        """
        - Inactive School A blocks Principal A across all 7 AcademicTermService methods
          (including stale identity map), while owning SUPER_ADMIN retains full access.
        - Concurrent SchoolService.deactivate_school() between pre-lock auth and lock_school_shared
          aborts create, update, activate, deactivate, and delete with PermissionError.
        """
        term = AcademicTermService.create_term(
            self.principal_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
        )
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: AcademicTermService.create_term(
                    self.principal_a_id, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
                ),
                lambda: AcademicTermService.list_terms(self.principal_a_id, self.sess_a1_id),
                lambda: AcademicTermService.get_term(self.principal_a_id, term.id),
                lambda: AcademicTermService.update_term(self.principal_a_id, term.id, name="Blocked"),
                lambda: AcademicTermService.activate_term(self.principal_a_id, term.id),
                lambda: AcademicTermService.deactivate_term(self.principal_a_id, term.id),
                lambda: AcademicTermService.delete_term(self.principal_a_id, term.id),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            self.assertTrue(AcademicTermService.activate_term(self.sa_a_id, term.id).is_active)
            self.assertFalse(AcademicTermService.deactivate_term(self.sa_a_id, term.id).is_active)
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        def run_race(op_fn):
            entered = threading.Event()
            deactivated = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            flag = {"once": False}

            def hook_lock(school_id):
                if not flag["once"]:
                    flag["once"] = True
                    entered.set()
                    self.assertTrue(deactivated.wait(timeout=5))
                return orig_lock(school_id)

            errs = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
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
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        run_race(
            lambda: AcademicTermService.create_term(
                self.principal_a_id, self.sess_a1_id, "Race Term", 2, "2027-01-05", "2027-04-10"
            )
        )
        run_race(lambda: AcademicTermService.update_term(self.principal_a_id, term.id, name="Race Upd"))
        run_race(lambda: AcademicTermService.activate_term(self.principal_a_id, term.id))
        run_race(lambda: AcademicTermService.deactivate_term(self.principal_a_id, term.id))
        run_race(lambda: AcademicTermService.delete_term(self.principal_a_id, term.id))

    def test_03_post_lock_session_and_term_parent_revalidation_and_lock_order(self):
        """
        - Verifies lock order: School (FOR SHARE) -> AcademicSession (FOR UPDATE) -> AcademicTerm (FOR UPDATE).
        - If AcademicSession.school_id changes before acquiring locks, create/update/activate/deactivate/delete abort.
        - If AcademicTerm.academic_session_id changes to another session before acquiring locks,
          update/activate/deactivate/delete abort rather than using stale authorization context.
        """
        term = AcademicTermService.create_term(
            self.principal_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
        )

        # Verify lock order using call hooks
        events = []
        orig_school_lock = ScoreEntryControlLockService.lock_school_shared
        orig_sess_lock = AcademicTermService._lock_session
        orig_term_lock = AcademicTermService._lock_term_in_session

        def rec_school(school_id):
            events.append("School")
            return orig_school_lock(school_id)

        def rec_sess(session_id, school_id=None):
            events.append("AcademicSession")
            return orig_sess_lock(session_id, school_id=school_id)

        def rec_term(term_id, session_id):
            events.append("AcademicTerm")
            return orig_term_lock(term_id, session_id)

        with (
            patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=rec_school),
            patch.object(AcademicTermService, "_lock_session", side_effect=rec_sess),
            patch.object(AcademicTermService, "_lock_term_in_session", side_effect=rec_term),
        ):
            events.clear()
            t2 = AcademicTermService.create_term(
                self.principal_a_id, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
            )
            self.assertEqual(events, ["School", "AcademicSession"])

            events.clear()
            AcademicTermService.update_term(self.principal_a_id, t2.id, name="Term Two")
            self.assertEqual(events, ["School", "AcademicSession", "AcademicTerm"])

            events.clear()
            AcademicTermService.deactivate_term(self.principal_a_id, t2.id)
            self.assertEqual(events, ["School", "AcademicSession", "AcademicTerm"])

            events.clear()
            AcademicTermService.delete_term(self.principal_a_id, t2.id)
            self.assertEqual(events, ["School", "AcademicSession", "AcademicTerm"])

        # Parent AcademicSession (inactive sess_a2) moved to School B concurrently during term mutations
        term_a2 = AcademicTermService.create_term(
            self.principal_a_id, self.sess_a2_id, "First Term A2", 1, "2027-09-01", "2027-12-15"
        )

        def run_session_school_move_race(op_fn):
            entered = threading.Event()
            moved = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            flag = {"once": False}

            def hook_lock(school_id):
                if not flag["once"]:
                    flag["once"] = True
                    entered.set()
                    self.assertTrue(moved.wait(timeout=5))
                return orig_lock(school_id)

            errs = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
                def w_op():
                    with self.app.app_context():
                        try:
                            op_fn()
                        except Exception as exc:
                            errs.append(exc)

                def w_move():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.execute(
                            text("UPDATE academic_sessions SET school_id = :sb WHERE id = :sid"),
                            {"sb": self.school_b_id, "sid": self.sess_a2_id},
                        )
                        db.session.commit()
                        moved.set()

                th1 = threading.Thread(target=w_op)
                th2 = threading.Thread(target=w_move)
                th1.start()
                th2.start()
                th1.join(timeout=10)
                th2.join(timeout=10)

            db.session.execute(
                text("UPDATE academic_sessions SET school_id = :sa WHERE id = :sid"),
                {"sa": self.school_a_id, "sid": self.sess_a2_id},
            )
            db.session.commit()

            self.assertEqual(len(errs), 1)
            self.assertIsInstance(errs[0], ValueError)
            self.assertIn("does not belong to the authorized school", str(errs[0]))

        run_session_school_move_race(
            lambda: AcademicTermService.create_term(
                self.principal_a_id, self.sess_a2_id, "Third Term", 3, "2028-04-20", "2028-07-20"
            )
        )
        run_session_school_move_race(
            lambda: AcademicTermService.update_term(self.principal_a_id, term_a2.id, name="Moved Session")
        )
        run_session_school_move_race(lambda: AcademicTermService.activate_term(self.principal_a_id, term_a2.id))
        run_session_school_move_race(lambda: AcademicTermService.deactivate_term(self.principal_a_id, term_a2.id))
        run_session_school_move_race(lambda: AcademicTermService.delete_term(self.principal_a_id, term_a2.id))

        # Term reparented from sess_a1 to sess_b1 concurrently during activate/update/deactivate/delete
        def run_term_reparent_race(op_fn):
            entered = threading.Event()
            moved = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            flag = {"once": False}

            def hook_lock(school_id):
                if not flag["once"]:
                    flag["once"] = True
                    entered.set()
                    self.assertTrue(moved.wait(timeout=5))
                return orig_lock(school_id)

            errs = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
                def w_op():
                    with self.app.app_context():
                        try:
                            op_fn()
                        except Exception as exc:
                            errs.append(exc)

                def w_reparent():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.execute(
                            text("UPDATE academic_terms SET academic_session_id = :sb1 WHERE id = :tid"),
                            {"sb1": self.sess_b1_id, "tid": term.id},
                        )
                        db.session.commit()
                        moved.set()

                th1 = threading.Thread(target=w_op)
                th2 = threading.Thread(target=w_reparent)
                th1.start()
                th2.start()
                th1.join(timeout=10)
                th2.join(timeout=10)

            db.session.execute(
                text("UPDATE academic_terms SET academic_session_id = :sa1 WHERE id = :tid"),
                {"sa1": self.sess_a1_id, "tid": term.id},
            )
            db.session.commit()

            self.assertEqual(len(errs), 1)
            self.assertIsInstance(errs[0], ValueError)
            self.assertIn("no longer belongs to the authorized academic session", str(errs[0]))

        run_term_reparent_race(lambda: AcademicTermService.update_term(self.principal_a_id, term.id, name="Reparented"))
        run_term_reparent_race(lambda: AcademicTermService.activate_term(self.principal_a_id, term.id))
        run_term_reparent_race(lambda: AcademicTermService.deactivate_term(self.principal_a_id, term.id))
        run_term_reparent_race(lambda: AcademicTermService.delete_term(self.principal_a_id, term.id))

    def test_04_preserved_term_validation_concurrent_activation_and_dependency_protection(self):
        """
        Verify existing business invariants are preserved:
        - Case-insensitive name uniqueness and term number 1..3 validation
        - Concurrent activate_term preserves single active term per session
        - delete_term blocks deletion when StudentTermPlacement exists
        """
        t1 = AcademicTermService.create_term(
            self.principal_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
        )
        t2 = AcademicTermService.create_term(
            self.principal_a_id, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
        )

        with self.assertRaises(ValueError):
            AcademicTermService.create_term(
                self.principal_a_id, self.sess_a1_id, "first term", 3, "2027-04-15", "2027-07-01"
            )
        with self.assertRaises(ValueError):
            AcademicTermService.create_term(
                self.principal_a_id, self.sess_a1_id, "Fourth Term", 4, "2027-04-15", "2027-07-01"
            )

        barrier = threading.Barrier(2)
        errs = []

        def w_act(tid):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    AcademicTermService.activate_term(self.principal_a_id, tid)
                except Exception as exc:
                    errs.append(exc)
                finally:
                    db.session.remove()

        th1 = threading.Thread(target=w_act, args=(t1.id,))
        th2 = threading.Thread(target=w_act, args=(t2.id,))
        th1.start()
        th2.start()
        th1.join(timeout=10)
        th2.join(timeout=10)

        self.assertEqual(errs, [])
        active_count = AcademicTerm.query.filter_by(academic_session_id=self.sess_a1_id, is_active=True).count()
        self.assertEqual(active_count, 1)

        # Dependency protection on delete_term
        sc = SchoolClass(school_id=self.school_a_id, academic_session_id=self.sess_a1_id, level="JS 1", arm="A")
        st = Student(
            school_id=self.school_a_id,
            registration_number="REG/ATS/001",
            surname="Obi",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2012, 1, 1),
            is_active=True,
        )
        db.session.add_all([sc, st])
        db.session.flush()
        enr = StudentEnrollment(
            student_id=st.id,
            academic_session_id=self.sess_a1_id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        db.session.add(enr)
        db.session.flush()
        db.session.add(
            StudentTermPlacement(
                student_enrollment_id=enr.id,
                academic_term_id=t1.id,
                school_class_id=sc.id,
                placement_date=date(2026, 9, 1),
                is_current=True,
            )
        )
        db.session.commit()

        with self.assertRaises(ValueError) as ctx_del:
            AcademicTermService.delete_term(self.principal_a_id, t1.id)
        self.assertIn("student term placements", str(ctx_del.exception))

    def test_08_delete_term_rejects_scratch_card_dependency(self):
        """AcademicTermService.delete_term rejects deletion when ScratchCard references the term."""
        from app.models.scratch_card import ScratchCard
        from app.services.result.scratch_card_service import ScratchCardService

        t_sc = AcademicTermService.create_term(
            calling_user=self.principal_a_id,
            academic_session_id=self.sess_a1_id,
            name="Scratch Card Term",
            term_number=3,
            start_date="2027-04-20",
            end_date="2027-07-15",
        )
        sc = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=self.sess_a1_id,
            level="JS 2",
            arm="SC",
        )
        st = Student(
            school_id=self.school_a_id,
            registration_number="TERM-SC-001",
            surname="Card",
            first_name="Holder",
            gender="Female",
            date_of_birth=date(2012, 2, 2),
            is_active=True,
        )
        db.session.add_all([sc, st])
        db.session.flush()
        card = ScratchCard(
            school_id=self.school_a_id,
            student_id=st.id,
            school_class_id=sc.id,
            academic_session_id=self.sess_a1_id,
            academic_term_id=t_sc.id,
            pin="012345678901",
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint("012345678901"),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.admin_user_id if hasattr(self, "admin_user_id") else self.principal_a_id,
        )
        db.session.add(card)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            AcademicTermService.delete_term(self.principal_a_id, t_sc.id)
        self.assertIn("scratch cards", str(ctx.exception))

    def test_09_in_transaction_caller_deactivation_and_permission_revocation(self):
        """
        Simulates concurrent caller deactivation and manage_academic_sessions
        permission revocation occurring right as each write method acquires
        the School FOR SHARE lock, verifying post-lock revalidation rejects all 5
        write operations and rolls back without mutating terms.
        """
        hashed_pw = generate_password_hash("SecureTempATS123!")
        orig_lock_shared = ScoreEntryControlLockService.lock_school_shared

        def _create_temp_principal(email_tag: str, phone: str):
            temp_user = User(
                full_name=f"ATS Temp Principal {email_tag}",
                email=f"ats_temp_{email_tag}@test.com",
                phone=phone,
                school_id=self.school_a_id,
                password_hash=hashed_pw,
                is_active=True,
            )
            db.session.add(temp_user)
            db.session.flush()
            ur = UserRole(
                user_id=temp_user.id,
                role_id=self.role_principal.id,
                school_id=self.school_a_id,
            )
            db.session.add(ur)
            db.session.commit()
            return temp_user.id, ur.id

        for scenario in ("deactivated", "revoked"):
            # Prepare deterministic terms for update, activate, deactivate, delete
            t_update = AcademicTermService.create_term(
                self.sa_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
            )
            t_activate = AcademicTermService.create_term(
                self.sa_a_id, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
            )
            t_deactivate = AcademicTermService.create_term(
                self.sa_a_id, self.sess_a2_id, "First Term", 1, "2027-09-01", "2027-12-15"
            )
            AcademicTermService.activate_term(self.sa_a_id, t_deactivate.id)

            operations = (
                (
                    "create_term",
                    lambda uid: AcademicTermService.create_term(
                        uid, self.sess_a1_id, "Third Term", 3, "2027-04-20", "2027-07-20"
                    ),
                ),
                (
                    "update_term",
                    lambda uid, tid=t_update.id: AcademicTermService.update_term(
                        uid, tid, name="Renamed Before Commit"
                    ),
                ),
                (
                    "activate_term",
                    lambda uid, tid=t_activate.id: AcademicTermService.activate_term(uid, tid),
                ),
                (
                    "deactivate_term",
                    lambda uid, tid=t_deactivate.id: AcademicTermService.deactivate_term(uid, tid),
                ),
                (
                    "delete_term",
                    lambda uid, tid=t_update.id: AcademicTermService.delete_term(uid, tid),
                ),
            )

            for idx, (op_name, op_fn) in enumerate(operations):
                temp_uid, temp_ur_id = _create_temp_principal(
                    f"{scenario}_{idx}",
                    f"0804999{idx:02d}{1 if scenario == 'deactivated' else 2}",
                )

                def _mutate_during_lock(school_id, target_uid=temp_uid, target_ur_id=temp_ur_id):
                    locked = orig_lock_shared(school_id)
                    with db.engine.begin() as conn:
                        if scenario == "deactivated":
                            conn.execute(
                                text("UPDATE users SET is_active = FALSE WHERE id = :uid"),
                                {"uid": target_uid},
                            )
                        else:
                            conn.execute(
                                text("DELETE FROM user_roles WHERE id = :urid"),
                                {"urid": target_ur_id},
                            )
                    return locked

                expected_exc = ValueError if scenario == "deactivated" else PermissionError
                try:
                    with self.subTest(scenario=scenario, op=op_name):
                        with patch.object(
                            ScoreEntryControlLockService,
                            "lock_school_shared",
                            side_effect=_mutate_during_lock,
                        ):
                            with self.assertRaises(expected_exc):
                                op_fn(temp_uid)

                        db.session.rollback()
                        refreshed_update = db.session.get(AcademicTerm, t_update.id, populate_existing=True)
                        self.assertIsNotNone(refreshed_update)
                        self.assertEqual(refreshed_update.name, "First Term")
                        refreshed_act = db.session.get(AcademicTerm, t_activate.id, populate_existing=True)
                        self.assertFalse(refreshed_act.is_active)
                        refreshed_deact = db.session.get(AcademicTerm, t_deactivate.id, populate_existing=True)
                        self.assertTrue(refreshed_deact.is_active)
                        self.assertIsNone(
                            AcademicTerm.query.filter_by(
                                academic_session_id=self.sess_a1_id,
                                term_number=3,
                            ).first()
                        )
                finally:
                    db.session.rollback()
                    UserRole.query.filter_by(user_id=temp_uid).delete(synchronize_session=False)
                    User.query.filter_by(id=temp_uid).delete(synchronize_session=False)
                    db.session.commit()

            AcademicTerm.query.filter(
                AcademicTerm.id.in_([t_update.id, t_activate.id, t_deactivate.id])
            ).delete(synchronize_session=False)
            db.session.commit()

    def test_10_delete_term_rejects_all_remaining_dependencies_and_reraises_unrelated_integrity_error(self):
        """
        Verifies explicit dependency rejection across StudentPsychomotorEvaluation,
        FormTeacherAssignment, SubjectTeacherAssignment, ClassSubjectOffering,
        ResultComputationRun, and ScoreEntrySuspension, clean deletion once
        removed, and that unrelated IntegrityErrors are re-raised instead of
        being masked as dependency conflicts.
        """
        sc = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=self.sess_a1_id,
            level="SS1",
            arm="DepAudit",
        )
        subj = Subject(school_id=self.school_a_id, name="Further Maths ATS", code="FMATS")
        skill = PsychomotorSkill(school_id=self.school_a_id, name="Handwriting ATS", is_active=True)
        st = Student(
            school_id=self.school_a_id,
            registration_number="REG-ATS-DEP-001",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2010, 4, 15),
            is_active=True,
        )
        db.session.add_all([sc, subj, skill, st])
        db.session.flush()

        term = AcademicTermService.create_term(
            self.sa_a_id, self.sess_a1_id, "First Term", 1, "2026-09-01", "2026-12-15"
        )

        try:
            # 1. StudentPsychomotorEvaluation
            eval_row = StudentPsychomotorEvaluation(
                school_id=self.school_a_id,
                student_id=st.id,
                academic_term_id=term.id,
                school_class_id=sc.id,
                psychomotor_skill_id=skill.id,
                rating=4,
                entered_by=self.teacher_a_id,
            )
            db.session.add(eval_row)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("student psychomotor evaluations", str(ctx.exception))
            db.session.delete(eval_row)
            db.session.commit()

            # 2. FormTeacherAssignment
            fta = FormTeacherAssignment(
                teacher_id=self.teacher_a_id,
                school_class_id=sc.id,
                academic_term_id=term.id,
                is_portfolio=True,
                is_active=True,
            )
            db.session.add(fta)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("form teacher assignments", str(ctx.exception))
            db.session.delete(fta)
            db.session.commit()

            # 3. SubjectTeacherAssignment
            sta = SubjectTeacherAssignment(
                teacher_id=self.teacher_a_id,
                subject_id=subj.id,
                school_class_id=sc.id,
                academic_term_id=term.id,
                is_active=True,
            )
            db.session.add(sta)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("subject teacher assignments", str(ctx.exception))
            db.session.delete(sta)
            db.session.commit()

            # 4. ClassSubjectOffering
            cso = ClassSubjectOffering(
                school_class_id=sc.id,
                subject_id=subj.id,
                academic_term_id=term.id,
                display_order=1,
                is_active=True,
            )
            db.session.add(cso)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("class subject offerings", str(ctx.exception))
            db.session.delete(cso)
            db.session.commit()

            # 5. ResultComputationRun
            rcr = ResultComputationRun(
                school_id=self.school_a_id,
                academic_session_id=self.sess_a1_id,
                academic_term_id=term.id,
                school_class_id=sc.id,
                computation_version=1,
                divisor=5,
                student_count=0,
                computed_by=self.principal_a_id,
                status=ResultComputationRun.STATUS_COMPUTED,
                is_active=True,
            )
            db.session.add(rcr)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("result computation runs", str(ctx.exception))
            db.session.delete(rcr)
            db.session.commit()

            # 6. ScoreEntrySuspension
            ses = ScoreEntrySuspension(
                school_id=self.school_a_id,
                scope=ScoreEntrySuspension.SCOPE_CLASS_TERM,
                school_class_id=sc.id,
                academic_term_id=term.id,
                is_active=True,
                suspended_by=self.principal_a_id,
            )
            db.session.add(ses)
            db.session.commit()
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.delete_term(self.sa_a_id, term.id)
            self.assertIn("score entry suspensions", str(ctx.exception))
            db.session.delete(ses)
            db.session.commit()

            # 7. Unrelated IntegrityError (non-23503) must propagate rather than turn into dependency ValueError
            class _FakeDiag:
                sqlstate = "23505"
                constraint_name = "uq_unrelated_constraint"

            class _FakeOrig(Exception):
                pgcode = "23505"
                diag = _FakeDiag()

            unrelated_err = IntegrityError("DELETE FROM academic_terms", {}, _FakeOrig("duplicate key"))
            with patch.object(db.session, "commit", side_effect=unrelated_err):
                with self.assertRaises(IntegrityError):
                    AcademicTermService.delete_term(self.sa_a_id, term.id)

            db.session.rollback()
            self.assertTrue(AcademicTermService.delete_term(self.sa_a_id, term.id))
            self.assertIsNone(db.session.get(AcademicTerm, term.id, populate_existing=True))
        finally:
            db.session.rollback()
            StudentPsychomotorEvaluation.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            FormTeacherAssignment.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            SubjectTeacherAssignment.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            ClassSubjectOffering.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            ResultComputationRun.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            ScoreEntrySuspension.query.filter_by(academic_term_id=term.id).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=term.id).delete(synchronize_session=False)
            SchoolClass.query.filter_by(id=sc.id).delete(synchronize_session=False)
            Subject.query.filter_by(id=subj.id).delete(synchronize_session=False)
            PsychomotorSkill.query.filter_by(id=skill.id).delete(synchronize_session=False)
            Student.query.filter_by(id=st.id).delete(synchronize_session=False)
            db.session.commit()

    def test_11_duplicate_name_precheck_matches_trimmed_existing_db_names(self):
        """
        If an existing database record in academic_terms stores surrounding whitespace
        (e.g. '  First Term  '), both create_term() and update_term() prechecks match it
        case-insensitively via func.lower(func.btrim(AcademicTerm.name)) and raise
        clear ValueError duplicates.
        """
        raw_term = AcademicTerm(
            academic_session_id=self.sess_a1_id,
            name="  First Term  ",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=False,
        )
        second_term = AcademicTermService.create_term(
            self.sa_a_id, self.sess_a1_id, "Second Term", 2, "2027-01-05", "2027-04-10"
        )
        db.session.add(raw_term)
        db.session.commit()

        with self.assertRaises(ValueError) as create_ctx:
            AcademicTermService.create_term(
                self.sa_a_id, self.sess_a1_id, "first term", 3, "2027-04-20", "2027-07-20"
            )
        self.assertIn("already exists for this academic session", str(create_ctx.exception))

        with self.assertRaises(ValueError) as update_ctx:
            AcademicTermService.update_term(self.sa_a_id, second_term.id, name="FIRST TERM")
        self.assertIn("already exists for this academic session", str(update_ctx.exception))
