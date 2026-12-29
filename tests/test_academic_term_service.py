import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.student_enrollment import StudentEnrollment
from app.models.student import Student
from app.models.student_term_placement import StudentTermPlacement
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
