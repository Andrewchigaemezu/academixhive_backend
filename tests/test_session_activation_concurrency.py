import hashlib
import threading
import time
import unittest
from datetime import date, datetime, timezone
from werkzeug.security import generate_password_hash

from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema, copy_reference_rbac_tables

from app.models.academic_session import AcademicSession
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.session_service import AcademicSessionService


class TestSessionActivationConcurrency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sess_conc")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure SUPER_ADMIN has manage_academic_sessions assigned
        perm_sessions = Permission.query.filter_by(name="manage_academic_sessions").first()
        if not perm_sessions:
            raise RuntimeError("Required permission 'manage_academic_sessions' is missing from test database.")
        rp = RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id,
            permission_id=perm_sessions.id,
        ).first()
        if not rp:
            db.session.add(RolePermission(
                role_id=cls.role_super_admin.id,
                permission_id=perm_sessions.id,
            ))
            db.session.commit()

        # Ensure partial unique index exists for testing unique constraint compatibility
        inspector = inspect(db.engine)
        existing_indexes = {
            idx.get("name")
            for idx in (inspector.get_indexes("academic_sessions") or [])
            if idx.get("name")
        }
        cls.created_index_in_test = False
        if "uq_academic_session_one_active_per_school" not in existing_indexes:
            db.session.execute(text("""
                CREATE UNIQUE INDEX uq_academic_session_one_active_per_school
                ON academic_sessions (school_id)
                WHERE is_active = TRUE;
            """))
            db.session.commit()
            cls.created_index_in_test = True

        cls.created_school_ids = []
        cls.created_user_ids = []
        cls.created_session_ids = []

        # 2. Create SUPER_ADMIN first, then single-use access codes and test schools
        cls.user_super_admin = User(
            full_name="Concurrency Super Admin",
            email="superadmin_conc@test.com",
            phone="08059999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-SESSA",
            code_hash=hashlib.sha256(b"SESS_CONC_SCHOOL_A").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-SESSB",
            code_hash=hashlib.sha256(b"SESS_CONC_SCHOOL_B").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Session Concurrency School A",
            email="session_conc_a@test.com",
            phone="08051111111",
            address="1 Concurrency Way A",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Session Concurrency School B",
            email="session_conc_b@test.com",
            phone="08052222222",
            address="2 Concurrency Way B",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # PRINCIPAL for School A
        cls.user_principal_a = User(
            full_name="Concurrency Principal School A",
            email="principal_a_conc@test.com",
            phone="08059999002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # TEACHER for School A (unauthorized)
        cls.user_teacher_a = User(
            full_name="Concurrency Teacher School A",
            email="teacher_a_conc@test.com",
            phone="08059999003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # 4. Create Academic Sessions in School A and School B
        cls.session_a1 = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 Session A1",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 20),
            is_active=False,
        )
        cls.session_a2 = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 Session A2",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 20),
            is_active=False,
        )
        cls.session_b1 = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 Session B1",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 20),
            is_active=False,
        )
        cls.session_b2 = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 Session B2",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 20),
            is_active=False,
        )
        db.session.add_all([cls.session_a1, cls.session_a2, cls.session_b1, cls.session_b2])
        db.session.commit()

        cls.created_session_ids = [
            cls.session_a1.id,
            cls.session_a2.id,
            cls.session_b1.id,
            cls.session_b2.id,
        ]

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.rollback()
            if cls.created_session_ids:
                AcademicSession.query.filter(AcademicSession.id.in_(cls.created_session_ids)).delete(synchronize_session=False)

            if cls.created_user_ids:
                UserRole.query.filter(UserRole.user_id.in_(cls.created_user_ids)).delete(synchronize_session=False)
                User.query.filter(User.id.in_(cls.created_user_ids)).delete(synchronize_session=False)

            if cls.created_school_ids:
                School.query.filter(School.id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            db.session.commit()

            if getattr(cls, "created_index_in_test", False):
                db.session.execute(text("DROP INDEX IF EXISTS uq_academic_session_one_active_per_school;"))
                db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        # Reset session active status between test methods
        AcademicSession.query.filter(
            AcademicSession.id.in_(self.created_session_ids)
        ).update({AcademicSession.is_active: False}, synchronize_session=False)
        db.session.commit()

    def test_01_concurrent_activation_same_school_preserves_single_active_invariant(self):
        """
        Two concurrent activation requests for different sessions in the same school.
        Ensures that exactly one session remains active and it is one of the requested sessions.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = []

        def activate_worker(session_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    activated = AcademicSessionService.activate_session(
                        calling_user=self.user_principal_a.id,
                        session_id=session_id,
                    )
                    results.append((session_id, activated.id, activated.is_active))
                except Exception as exc:
                    errors.append((session_id, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=activate_worker, args=(self.session_a1.id,))
        t2 = threading.Thread(target=activate_worker, args=(self.session_a2.id,))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Thread 1 timed out")
        self.assertFalse(t2.is_alive(), "Thread 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors during concurrent activation: {errors}")
        self.assertEqual(len(results), 2, "Both activation threads must complete successfully")

        # Query authoritative fresh database state
        db.session.rollback()
        active_sessions = (
            AcademicSession.query.filter(
                AcademicSession.school_id == self.school_a.id,
                AcademicSession.is_active.is_(True),
            )
            .all()
        )

        # Invariant 1: Exactly ONE active session exists for School A
        self.assertEqual(
            len(active_sessions),
            1,
            f"Expected exactly 1 active session for School A, found {len(active_sessions)}: {[s.id for s in active_sessions]}",
        )

        # Invariant 2: The single active session is one of the concurrently requested sessions
        active_id = active_sessions[0].id
        self.assertIn(
            active_id,
            (self.session_a1.id, self.session_a2.id),
            f"Active session {active_id} is not one of the requested sessions",
        )

    def test_02_canonical_lock_ordering_school_then_session_blocks_concurrent_activation(self):
        """
        Verifies that locking School FOR UPDATE blocks another transaction's
        activate_session() call until the lock is committed/released.
        """
        school_locked = threading.Event()
        b_attempted = threading.Event()
        b_finished = threading.Event()
        errors = []

        def worker_b():
            with self.app.app_context():
                try:
                    # 1. Wait until Transaction A holds the School lock
                    if not school_locked.wait(timeout=5):
                        raise TimeoutError("Worker B timed out waiting for School lock")

                    b_attempted.set()
                    # 2. Invoke activate_session for Session A2; must block on School lock
                    activated = AcademicSessionService.activate_session(
                        calling_user=self.user_principal_a.id,
                        session_id=self.session_a2.id,
                    )
                    assert activated.is_active is True
                except Exception as exc:
                    errors.append(("B", exc))
                finally:
                    b_finished.set()
                    db.session.rollback()
                    db.session.remove()

        def worker_a():
            with self.app.app_context():
                try:
                    # 1. Acquire School row lock FOR UPDATE directly
                    school = (
                        db.session.query(School)
                        .filter(School.id == self.school_a.id)
                        .with_for_update()
                        .first()
                    )
                    assert school is not None
                    school_locked.set()

                    # 2. Wait until Worker B is actively invoking activate_session
                    if not b_attempted.wait(timeout=5):
                        raise TimeoutError("Worker A timed out waiting for Worker B to attempt activation")

                    # 3. Verify Worker B is blocked waiting for the School lock
                    time.sleep(0.3)
                    assert not b_finished.is_set(), "Worker B should be blocked waiting on School row lock"

                    # 4. Activate Session A1 inside Transaction A and commit
                    session_a1 = (
                        db.session.query(AcademicSession)
                        .filter(AcademicSession.id == self.session_a1.id)
                        .with_for_update()
                        .first()
                    )
                    session_a1.is_active = True
                    db.session.commit()
                except Exception as exc:
                    errors.append(("A", exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t_b = threading.Thread(target=worker_b)
        t_a = threading.Thread(target=worker_a)

        t_b.start()
        t_a.start()

        t_a.join(timeout=10)
        t_b.join(timeout=10)

        self.assertFalse(t_a.is_alive(), "Worker A timed out")
        self.assertFalse(t_b.is_alive(), "Worker B timed out")
        self.assertEqual(errors, [], f"Unexpected errors: {errors}")

        # Worker B ran after Worker A committed, so Worker B's activation (Session A2)
        # must be the final active session, and Session A1 must have been deactivated.
        db.session.rollback()
        active_sessions = (
            AcademicSession.query.filter(
                AcademicSession.school_id == self.school_a.id,
                AcademicSession.is_active.is_(True),
            )
            .all()
        )
        self.assertEqual(len(active_sessions), 1)
        self.assertEqual(active_sessions[0].id, self.session_a2.id)

        # Session A1 was deactivated
        sess_a1 = db.session.get(AcademicSession, self.session_a1.id)
        self.assertFalse(sess_a1.is_active)

    def test_03_concurrent_activation_different_schools_do_not_interfere(self):
        """
        Activations for different schools (School A and School B) acquire row locks
        on their respective School rows and execute concurrently without mutual blocking.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = {}

        def activate_school(user_id, session_id, label):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    act = AcademicSessionService.activate_session(
                        calling_user=user_id,
                        session_id=session_id,
                    )
                    results[label] = (act.id, act.is_active, act.school_id)
                except Exception as exc:
                    errors.append((label, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        # SUPER_ADMIN can activate in both School A and School B
        t1 = threading.Thread(
            target=activate_school,
            args=(self.user_super_admin.id, self.session_a1.id, "SchoolA"),
        )
        t2 = threading.Thread(
            target=activate_school,
            args=(self.user_super_admin.id, self.session_b1.id, "SchoolB"),
        )

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Thread 1 timed out")
        self.assertFalse(t2.is_alive(), "Thread 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors during multi-school activations: {errors}")

        # Both schools have their requested session active independently
        db.session.rollback()
        active_a = (
            AcademicSession.query.filter(
                AcademicSession.school_id == self.school_a.id,
                AcademicSession.is_active.is_(True),
            )
            .all()
        )
        active_b = (
            AcademicSession.query.filter(
                AcademicSession.school_id == self.school_b.id,
                AcademicSession.is_active.is_(True),
            )
            .all()
        )

        self.assertEqual(len(active_a), 1)
        self.assertEqual(active_a[0].id, self.session_a1.id)

        self.assertEqual(len(active_b), 1)
        self.assertEqual(active_b[0].id, self.session_b1.id)

    def test_04_validation_and_permission_preserved_on_activate(self):
        """
        Verify validation rules and RBAC authorization are strictly preserved on activate_session().
        """
        # Missing calling user
        with self.assertRaises(ValueError):
            AcademicSessionService.activate_session(calling_user=None, session_id=self.session_a1.id)

        # Invalid session ID
        with self.assertRaises(ValueError):
            AcademicSessionService.activate_session(calling_user=self.user_principal_a.id, session_id=-1)

        # Non-existent session ID
        with self.assertRaises(ValueError):
            AcademicSessionService.activate_session(calling_user=self.user_principal_a.id, session_id=999999)

        # Unauthorized user (Teacher lacks manage_academic_sessions)
        with self.assertRaises(PermissionError):
            AcademicSessionService.activate_session(
                calling_user=self.user_teacher_a.id,
                session_id=self.session_a1.id,
            )

        # Principal A cannot activate School B's session
        with self.assertRaises(PermissionError):
            AcademicSessionService.activate_session(
                calling_user=self.user_principal_a.id,
                session_id=self.session_b1.id,
            )

    def test_05_switching_active_session_succeeds_under_unique_index(self):
        """
        Verify that switching from an already active session to another session
        in the same school succeeds seamlessly without violating the partial unique index.
        """
        # Step 1: Activate session A1
        act1 = AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )
        self.assertTrue(act1.is_active)

        db.session.rollback()
        s1 = db.session.get(AcademicSession, self.session_a1.id)
        s2 = db.session.get(AcademicSession, self.session_a2.id)
        self.assertTrue(s1.is_active)
        self.assertFalse(s2.is_active)

        # Step 2: Switch to session A2
        act2 = AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a2.id,
        )
        self.assertTrue(act2.is_active)

        db.session.rollback()
        s1 = db.session.get(AcademicSession, self.session_a1.id)
        s2 = db.session.get(AcademicSession, self.session_a2.id)
        self.assertFalse(s1.is_active)
        self.assertTrue(s2.is_active)

        # Step 3: Switch back to session A1
        act1_again = AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )
        self.assertTrue(act1_again.is_active)

        db.session.rollback()
        s1 = db.session.get(AcademicSession, self.session_a1.id)
        s2 = db.session.get(AcademicSession, self.session_a2.id)
        self.assertTrue(s1.is_active)
        self.assertFalse(s2.is_active)

    def test_06_deactivate_then_activate_remains_valid(self):
        """
        Verify that deactivating an active session and then reactivating it
        remains valid and conforms to unique index constraints.
        """
        # 1. Activate session A1
        act = AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )
        self.assertTrue(act.is_active)

        # 2. Deactivate session A1
        deact = AcademicSessionService.deactivate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )
        self.assertFalse(deact.is_active)

        # Verify no active session for School A
        db.session.rollback()
        active_count = AcademicSession.query.filter(
            AcademicSession.school_id == self.school_a.id,
            AcademicSession.is_active.is_(True),
        ).count()
        self.assertEqual(active_count, 0)

        # 3. Reactivate session A1
        react = AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )
        self.assertTrue(react.is_active)

        db.session.rollback()
        s1 = db.session.get(AcademicSession, self.session_a1.id)
        self.assertTrue(s1.is_active)

    def test_07_database_unique_index_enforces_one_active_session_rejection(self):
        """
        Verify that attempting to violate the partial unique index at the database
        level (e.g. bypassing service locking and attempting to activate two sessions)
        is rejected with an IntegrityError.
        """
        # Activate A1 legitimately
        AcademicSessionService.activate_session(
            calling_user=self.user_principal_a.id,
            session_id=self.session_a1.id,
        )

        # Attempt to activate A2 directly without deactivating A1
        with self.assertRaises(IntegrityError):
            db.session.execute(text(
                f"UPDATE academic_sessions SET is_active = TRUE WHERE id = {self.session_a2.id};"
            ))
            db.session.commit()

        db.session.rollback()


if __name__ == "__main__":
    unittest.main()
