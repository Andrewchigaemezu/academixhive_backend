import threading
import time
import unittest
from datetime import date
from werkzeug.security import generate_password_hash
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
    copy_reference_rbac_tables,
)

from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.term_service import AcademicTermService


class TestTermConcurrencyAndAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_term_conc")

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

        cls.created_user_ids = []
        cls.created_session_ids = []
        cls.created_term_ids = []

        # 2. Create SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Term Super Admin",
            email="superadmin_term@test.com",
            phone="08069999001",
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
            name="Term Concurrency School A",
            email="term_conc_a@test.com",
            phone="08061111111",
            address="1 Term Way A",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Term Concurrency School B",
            email="term_conc_b@test.com",
            phone="08062222222",
            address="2 Term Way B",
        )

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound test users
        # PRINCIPAL for School A
        cls.user_principal_a = User(
            full_name="Term Principal School A",
            email="principal_a_term@test.com",
            phone="08069999002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # PRINCIPAL for School B
        cls.user_principal_b = User(
            full_name="Term Principal School B",
            email="principal_b_term@test.com",
            phone="08069999003",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_b.id)
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        # TEACHER for School A (unauthorized)
        cls.user_teacher_a = User(
            full_name="Term Teacher School A",
            email="teacher_a_term@test.com",
            phone="08069999004",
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
            name="2025/2026 Term Test Session A1",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 20),
            is_active=True,
        )
        cls.session_b1 = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026 Term Test Session B1",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 20),
            is_active=True,
        )
        db.session.add_all([cls.session_a1, cls.session_b1])
        db.session.flush()
        cls.created_session_ids = [cls.session_a1.id, cls.session_b1.id]

        # 5. Create Academic Terms in Session A1 and Session B1
        cls.term_a1_1 = AcademicTerm(
            academic_session_id=cls.session_a1.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=False,
        )
        cls.term_a1_2 = AcademicTerm(
            academic_session_id=cls.session_a1.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 5),
            end_date=date(2026, 4, 10),
            is_active=False,
        )
        cls.term_b1_1 = AcademicTerm(
            academic_session_id=cls.session_b1.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=False,
        )
        db.session.add_all([cls.term_a1_1, cls.term_a1_2, cls.term_b1_1])
        db.session.commit()

        cls.created_term_ids = [
            cls.term_a1_1.id,
            cls.term_a1_2.id,
            cls.term_b1_1.id,
        ]

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.rollback()
            if cls.created_term_ids:
                AcademicTerm.query.filter(AcademicTerm.id.in_(cls.created_term_ids)).delete(synchronize_session=False)

            # Delete any extra dynamically created terms in test sessions
            if cls.created_session_ids:
                AcademicTerm.query.filter(AcademicTerm.academic_session_id.in_(cls.created_session_ids)).delete(synchronize_session=False)
                AcademicSession.query.filter(AcademicSession.id.in_(cls.created_session_ids)).delete(synchronize_session=False)

            if cls.created_user_ids:
                UserRole.query.filter(UserRole.user_id.in_(cls.created_user_ids)).delete(synchronize_session=False)
                User.query.filter(User.id.in_(cls.created_user_ids)).delete(synchronize_session=False)

            if cls.created_school_ids:
                School.query.filter(School.id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        # Reset term active status and delete any extra dynamically created terms
        AcademicTerm.query.filter(
            AcademicTerm.id.in_(self.created_term_ids)
        ).update({AcademicTerm.is_active: False}, synchronize_session=False)

        AcademicTerm.query.filter(
            AcademicTerm.academic_session_id.in_(self.created_session_ids),
            ~AcademicTerm.id.in_(self.created_term_ids),
        ).delete(synchronize_session=False)

        db.session.commit()

    def test_01_super_admin_and_tenant_authorization_paths(self):
        """
        Verify that:
        - SUPER_ADMIN authorizes via has_permission_for_school across schools
        - Tenant principal has own-school access
        - Tenant principal is denied foreign-school access with PermissionError
        - Unauthorized teacher is denied with PermissionError
        """
        # 1. SUPER_ADMIN activates School A term
        act_sa = AcademicTermService.activate_term(
            calling_user=self.user_super_admin.id,
            term_id=self.term_a1_1.id,
        )
        self.assertTrue(act_sa.is_active)

        # 2. Principal A can deactivate and activate School A term
        deact_pa = AcademicTermService.deactivate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertFalse(deact_pa.is_active)

        act_pa = AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertTrue(act_pa.is_active)

        # 3. Principal A cannot activate School B term (foreign school denial)
        with self.assertRaises(PermissionError):
            AcademicTermService.activate_term(
                calling_user=self.user_principal_a.id,
                term_id=self.term_b1_1.id,
            )

        # 4. Principal A cannot deactivate School B term (foreign school denial)
        with self.assertRaises(PermissionError):
            AcademicTermService.deactivate_term(
                calling_user=self.user_principal_a.id,
                term_id=self.term_b1_1.id,
            )

        # 5. Principal A cannot create term in School B
        with self.assertRaises(PermissionError):
            AcademicTermService.create_term(
                calling_user=self.user_principal_a.id,
                academic_session_id=self.session_b1.id,
                name="Second Term B",
                term_number=2,
                start_date="2026-01-05",
                end_date="2026-04-10",
            )

        # 6. Unauthorized teacher is denied manage_academic_sessions with PermissionError
        with self.assertRaises(PermissionError):
            AcademicTermService.activate_term(
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
            )

        with self.assertRaises(PermissionError):
            AcademicTermService.deactivate_term(
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
            )

    def test_02_concurrent_activation_same_session_preserves_single_active_term(self):
        """
        Two concurrent activation requests for different terms in the same academic session.
        Ensures that exactly one term remains active and no data inconsistency occurs.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = []

        def activate_worker(term_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    activated = AcademicTermService.activate_term(
                        calling_user=self.user_principal_a.id,
                        term_id=term_id,
                    )
                    results.append((term_id, activated.id, activated.is_active))
                except Exception as exc:
                    errors.append((term_id, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=activate_worker, args=(self.term_a1_1.id,))
        t2 = threading.Thread(target=activate_worker, args=(self.term_a1_2.id,))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Thread 1 timed out")
        self.assertFalse(t2.is_alive(), "Thread 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors during concurrent term activation: {errors}")
        self.assertEqual(len(results), 2, "Both activation threads must complete")

        # Query authoritative fresh database state
        db.session.rollback()
        active_terms = (
            AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == self.session_a1.id,
                AcademicTerm.is_active.is_(True),
            )
            .all()
        )

        # Invariant 1: Exactly ONE active term exists for Session A1
        self.assertEqual(
            len(active_terms),
            1,
            f"Expected exactly 1 active term for Session A1, found {len(active_terms)}",
        )

        # Invariant 2: Active term is one of the requested terms
        active_id = active_terms[0].id
        self.assertIn(active_id, (self.term_a1_1.id, self.term_a1_2.id))

    def test_03_canonical_lock_ordering_session_then_term_blocks_competing_activation(self):
        """
        Verifies that locking AcademicSession FOR UPDATE blocks another transaction's
        activate_term() call until the lock is committed/released.
        """
        session_locked = threading.Event()
        b_attempted = threading.Event()
        b_finished = threading.Event()
        errors = []

        def worker_b():
            with self.app.app_context():
                try:
                    # 1. Wait until Transaction A holds the AcademicSession lock
                    if not session_locked.wait(timeout=5):
                        raise TimeoutError("Worker B timed out waiting for AcademicSession lock")

                    b_attempted.set()
                    # 2. Invoke activate_term for Term A1_2; must block on AcademicSession lock
                    activated = AcademicTermService.activate_term(
                        calling_user=self.user_principal_a.id,
                        term_id=self.term_a1_2.id,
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
                    # 1. Acquire AcademicSession row lock FOR UPDATE directly
                    sess = (
                        db.session.query(AcademicSession)
                        .filter(AcademicSession.id == self.session_a1.id)
                        .with_for_update()
                        .first()
                    )
                    assert sess is not None
                    session_locked.set()

                    # 2. Wait until Worker B is actively invoking activate_term
                    if not b_attempted.wait(timeout=5):
                        raise TimeoutError("Worker A timed out waiting for Worker B to attempt activation")

                    # 3. Verify Worker B is blocked waiting for the AcademicSession row lock
                    time.sleep(0.3)
                    assert not b_finished.is_set(), "Worker B should be blocked waiting on AcademicSession row lock"

                    # 4. Activate Term A1_1 inside Transaction A and commit
                    term_a1 = (
                        db.session.query(AcademicTerm)
                        .filter(AcademicTerm.id == self.term_a1_1.id)
                        .with_for_update()
                        .first()
                    )
                    term_a1.is_active = True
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

        # Worker B ran after Worker A committed, so Worker B's activation (Term A1_2)
        # must be the final active term, and Term A1_1 must have been deactivated.
        db.session.rollback()
        active_terms = (
            AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == self.session_a1.id,
                AcademicTerm.is_active.is_(True),
            )
            .all()
        )
        self.assertEqual(len(active_terms), 1)
        self.assertEqual(active_terms[0].id, self.term_a1_2.id)

        t1 = db.session.get(AcademicTerm, self.term_a1_1.id)
        self.assertFalse(t1.is_active)

    def test_04_concurrent_activation_different_sessions_do_not_interfere(self):
        """
        Activations for different academic sessions (Session A1 and Session B1)
        acquire row locks on their respective AcademicSession rows and execute concurrently.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = {}

        def activate_session_term(user_id, term_id, label):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    act = AcademicTermService.activate_term(
                        calling_user=user_id,
                        term_id=term_id,
                    )
                    results[label] = (act.id, act.is_active, act.academic_session_id)
                except Exception as exc:
                    errors.append((label, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(
            target=activate_session_term,
            args=(self.user_super_admin.id, self.term_a1_1.id, "SessionA"),
        )
        t2 = threading.Thread(
            target=activate_session_term,
            args=(self.user_super_admin.id, self.term_b1_1.id, "SessionB"),
        )

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Thread 1 timed out")
        self.assertFalse(t2.is_alive(), "Thread 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors during multi-session activations: {errors}")

        # Both sessions have their requested term active independently
        db.session.rollback()
        active_a = (
            AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == self.session_a1.id,
                AcademicTerm.is_active.is_(True),
            )
            .all()
        )
        active_b = (
            AcademicTerm.query.filter(
                AcademicTerm.academic_session_id == self.session_b1.id,
                AcademicTerm.is_active.is_(True),
            )
            .all()
        )

        self.assertEqual(len(active_a), 1)
        self.assertEqual(active_a[0].id, self.term_a1_1.id)

        self.assertEqual(len(active_b), 1)
        self.assertEqual(active_b[0].id, self.term_b1_1.id)

    def test_05_concurrent_term_creation_under_session_lock_prevents_duplicate_term_number(self):
        """
        Two concurrent threads attempt to create a term with term_number=3 for the same session.
        The session lock serializes the operation, ensuring exactly one succeeds and the other
        is rejected with ValueError.
        """
        barrier = threading.Barrier(2)
        successes = []
        expected_failures = []
        unexpected_errors = []
        principal_id = self.user_principal_a.id
        session_id = self.session_a1.id

        def create_worker(name_suffix):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    created = AcademicTermService.create_term(
                        calling_user=principal_id,
                        academic_session_id=session_id,
                        name=f"Third Term {name_suffix}",
                        term_number=3,
                        start_date="2026-04-20",
                        end_date="2026-07-20",
                    )
                    successes.append(created.id)
                except ValueError as val_err:
                    expected_failures.append(str(val_err))
                except Exception as exc:
                    unexpected_errors.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=create_worker, args=("Alpha",))
        t2 = threading.Thread(target=create_worker, args=("Beta",))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(unexpected_errors, [], f"Unexpected errors: {unexpected_errors}")
        self.assertEqual(len(successes), 1, f"Expected exactly 1 success, got {len(successes)}")
        self.assertEqual(len(expected_failures), 1, f"Expected exactly 1 rejection, got {len(expected_failures)}")
        self.assertIn("already exists", expected_failures[0])

        # Verify only one term_number=3 exists in DB
        db.session.rollback()
        term3_count = AcademicTerm.query.filter_by(
            academic_session_id=self.session_a1.id,
            term_number=3,
        ).count()
        self.assertEqual(term3_count, 1)

    def test_06_concurrent_term_update_under_session_lock_prevents_duplicate_term_number(self):
        """
        Attempting to update an existing term's term_number to collide with another term
        in the same session is serialized under session lock and rejected.
        """
        with self.assertRaises(ValueError) as ctx:
            AcademicTermService.update_term(
                calling_user=self.user_principal_a.id,
                term_id=self.term_a1_2.id,
                term_number=1,  # term_a1_1 is already term_number=1
            )
        self.assertIn("already exists", str(ctx.exception))

    def test_07_deactivate_then_activate_term_remains_valid(self):
        """
        Verify that deactivating an active term and then reactivating it
        remains completely valid and transitions cleanly.
        """
        # 1. Activate term A1_1
        act = AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertTrue(act.is_active)

        # 2. Deactivate term A1_1
        deact = AcademicTermService.deactivate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertFalse(deact.is_active)

        # Verify no active term in session A1
        db.session.rollback()
        active_count = AcademicTerm.query.filter_by(
            academic_session_id=self.session_a1.id,
            is_active=True,
        ).count()
        self.assertEqual(active_count, 0)

        # 3. Reactivate term A1_1
        react = AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertTrue(react.is_active)

    def test_08_switching_active_terms_succeeds(self):
        """
        Verify that activating a new term in a session deactivates any previously active term.
        """
        # Step 1: Activate Term 1
        act1 = AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )
        self.assertTrue(act1.is_active)

        db.session.rollback()
        t1 = db.session.get(AcademicTerm, self.term_a1_1.id)
        t2 = db.session.get(AcademicTerm, self.term_a1_2.id)
        self.assertTrue(t1.is_active)
        self.assertFalse(t2.is_active)

        # Step 2: Switch to Term 2
        act2 = AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_2.id,
        )
        self.assertTrue(act2.is_active)

        db.session.rollback()
        t1 = db.session.get(AcademicTerm, self.term_a1_1.id)
        t2 = db.session.get(AcademicTerm, self.term_a1_2.id)
        self.assertFalse(t1.is_active)
        self.assertTrue(t2.is_active)

    def test_09_unauthorized_callers_rejected_without_holding_or_contending_session_lock(self):
        """
        Verify that unauthorized callers are rejected immediately via PermissionError
        WITHOUT acquiring or contending the parent AcademicSession row lock.

        If a transaction holds the AcademicSession row lock, an unauthorized caller
        must fail immediately with PermissionError without blocking on the lock.
        """
        # 1. Hold an exclusive lock on Session A1 in Transaction 1
        session_a1 = (
            db.session.query(AcademicSession)
            .filter(AcademicSession.id == self.session_a1.id)
            .with_for_update()
            .first()
        )
        self.assertIsNotNone(session_a1)

        # 2. In a separate thread / session context, attempt mutations as unauthorized teacher.
        # If the service acquired AcademicSession FOR UPDATE before authorization,
        # this thread would block waiting for Transaction 1 to release the lock.
        # Because authorization happens BEFORE locking, it immediately raises PermissionError!
        def run_unauthorized_call(target_fn, *args, **kwargs):
            errs = []
            def worker():
                with self.app.app_context():
                    try:
                        target_fn(*args, **kwargs)
                    except PermissionError:
                        pass  # Expected
                    except Exception as e:
                        errs.append(e)
                    finally:
                        db.session.rollback()
                        db.session.remove()
            t = threading.Thread(target=worker)
            t.start()
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive(), f"Worker blocked on row lock in {target_fn.__name__} instead of failing immediately")
            self.assertEqual(errs, [])

        try:
            # Test create_term
            run_unauthorized_call(
                AcademicTermService.create_term,
                calling_user=self.user_teacher_a.id,
                academic_session_id=self.session_a1.id,
                name="Blocked Term",
                term_number=3,
                start_date="2026-04-20",
                end_date="2026-07-20",
            )

            # Test activate_term
            run_unauthorized_call(
                AcademicTermService.activate_term,
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
            )

            # Test deactivate_term
            run_unauthorized_call(
                AcademicTermService.deactivate_term,
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
            )

            # Test update_term
            run_unauthorized_call(
                AcademicTermService.update_term,
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
                name="Updated By Teacher",
            )

            # Test delete_term
            run_unauthorized_call(
                AcademicTermService.delete_term,
                calling_user=self.user_teacher_a.id,
                term_id=self.term_a1_1.id,
            )
        finally:
            db.session.rollback()

    def test_10_delete_term_locks_and_deletes_cleanly(self):
        """
        Verify delete_term follows the canonical lock hierarchy, enforces RBAC,
        and deletes an unreferenced term.
        """
        # Create a temporary term to delete
        temp_term = AcademicTerm(
            academic_session_id=self.session_a1.id,
            name="Temporary Term",
            term_number=3,
            start_date=date(2026, 4, 20),
            end_date=date(2026, 7, 20),
            is_active=False,
        )
        db.session.add(temp_term)
        db.session.commit()
        temp_id = temp_term.id

        # 1. Unauthorized teacher cannot delete
        with self.assertRaises(PermissionError):
            AcademicTermService.delete_term(
                calling_user=self.user_teacher_a.id,
                term_id=temp_id,
            )

        # 2. Principal of School B cannot delete School A's term
        with self.assertRaises(PermissionError):
            AcademicTermService.delete_term(
                calling_user=self.user_principal_b.id,
                term_id=temp_id,
            )

        # 3. Principal of School A deletes cleanly
        deleted = AcademicTermService.delete_term(
            calling_user=self.user_principal_a.id,
            term_id=temp_id,
        )
        self.assertTrue(deleted)

        db.session.rollback()
        self.assertIsNone(db.session.get(AcademicTerm, temp_id))

    def test_11_database_unique_index_enforces_one_active_term_rejection(self):
        """
        Verify that attempting to violate the partial unique index at the database
        level (activating two terms in the same academic session) is rejected with IntegrityError.
        """
        # Activate term 1 legitimately
        AcademicTermService.activate_term(
            calling_user=self.user_principal_a.id,
            term_id=self.term_a1_1.id,
        )

        # Attempt to activate term 2 directly without deactivating term 1
        with self.assertRaises(IntegrityError):
            db.session.execute(text(
                f"UPDATE academic_terms SET is_active = TRUE WHERE id = {self.term_a1_2.id};"
            ))
            db.session.commit()

        db.session.rollback()

    def test_12_concurrent_duplicate_term_number_and_case_insensitive_name(self):
        """
        Concurrency test:
        - Simultaneous create_term requests with the same term_number must allow only one creation.
        - Simultaneous create_term requests with case/whitespace-equivalent names must allow only one creation.
        """
        app = create_app("testing")
        conc_session = AcademicSession(
            school_id=self.school_a.id,
            name="2028/2029 Concurrent Dup Session",
            start_date=date(2028, 9, 1),
            end_date=date(2029, 7, 20),
            is_active=False,
        )
        db.session.add(conc_session)
        db.session.commit()
        conc_session_id = conc_session.id

        try:
            # Subtest A: Concurrent duplicate term_number
            barrier_num = threading.Barrier(2)
            num_results = []

            def _create_same_num(name_label: str):
                with app.app_context():
                    try:
                        barrier_num.wait(timeout=5)
                        created = AcademicTermService.create_term(
                            calling_user=self.user_super_admin.id,
                            academic_session_id=conc_session_id,
                            name=name_label,
                            term_number=1,
                            start_date=date(2028, 9, 1),
                            end_date=date(2028, 12, 15),
                        )
                        num_results.append(("ok", created.id))
                    except Exception as exc:
                        db.session.rollback()
                        num_results.append(("err", type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=_create_same_num, args=("Term One Alpha",))
            t2 = threading.Thread(target=_create_same_num, args=("Term One Beta",))
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertEqual(len(num_results), 2)
            ok_num = [r for r in num_results if r[0] == "ok"]
            err_num = [r for r in num_results if r[0] == "err"]
            self.assertEqual(len(ok_num), 1, f"Expected exactly 1 success for duplicate term_number: {num_results}")
            self.assertEqual(len(err_num), 1, f"Expected exactly 1 failure for duplicate term_number: {num_results}")

            # Subtest B: Concurrent case-insensitive duplicate name on distinct term_numbers
            barrier_name = threading.Barrier(2)
            name_results = []

            def _create_same_name(term_num: int, name_variant: str, start_d: date, end_d: date):
                with app.app_context():
                    try:
                        barrier_name.wait(timeout=5)
                        created = AcademicTermService.create_term(
                            calling_user=self.user_super_admin.id,
                            academic_session_id=conc_session_id,
                            name=name_variant,
                            term_number=term_num,
                            start_date=start_d,
                            end_date=end_d,
                        )
                        name_results.append(("ok", created.id))
                    except Exception as exc:
                        db.session.rollback()
                        name_results.append(("err", type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            t3 = threading.Thread(
                target=_create_same_name,
                args=(2, "Special Concurrent Term", date(2029, 1, 5), date(2029, 4, 1)),
            )
            t4 = threading.Thread(
                target=_create_same_name,
                args=(3, "  special concurrent term ", date(2029, 4, 15), date(2029, 7, 15)),
            )
            t3.start()
            t4.start()
            t3.join(timeout=15)
            t4.join(timeout=15)

            self.assertEqual(len(name_results), 2)
            ok_name = [r for r in name_results if r[0] == "ok"]
            err_name = [r for r in name_results if r[0] == "err"]
            self.assertEqual(len(ok_name), 1, f"Expected exactly 1 success for case-insensitive duplicate name: {name_results}")
            self.assertEqual(len(err_name), 1, f"Expected exactly 1 failure for case-insensitive duplicate name: {name_results}")
        finally:
            db.session.rollback()
            AcademicTerm.query.filter_by(academic_session_id=conc_session_id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=conc_session_id).delete(synchronize_session=False)
            db.session.commit()

    def test_13_concurrent_term_activation_serializes_cleanly(self):
        """
        Concurrency test:
        Two threads simultaneously activating two different terms in the same
        academic session must serialize cleanly without deadlocks or unique-index
        violations and leave strictly one active term.
        """
        app = create_app("testing")
        act_session = AcademicSession(
            school_id=self.school_a.id,
            name="2029/2030 Concurrent Act Session",
            start_date=date(2029, 9, 1),
            end_date=date(2030, 7, 20),
            is_active=True,
        )
        db.session.add(act_session)
        db.session.flush()
        term_1 = AcademicTerm(
            academic_session_id=act_session.id,
            name="First Term",
            term_number=1,
            start_date=date(2029, 9, 1),
            end_date=date(2029, 12, 15),
            is_active=False,
        )
        term_2 = AcademicTerm(
            academic_session_id=act_session.id,
            name="Second Term",
            term_number=2,
            start_date=date(2030, 1, 5),
            end_date=date(2030, 4, 10),
            is_active=False,
        )
        db.session.add_all([term_1, term_2])
        db.session.commit()

        act_session_id, t1_id, t2_id = act_session.id, term_1.id, term_2.id
        barrier = threading.Barrier(2)
        outcomes = []

        def _activate(tid: int):
            with app.app_context():
                try:
                    barrier.wait(timeout=5)
                    activated = AcademicTermService.activate_term(
                        calling_user=self.user_super_admin.id,
                        term_id=tid,
                    )
                    outcomes.append(("ok", activated.id))
                except Exception as exc:
                    db.session.rollback()
                    outcomes.append(("err", type(exc).__name__, str(exc)))
                finally:
                    db.session.remove()

        try:
            th1 = threading.Thread(target=_activate, args=(t1_id,))
            th2 = threading.Thread(target=_activate, args=(t2_id,))
            th1.start()
            th2.start()
            th1.join(timeout=15)
            th2.join(timeout=15)

            self.assertEqual(len(outcomes), 2)
            self.assertTrue(all(o[0] == "ok" for o in outcomes), f"Unexpected activation error: {outcomes}")

            db.session.rollback()
            active_terms = AcademicTerm.query.filter_by(
                academic_session_id=act_session_id,
                is_active=True,
            ).all()
            self.assertEqual(len(active_terms), 1)
        finally:
            db.session.rollback()
            AcademicTerm.query.filter_by(academic_session_id=act_session_id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=act_session_id).delete(synchronize_session=False)
            db.session.commit()

    def test_14_concurrent_delete_term_racing_with_dependent_insertion(self):
        """
        Concurrency test:
        Races AcademicTermService.delete_term against FormTeacherService.assign_form_teacher
        on the same AcademicTerm. Both threads hold School (FOR SHARE) concurrently;
        post-commit state must remain strictly consistent (either the term was deleted
        with zero assignments, or the assignment exists and term deletion was rejected).
        """
        app = create_app("testing")
        race_session = AcademicSession(
            school_id=self.school_a.id,
            name="2030/2031 Delete Race Session",
            start_date=date(2030, 9, 1),
            end_date=date(2031, 7, 20),
            is_active=False,
        )
        db.session.add(race_session)
        db.session.flush()
        race_term = AcademicTerm(
            academic_session_id=race_session.id,
            name="First Term",
            term_number=1,
            start_date=date(2030, 9, 1),
            end_date=date(2030, 12, 15),
            is_active=False,
        )
        race_class = SchoolClass(
            school_id=self.school_a.id,
            academic_session_id=race_session.id,
            level="JSS1",
            arm="DeleteRace",
        )
        db.session.add_all([race_term, race_class])
        db.session.commit()

        race_session_id, race_term_id, race_class_id = (
            race_session.id,
            race_term.id,
            race_class.id,
        )
        barrier = threading.Barrier(2)
        del_result = []
        ins_result = []

        def _do_delete():
            with app.app_context():
                try:
                    barrier.wait(timeout=5)
                    AcademicTermService.delete_term(self.user_super_admin.id, race_term_id)
                    del_result.append(("deleted", True))
                except Exception as exc:
                    db.session.rollback()
                    del_result.append(("rejected", type(exc).__name__, str(exc)))
                finally:
                    db.session.remove()

        def _do_insert():
            with app.app_context():
                try:
                    barrier.wait(timeout=5)
                    assignment = FormTeacherService.assign_form_teacher(
                        calling_user=self.user_super_admin.id,
                        teacher_id=self.user_teacher_a.id,
                        school_class_id=race_class_id,
                        academic_term_id=race_term_id,
                        is_portfolio=True,
                    )
                    ins_result.append(("created", assignment.id))
                except Exception as exc:
                    db.session.rollback()
                    ins_result.append(("rejected", type(exc).__name__, str(exc)))
                finally:
                    db.session.remove()

        try:
            t_del = threading.Thread(target=_do_delete)
            t_ins = threading.Thread(target=_do_insert)
            t_del.start()
            t_ins.start()
            t_del.join(timeout=15)
            t_ins.join(timeout=15)

            self.assertEqual(len(del_result), 1)
            self.assertEqual(len(ins_result), 1)

            db.session.rollback()
            term_after = db.session.get(AcademicTerm, race_term_id, populate_existing=True)
            assignments_after = FormTeacherAssignment.query.filter_by(
                academic_term_id=race_term_id
            ).all()

            if del_result[0][0] == "deleted":
                self.assertEqual(ins_result[0][0], "rejected")
                self.assertIsNone(term_after)
                self.assertEqual(len(assignments_after), 0)
            else:
                self.assertEqual(del_result[0][1], "ValueError")
                self.assertEqual(ins_result[0][0], "created")
                self.assertIsNotNone(term_after)
                self.assertEqual(len(assignments_after), 1)
        finally:
            db.session.rollback()
            FormTeacherAssignment.query.filter_by(academic_term_id=race_term_id).delete(synchronize_session=False)
            SchoolClass.query.filter_by(id=race_class_id).delete(synchronize_session=False)
            AcademicTerm.query.filter_by(id=race_term_id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=race_session_id).delete(synchronize_session=False)
            db.session.commit()

    def test_15_concurrent_term_update_number_and_case_insensitive_name(self):
        """
        Concurrency test:
        - Two threads concurrently updating different terms in the same session to
          the same target term_number must allow only one update.
        - Two threads concurrently updating different terms in the same session to
          case/whitespace-equivalent names must allow only one update.
        """
        app = create_app("testing")
        upd_session = AcademicSession(
            school_id=self.school_a.id,
            name="2031/2032 Concurrent Update Session",
            start_date=date(2031, 9, 1),
            end_date=date(2032, 7, 20),
            is_active=False,
        )
        db.session.add(upd_session)
        db.session.flush()
        term_1 = AcademicTerm(
            academic_session_id=upd_session.id,
            name="First Term",
            term_number=1,
            start_date=date(2031, 9, 1),
            end_date=date(2031, 12, 15),
            is_active=False,
        )
        term_2 = AcademicTerm(
            academic_session_id=upd_session.id,
            name="Second Term",
            term_number=2,
            start_date=date(2032, 1, 5),
            end_date=date(2032, 4, 10),
            is_active=False,
        )
        db.session.add_all([term_1, term_2])
        db.session.commit()

        upd_session_id, t1_id, t2_id = upd_session.id, term_1.id, term_2.id
        try:
            # Subtest A: Concurrent update to the same term_number=3
            barrier_num = threading.Barrier(2)
            num_outcomes = []

            def _update_num(tid: int):
                with app.app_context():
                    try:
                        barrier_num.wait(timeout=5)
                        updated = AcademicTermService.update_term(
                            calling_user=self.user_super_admin.id,
                            term_id=tid,
                            term_number=3,
                        )
                        num_outcomes.append(("ok", updated.id))
                    except ValueError as exc:
                        db.session.rollback()
                        num_outcomes.append(("val_err", str(exc)))
                    except Exception as exc:
                        db.session.rollback()
                        num_outcomes.append(("err", type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            th1 = threading.Thread(target=_update_num, args=(t1_id,))
            th2 = threading.Thread(target=_update_num, args=(t2_id,))
            th1.start()
            th2.start()
            th1.join(timeout=15)
            th2.join(timeout=15)

            self.assertEqual(len([r for r in num_outcomes if r[0] == "ok"]), 1, num_outcomes)
            self.assertEqual(len([r for r in num_outcomes if r[0] == "val_err"]), 1, num_outcomes)

            # Subtest B: Concurrent update to whitespace/case-equivalent names
            barrier_name = threading.Barrier(2)
            name_outcomes = []

            def _update_name(tid: int, new_name: str):
                with app.app_context():
                    try:
                        barrier_name.wait(timeout=5)
                        updated = AcademicTermService.update_term(
                            calling_user=self.user_super_admin.id,
                            term_id=tid,
                            name=new_name,
                        )
                        name_outcomes.append(("ok", updated.id))
                    except ValueError as exc:
                        db.session.rollback()
                        name_outcomes.append(("val_err", str(exc)))
                    except Exception as exc:
                        db.session.rollback()
                        name_outcomes.append(("err", type(exc).__name__, str(exc)))
                    finally:
                        db.session.remove()

            th3 = threading.Thread(target=_update_name, args=(t1_id, "Unified Term Name"))
            th4 = threading.Thread(target=_update_name, args=(t2_id, "  unified term name  "))
            th3.start()
            th4.start()
            th3.join(timeout=15)
            th4.join(timeout=15)

            self.assertEqual(len([r for r in name_outcomes if r[0] == "ok"]), 1, name_outcomes)
            self.assertEqual(len([r for r in name_outcomes if r[0] == "val_err"]), 1, name_outcomes)
        finally:
            db.session.rollback()
            AcademicTerm.query.filter_by(academic_session_id=upd_session_id).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=upd_session_id).delete(synchronize_session=False)
            db.session.commit()

    def test_16_database_unique_indexes_enforce_number_and_ci_name(self):
        """
        Verifies PostgreSQL database-level enforcement of:
        - uq_academic_term_session_number on (academic_session_id, term_number)
        - uq_academic_term_session_name_ci on (academic_session_id, lower(btrim(name)))
        """
        db_session = AcademicSession(
            school_id=self.school_a.id,
            name="2032/2033 DB Constraint Session",
            start_date=date(2032, 9, 1),
            end_date=date(2033, 7, 20),
            is_active=False,
        )
        db.session.add(db_session)
        db.session.flush()
        db_term = AcademicTerm(
            academic_session_id=db_session.id,
            name="First Term",
            term_number=1,
            start_date=date(2032, 9, 1),
            end_date=date(2032, 12, 15),
            is_active=False,
        )
        db.session.add(db_term)
        db.session.commit()

        sid = db_session.id
        try:
            # 1. Duplicate term_number at DB level must raise IntegrityError
            with self.assertRaises(IntegrityError):
                db.session.execute(
                    text(
                        "INSERT INTO academic_terms "
                        "(academic_session_id, name, term_number, start_date, end_date, is_active, created_at) "
                        "VALUES (:sid, 'Distinct Name', 1, '2033-01-05', '2033-04-01', FALSE, NOW())"
                    ),
                    {"sid": sid},
                )
                db.session.commit()
            db.session.rollback()

            # 2. Case/whitespace-equivalent name at DB level must raise IntegrityError
            with self.assertRaises(IntegrityError):
                db.session.execute(
                    text(
                        "INSERT INTO academic_terms "
                        "(academic_session_id, name, term_number, start_date, end_date, is_active, created_at) "
                        "VALUES (:sid, '  FIRST TERM ', 2, '2033-01-05', '2033-04-01', FALSE, NOW())"
                    ),
                    {"sid": sid},
                )
                db.session.commit()
            db.session.rollback()
        finally:
            db.session.rollback()
            AcademicTerm.query.filter_by(academic_session_id=sid).delete(synchronize_session=False)
            AcademicSession.query.filter_by(id=sid).delete(synchronize_session=False)
            db.session.commit()


if __name__ == "__main__":
    unittest.main()
