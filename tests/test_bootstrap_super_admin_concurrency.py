"""
Isolated PostgreSQL concurrency and safety tests for scripts/bootstrap_super_admin.py.

Safety Contract:
- Requires an explicit disposable PostgreSQL test URL via TEST_BOOTSTRAP_DATABASE_URL.
- Refuses execution if TEST_BOOTSTRAP_DATABASE_URL targets 'academix_db' or a non-local host.
- Runs Scenario D (non-PostgreSQL dialect fail-closed test) unconditionally with a stubbed dialect.
"""

import os
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import scoped_session, sessionmaker

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.role import Role
from app.models.user import User
from app.models.user_role import UserRole
from scripts import bootstrap_super_admin as bsa


DISPOSABLE_TEST_DB_URL = os.getenv("TEST_BOOTSTRAP_DATABASE_URL", "").strip()


def _has_safe_disposable_pg_target() -> bool:
    if not DISPOSABLE_TEST_DB_URL:
        return False
    parsed = make_url(DISPOSABLE_TEST_DB_URL)
    driver = (parsed.drivername or "").lower()
    host = (parsed.host or "").strip("[]").lower()
    database = (parsed.database or "").strip()
    if not (driver in {"postgresql", "postgres"} or driver.startswith("postgresql+")):
        return False
    if host not in {"localhost", "127.0.0.1", "::1"}:
        return False
    if not database or database == "academix_db":
        return False
    return True


class TestBootstrapLockFailClosed(unittest.TestCase):
    """Scenario D: Verify acquire_bootstrap_lock() fails closed on non-PostgreSQL dialects."""

    def test_non_postgresql_dialect_raises_bootstrap_abort_error(self):
        fake_db = SimpleNamespace(engine=SimpleNamespace(dialect=SimpleNamespace(name="sqlite")))
        with patch.object(bsa, "db", fake_db):
            with self.assertRaises(bsa.BootstrapAbortError) as ctx:
                bsa.acquire_bootstrap_lock()
        self.assertIn("requires PostgreSQL", str(ctx.exception))


@unittest.skipUnless(
    _has_safe_disposable_pg_target(),
    "Set TEST_BOOTSTRAP_DATABASE_URL to a disposable local PostgreSQL database "
    "(never 'academix_db') to execute live PostgreSQL concurrency tests.",
)
class TestBootstrapSuperAdminPostgresConcurrency(unittest.TestCase):
    """Isolated PostgreSQL concurrency tests using a disposable test database."""

    @classmethod
    def setUpClass(cls):
        parsed = make_url(DISPOSABLE_TEST_DB_URL)
        cls.test_db_name = parsed.database

        class _DisposableBootstrapConfig(Config):
            ACADEMIXHIVE_ENV = "development"
            TESTING = True
            SQLALCHEMY_DATABASE_URI = DISPOSABLE_TEST_DB_URL

        cls.app = create_app(_DisposableBootstrapConfig)
        cls.app_context = cls.app.app_context()
        cls.app_context.push()
        db.engine.dispose()

        db.create_all()
        db.session.execute(
            text(
                "CREATE TABLE IF NOT EXISTS alembic_version "
                "(version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
            )
        )
        db.session.execute(text("DELETE FROM alembic_version"))
        db.session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:rev)"),
            {"rev": bsa.EXPECTED_ALEMBIC_REVISION},
        )
        if not Role.query.filter_by(name="SUPER_ADMIN").first():
            db.session.add(Role(name="SUPER_ADMIN"))
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.rollback()
            db.session.remove()
            db.engine.dispose()
        finally:
            cls.app_context.pop()

    def setUp(self):
        # Reset user_roles and users cleanly between scenarios inside the disposable test DB.
        db.session.rollback()
        UserRole.query.delete()
        User.query.delete()
        db.session.commit()

    def _run_in_thread_app(self, fn):
        with self.app.app_context():
            try:
                return fn()
            finally:
                db.session.rollback()
                db.session.remove()

    def test_scenario_a_simultaneous_bootstrap_serializes_and_allows_only_one(self):
        barrier = threading.Barrier(2, timeout=10)
        results = []
        errors = []
        lock = threading.Lock()

        def worker(email):
            def task():
                barrier.wait()
                try:
                    with patch.object(bsa, "EXPECTED_DB_NAME", self.test_db_name):
                        res = bsa.bootstrap_super_admin(
                            full_name="Concurrent Admin",
                            email=email,
                            password="StrongPassword123",
                        )
                    with lock:
                        results.append(res)
                except bsa.BootstrapAbortError as exc:
                    with lock:
                        errors.append(str(exc))

            self._run_in_thread_app(task)

        t1 = threading.Thread(target=worker, args=("admin1@example.com",))
        t2 = threading.Thread(target=worker, args=("admin2@example.com",))
        t1.start()
        t2.start()
        t1.join(timeout=20)
        t2.join(timeout=20)

        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual(len(results), 1, f"Expected 1 success, got {results}")
        self.assertEqual(len(errors), 1, f"Expected 1 abort, got {errors}")
        db.session.rollback()
        self.assertEqual(User.query.count(), 1)
        self.assertEqual(UserRole.query.count(), 1)

    def test_scenario_b_second_attempt_succeeds_after_first_rolls_back(self):
        first_locked = threading.Event()
        second_started = threading.Event()
        second_finished = threading.Event()
        release_first = threading.Event()
        second_result = []
        second_errors = []

        def failing_holder():
            engine = create_engine(DISPOSABLE_TEST_DB_URL)
            Session = scoped_session(sessionmaker(bind=engine))
            session = Session()
            try:
                session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
                session.execute(
                    text("SELECT pg_advisory_xact_lock(:lock_key)"),
                    {"lock_key": bsa.SUPER_ADMIN_BOOTSTRAP_LOCK_KEY},
                )
                first_locked.set()
                release_first.wait(timeout=5)
                session.rollback()
            finally:
                Session.remove()
                engine.dispose()

        def second_worker():
            def task():
                first_locked.wait(timeout=5)
                second_started.set()
                try:
                    with patch.object(bsa, "EXPECTED_DB_NAME", self.test_db_name):
                        res = bsa.bootstrap_super_admin(
                            full_name="Recovered Admin",
                            email="recovered@example.com",
                            password="StrongPassword123",
                        )
                    second_result.append(res)
                except Exception as exc:
                    second_errors.append(str(exc))
                finally:
                    second_finished.set()

            self._run_in_thread_app(task)

        t1 = threading.Thread(target=failing_holder)
        t2 = threading.Thread(target=second_worker)
        t1.start()
        t2.start()

        self.assertTrue(first_locked.wait(timeout=5))
        self.assertTrue(second_started.wait(timeout=5))
        # Verify worker 2 is genuinely blocked waiting on the PostgreSQL advisory lock
        self.assertFalse(second_finished.wait(timeout=0.25))

        release_first.set()
        self.assertTrue(second_finished.wait(timeout=10))
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(second_errors, [])
        self.assertEqual(len(second_result), 1)
        self.assertEqual(second_result[0]["email"], "recovered@example.com")
        db.session.rollback()
        self.assertEqual(UserRole.query.count(), 1)

    def test_scenario_c_duplicate_null_scoped_user_role_detected_and_aborted(self):
        role = Role.query.filter_by(name="SUPER_ADMIN").first()
        user = User(
            school_id=None,
            full_name="Dup Role Admin",
            email="duprole@example.com",
            password_hash="placeholder_hash",
            is_active=True,
            must_change_password=False,
        )
        db.session.add(user)
        db.session.flush()
        # PostgreSQL allows duplicate (user_id, role_id, NULL) rows under ordinary UniqueConstraint
        db.session.add(UserRole(user_id=user.id, role_id=role.id, school_id=None))
        db.session.add(UserRole(user_id=user.id, role_id=role.id, school_id=None))
        db.session.commit()

        with patch.object(bsa, "EXPECTED_DB_NAME", self.test_db_name):
            with self.assertRaises(bsa.BootstrapAbortError) as ctx:
                bsa.bootstrap_super_admin(
                    full_name="Another Admin",
                    email="another@example.com",
                    password="StrongPassword123",
                )
        self.assertIn("Duplicate", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
