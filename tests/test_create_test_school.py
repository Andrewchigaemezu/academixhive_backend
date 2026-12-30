"""
Isolated unit tests for scripts/create_test_school.py covering all safety,
SUPER_ADMIN precondition, idempotency, conflict, and non-mutation requirements.

Never connects to 'academix_db' or executes scripts/create_test_school.py as a CLI.
"""

import hashlib
import os
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.config import Config
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode
from scripts import create_test_school as cts


class _FakeQuery:
    def __init__(self, items=None):
        self._items = list(items or [])

    def filter(self, *args, **kwargs):
        return self

    def filter_by(self, **kwargs):
        return self

    def order_by(self, *args, **kwargs):
        return self

    def all(self):
        return list(self._items)


class _FakeSession:
    def __init__(self):
        self.added = []
        self.events = []
        self.committed = False
        self.rolled_back = False
        self.closed = False
        self.removed = False
        self.fail_on_commit = False
        self.users_by_id = {}
        self.schools_by_id = {}
        self.execute_queue = []

    def add(self, obj):
        self.events.append("add")
        self.added.append(obj)

    def commit(self):
        self.events.append("commit")
        if self.fail_on_commit:
            raise RuntimeError("Simulated commit failure")
        self.committed = True

    def rollback(self):
        self.events.append("rollback")
        self.rolled_back = True

    def close(self):
        self.closed = True

    def remove(self):
        self.removed = True

    def get(self, model, pk):
        if model is cts.School:
            return self.schools_by_id.get(pk)
        return self.users_by_id.get(pk)

    def execute(self, stmt, params=None):
        sql = str(stmt)
        self.events.append(("execute", sql))

        class _Res:
            def __init__(self, rows):
                self._rows = rows

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return self._rows

        if "current_database" in sql:
            return _Res(
                self.execute_queue.pop(0)
                if self.execute_queue
                else [("academix_db", "127.0.0.1", 5432)]
            )
        if "alembic_version" in sql:
            return _Res(
                self.execute_queue.pop(0)
                if self.execute_queue
                else [("m5b6c7d8e9f0",)]
            )
        return _Res([])


class TestCreateTestSchoolSafetyAndLogic(unittest.TestCase):
    def setUp(self):
        self.fake_session = _FakeSession()
        self.fake_engine = SimpleNamespace(
            dialect=SimpleNamespace(name="postgresql"),
            dispose=lambda: None,
        )
        self.fake_db = SimpleNamespace(session=self.fake_session, engine=self.fake_engine)
        self.valid_app = SimpleNamespace(
            config={
                "ACADEMIXHIVE_ENV": "development",
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://u:p@localhost:5432/academix_db",
            }
        )
        self.valid_sa_role = SimpleNamespace(id=1, name="SUPER_ADMIN")
        self.valid_user = SimpleNamespace(
            id=1,
            full_name="Elechi Andrew Chigaemezu",
            email="elechiandrewchigaemezu@gmail.com",
            school_id=None,
            is_active=True,
            must_change_password=False,
        )
        self.valid_assignment = SimpleNamespace(
            id=1,
            user_id=1,
            role_id=1,
            school_id=None,
        )
        self.fake_session.users_by_id[1] = self.valid_user

    def _build_role_cls(self, items):
        return SimpleNamespace(
            id=cts.Role.id,
            name=cts.Role.name,
            query=_FakeQuery(items),
        )

    def _build_ur_cls(self, items):
        return SimpleNamespace(
            id=cts.UserRole.id,
            user_id=cts.UserRole.user_id,
            role_id=cts.UserRole.role_id,
            query=_FakeQuery(items),
        )

    def _build_school_cls(self, email_matches=None, name_matches=None):
        """
        Builds a deterministic School model stub whose .query.filter(...) returns
        email_matches on the first call and name_matches on the second call.
        """
        email_q = _FakeQuery(email_matches)
        name_q = _FakeQuery(name_matches)
        calls = {"count": 0}

        class _QueryDispatcher:
            def filter(self, *args, **kwargs):
                calls["count"] += 1
                return email_q if calls["count"] == 1 else name_q

        class _FakeSchool:
            email = cts.School.email
            name = cts.School.name
            id = cts.School.id
            query = _QueryDispatcher()

            def __new__(cls, **kw):
                return SimpleNamespace(id=kw.get("id", 10), **kw)

        return _FakeSchool

    # 1. Missing environment rejection
    def test_01_missing_environment_rejected(self):
        for missing in (None, "", "   "):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_environment_setting(missing)

    # 2. Wrong environment rejection
    def test_02_wrong_environment_rejected(self):
        for wrong in ("production", "prod", "testing", "test", "dev", "staging"):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_environment_setting(wrong)
        self.assertEqual(cts.verify_environment_setting("development"), "development")

    def test_02b_preflight_runtime_mismatch_rejected(self):
        preflight = {
            "env": "development",
            "driver": "postgresql+psycopg",
            "host": "localhost",
            "port": 5432,
            "database": "academix_db",
        }
        mismatched_host_app = SimpleNamespace(
            config={
                "ACADEMIXHIVE_ENV": "development",
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://u:p@127.0.0.1:5432/academix_db",
            }
        )
        mismatched_port_app = SimpleNamespace(
            config={
                "ACADEMIXHIVE_ENV": "development",
                "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://u:p@localhost:5433/academix_db",
            }
        )
        with patch.object(cts, "db", self.fake_db):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_runtime_configuration(mismatched_host_app, preflight=preflight)
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_runtime_configuration(mismatched_port_app, preflight=preflight)

    # 3. Wrong database name rejection
    def test_03_wrong_database_name_rejected(self):
        for bad_uri in (
            "postgresql+psycopg://u:p@localhost:5432/donec_dev",
            "postgresql+psycopg://u:p@localhost:5432/academixhive_dev",
            "postgresql+psycopg://u:p@localhost:5432/",
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_database_url(bad_uri)

    # 4. Non-PostgreSQL rejection
    def test_04_non_postgresql_rejected(self):
        for bad_uri in (
            "sqlite:///local.db",
            "mysql+pymysql://u:p@localhost:3306/academix_db",
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_database_url(bad_uri)

        self.fake_engine.dialect.name = "sqlite"
        with patch.object(cts, "db", self.fake_db):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.verify_runtime_configuration(self.valid_app)
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.acquire_test_school_lock()

    # 5. Non-loopback server rejection (configured host and live inet_server_addr)
    def test_05_non_loopback_server_rejected(self):
        with self.assertRaises(cts.TestSchoolAbortError):
            cts.verify_database_url(
                "postgresql+psycopg://u:p@dpg-123.oregon-postgres.render.com:5432/academix_db"
            )

        with patch.object(cts, "db", self.fake_db):
            for bad_row in (
                [("academix_db", None, None)],
                [("academix_db", "not-an-ip", 5432)],
                [("academix_db", "10.0.0.8", 5432)],
                [("academix_db", "192.168.1.50/32", 5432)],
            ):
                self.fake_session.execute_queue = [bad_row]
                with self.assertRaises(cts.TestSchoolAbortError):
                    cts.verify_runtime_configuration(self.valid_app)

            for good_ip in ("127.0.0.1", "127.0.0.1/32", "::1"):
                self.fake_session.execute_queue = [[("academix_db", good_ip, 5432)]]
                cts.verify_runtime_configuration(self.valid_app)

    def test_05b_port_comparison_and_mismatch_rejected(self):
        # Default port 5432 resolved when omitted in URL
        default_target = cts.verify_database_url("postgresql+psycopg://u:p@localhost/academix_db")
        self.assertEqual(default_target["port"], 5432)
        default_preflight = {"env": "development", **default_target}

        explicit_target = cts.verify_database_url("postgresql+psycopg://u:p@localhost:5433/academix_db")
        self.assertEqual(explicit_target["port"], 5433)

        with patch.object(cts, "db", self.fake_db):
            # Live port mismatch and NULL port rejected
            for bad_row in (
                [("academix_db", "127.0.0.1", 5433)],
                [("academix_db", "127.0.0.1", None)],
                [("academix_db", "127.0.0.1", "invalid")],
            ):
                self.fake_session.execute_queue = [bad_row]
                with self.assertRaises(cts.TestSchoolAbortError):
                    cts.verify_runtime_configuration(self.valid_app, preflight=default_preflight)

            # Matching omitted-port default (5432 == 5432) succeeds
            omitted_port_app = SimpleNamespace(
                config={
                    "ACADEMIXHIVE_ENV": "development",
                    "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://u:p@localhost/academix_db",
                }
            )
            self.fake_session.execute_queue = [[("academix_db", "127.0.0.1", 5432)]]
            cts.verify_runtime_configuration(omitted_port_app, preflight=default_preflight)

    # 6. Incorrect Alembic revision rejection
    def test_06_incorrect_alembic_revision_rejected(self):
        with patch.object(cts, "db", self.fake_db):
            for bad_revs in (
                [],
                [("l4a5b6c7d8e9",)],
                [("g9b0c1d2e3f4",)],
                [("e7f8a9b0c1d2",)],
                [("unknown_rev",)],
                [("rev1",), ("rev2",)],
            ):
                self.fake_session.execute_queue = [bad_revs]
                with self.assertRaises(cts.TestSchoolAbortError):
                    cts.verify_alembic_head()

            self.fake_session.execute_queue = [[("m5b6c7d8e9f0",)]]
            self.assertEqual(cts.verify_alembic_head(), "m5b6c7d8e9f0")

    # 7. Missing SUPER_ADMIN rejection
    def test_07_missing_super_admin_rejected(self):
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([])),
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.resolve_verified_super_admin()

    # 8. Multiple SUPER_ADMIN assignments rejection
    def test_08_multiple_super_admin_assignments_rejected(self):
        dup = SimpleNamespace(id=2, user_id=1, role_id=1, school_id=None)
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment, dup])),
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.resolve_verified_super_admin()

    # 9. School-scoped SUPER_ADMIN rejection
    def test_09_school_scoped_super_admin_rejected(self):
        scoped_ur = SimpleNamespace(id=1, user_id=1, role_id=1, school_id=5)
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([scoped_ur])),
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.resolve_verified_super_admin()

    # 10. User.school_id not NULL, inactive, missing user, and multi-role anomaly rejection
    def test_10_user_school_id_not_null_and_anomalies_rejected(self):
        for bad_user in (
            SimpleNamespace(id=1, email="elechiandrewchigaemezu@gmail.com", school_id=3, is_active=True),
            SimpleNamespace(id=1, email="elechiandrewchigaemezu@gmail.com", school_id=None, is_active=False),
        ):
            self.fake_session.users_by_id[bad_user.id] = bad_user
            ur = SimpleNamespace(id=1, user_id=bad_user.id, role_id=1, school_id=None)
            with (
                patch.object(cts, "db", self.fake_db),
                patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
                patch.object(cts, "UserRole", self._build_ur_cls([ur])),
            ):
                with self.assertRaises(cts.TestSchoolAbortError):
                    cts.resolve_verified_super_admin()

        # Dynamic SUPER_ADMIN resolution accepts valid non-1 ID / different email
        dynamic_sa = SimpleNamespace(id=7, email="dynamic-sa@example.com", school_id=None, is_active=True)
        self.fake_session.users_by_id[7] = dynamic_sa
        ur_dyn = SimpleNamespace(id=10, user_id=7, role_id=1, school_id=None)
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([ur_dyn])),
        ):
            resolved = cts.resolve_verified_super_admin()
            self.assertEqual(resolved.id, 7)

    # 11. Successful creation via canonical access-code -> verify -> apply -> approve workflow
    def test_11_successful_creation(self):
        FakeSchool = self._build_school_cls(email_matches=[], name_matches=[])
        created_school = SimpleNamespace(
            id=10,
            name="AcademixHive Feature Test School",
            email="feature-test-school@academixhive.test",
            phone="+2348000000001",
            address="12 Innovation Drive, Tech Hub, Lagos",
            is_active=True,
            owner_id=1,
            access_code_id=77,
        )
        self.fake_session.schools_by_id[10] = created_school

        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "current_app", self.valid_app),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment])),
            patch.object(cts, "School", FakeSchool),
            patch.object(
                cts.SchoolAccessCodeService,
                "generate_access_code",
                return_value={"id": 77, "code": "ACX-TEST-0077"},
            ) as mock_gen_code,
            patch.object(
                cts.VerificationService,
                "generate_code",
                return_value=("654321", SimpleNamespace(id=55)),
            ) as mock_gen_otp,
            patch.object(
                cts.SchoolRegistrationService,
                "verify_applicant_email",
                return_value={"verified": True, "verification_token": "tok-test-55"},
            ) as mock_verify_otp,
            patch.object(
                cts.SchoolRegistrationService,
                "submit_application",
                return_value=SimpleNamespace(id=88),
            ) as mock_submit,
            patch.object(
                cts.SchoolRegistrationService,
                "approve_application",
                return_value={"school": created_school},
            ) as mock_approve,
        ):
            res = cts.run_create_test_school()

        self.assertEqual(res["action"], "Created new")
        self.assertEqual(res["school_id"], 10)
        self.assertEqual(res["name"], "AcademixHive Feature Test School")
        self.assertEqual(res["email"], "feature-test-school@academixhive.test")
        self.assertEqual(res["phone"], "+2348000000001")
        self.assertEqual(res["address"], "12 Innovation Drive, Tech Hub, Lagos")
        self.assertIs(res["is_active"], True)
        self.assertEqual(res["owner_id"], 1)
        self.assertEqual(res["access_code_id"], 77)

        mock_gen_code.assert_called_once_with(calling_user=self.valid_user)
        mock_gen_otp.assert_called_once()
        mock_verify_otp.assert_called_once_with(
            applicant_email=cts.TEST_PRINCIPAL_EMAIL,
            access_code="ACX-TEST-0077",
            verification_code="654321",
        )
        submit_payload = mock_submit.call_args[0][0]
        self.assertEqual(submit_payload["access_code"], "ACX-TEST-0077")
        self.assertEqual(submit_payload["verification_token"], "tok-test-55")
        self.assertNotIn("verification_code", submit_payload)
        mock_approve.assert_called_once_with(calling_user=self.valid_user, application_id=88)

        # Verify advisory lock acquired in fresh READ COMMITTED tx before authoritative checks/writes
        ev = [e[1] if isinstance(e, tuple) else e for e in self.fake_session.events]
        self.assertEqual(ev[0], "rollback")
        self.assertIn("SET TRANSACTION ISOLATION LEVEL READ COMMITTED", ev[1])
        self.assertIn("pg_advisory_xact_lock", ev[2])
        self.assertIn("current_database", ev[3])
        self.assertIn("alembic_version", ev[4])

    # 12 & 15. Idempotent rerun with correct ownership & no record modification
    def test_12_and_15_idempotent_rerun_does_not_modify_records(self):
        existing = SimpleNamespace(
            id=1,
            name="AcademixHive Feature Test School",
            email="feature-test-school@academixhive.test",
            phone="+2348000000001",
            address="12 Innovation Drive, Tech Hub, Lagos",
            is_active=True,
            owner_id=1,
            access_code_id=77,
        )
        FakeSchool = self._build_school_cls(email_matches=[existing], name_matches=[existing])
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "current_app", self.valid_app),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment])),
            patch.object(cts, "School", FakeSchool),
        ):
            res = cts.run_create_test_school()
            self.assertEqual(res["action"], "Found existing")
            self.assertEqual(res["school_id"], 1)
            self.assertEqual(res["access_code_id"], 77)
            self.assertFalse(self.fake_session.committed)
            # Advisory lock transaction must NOT commit or roll back inside Case B;
            # only the initial rollback before SET TRANSACTION happens inside run_create_test_school().
            self.assertEqual(self.fake_session.events.count("rollback"), 1)
            self.assertEqual(self.fake_session.events.count("commit"), 0)
            self.assertEqual(self.fake_session.added, [])
            self.assertEqual(existing.owner_id, 1)
            self.assertEqual(existing.name, "AcademixHive Feature Test School")
            # Release happens cleanly during cleanup_database_resources() afterward
            cts.cleanup_database_resources()
            self.assertEqual(self.fake_session.events.count("rollback"), 2)
            self.assertTrue(self.fake_session.closed)
            self.assertTrue(self.fake_session.removed)

        # Also verify service failure rolls back without leaking raw errors
        self.fake_session = _FakeSession()
        self.fake_session.users_by_id[1] = self.valid_user
        self.fake_db.session = self.fake_session
        FakeSchoolFail = self._build_school_cls(email_matches=[], name_matches=[])
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "current_app", self.valid_app),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment])),
            patch.object(cts, "School", FakeSchoolFail),
            patch.object(
                cts.SchoolAccessCodeService,
                "generate_access_code",
                side_effect=RuntimeError("Simulated commit failure"),
            ),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                cts.run_create_test_school()
            cts.cleanup_database_resources()
        self.assertTrue(self.fake_session.rolled_back)
        self.assertNotIn("Simulated commit failure", str(ctx.exception))
        self.assertTrue(self.fake_session.closed)
        self.assertTrue(self.fake_session.removed)

    # 13 & 15. Existing school with different owner aborts without transferring ownership
    def test_13_existing_school_different_owner_aborts_without_mutation(self):
        existing = SimpleNamespace(
            id=4,
            name="AcademixHive Feature Test School",
            email="feature-test-school@academixhive.test",
            phone="+2348000000001",
            address="12 Innovation Drive, Tech Hub, Lagos",
            is_active=True,
            owner_id=99,
            access_code_id=None,
        )
        FakeSchool = self._build_school_cls(email_matches=[existing], name_matches=[existing])
        with (
            patch.object(cts, "db", self.fake_db),
            patch.object(cts, "current_app", self.valid_app),
            patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
            patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment])),
            patch.object(cts, "School", FakeSchool),
        ):
            with self.assertRaises(cts.TestSchoolAbortError):
                cts.run_create_test_school()

        self.assertEqual(existing.owner_id, 99)
        self.assertFalse(self.fake_session.committed)
        self.assertTrue(self.fake_session.rolled_back)
        self.assertEqual(self.fake_session.added, [])

    # 14 & 15. Conflicting / partial / ambiguous email and name matches abort cleanly
    def test_14_conflicting_and_partial_matches_abort(self):
        s_email = SimpleNamespace(id=2, owner_id=1, name="Other Name", email="feature-test-school@academixhive.test")
        s_name = SimpleNamespace(id=3, owner_id=1, name="AcademixHive Feature Test School", email="other@test.com")

        scenarios = (
            # Case D: email & name match different schools
            ([s_email], [s_name]),
            # Case E: only email matches
            ([s_email], []),
            # Case E: only name matches
            ([], [s_name]),
            # Ambiguous duplicate email matches
            ([s_email, s_name], [s_name]),
            # Ambiguous duplicate name matches
            ([s_email], [s_email, s_name]),
        )

        for email_matches, name_matches in scenarios:
            self.fake_session = _FakeSession()
            self.fake_session.users_by_id[1] = self.valid_user
            self.fake_db.session = self.fake_session
            FakeSchool = self._build_school_cls(email_matches=email_matches, name_matches=name_matches)
            with (
                patch.object(cts, "db", self.fake_db),
                patch.object(cts, "current_app", self.valid_app),
                patch.object(cts, "Role", self._build_role_cls([self.valid_sa_role])),
                patch.object(cts, "UserRole", self._build_ur_cls([self.valid_assignment])),
                patch.object(cts, "School", FakeSchool),
            ):
                with self.assertRaises(cts.TestSchoolAbortError):
                    cts.run_create_test_school()
            self.assertFalse(self.fake_session.committed)
            self.assertTrue(self.fake_session.rolled_back)
            self.assertEqual(self.fake_session.added, [])


DISPOSABLE_PG_URL = os.getenv("TEST_CREATE_SCHOOL_DATABASE_URL", "").strip()


def _has_disposable_pg_target() -> bool:
    if not DISPOSABLE_PG_URL:
        return False
    parsed = make_url(DISPOSABLE_PG_URL)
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


@unittest.skipUnless(
    _has_disposable_pg_target(),
    "Set TEST_CREATE_SCHOOL_DATABASE_URL to a disposable local PostgreSQL database "
    "(never 'academix_db') to execute live PostgreSQL integration tests.",
)
class TestCreateTestSchoolPostgresIntegration(unittest.TestCase):
    """End-to-end PostgreSQL verification against a disposable migrated database."""

    @classmethod
    def setUpClass(cls):
        parsed = make_url(DISPOSABLE_PG_URL)
        cls.test_db_name = parsed.database
        cls.preflight = {
            "env": "development",
            "driver": parsed.drivername,
            "host": (parsed.host or "").strip("[]").lower(),
            "port": parsed.port if parsed.port is not None else cts.DEFAULT_POSTGRES_PORT,
            "database": cls.test_db_name,
        }
        class _DisposableCreateSchoolConfig(Config):
            ACADEMIXHIVE_ENV = "development"
            TESTING = True
            SQLALCHEMY_DATABASE_URI = DISPOSABLE_PG_URL

        cls.app = create_app(_DisposableCreateSchoolConfig)
        cls.app_context = cls.app.app_context()
        cls.app_context.push()
        db.engine.dispose()

        # Verify expected migrated schema + clean seed SUPER_ADMIN id=1 in disposable DB
        cls._cleanup_pg_state(preserve_seed_super_admin=False)
        cls.sa_role = Role.query.filter_by(name="SUPER_ADMIN").first()
        assert cls.sa_role is not None
        db.session.execute(
            text(
                "INSERT INTO users (id, school_id, full_name, email, password_hash, is_active, must_change_password) "
                "VALUES (1, NULL, 'Elechi Andrew Chigaemezu', 'elechiandrewchigaemezu@gmail.com', 'hash', TRUE, FALSE)"
            )
        )
        db.session.execute(text("SELECT setval('users_id_seq', 1, true)"))
        db.session.add(UserRole(user_id=1, role_id=cls.sa_role.id, school_id=None))
        db.session.commit()
        cls._assert_clean_seed_state()

    @classmethod
    def _cleanup_pg_state(cls, preserve_seed_super_admin: bool) -> None:
        db.session.rollback()
        SchoolAccessCodeRedemption.query.delete(synchronize_session=False)
        SchoolAccessCodeReservation.query.delete(synchronize_session=False)
        SchoolRegistrationApplication.query.delete(synchronize_session=False)
        VerificationCode.query.delete(synchronize_session=False)
        if preserve_seed_super_admin:
            UserRole.query.filter(UserRole.user_id != 1).delete(synchronize_session=False)
            # Delete school-bound users (e.g., created principal) first so School can be deleted,
            # then delete School and SchoolAccessCode before deleting non-school users (e.g., other_user).
            User.query.filter(User.id != 1, User.school_id.isnot(None)).delete(synchronize_session=False)
            School.query.delete(synchronize_session=False)
            SchoolAccessCode.query.delete(synchronize_session=False)
            User.query.filter(User.id != 1).delete(synchronize_session=False)
        else:
            UserRole.query.delete(synchronize_session=False)
            User.query.filter(User.school_id.isnot(None)).delete(synchronize_session=False)
            School.query.delete(synchronize_session=False)
            SchoolAccessCode.query.delete(synchronize_session=False)
            User.query.delete(synchronize_session=False)
        db.session.commit()

    @classmethod
    def _assert_clean_seed_state(cls) -> None:
        assert School.query.count() == 0
        assert SchoolAccessCode.query.count() == 0
        assert SchoolRegistrationApplication.query.count() == 0
        assert SchoolAccessCodeReservation.query.count() == 0
        assert SchoolAccessCodeRedemption.query.count() == 0
        assert VerificationCode.query.count() == 0
        assert User.query.count() == 1
        assert UserRole.query.count() == 1

    @classmethod
    def tearDownClass(cls):
        try:
            cls._cleanup_pg_state(preserve_seed_super_admin=True)
            db.session.remove()
            db.engine.dispose()
        finally:
            cls.app_context.pop()

    def setUp(self):
        self._cleanup_pg_state(preserve_seed_super_admin=True)
        self._assert_clean_seed_state()

    def tearDown(self):
        self._cleanup_pg_state(preserve_seed_super_admin=True)
        self._assert_clean_seed_state()

    def test_pg_create_idempotent_ownership_and_conflicts(self):
        with patch.object(cts, "EXPECTED_DB_NAME", self.test_db_name):
            # Case A: create school
            res1 = cts.run_create_test_school(preflight=self.preflight)
            self.assertEqual(res1["action"], "Created new")
            self.assertEqual(res1["owner_id"], 1)
            self.assertIsNotNone(res1["access_code_id"])
            self.assertEqual(School.query.count(), 1)

            # Case B: idempotent rerun under advisory lock returns untouched existing record
            # and retains the PostgreSQL advisory lock until cleanup/rollback releases it
            res2 = cts.run_create_test_school(preflight=self.preflight)
            self.assertEqual(res2["action"], "Found existing")
            self.assertEqual(res2["school_id"], res1["school_id"])
            self.assertEqual(School.query.count(), 1)
            held_locks = db.session.execute(
                text(
                    "SELECT COUNT(*) FROM pg_locks "
                    "WHERE locktype = 'advisory' AND pid = pg_backend_pid() "
                    "AND granted IS TRUE AND objid = :lock_objid"
                ),
                {"lock_objid": cts.TEST_SCHOOL_LOCK_KEY},
            ).scalar()
            self.assertEqual(held_locks, 1)
            db.session.rollback()
            released_locks = db.session.execute(
                text(
                    "SELECT COUNT(*) FROM pg_locks "
                    "WHERE locktype = 'advisory' AND pid = pg_backend_pid() "
                    "AND granted IS TRUE AND objid = :lock_objid"
                ),
                {"lock_objid": cts.TEST_SCHOOL_LOCK_KEY},
            ).scalar()
            self.assertEqual(released_locks, 0)
            db.session.rollback()

            # Case C: composite FK prevents unilateral owner_id tampering; legitimate
            # other-owner school with matching other-user access code triggers ownership abort.
            other_user = User(
                school_id=None,
                full_name="Other Owner",
                email="other-owner@test.com",
                password_hash="hash",
                is_active=True,
                must_change_password=False,
            )
            db.session.add(other_user)
            db.session.flush()
            other_user_id = other_user.id
            db.session.commit()

            # Verify DB constraint fk_schools_access_code_owner_match rejects mismatched owner update
            school = db.session.get(School, res1["school_id"])
            school.owner_id = other_user_id
            with self.assertRaises(IntegrityError) as fk_ctx:
                db.session.commit()
            self.assertIn("fk_schools_access_code_owner_match", str(fk_ctx.exception).lower())
            db.session.rollback()
            self.assertEqual(db.session.get(School, res1["school_id"]).owner_id, 1)

            # Reset Case A school provenance cleanly while preserving other_user & SUPER_ADMIN id=1,
            # then seed a constraint-valid School legitimately owned by other_user.
            SchoolAccessCodeRedemption.query.delete(synchronize_session=False)
            SchoolAccessCodeReservation.query.delete(synchronize_session=False)
            SchoolRegistrationApplication.query.delete(synchronize_session=False)
            VerificationCode.query.delete(synchronize_session=False)
            UserRole.query.filter(UserRole.user_id != 1).delete(synchronize_session=False)
            User.query.filter(User.id.notin_([1, other_user_id])).delete(synchronize_session=False)
            School.query.delete(synchronize_session=False)
            SchoolAccessCode.query.delete(synchronize_session=False)
            db.session.commit()

            other_code = SchoolAccessCode(
                code_hash=hashlib.sha256(b"OTHER-OWNER-CODE").hexdigest(),
                code_prefix="ACX-OTHER",
                issuer_id=other_user_id,
                status=SchoolAccessCode.STATUS_REDEEMED,
                redeemed_at=datetime.now(timezone.utc),
            )
            db.session.add(other_code)
            db.session.flush()
            other_school = School(
                name=cts.TEST_SCHOOL_NAME,
                email=cts.TEST_SCHOOL_EMAIL,
                phone=cts.TEST_SCHOOL_PHONE,
                address=cts.TEST_SCHOOL_ADDRESS,
                is_active=True,
                owner_id=other_user_id,
                access_code_id=other_code.id,
            )
            db.session.add(other_school)
            db.session.commit()
            other_school_id = other_school.id
            other_code_id = other_code.id

            with self.assertRaises(cts.TestSchoolAbortError):
                cts.run_create_test_school(preflight=self.preflight)
            refreshed_other_school = db.session.get(School, other_school_id)
            self.assertEqual(refreshed_other_school.owner_id, other_user_id)
            self.assertEqual(refreshed_other_school.access_code_id, other_code_id)

            # Verify SUPER_ADMIN user 1 and its single UserRole remained unmodified
            sa_user = db.session.get(User, 1)
            self.assertEqual(sa_user.email, "elechiandrewchigaemezu@gmail.com")
            self.assertIsNone(sa_user.school_id)
            self.assertTrue(sa_user.is_active)
            self.assertFalse(sa_user.must_change_password)
            sa_urs = UserRole.query.filter_by(user_id=1).all()
            self.assertEqual(len(sa_urs), 1)
            self.assertIsNone(sa_urs[0].school_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
