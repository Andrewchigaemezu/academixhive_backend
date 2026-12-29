import os
import types
import unittest
from unittest.mock import MagicMock, patch

from flask import Flask
from sqlalchemy.engine.url import make_url

import tests.test_schema_isolation_helper as helper


class TestSchemaIsolationDatabaseGuard(unittest.TestCase):
    """
    Non-database unit tests verifying that the PostgreSQL test isolation guard:
    - Accepts only ACADEMIXHIVE_ENV=testing targeting academixtest_db.
    - Rejects academix_db, production DBs, SQLite, and arbitrary DB names.
    - Rejects missing/non-testing ACADEMIXHIVE_ENV values.
    - Prevents bypass via conflicting DATABASE_URL / SQLALCHEMY_DATABASE_URI or mismatched
      live SQLAlchemy/psycopg connection database names BEFORE creating schemas or tables.
    """

    def _clean_env(self, **overrides):
        base = {
            "ACADEMIXHIVE_ENV": "testing",
            "DATABASE_URL": "postgresql+psycopg://postgres:pass@localhost:5432/academixtest_db",
            "SQLALCHEMY_DATABASE_URI": "postgresql+psycopg://postgres:pass@localhost:5432/academixtest_db",
            "FLASK_SECRET_KEY": "test_secret_key_for_unit_guard_verification",
            "JWT_SECRET_KEY": "test_jwt_key_for_unit_guard_verification",
            "SCRATCH_CARD_HMAC_SECRET": "test_hmac_key_for_unit_guard_verification",
        }
        base.update(overrides)
        return {k: v for k, v in base.items() if v is not None}

    def test_01_accepts_testing_env_with_academixtest_db(self):
        env = self._clean_env()
        with patch.dict(os.environ, env, clear=True):
            uri = helper.validate_test_database_environment()
            self.assertIn("academixtest_db", uri)

            mock_app = Flask("guard_test")
            mock_app.config["ACADEMIXHIVE_ENV"] = "testing"
            mock_app.config["TESTING"] = True
            mock_app.config["SQLALCHEMY_DATABASE_URI"] = env["DATABASE_URL"]

            mock_conn = MagicMock()
            mock_conn.execute.return_value.scalar.return_value = "academixtest_db"
            mock_engine = MagicMock()
            mock_engine.dialect.name = "postgresql"
            mock_engine.url = make_url(env["DATABASE_URL"])
            mock_engine.connect.return_value.__enter__.return_value = mock_conn

            helper.validate_resolved_sqlalchemy_database(mock_app, mock_engine)
            mock_conn.execute.assert_called_once()

    def test_02_rejects_academix_db_and_never_creates_schema(self):
        env = self._clean_env(
            DATABASE_URL="postgresql+psycopg://postgres:pass@localhost:5432/academix_db",
            SQLALCHEMY_DATABASE_URI=None,
        )

        class DummyTest:
            pass

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(helper, "create_app") as mock_create_app,
            patch.object(helper.psycopg, "connect") as mock_pg_connect,
            patch.object(helper.db, "create_all") as mock_create_all,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                helper.setup_isolated_schema(DummyTest, prefix="guard")

            self.assertIn("academix_db", str(ctx.exception))
            self.assertIn("academixtest_db", str(ctx.exception))
            mock_create_app.assert_not_called()
            mock_pg_connect.assert_not_called()
            mock_create_all.assert_not_called()

    def test_03_rejects_other_and_production_database_names(self):
        for bad_url in (
            "postgresql+psycopg://postgres:pass@prod-host:5432/academix_prod",
            "postgresql+psycopg://postgres:pass@localhost:5432/postgres",
            "sqlite:///local_test.db",
            "postgresql+psycopg://postgres:pass@localhost:5432/",
        ):
            env = self._clean_env(DATABASE_URL=bad_url, SQLALCHEMY_DATABASE_URI=None)
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(RuntimeError):
                    helper.validate_test_database_environment()

    def test_04_rejects_missing_or_non_testing_environment(self):
        for bad_env in (None, "", "   ", "development", "production", "test"):
            env = self._clean_env(ACADEMIXHIVE_ENV=bad_env)
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaises(RuntimeError) as ctx:
                    helper.validate_test_database_environment()
                self.assertIn("ACADEMIXHIVE_ENV", str(ctx.exception))

    def test_05_rejects_conflicting_database_url_and_sqlalchemy_database_uri(self):
        env = self._clean_env(
            DATABASE_URL="postgresql+psycopg://postgres:pass@localhost:5432/academixtest_db",
            SQLALCHEMY_DATABASE_URI="postgresql+psycopg://postgres:pass@localhost:5432/academix_db",
        )
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError) as ctx:
                helper.validate_test_database_environment()
            self.assertIn("academix_db", str(ctx.exception))

        # Even if both say academixtest_db, conflicting hosts/ports are rejected
        env_diff_host = self._clean_env(
            DATABASE_URL="postgresql+psycopg://postgres:pass@localhost:5432/academixtest_db",
            SQLALCHEMY_DATABASE_URI="postgresql+psycopg://postgres:pass@127.0.0.1:5433/academixtest_db",
        )
        with patch.dict(os.environ, env_diff_host, clear=True):
            with self.assertRaises(RuntimeError) as ctx:
                helper.validate_test_database_environment()
            self.assertIn("conflicting", str(ctx.exception).lower())

    def test_06_rejects_live_connection_mismatch_before_schema_creation(self):
        env = self._clean_env()

        class DummyTest:
            pass

        fake_app = Flask("mismatch_test")
        fake_app.config["ACADEMIXHIVE_ENV"] = "testing"
        fake_app.config["TESTING"] = True
        fake_app.config["SQLALCHEMY_DATABASE_URI"] = env["DATABASE_URL"]

        mock_conn = MagicMock()
        mock_conn.execute.return_value.scalar.return_value = "academix_db"
        mock_engine = MagicMock()
        mock_engine.dialect.name = "postgresql"
        mock_engine.url = make_url(env["DATABASE_URL"])
        mock_engine.connect.return_value.__enter__.return_value = mock_conn

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(helper, "create_app", return_value=fake_app),
            patch.object(helper, "db", types.SimpleNamespace(engine=mock_engine, create_all=MagicMock())),
            patch.object(helper.psycopg, "connect") as mock_pg_connect,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                helper.setup_isolated_schema(DummyTest, prefix="guard")

            self.assertIn("academix_db", str(ctx.exception))
            mock_pg_connect.assert_not_called()
            helper.db.create_all.assert_not_called()

    def test_07_setup_succeeds_only_after_live_database_verified_as_academixtest_db(self):
        env = self._clean_env()

        class DummyTest:
            pass

        fake_app = Flask("ok_test")
        fake_app.config["ACADEMIXHIVE_ENV"] = "testing"
        fake_app.config["TESTING"] = True
        fake_app.config["SQLALCHEMY_DATABASE_URI"] = env["DATABASE_URL"]

        mock_sqla_conn = MagicMock()
        mock_sqla_conn.execute.return_value.scalar.return_value = "academixtest_db"
        mock_engine = MagicMock()
        mock_engine.dialect.name = "postgresql"
        mock_engine.url = make_url(env["DATABASE_URL"])
        mock_engine.connect.return_value.__enter__.return_value = mock_sqla_conn

        mock_cur = MagicMock()
        mock_cur.fetchone.return_value = ("academixtest_db",)
        mock_pg_conn = MagicMock()
        mock_pg_conn.cursor.return_value.__enter__.return_value = mock_cur

        fake_db = types.SimpleNamespace(engine=mock_engine, create_all=MagicMock())

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(helper, "create_app", return_value=fake_app),
            patch.object(helper, "db", fake_db),
            patch.object(helper.psycopg, "connect", return_value=mock_pg_conn),
            patch.object(helper.event, "listen") as mock_listen,
            patch.object(helper, "copy_reference_rbac_tables") as mock_copy_rbac,
        ):
            helper.setup_isolated_schema(DummyTest, prefix="guard_ok")

            self.assertTrue(DummyTest._schema_created_on_academixtest_db)
            self.assertTrue(DummyTest.schema_name.startswith("guard_ok_"))
            executed_sql = [call.args[0] for call in mock_cur.execute.call_args_list]
            self.assertIn("SELECT current_database();", executed_sql)
            self.assertTrue(any(sql.startswith("CREATE SCHEMA IF NOT EXISTS guard_ok_") for sql in executed_sql))
            fake_db.create_all.assert_called_once()
            mock_copy_rbac.assert_called_once_with(DummyTest.psycopg_conn_str, DummyTest.schema_name)
            self.assertEqual(mock_listen.call_count, 2)
            DummyTest.app_context.pop()

    def test_08_copy_reference_rbac_tables_rejects_non_test_db(self):
        with (
            patch.object(helper.psycopg, "connect") as mock_pg_connect,
        ):
            with self.assertRaises(RuntimeError):
                helper.copy_reference_rbac_tables(
                    "postgresql://postgres:pass@localhost:5432/academix_db",
                    "some_schema",
                )
            mock_pg_connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
