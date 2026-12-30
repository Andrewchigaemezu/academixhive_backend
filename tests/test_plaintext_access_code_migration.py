import hashlib
import unittest
import sqlalchemy as sa
from alembic import op
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.util.exc import CommandError

from migrations.versions.n6c7d8e9f0a1_store_plaintext_access_code_and_remove_prefix import (
    down_revision,
    downgrade,
    revision,
    upgrade,
)


class TestPlaintextAccessCodeMigration(unittest.TestCase):
    """
    Isolated schema and data migration tests for n6c7d8e9f0a1:
    - Verifies linear chaining from m5b6c7d8e9f0.
    - Verifies upgrade adds nullable `code`, creates `uq_school_access_codes_code`,
      drops `code_prefix`, and preserves existing hash-only legacy rows.
    - Verifies nullable `code` allows multiple legacy NULL rows while enforcing uniqueness
      across populated plaintext codes.
    - Verifies downgrade explicitly raises CommandError without modifying schema or discarding plaintext data.
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        self.users = sa.Table(
            "users",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("email", sa.String(255), nullable=False),
        )
        self.access_codes = sa.Table(
            "school_access_codes",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("code_hash", sa.String(64), nullable=False),
            sa.Column("code_prefix", sa.String(32), nullable=False),
            sa.Column("issuer_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.UniqueConstraint("code_hash", name="uq_school_access_codes_code_hash"),
        )
        self.metadata.create_all(self.engine)

        with self.engine.begin() as conn:
            conn.execute(sa.text("INSERT INTO users (id, email) VALUES (1, 'sa@test.com')"))
            conn.execute(
                sa.text(
                    "INSERT INTO school_access_codes (id, code_hash, code_prefix, issuer_id, status) "
                    "VALUES (:id1, :h1, :p1, 1, 'ACTIVE'), (:id2, :h2, :p2, 1, 'REDEEMED')"
                ),
                {
                    "id1": 10,
                    "h1": hashlib.sha256(b"ACADEMIXHIVE-AAAA-BBBB-CCCC-DDDD").hexdigest(),
                    "p1": "ACADEMIXHIVE-...DDDD",
                    "id2": 11,
                    "h2": hashlib.sha256(b"ACADEMIXHIVE-EEEE-FFFF-GGGG-HHHH").hexdigest(),
                    "p2": "ACADEMIXHIVE-...HHHH",
                },
            )

    def _run_migration(self, fn):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            fn()

    def test_01_revision_metadata(self):
        self.assertEqual(revision, "n6c7d8e9f0a1")
        self.assertEqual(down_revision, "m5b6c7d8e9f0")

    def test_02_upgrade_preserves_legacy_rows_and_enforces_code_uniqueness(self):
        self._run_migration(upgrade)

        inspector = sa.inspect(self.engine)
        cols = {c["name"]: c for c in inspector.get_columns("school_access_codes")}
        self.assertIn("code", cols)
        self.assertTrue(cols["code"]["nullable"])
        self.assertIn("code_hash", cols)
        self.assertNotIn("code_prefix", cols)

        uq_names = {u["name"] for u in inspector.get_unique_constraints("school_access_codes")}
        self.assertIn("uq_school_access_codes_code", uq_names)
        self.assertIn("uq_school_access_codes_code_hash", uq_names)

        with self.engine.begin() as conn:
            rows = conn.execute(
                sa.text("SELECT id, code, code_hash, status FROM school_access_codes ORDER BY id")
            ).fetchall()
            self.assertEqual(len(rows), 2)
            self.assertIsNone(rows[0][1])
            self.assertIsNone(rows[1][1])
            self.assertEqual(rows[0][3], "ACTIVE")
            self.assertEqual(rows[1][3], "REDEEMED")

            # Multiple NULL legacy rows coexist, while duplicate plaintext raises IntegrityError
            conn.execute(
                sa.text(
                    "INSERT INTO school_access_codes (id, code, code_hash, issuer_id, status) "
                    "VALUES (12, 'ACADEMIXHIVE-004821QZKM', :h, 1, 'ACTIVE')"
                ),
                {"h": hashlib.sha256(b"ACADEMIXHIVE-004821QZKM").hexdigest()},
            )
            with self.assertRaises(sa.exc.IntegrityError):
                conn.execute(
                    sa.text(
                        "INSERT INTO school_access_codes (id, code, code_hash, issuer_id, status) "
                        "VALUES (13, 'ACADEMIXHIVE-004821QZKM', :h, 1, 'ACTIVE')"
                    ),
                    {"h": hashlib.sha256(b"DIFFERENT_HASH").hexdigest()},
                )

    def test_03_downgrade_explicitly_rejected(self):
        self._run_migration(upgrade)
        with self.engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO school_access_codes (id, code, code_hash, issuer_id, status) "
                    "VALUES (12, 'ACADEMIXHIVE-004821QZKM', :h, 1, 'ACTIVE')"
                ),
                {"h": hashlib.sha256(b"ACADEMIXHIVE-004821QZKM").hexdigest()},
            )

        with self.assertRaises(CommandError) as ctx:
            self._run_migration(downgrade)

        msg = str(ctx.exception).lower()
        self.assertIn("code_prefix", msg)
        self.assertIn("plaintext", msg)

        inspector = sa.inspect(self.engine)
        cols = {c["name"]: c for c in inspector.get_columns("school_access_codes")}
        self.assertIn("code", cols)
        self.assertNotIn("code_prefix", cols)

        with self.engine.begin() as conn:
            rows = conn.execute(
                sa.text("SELECT id, code FROM school_access_codes ORDER BY id")
            ).fetchall()
            self.assertEqual(rows[0], (10, None))
            self.assertEqual(rows[1], (11, None))
            self.assertEqual(rows[2], (12, "ACADEMIXHIVE-004821QZKM"))


if __name__ == "__main__":
    unittest.main()
