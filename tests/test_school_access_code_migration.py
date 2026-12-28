import unittest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic import op

from migrations.versions.c5d6e7f8a9b0_add_school_access_codes_and_permanent_ownership import (
    upgrade,
    downgrade,
    revision,
    down_revision,
)


class TestSchoolAccessCodeMigration(unittest.TestCase):
    """
    Isolated unit test suite for migration c5d6e7f8a9b0.
    Uses an in-memory SQLite database to verify migration schema modifications,
    foreign keys, indexes, and safe upgrade/downgrade execution without touching persistent databases.
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        # Prerequisite tables existing prior to migration
        self.users_table = sa.Table(
            "users",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("email", sa.String(255), nullable=False),
        )

        self.schools_table = sa.Table(
            "schools",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String(255), nullable=False),
            sa.Column("email", sa.String(255), nullable=False),
        )

        self.apps_table = sa.Table(
            "school_registration_applications",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("school_name", sa.String(255), nullable=False),
        )

        self.metadata.create_all(self.engine)

    def _execute_in_alembic_context(self, func):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            func()

    def test_01_migration_metadata(self):
        """Verifies migration revision chaining from b4c5d6e7f8a9."""
        self.assertEqual(revision, "c5d6e7f8a9b0")
        self.assertEqual(down_revision, "b4c5d6e7f8a9")

    def test_02_upgrade_creates_tables_and_columns(self):
        """Verifies upgrade creates school_access_codes, redemptions, and alters schools/applications."""
        self._execute_in_alembic_context(upgrade)

        inspector = sa.inspect(self.engine)
        table_names = inspector.get_table_names()

        self.assertIn("school_access_codes", table_names)
        self.assertIn("school_access_code_redemptions", table_names)

        school_cols = [c["name"] for c in inspector.get_columns("schools")]
        self.assertIn("owner_id", school_cols)
        self.assertIn("access_code_id", school_cols)

        app_cols = [c["name"] for c in inspector.get_columns("school_registration_applications")]
        self.assertIn("access_code_id", app_cols)

        # Verify foreign keys and deletion policies on school_access_code_redemptions
        fks = inspector.get_foreign_keys("school_access_code_redemptions")
        fk_map = {fk["name"]: fk for fk in fks}
        self.assertIn("fk_school_access_code_redemptions_access_code_id", fk_map)
        self.assertEqual(
            fk_map["fk_school_access_code_redemptions_access_code_id"]["options"].get("ondelete"),
            "RESTRICT",
        )
        self.assertEqual(
            fk_map["fk_school_access_code_redemptions_school_id"]["options"].get("ondelete"),
            "CASCADE",
        )
        self.assertEqual(
            fk_map["fk_school_access_code_redemptions_application_id"]["options"].get("ondelete"),
            "SET NULL",
        )

        # Verify unique constraints on school_access_code_redemptions
        red_uqs = inspector.get_unique_constraints("school_access_code_redemptions")
        red_uq_names = {uq["name"]: uq["column_names"] for uq in red_uqs}
        self.assertIn("uq_school_access_code_redemptions_school_id", red_uq_names)
        self.assertEqual(red_uq_names["uq_school_access_code_redemptions_school_id"], ["school_id"])
        self.assertIn("uq_school_access_code_redemptions_application_id", red_uq_names)
        self.assertEqual(red_uq_names["uq_school_access_code_redemptions_application_id"], ["application_id"])

        # Verify composite index on school_access_code_redemptions
        red_indexes = inspector.get_indexes("school_access_code_redemptions")
        red_idx_names = {idx["name"]: idx["column_names"] for idx in red_indexes}
        self.assertIn("ix_school_access_code_redemptions_code_redeemed_at", red_idx_names)
        self.assertEqual(red_idx_names["ix_school_access_code_redemptions_code_redeemed_at"], ["access_code_id", "redeemed_at"])
        self.assertNotIn("ix_school_access_code_redemptions_access_code_id", red_idx_names)

        # Verify school_access_codes has unique constraint without redundant standalone unique index
        code_uqs = inspector.get_unique_constraints("school_access_codes")
        code_uq_names = {uq["name"]: uq["column_names"] for uq in code_uqs}
        self.assertIn("uq_school_access_codes_code_hash", code_uq_names)
        self.assertEqual(code_uq_names["uq_school_access_codes_code_hash"], ["code_hash"])

        code_indexes = inspector.get_indexes("school_access_codes")
        code_idx_names = [idx["name"] for idx in code_indexes]
        self.assertNotIn("ix_school_access_codes_code_hash", code_idx_names)

    def test_03_downgrade_reverts_changes_cleanly(self):
        """Verifies downgrade removes added tables and columns cleanly."""
        self._execute_in_alembic_context(upgrade)
        self._execute_in_alembic_context(downgrade)

        inspector = sa.inspect(self.engine)
        table_names = inspector.get_table_names()

        self.assertNotIn("school_access_codes", table_names)
        self.assertNotIn("school_access_code_redemptions", table_names)

        school_cols = [c["name"] for c in inspector.get_columns("schools")]
        self.assertNotIn("owner_id", school_cols)
        self.assertNotIn("access_code_id", school_cols)

        app_cols = [c["name"] for c in inspector.get_columns("school_registration_applications")]
        self.assertNotIn("access_code_id", app_cols)


if __name__ == "__main__":
    unittest.main()
