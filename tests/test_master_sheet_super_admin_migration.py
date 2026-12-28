import unittest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic import op

from migrations.versions.b4c5d6e7f8a9_add_view_master_sheets_to_super_admin import (
    upgrade,
    downgrade,
    revision,
    down_revision,
    TARGET_ROLE,
    TARGET_PERMISSION,
)

CATALOG_PERMISSIONS = [
    (1, "manage_school", "Manage core school info"),
    (6, "view_users", "View user accounts"),
    (7, "create_users", "Create user accounts"),
    (8, "manage_users", "Manage user accounts"),
    (16, "assign_subject_teachers", "Assign subject teachers"),
    (32, "manage_score_entry_suspension", "Manage score entry suspension"),
    (38, "view_results", "View results"),
    (43, "manage_master_sheets", "Manage master sheets"),
    (44, "view_master_sheets", "View master sheets"),
    (45, "manage_broadsheets", "Manage broadsheets"),
    (46, "view_broadsheets", "View broadsheets"),
]

BASELINE_SUPER_ADMIN_PERMISSIONS = [
    "manage_school",
    "view_users",
    "create_users",
    "manage_users",
    "assign_subject_teachers",
    "manage_score_entry_suspension",
    "view_results",
]

BASELINE_PRINCIPAL_PERMISSIONS = [
    "manage_school",
    "view_users",
    "create_users",
    "manage_users",
    "assign_subject_teachers",
    "manage_score_entry_suspension",
    "view_results",
    "manage_master_sheets",
    "view_master_sheets",
    "manage_broadsheets",
    "view_broadsheets",
]


class TestMasterSheetSuperAdminMigration(unittest.TestCase):
    """
    Isolated unit test suite for migration b4c5d6e7f8a9.
    Uses an in-memory SQLite database to verify migration safety without touching live databases.
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        self.roles_table = sa.Table(
            "roles",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, nullable=False),
        )

        self.permissions_table = sa.Table(
            "permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, nullable=False),
            sa.Column("description", sa.String),
        )

        self.role_permissions_table = sa.Table(
            "role_permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("role_id", sa.Integer, sa.ForeignKey("roles.id"), nullable=False),
            sa.Column("permission_id", sa.Integer, sa.ForeignKey("permissions.id"), nullable=False),
        )

        self.metadata.create_all(self.engine)
        self._populate_baseline_state()

    def _populate_baseline_state(self):
        with self.engine.begin() as conn:
            conn.execute(
                self.roles_table.insert(),
                [
                    {"id": 1, "name": "SUPER_ADMIN"},
                    {"id": 2, "name": "PRINCIPAL"},
                    {"id": 3, "name": "ICT_ADMIN"},
                    {"id": 4, "name": "TEACHER"},
                ],
            )

            conn.execute(
                self.permissions_table.insert(),
                [
                    {"id": pid, "name": pname, "description": pdesc}
                    for pid, pname, pdesc in CATALOG_PERMISSIONS
                ],
            )

            perm_map = {pname: pid for pid, pname, _ in CATALOG_PERMISSIONS}

            sa_mappings = [
                {"role_id": 1, "permission_id": perm_map[pname]}
                for pname in BASELINE_SUPER_ADMIN_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), sa_mappings)

            princ_mappings = [
                {"role_id": 2, "permission_id": perm_map[pname]}
                for pname in BASELINE_PRINCIPAL_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), princ_mappings)

    def _execute_in_alembic_context(self, func):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            func()

    def _get_role_permissions(self, role_name: str):
        with self.engine.connect() as conn:
            rows = conn.execute(
                sa.select(self.permissions_table.c.name)
                .select_from(
                    self.role_permissions_table.join(
                        self.roles_table, self.roles_table.c.id == self.role_permissions_table.c.role_id
                    ).join(
                        self.permissions_table, self.permissions_table.c.id == self.role_permissions_table.c.permission_id
                    )
                )
                .where(self.roles_table.c.name == role_name)
            ).scalars().all()
            return sorted(list(rows))

    def test_01_migration_metadata(self):
        """Verify revision ID, down_revision, and target constants."""
        self.assertEqual(revision, "b4c5d6e7f8a9")
        self.assertEqual(down_revision, "a2b3c4d5e6f7")
        self.assertEqual(TARGET_ROLE, "SUPER_ADMIN")
        self.assertEqual(TARGET_PERMISSION, "view_master_sheets")

    def test_02_upgrade_adds_view_master_sheets_to_super_admin(self):
        """Verify upgrade adds view_master_sheets to SUPER_ADMIN when absent."""
        initial_perms = self._get_role_permissions("SUPER_ADMIN")
        self.assertNotIn("view_master_sheets", initial_perms)

        self._execute_in_alembic_context(upgrade)

        post_perms = self._get_role_permissions("SUPER_ADMIN")
        self.assertIn("view_master_sheets", post_perms)
        self.assertEqual(len(post_perms), len(initial_perms) + 1)

    def test_03_upgrade_fails_if_mapping_already_exists(self):
        """Verify upgrade raises ValueError if the mapping already exists."""
        self._execute_in_alembic_context(upgrade)
        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("already exists", str(ctx.exception))

    def test_04_upgrade_fails_if_role_missing(self):
        """Verify upgrade raises ValueError when SUPER_ADMIN role is missing."""
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.delete().where(self.roles_table.c.name == "SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one role named 'SUPER_ADMIN', but found 0", str(ctx.exception))

    def test_05_upgrade_fails_if_role_duplicated(self):
        """Verify upgrade raises ValueError when SUPER_ADMIN role has duplicate records."""
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.insert(), [{"id": 99, "name": "SUPER_ADMIN"}])

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one role named 'SUPER_ADMIN', but found 2 duplicate records", str(ctx.exception))

    def test_06_upgrade_fails_if_permission_missing(self):
        """Verify upgrade raises ValueError when view_master_sheets permission is missing."""
        with self.engine.begin() as conn:
            conn.execute(self.permissions_table.delete().where(self.permissions_table.c.name == "view_master_sheets"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one permission named 'view_master_sheets', but found 0", str(ctx.exception))

    def test_07_upgrade_fails_if_permission_duplicated(self):
        """Verify upgrade raises ValueError when view_master_sheets permission has duplicate records."""
        with self.engine.begin() as conn:
            conn.execute(self.permissions_table.insert(), [{"id": 999, "name": "view_master_sheets", "description": "dup"}])

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one permission named 'view_master_sheets', but found 2 duplicate records", str(ctx.exception))

    def test_08_downgrade_removes_view_master_sheets_from_super_admin(self):
        """Verify downgrade removes only the view_master_sheets mapping from SUPER_ADMIN."""
        self._execute_in_alembic_context(upgrade)
        self.assertIn("view_master_sheets", self._get_role_permissions("SUPER_ADMIN"))

        self._execute_in_alembic_context(downgrade)
        self.assertNotIn("view_master_sheets", self._get_role_permissions("SUPER_ADMIN"))

    def test_09_downgrade_does_not_remove_unrelated_role_permission_mappings(self):
        """Verify downgrade preserves all other permissions of SUPER_ADMIN and other roles."""
        initial_super_perms = self._get_role_permissions("SUPER_ADMIN")
        initial_princ_perms = self._get_role_permissions("PRINCIPAL")

        self._execute_in_alembic_context(upgrade)
        self._execute_in_alembic_context(downgrade)

        self.assertEqual(self._get_role_permissions("SUPER_ADMIN"), initial_super_perms)
        self.assertEqual(self._get_role_permissions("PRINCIPAL"), initial_princ_perms)

    def test_10_downgrade_fails_if_role_missing(self):
        """Verify downgrade raises ValueError if SUPER_ADMIN role is missing."""
        self._execute_in_alembic_context(upgrade)
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.delete().where(self.roles_table.c.name == "SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one role named 'SUPER_ADMIN', but found 0", str(ctx.exception))

    def test_11_downgrade_fails_if_role_duplicated(self):
        """Verify downgrade raises ValueError if SUPER_ADMIN role is duplicated."""
        self._execute_in_alembic_context(upgrade)
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.insert(), [{"id": 99, "name": "SUPER_ADMIN"}])

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one role named 'SUPER_ADMIN', but found 2 duplicate records", str(ctx.exception))

    def test_12_downgrade_fails_if_permission_missing(self):
        """Verify downgrade raises ValueError if view_master_sheets permission is missing."""
        self._execute_in_alembic_context(upgrade)
        with self.engine.begin() as conn:
            conn.execute(self.permissions_table.delete().where(self.permissions_table.c.name == "view_master_sheets"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one permission named 'view_master_sheets', but found 0", str(ctx.exception))

    def test_13_downgrade_fails_if_permission_duplicated(self):
        """Verify downgrade raises ValueError if view_master_sheets permission is duplicated."""
        self._execute_in_alembic_context(upgrade)
        with self.engine.begin() as conn:
            conn.execute(self.permissions_table.insert(), [{"id": 999, "name": "view_master_sheets", "description": "dup"}])

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one permission named 'view_master_sheets', but found 2 duplicate records", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
