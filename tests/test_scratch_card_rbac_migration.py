from importlib.machinery import SourceFileLoader
import os
import unittest
from unittest.mock import patch

import sqlalchemy as sa
from alembic import op
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy.dialects import postgresql


MIGRATION_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "migrations",
        "versions",
        "j2e3f4a5b6c7_restrict_scratch_cards_rbac_to_super_admin.py",
    )
)
_mig = SourceFileLoader("mig_j2e3f4a5b6c7", MIGRATION_PATH).load_module()


class TestScratchCardRbacMigration(unittest.TestCase):
    """
    Isolated SQLite in-memory verification of migration j2e3f4a5b6c7
    (SUPER_ADMIN-exclusive Scratch Card RBAC, obsolete PIN permission cleanup,
    FK dependency guard, and explicit downgrade irreversibility).
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        self.roles_table = sa.Table(
            "roles",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, unique=True, nullable=False),
        )
        self.permissions_table = sa.Table(
            "permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, unique=True, nullable=False),
            sa.Column("description", sa.String, nullable=False),
        )
        self.role_permissions_table = sa.Table(
            "role_permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("role_id", sa.Integer, sa.ForeignKey("roles.id"), nullable=False),
            sa.Column("permission_id", sa.Integer, sa.ForeignKey("permissions.id"), nullable=False),
            sa.UniqueConstraint("role_id", "permission_id", name="uq_rp"),
        )
        self.metadata.create_all(self.engine)

        with self.engine.begin() as conn:
            conn.execute(
                self.roles_table.insert(),
                [
                    {"id": 1, "name": "SUPER_ADMIN"},
                    {"id": 2, "name": "PRINCIPAL"},
                    {"id": 3, "name": "ICT_ADMIN"},
                    {"id": 4, "name": "TEACHER"},
                    {"id": 5, "name": "BURSAR"},
                ],
            )
            conn.execute(
                self.permissions_table.insert(),
                [
                    {"id": 1, "name": "print_scratch_cards", "description": "Print scratch cards"},
                    {"id": 2, "name": "manage_result_pins", "description": "Manage result pins"},
                    {"id": 3, "name": "generate_student_pins", "description": "Generate student pins"},
                    {"id": 4, "name": "recover_result_pins", "description": "Recover result pins"},
                    {"id": 5, "name": "publish_results", "description": "Publish results"},
                ],
            )
            conn.execute(
                self.role_permissions_table.insert(),
                [
                    {"role_id": 1, "permission_id": 1},
                    {"role_id": 1, "permission_id": 5},
                    {"role_id": 2, "permission_id": 1},
                    {"role_id": 2, "permission_id": 2},
                    {"role_id": 2, "permission_id": 3},
                    {"role_id": 2, "permission_id": 4},
                    {"role_id": 2, "permission_id": 5},
                    {"role_id": 3, "permission_id": 1},
                    {"role_id": 3, "permission_id": 2},
                    {"role_id": 3, "permission_id": 3},
                    {"role_id": 3, "permission_id": 4},
                    # Non-hardcoded custom role holding print_scratch_cards & obsolete PIN perm
                    {"role_id": 5, "permission_id": 1},
                    {"role_id": 5, "permission_id": 3},
                ],
            )

    def tearDown(self):
        self.engine.dispose()

    def _exec(self, fn):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            fn()

    def _perms_for_role(self, role_name: str):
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
            ).fetchall()
        return {r[0] for r in rows}

    def test_revision_lineage_and_offline_refusal(self):
        self.assertEqual(_mig.revision, "j2e3f4a5b6c7")
        self.assertEqual(_mig.down_revision, "i1d2e3f4a5b6")

        with patch.object(_mig.context, "is_offline_mode", return_value=True):
            with self.assertRaises(RuntimeError) as ctx:
                _mig.upgrade()
            self.assertIn("Offline upgrade is refused", str(ctx.exception))

    def test_upgrade_exclusive_super_admin_and_obsolete_cleanup(self):
        self._exec(_mig.upgrade)

        # Exclusive SUPER_ADMIN ownership (no other role retains print_scratch_cards, including custom BURSAR)
        self.assertIn("print_scratch_cards", self._perms_for_role("SUPER_ADMIN"))
        for role_name in ("PRINCIPAL", "ICT_ADMIN", "TEACHER", "BURSAR"):
            role_perms = self._perms_for_role(role_name)
            self.assertNotIn("print_scratch_cards", role_perms)
            self.assertNotIn("manage_result_pins", role_perms)
            self.assertNotIn("generate_student_pins", role_perms)
            self.assertNotIn("recover_result_pins", role_perms)
        self.assertIn("publish_results", self._perms_for_role("PRINCIPAL"))

        with self.engine.connect() as conn:
            remaining_names = {
                r[0] for r in conn.execute(sa.select(self.permissions_table.c.name)).fetchall()
            }
            sa_count = conn.execute(
                sa.select(sa.func.count())
                .select_from(self.role_permissions_table)
                .where(
                    sa.and_(
                        self.role_permissions_table.c.role_id == 1,
                        self.role_permissions_table.c.permission_id == 1,
                    )
                )
            ).scalar()

        self.assertEqual(sa_count, 1)
        self.assertIn("print_scratch_cards", remaining_names)
        self.assertNotIn("manage_result_pins", remaining_names)
        self.assertNotIn("generate_student_pins", remaining_names)
        self.assertNotIn("recover_result_pins", remaining_names)

        # Downgrade explicitly refuses irreversible silent reconstruction
        with self.assertRaises(RuntimeError) as down_ctx:
            self._exec(_mig.downgrade)
        self.assertIn("irreversible", str(down_ctx.exception).lower())

        # State remains untouched after failed downgrade
        self.assertIn("print_scratch_cards", self._perms_for_role("SUPER_ADMIN"))
        self.assertNotIn("print_scratch_cards", self._perms_for_role("PRINCIPAL"))
        self.assertNotIn("print_scratch_cards", self._perms_for_role("ICT_ADMIN"))

    def test_upgrade_inserts_missing_super_admin_mapping_without_duplicates(self):
        with self.engine.begin() as conn:
            conn.execute(
                self.role_permissions_table.delete().where(
                    sa.and_(
                        self.role_permissions_table.c.role_id == 1,
                        self.role_permissions_table.c.permission_id == 1,
                    )
                )
            )

        self._exec(_mig.upgrade)
        self.assertIn("print_scratch_cards", self._perms_for_role("SUPER_ADMIN"))

        # Re-running against state that already has SUPER_ADMIN mapping prevents duplicates
        self._exec(_mig.upgrade)
        with self.engine.connect() as conn:
            sa_count = conn.execute(
                sa.select(sa.func.count())
                .select_from(self.role_permissions_table)
                .where(
                    sa.and_(
                        self.role_permissions_table.c.role_id == 1,
                        self.role_permissions_table.c.permission_id == 1,
                    )
                )
            ).scalar()
        self.assertEqual(sa_count, 1)

    def test_upgrade_fails_explicitly_when_super_admin_role_or_permission_missing(self):
        with self.engine.begin() as conn:
            conn.execute(self.role_permissions_table.delete().where(self.role_permissions_table.c.role_id == 1))
            conn.execute(self.roles_table.delete().where(self.roles_table.c.name == "SUPER_ADMIN"))

        with self.assertRaises(RuntimeError) as ctx:
            self._exec(_mig.upgrade)
        self.assertIn("SUPER_ADMIN", str(ctx.exception))

        # Restore SUPER_ADMIN, delete print_scratch_cards permission
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.insert().values(id=1, name="SUPER_ADMIN"))
            conn.execute(self.role_permissions_table.delete().where(self.role_permissions_table.c.permission_id == 1))
            conn.execute(self.permissions_table.delete().where(self.permissions_table.c.name == "print_scratch_cards"))

        with self.assertRaises(RuntimeError) as perm_ctx:
            self._exec(_mig.upgrade)
        self.assertIn("print_scratch_cards", str(perm_ctx.exception))

    def test_upgrade_aborts_on_unexpected_fk_referencing_obsolete_permission(self):
        extra_table = sa.Table(
            "custom_permission_audits",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("permission_id", sa.Integer, sa.ForeignKey("permissions.id"), nullable=False),
        )
        extra_table.create(self.engine)
        with self.engine.begin() as conn:
            conn.execute(extra_table.insert().values(id=1, permission_id=2))  # manage_result_pins

        with self.assertRaises(RuntimeError) as ctx:
            self._exec(_mig.upgrade)
        self.assertIn("custom_permission_audits", str(ctx.exception))
        self.assertIn("permission_id", str(ctx.exception))

    def test_composite_fk_detection_matching_and_non_matching_rows_sqlite(self):
        # Ensure unique constraint on (name, id) exists on permissions for composite FK validity
        with self.engine.begin() as conn:
            conn.execute(sa.text("CREATE UNIQUE INDEX uq_perm_name_id ON permissions (name, id)"))

        composite_table = sa.Table(
            "composite_permission_refs",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("perm_name", sa.String, nullable=True),
            sa.Column("perm_id", sa.Integer, nullable=False),
            sa.ForeignKeyConstraint(
                ["perm_name", "perm_id"],
                ["permissions.name", "permissions.id"],
                name="fk_composite_perm_name_id",
            ),
        )
        composite_table.create(self.engine)

        # Case 1: Only non-obsolete permission referenced -> upgrade succeeds
        with self.engine.begin() as conn:
            conn.execute(
                composite_table.insert().values(id=1, perm_name="print_scratch_cards", perm_id=1)
            )
            # Nullable composite partner with NULL under MATCH SIMPLE does not reference parent
            conn.execute(
                composite_table.insert().values(id=2, perm_name=None, perm_id=2)
            )

        self._exec(_mig.upgrade)
        with self.engine.connect() as conn:
            remaining = {r[0] for r in conn.execute(sa.select(self.permissions_table.c.name)).fetchall()}
            row_count = conn.execute(sa.select(sa.func.count()).select_from(composite_table)).scalar()
        self.assertEqual(remaining, {"print_scratch_cards", "publish_results"})
        self.assertEqual(row_count, 2)

        # Re-seed obsolete permission id=2 and add a real matching composite row (perm_id is second col!)
        with self.engine.begin() as conn:
            conn.execute(
                self.permissions_table.insert().values(
                    id=2, name="manage_result_pins", description="Manage result pins"
                )
            )
            conn.execute(
                composite_table.insert().values(id=3, perm_name="manage_result_pins", perm_id=2)
            )

        with self.assertRaises(RuntimeError) as ctx:
            self._exec(_mig.upgrade)
        self.assertIn("composite_permission_refs", str(ctx.exception))
        self.assertIn("perm_id", str(ctx.exception))

        # Neither dependent row nor obsolete permission was deleted on refusal
        with self.engine.connect() as conn:
            self.assertEqual(
                conn.execute(sa.select(sa.func.count()).select_from(composite_table)).scalar(), 3
            )
            self.assertIsNotNone(
                conn.execute(
                    sa.select(self.permissions_table.c.id).where(self.permissions_table.c.id == 2)
                ).first()
            )

    def test_postgresql_schema_resolution_and_composite_fk_check(self):
        class _FakeResult:
            def __init__(self, first_row=None, all_rows=None):
                self._first_row = first_row
                self._all_rows = list(all_rows or [])

            def first(self):
                return self._first_row

            def fetchall(self):
                return list(self._all_rows)

        class _FakePgBind:
            def __init__(self, fk_rows, has_dep_ref=False):
                self.dialect = postgresql.dialect()
                self.fk_rows = fk_rows
                self.has_dep_ref = has_dep_ref
                self.executed = []

            def execute(self, stmt, params=None):
                sql = str(stmt)
                self.executed.append((sql, params))

                if "FROM pg_class tbl" in sql:
                    tname = (params or {}).get("table_name")
                    oid_map = {"roles": 10, "permissions": 20, "role_permissions": 30}
                    return _FakeResult(first_row=(oid_map[tname], "academix_custom"))

                if "FROM pg_constraint c" in sql:
                    if (params or {}).get("perm_tbl_oid") != 20:
                        raise AssertionError(f"Expected perm_tbl_oid=20, got {params}")
                    return _FakeResult(all_rows=self.fk_rows)

                if "FROM academix_custom.roles" in sql:
                    return _FakeResult(all_rows=[(1,)])

                if "FROM academix_custom.permissions" in sql and "permissions.name IN" in sql:
                    return _FakeResult(all_rows=[(2,), (3,)])

                if "FROM academix_custom.permissions" in sql and "SELECT" in sql:
                    return _FakeResult(all_rows=[(1,)])

                if "FROM academix_custom.role_permissions" in sql and "SELECT" in sql:
                    return _FakeResult(first_row=(99,))

                if "FROM audit_schema.composite_ext_refs" in sql:
                    return _FakeResult(first_row=(2,) if self.has_dep_ref else None)

                return _FakeResult()

        fk_rows = [
            # Standard role_permissions FK -> skipped cleanly after cleanup
            ("role_permissions_permission_id_fkey", "academix_custom", "role_permissions", 30, ["permission_id"], ["id"]),
            # Cross-schema composite FK referencing permissions(name, id) where id is second key col
            ("fk_ext_comp", "audit_schema", "composite_ext_refs", 40, ["perm_label", "perm_id"], ["name", "id"]),
        ]

        # 1. No matching dependent rows -> uses resolved custom schema and completes cleanly
        clean_bind = _FakePgBind(fk_rows=fk_rows, has_dep_ref=False)
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=clean_bind):
            _mig.upgrade()

        lock_stmt = next(sql for sql, _ in clean_bind.executed if "LOCK TABLE" in sql)
        self.assertIn('"academix_custom"."roles"', lock_stmt)
        self.assertIn('"academix_custom"."permissions"', lock_stmt)
        self.assertIn('"academix_custom"."role_permissions"', lock_stmt)

        dep_query_sql = next(sql for sql, _ in clean_bind.executed if "FROM audit_schema.composite_ext_refs" in sql)
        self.assertIn("audit_schema.composite_ext_refs.perm_id IN", dep_query_sql)
        self.assertIn("audit_schema.composite_ext_refs.perm_label IS NOT NULL", dep_query_sql)

        # 2. Matching dependent row on second key column -> aborts without deleting obsolete permissions
        blocked_bind = _FakePgBind(fk_rows=fk_rows, has_dep_ref=True)
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=blocked_bind):
            with self.assertRaises(RuntimeError) as ctx:
                _mig.upgrade()
            self.assertIn("audit_schema.composite_ext_refs", str(ctx.exception))
            self.assertIn("fk_ext_comp", str(ctx.exception))
            self.assertFalse(
                any(sql.startswith("DELETE FROM academix_custom.permissions") for sql, _ in blocked_bind.executed)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
