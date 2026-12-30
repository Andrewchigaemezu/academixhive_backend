import importlib.util
import os
import unittest
from unittest.mock import patch

from sqlalchemy.dialects import postgresql


MIGRATION_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "migrations",
        "versions",
        "m5b6c7d8e9f0_add_view_broadsheets_to_super_admin.py",
    )
)
_spec = importlib.util.spec_from_file_location("mig_m5b6c7d8e9f0", MIGRATION_PATH)
_mig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mig)


class _FakeResult:
    def __init__(self, first_row=None, all_rows=None):
        self._first_row = first_row
        self._all_rows = list(all_rows or [])

    def first(self):
        return self._first_row

    def fetchall(self):
        return list(self._all_rows)


class _FakeBind:
    def __init__(
        self,
        dialect_name="postgresql",
        roles=None,
        permissions=None,
        role_permissions=None,
        missing_table=None,
    ):
        self.dialect = postgresql.dialect()
        if dialect_name != "postgresql":
            self.dialect.name = dialect_name
        self.roles = list(roles if roles is not None else [(1, "SUPER_ADMIN"), (2, "PRINCIPAL"), (3, "ICT_ADMIN")])
        self.permissions = list(permissions if permissions is not None else [(10, "view_broadsheets"), (11, "view_master_sheets")])
        self.role_permissions = list(
            role_permissions
            if role_permissions is not None
            else [(100, 2, 10), (101, 3, 10), (102, 1, 11)]
        )
        self.missing_table = missing_table
        self.executed_sql = []
        self._next_rp_id = 200

    def execute(self, stmt, params=None):
        compiled = (
            stmt.compile(dialect=self.dialect)
            if hasattr(stmt, "compile")
            else None
        )
        sql = str(compiled if compiled is not None else stmt)
        bound_params = dict(compiled.params) if compiled is not None and getattr(compiled, "params", None) else {}
        if params:
            bound_params.update(params)
        self.executed_sql.append((sql, bound_params))

        if "FROM pg_class tbl" in sql:
            tbl = bound_params.get("table_name")
            if tbl == self.missing_table:
                return _FakeResult(first_row=None)
            return _FakeResult(first_row=("public",))

        if "LOCK TABLE" in sql:
            return _FakeResult()

        if "SELECT public.roles.id" in sql or "FROM public.roles" in sql:
            target_name = bound_params.get("name_1")
            matches = [(rid,) for rid, rname in self.roles if rname == target_name]
            return _FakeResult(all_rows=matches)

        if "SELECT public.permissions.id" in sql or "FROM public.permissions" in sql:
            target_name = bound_params.get("name_1")
            matches = [(pid,) for pid, pname in self.permissions if pname == target_name]
            return _FakeResult(all_rows=matches)

        if "SELECT public.role_permissions.id" in sql:
            r_id = bound_params.get("role_id_1")
            p_id = bound_params.get("permission_id_1")
            matches = [(rpid,) for rpid, role_id, perm_id in self.role_permissions if role_id == r_id and perm_id == p_id]
            return _FakeResult(all_rows=matches)

        if sql.startswith("INSERT INTO public.role_permissions"):
            r_id = bound_params.get("role_id")
            p_id = bound_params.get("permission_id")
            self._next_rp_id += 1
            self.role_permissions.append((self._next_rp_id, r_id, p_id))
            return _FakeResult()

        if sql.startswith("DELETE FROM public.role_permissions"):
            rp_id = bound_params.get("id_1")
            r_id = bound_params.get("role_id_1")
            p_id = bound_params.get("permission_id_1")
            self.role_permissions = [
                row
                for row in self.role_permissions
                if not (row[0] == rp_id and row[1] == r_id and row[2] == p_id)
            ]
            return _FakeResult()

        return _FakeResult()


class TestBroadsheetSuperAdminMigration(unittest.TestCase):
    """Non-database unit verification for migration m5b6c7d8e9f0."""

    def test_01_metadata_and_lineage(self):
        self.assertEqual(_mig.revision, "m5b6c7d8e9f0")
        self.assertEqual(_mig.down_revision, "l4a5b6c7d8e9")
        self.assertEqual(_mig.TARGET_ROLE, "SUPER_ADMIN")
        self.assertEqual(_mig.TARGET_PERMISSION, "view_broadsheets")

    def test_02_offline_execution_refused(self):
        with patch.object(_mig.context, "is_offline_mode", return_value=True):
            with patch.object(_mig.op, "get_bind", return_value=_FakeBind()):
                with self.assertRaises(RuntimeError) as up_ctx:
                    _mig.upgrade()
                self.assertIn("Offline upgrade is refused", str(up_ctx.exception))

                with self.assertRaises(RuntimeError) as down_ctx:
                    _mig.downgrade()
                self.assertIn("Offline downgrade is refused", str(down_ctx.exception))

    def test_03_non_postgresql_dialect_refused(self):
        sqlite_bind = _FakeBind(dialect_name="sqlite")
        with patch.object(_mig.context, "is_offline_mode", return_value=False):
            with patch.object(_mig.op, "get_bind", return_value=sqlite_bind):
                with self.assertRaises(RuntimeError) as up_ctx:
                    _mig.upgrade()
                self.assertIn("requires PostgreSQL", str(up_ctx.exception))

                with self.assertRaises(RuntimeError) as down_ctx:
                    _mig.downgrade()
                self.assertIn("requires PostgreSQL", str(down_ctx.exception))

    def test_04_upgrade_inserts_only_super_admin_view_broadsheets(self):
        bind = _FakeBind()
        with patch.object(_mig.context, "is_offline_mode", return_value=False):
            with patch.object(_mig.op, "get_bind", return_value=bind):
                _mig.upgrade()

        self.assertTrue(any("LOCK TABLE" in sql and "SHARE ROW EXCLUSIVE MODE" in sql for sql, _ in bind.executed_sql))
        self.assertIn((201, 1, 10), bind.role_permissions)
        # Existing mappings remain intact
        self.assertIn((100, 2, 10), bind.role_permissions)
        self.assertIn((101, 3, 10), bind.role_permissions)
        self.assertIn((102, 1, 11), bind.role_permissions)
        self.assertEqual(len(bind.role_permissions), 4)

    def test_05_upgrade_fails_on_missing_duplicate_or_existing_mapping(self):
        cases = [
            _FakeBind(roles=[(2, "PRINCIPAL")]),
            _FakeBind(roles=[(1, "SUPER_ADMIN"), (99, "SUPER_ADMIN")]),
            _FakeBind(permissions=[(11, "view_master_sheets")]),
            _FakeBind(permissions=[(10, "view_broadsheets"), (99, "view_broadsheets")]),
            _FakeBind(role_permissions=[(100, 2, 10), (150, 1, 10)]),
        ]
        for bind in cases:
            with patch.object(_mig.context, "is_offline_mode", return_value=False):
                with patch.object(_mig.op, "get_bind", return_value=bind):
                    with self.assertRaises(ValueError):
                        _mig.upgrade()

    def test_06_downgrade_removes_only_super_admin_view_broadsheets(self):
        bind = _FakeBind(role_permissions=[(100, 2, 10), (101, 3, 10), (102, 1, 11), (199, 1, 10)])
        with patch.object(_mig.context, "is_offline_mode", return_value=False):
            with patch.object(_mig.op, "get_bind", return_value=bind):
                _mig.downgrade()

        self.assertEqual(bind.role_permissions, [(100, 2, 10), (101, 3, 10), (102, 1, 11)])

    def test_07_downgrade_fails_safely_when_missing_or_ambiguous(self):
        cases = [
            _FakeBind(role_permissions=[(100, 2, 10)]),  # missing mapping
            _FakeBind(role_permissions=[(100, 2, 10), (150, 1, 10), (151, 1, 10)]),  # ambiguous duplicate
        ]
        for bind in cases:
            before = list(bind.role_permissions)
            with patch.object(_mig.context, "is_offline_mode", return_value=False):
                with patch.object(_mig.op, "get_bind", return_value=bind):
                    with self.assertRaises(ValueError):
                        _mig.downgrade()
            self.assertEqual(bind.role_permissions, before)


if __name__ == "__main__":
    unittest.main()
