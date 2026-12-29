from datetime import date
from importlib.machinery import SourceFileLoader
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateIndex

from app.models.academic_term import AcademicTerm
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.term_service import AcademicTermService
from app.services.auth.target_school_resolver import TargetSchoolResolver


MIGRATION_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "migrations",
        "versions",
        "l4a5b6c7d8e9_add_academic_term_session_number_and_name_unique_indexes.py",
    )
)
_mig = SourceFileLoader("mig_l4a5b6c7d8e9", MIGRATION_PATH).load_module()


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
        target_rel=(101, 2200, "public", 100),
        index_rows=None,
        number_dups=None,
        name_dups=None,
    ):
        self.dialect = SimpleNamespace(name=dialect_name)
        self.target_rel = target_rel
        self.index_rows = dict(index_rows or {})
        self.number_dups = list(number_dups or [])
        self.name_dups = list(name_dups or [])
        self.executed_sql = []

    def execute(self, stmt, params=None):
        sql = str(stmt)
        self.executed_sql.append((sql, params))

        if "FROM pg_class tbl" in sql:
            return _FakeResult(first_row=self.target_rel)

        if "FROM pg_class idx" in sql:
            idx_name = (params or {}).get("index_name")
            return _FakeResult(first_row=self.index_rows.get(idx_name))

        if "GROUP BY academic_session_id, term_number" in sql:
            return _FakeResult(all_rows=self.number_dups)

        if "GROUP BY academic_session_id, lower(btrim(name))" in sql:
            return _FakeResult(all_rows=self.name_dups)

        return _FakeResult()


class TestAcademicTermUniquenessUnit(unittest.TestCase):
    """
    Non-database unit tests covering:
    - AcademicTerm.__table_args__ index parity with migration l4a5b6c7d8e9
    - Duplicate term numbers and case/whitespace-equivalent names in create_term & update_term
    - PostgreSQL SQLSTATE 23505 unique-violation translation vs unrelated IntegrityError propagation
    - Migration l4a5b6c7d8e9 lock, duplicate detection, and index-definition safeguards
    """

    def test_model_indexes_match_migration_ddl(self):
        table = AcademicTerm.__table__
        indexes_by_name = {idx.name: idx for idx in table.indexes}

        self.assertIn("uq_academic_term_session_number", indexes_by_name)
        self.assertIn("uq_academic_term_session_name_ci", indexes_by_name)

        dialect = postgresql.dialect()
        num_ddl = str(CreateIndex(indexes_by_name["uq_academic_term_session_number"]).compile(dialect=dialect))
        name_ddl = str(CreateIndex(indexes_by_name["uq_academic_term_session_name_ci"]).compile(dialect=dialect))

        self.assertEqual(
            num_ddl,
            "CREATE UNIQUE INDEX uq_academic_term_session_number ON academic_terms (academic_session_id, term_number)",
        )
        self.assertEqual(
            name_ddl,
            "CREATE UNIQUE INDEX uq_academic_term_session_name_ci ON academic_terms (academic_session_id, lower(btrim(name)))",
        )

    def test_service_precheck_rejects_duplicate_number_and_whitespace_case_name(self):
        pre_user = SimpleNamespace(id=2, school_id=10, is_active=True)
        pre_school = SimpleNamespace(id=10, owner_id=1, is_active=True)
        pre_session = SimpleNamespace(
            id=5,
            school_id=10,
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
        )
        pre_term = SimpleNamespace(
            id=9,
            academic_session_id=5,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
        )

        # Duplicate term_number check on create_term
        with patch("app.services.academic.term_service.db") as mock_db, \
             patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
             patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
             patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
             patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
             patch.object(AcademicTermService, "_lock_session", return_value=pre_session):
            mock_db.session.get.return_value = pre_session
            mock_term_cls.query.filter.return_value.first.return_value = SimpleNamespace(id=99)
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.create_term(2, 5, "Second Term", 1, "2026-09-01", "2026-12-15")
            self.assertIn("Term number 1 already exists", str(ctx.exception))

        # Case-insensitive & whitespace-trimmed duplicate name check on create_term
        with patch("app.services.academic.term_service.db") as mock_db, \
             patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
             patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
             patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
             patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
             patch.object(AcademicTermService, "_lock_session", return_value=pre_session):
            mock_db.session.get.return_value = pre_session
            # First query (term_number) -> None, second query (lower(name)) -> existing row
            mock_term_cls.query.filter.return_value.first.side_effect = [None, SimpleNamespace(id=99)]
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.create_term(2, 5, "  first term  ", 2, "2027-01-05", "2027-04-10")
            self.assertIn("already exists for this academic session", str(ctx.exception))

        # Case-insensitive & whitespace-trimmed duplicate name check on update_term
        with patch("app.services.academic.term_service.db") as mock_db, \
             patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
             patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
             patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
             patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
             patch.object(AcademicTermService, "_lock_session", return_value=pre_session), \
             patch.object(AcademicTermService, "_lock_term_in_session", return_value=pre_term):
            mock_db.session.get.side_effect = [pre_term, pre_session]
            mock_term_cls.query.filter.return_value.first.return_value = SimpleNamespace(id=100)
            with self.assertRaises(ValueError) as ctx:
                AcademicTermService.update_term(2, 9, name="  FIRST TERM  ")
            self.assertIn("already exists for this academic session", str(ctx.exception))

    def test_service_precheck_emits_lower_btrim_matching_unique_index(self):
        """
        Verifies without a DB connection that both create_term() and update_term()
        compile duplicate-name prechecks using lower(btrim(academic_terms.name)),
        matching uq_academic_term_session_name_ci even when existing DB rows have
        surrounding spaces and differing case.
        """
        pre_user = SimpleNamespace(id=2, school_id=10, is_active=True)
        pre_school = SimpleNamespace(id=10, owner_id=1, is_active=True)
        pre_session = SimpleNamespace(
            id=5,
            school_id=10,
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
        )
        pre_term = SimpleNamespace(
            id=9,
            academic_session_id=5,
            name="Second Term",
            term_number=2,
            start_date=date(2027, 1, 5),
            end_date=date(2027, 4, 10),
        )
        dialect = postgresql.dialect()

        # create_term: 1st query checks term_number, 2nd query checks lower(btrim(name))
        with patch("app.services.academic.term_service.db") as mock_db, \
             patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
             patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
             patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
             patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
             patch.object(AcademicTermService, "_lock_session", return_value=pre_session):
            mock_term_cls.id = AcademicTerm.id
            mock_term_cls.name = AcademicTerm.name
            mock_term_cls.academic_session_id = AcademicTerm.academic_session_id
            mock_term_cls.term_number = AcademicTerm.term_number
            mock_term_cls.query.filter.return_value.first.side_effect = [None, SimpleNamespace(id=99)]
            mock_db.session.get.return_value = pre_session
            with self.assertRaises(ValueError):
                AcademicTermService.create_term(2, 5, "  First Term ", 1, "2026-09-01", "2026-12-15")

            create_name_predicates = [
                str(expr.compile(dialect=dialect, compile_kwargs={"literal_binds": True}))
                for expr in mock_term_cls.query.filter.call_args_list[1].args
            ]
        self.assertIn("lower(btrim(academic_terms.name)) = 'first term'", create_name_predicates)

        # update_term: duplicate-name query checks lower(btrim(name))
        with patch("app.services.academic.term_service.db") as mock_db, \
             patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
             patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
             patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
             patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
             patch.object(AcademicTermService, "_lock_session", return_value=pre_session), \
             patch.object(AcademicTermService, "_lock_term_in_session", return_value=pre_term):
            mock_term_cls.id = AcademicTerm.id
            mock_term_cls.name = AcademicTerm.name
            mock_term_cls.academic_session_id = AcademicTerm.academic_session_id
            mock_term_cls.term_number = AcademicTerm.term_number
            mock_term_cls.query.filter.return_value.first.return_value = SimpleNamespace(id=100)
            mock_db.session.get.side_effect = [pre_term, pre_session]
            with self.assertRaises(ValueError):
                AcademicTermService.update_term(2, 9, name="  FIRST TERM  ")

            update_name_predicates = [
                str(expr.compile(dialect=dialect, compile_kwargs={"literal_binds": True}))
                for expr in mock_term_cls.query.filter.call_args_list[0].args
            ]
        self.assertIn("lower(btrim(academic_terms.name)) = 'first term'", update_name_predicates)

    def test_unique_violation_translation_and_unrelated_integrity_error_propagation(self):
        pre_user = SimpleNamespace(id=2, school_id=10, is_active=True)
        pre_school = SimpleNamespace(id=10, owner_id=1, is_active=True)
        pre_session = SimpleNamespace(
            id=5,
            school_id=10,
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
        )
        pre_term = SimpleNamespace(
            id=9,
            academic_session_id=5,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
        )

        # Test psycopg3-style error (sqlstate + diag.constraint_name, no pgcode)
        num_err = IntegrityError(
            "INSERT",
            {},
            SimpleNamespace(
                sqlstate="23505",
                diag=SimpleNamespace(sqlstate="23505", constraint_name="uq_academic_term_session_number"),
            ),
        )
        name_err = IntegrityError(
            "INSERT",
            {},
            SimpleNamespace(
                sqlstate="23505",
                diag=SimpleNamespace(sqlstate="23505", constraint_name="uq_academic_term_session_name_ci"),
            ),
        )
        unrelated_unique_err = IntegrityError(
            "INSERT",
            {},
            SimpleNamespace(
                sqlstate="23505",
                diag=SimpleNamespace(sqlstate="23505", constraint_name="uq_academic_term_one_active_per_session"),
            ),
        )
        check_err = IntegrityError(
            "INSERT",
            {},
            SimpleNamespace(
                sqlstate="23514",
                diag=SimpleNamespace(sqlstate="23514", constraint_name="ck_some_other_check"),
            ),
        )

        # Verify create_term translation vs propagation
        for commit_exc, expected_type, expected_msg in (
            (num_err, ValueError, "Term number 2 already exists"),
            (name_err, ValueError, "An academic term named 'Second Term' already exists"),
            (unrelated_unique_err, IntegrityError, None),
            (check_err, IntegrityError, None),
        ):
            with patch("app.services.academic.term_service.db") as mock_db, \
                 patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
                 patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
                 patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
                 patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
                 patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
                 patch.object(AcademicTermService, "_lock_session", return_value=pre_session):
                mock_db.session.get.return_value = pre_session
                mock_term_cls.query.filter.return_value.first.return_value = None
                mock_db.session.commit.side_effect = commit_exc
                with self.assertRaises(expected_type) as ctx:
                    AcademicTermService.create_term(2, 5, " Second Term ", 2, "2027-01-05", "2027-04-10")
                if expected_msg:
                    self.assertIn(expected_msg, str(ctx.exception))
                mock_db.session.rollback.assert_called()

        # Verify update_term translation vs propagation (both partial and full updates)
        for commit_exc, update_kwargs, expected_type, expected_msg in (
            (num_err, {"term_number": 3}, ValueError, "Term number 3 already exists"),
            (name_err, {"name": "  Third Term "}, ValueError, "An academic term named 'Third Term' already exists"),
            (unrelated_unique_err, {"name": "Renamed Term"}, IntegrityError, None),
            (check_err, {"term_number": 2}, IntegrityError, None),
        ):
            term_copy = SimpleNamespace(**vars(pre_term))
            with patch("app.services.academic.term_service.db") as mock_db, \
                 patch("app.services.academic.term_service.AcademicTerm") as mock_term_cls, \
                 patch.object(TargetSchoolResolver, "resolve_calling_user", return_value=pre_user), \
                 patch.object(AcademicTermService, "_require_permission", return_value=(pre_user, pre_school)), \
                 patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=pre_school), \
                 patch.object(AcademicTermService, "_revalidate_caller_in_transaction", return_value=pre_user), \
                 patch.object(AcademicTermService, "_lock_session", return_value=pre_session), \
                 patch.object(AcademicTermService, "_lock_term_in_session", return_value=term_copy):
                mock_db.session.get.side_effect = [term_copy, pre_session]
                mock_term_cls.query.filter.return_value.first.return_value = None
                mock_db.session.commit.side_effect = commit_exc
                with self.assertRaises(expected_type) as ctx:
                    AcademicTermService.update_term(2, 9, **update_kwargs)
                if expected_msg:
                    self.assertIn(expected_msg, str(ctx.exception))
                mock_db.session.rollback.assert_called()

    def test_migration_revision_lineage_and_offline_non_pg_refusals(self):
        self.assertEqual(_mig.revision, "l4a5b6c7d8e9")
        self.assertEqual(_mig.down_revision, "k3f4a5b6c7d8")

        # Offline refusal
        with patch.object(_mig.context, "is_offline_mode", return_value=True):
            with self.assertRaises(RuntimeError) as up_ctx:
                _mig.upgrade()
            self.assertIn("Offline upgrade is refused", str(up_ctx.exception))
            with self.assertRaises(RuntimeError) as down_ctx:
                _mig.downgrade()
            self.assertIn("Offline downgrade is refused", str(down_ctx.exception))

        # Non-PostgreSQL dialect refusal
        sqlite_bind = _FakeBind(dialect_name="sqlite")
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=sqlite_bind):
            with self.assertRaises(RuntimeError) as up_ctx:
                _mig.upgrade()
            self.assertIn("requires PostgreSQL", str(up_ctx.exception))
            with self.assertRaises(RuntimeError) as down_ctx:
                _mig.downgrade()
            self.assertIn("requires PostgreSQL", str(down_ctx.exception))

    def test_migration_duplicate_detection_and_index_safeguards(self):
        # 1. Clean upgrade acquires SHARE ROW EXCLUSIVE lock first, then creates both indexes
        clean_bind = _FakeBind()
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=clean_bind), \
             patch.object(_mig.op, "create_index") as mock_create_idx:
            _mig.upgrade()
            self.assertEqual(
                clean_bind.executed_sql[0][0],
                "LOCK TABLE academic_terms IN SHARE ROW EXCLUSIVE MODE",
            )
            self.assertEqual(mock_create_idx.call_count, 2)
            self.assertEqual(
                mock_create_idx.call_args_list[0].args,
                ("uq_academic_term_session_number", "academic_terms", ["academic_session_id", "term_number"]),
            )
            self.assertTrue(mock_create_idx.call_args_list[0].kwargs["unique"])
            self.assertEqual(mock_create_idx.call_args_list[1].args[0], "uq_academic_term_session_name_ci")
            self.assertEqual(mock_create_idx.call_args_list[1].args[1], "academic_terms")
            self.assertEqual(mock_create_idx.call_args_list[1].args[2][0], "academic_session_id")
            self.assertEqual(str(mock_create_idx.call_args_list[1].args[2][1]), "lower(btrim(name))")
            self.assertTrue(mock_create_idx.call_args_list[1].kwargs["unique"])

        # 2. Duplicate (academic_session_id, term_number) aborts with details and does NOT mutate rows or create indexes
        dup_num_bind = _FakeBind(number_dups=[(11, 1, 2, [101, 102])])
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=dup_num_bind), \
             patch.object(_mig.op, "create_index") as mock_create_idx:
            with self.assertRaises(RuntimeError) as ctx:
                _mig.upgrade()
            self.assertIn("academic_session_id=11", str(ctx.exception))
            self.assertIn("term_number=1", str(ctx.exception))
            self.assertIn("[101, 102]", str(ctx.exception))
            mock_create_idx.assert_not_called()
            self.assertFalse(any("DELETE" in sql or "UPDATE" in sql for sql, _ in dup_num_bind.executed_sql))

        # 3. Duplicate (academic_session_id, lower(btrim(name))) aborts with details
        dup_name_bind = _FakeBind(name_dups=[(12, "first term", 2, [201, 205])])
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=dup_name_bind), \
             patch.object(_mig.op, "create_index") as mock_create_idx:
            with self.assertRaises(RuntimeError) as ctx:
                _mig.upgrade()
            self.assertIn("academic_session_id=12", str(ctx.exception))
            self.assertIn("first term", str(ctx.exception))
            self.assertIn("[201, 205]", str(ctx.exception))
            mock_create_idx.assert_not_called()

        # 4. Existing matching index on upgrade is NOT silently adopted
        valid_num_row = (
            "i",
            "btree",
            101,
            "academic_terms",
            True,
            True,
            True,
            True,
            False,
            2,
            2,
            None,
            None,
            ["academic_session_id", "term_number"],
            ["pg_catalog.int4_ops", "pg_catalog.int4_ops"],
            [0, 0],
            [0, 0],
        )
        existing_bind = _FakeBind(index_rows={"uq_academic_term_session_number": valid_num_row})
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=existing_bind), \
             patch.object(_mig.op, "create_index") as mock_create_idx:
            with self.assertRaises(RuntimeError) as ctx:
                _mig.upgrade()
            self.assertIn("already exists", str(ctx.exception))
            mock_create_idx.assert_not_called()

        # 5. Conflicting index definitions rejected identically on both upgrade and downgrade:
        #    (missing btrim, wrong table, non-unique, non-btree, custom opclass, custom collation,
        #     DESC ordering, deferred/exclusion, extra INCLUDE column, partial WHERE, semantic diff)
        bad_ci_rows = [
            # missing btrim
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower((name)::text)", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # truncating cast inside btrim
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::character varying(5)))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # btrim(lower(name)) is not accepted as lower(btrim(name))
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "btrim(lower((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # non-btree access method
            ("i", "hash", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # wrong opclass (e.g. text_pattern_ops)
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_pattern_ops(nondefault)"], [0, 100], [0, 0]),
            # wrong collation (e.g. explicit COLLATE "C" != 100)
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 950], [0, 0]),
            # non-default DESC ordering (indoption=1)
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 1]),
            # deferred uniqueness (indimmediate=False)
            ("i", "btree", 101, "academic_terms", True, True, True, False, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # exclusion index (indisexclusion=True)
            ("i", "btree", 101, "academic_terms", True, True, True, True, True, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # wrong table
            ("i", "btree", 999, "other_table", True, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # non-unique
            ("i", "btree", 101, "academic_terms", False, True, True, True, False, 2, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # extra INCLUDE column (indnatts=3, indnkeyatts=2)
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 3, 2, None, "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
            # partial WHERE predicate
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, "is_active = true", "lower(btrim((name)::text))", ["academic_session_id", "__expr__"], ["pg_catalog.int4_ops", "pg_catalog.text_ops"], [0, 100], [0, 0]),
        ]
        for bad_row in bad_ci_rows:
            bad_bind = _FakeBind(index_rows={"uq_academic_term_session_name_ci": bad_row})
            with patch.object(_mig.context, "is_offline_mode", return_value=False), \
                 patch.object(_mig.op, "get_bind", return_value=bad_bind):
                with self.assertRaises(RuntimeError) as up_ctx:
                    _mig.upgrade()
                self.assertIn("conflicts with expected definition", str(up_ctx.exception))
                with self.assertRaises(RuntimeError) as down_ctx:
                    _mig.downgrade()
                self.assertIn("conflicts with expected definition", str(down_ctx.exception))

        # Verify canonical pg_get_expr() normalizations without weakening semantics
        for pg_expr in (
            "lower(btrim(name))",
            "lower(btrim((name)::text))",
            "LOWER(BTRIM((name)::text))",
            "(lower(btrim((name)::text)))",
            "lower((btrim((name)::text)))",
            "lower(btrim((name)::character varying))",
        ):
            self.assertEqual(_mig._normalize_expr(pg_expr), "lower(btrim(name))")

        for non_equiv_expr in (
            None,
            "",
            "   ",
            "lower(name)",
            "btrim(name)",
            "btrim(lower((name)::text))",
            "lower(btrim((name)::text, 'x'::text))",
            "lower(btrim((name)::varchar(5)))",
            "lower(btrim((other_col)::text))",
            "upper(btrim((name)::text))",
            "lower(btrim((name)::text)) || lower(btrim((name)::text))",
            'lower(btrim((name)::text)) collate "c"',
        ):
            self.assertNotEqual(_mig._normalize_expr(non_equiv_expr), "lower(btrim(name))")

        # Verify ordinary table enforcement (relkind = 'r' only; rejects missing or partitioned)
        no_table_bind = _FakeBind(target_rel=None)
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=no_table_bind):
            with self.assertRaises(RuntimeError) as tbl_ctx:
                _mig.upgrade()
            self.assertIn("relkind='r'", str(tbl_ctx.exception))
            tbl_sql = next(sql for sql, _ in no_table_bind.executed_sql if "FROM pg_class tbl" in sql)
            self.assertIn("tbl.relkind = 'r'", tbl_sql)
            self.assertNotIn("'p'", tbl_sql)

        # Verify uq_academic_term_session_number also rejects bad opclass/collation/ordering
        bad_num_rows = [
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, None, ["academic_session_id", "term_number"], ["pg_catalog.int4_ops", "pg_catalog.int8_ops"], [0, 0], [0, 0]),
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, None, ["academic_session_id", "term_number"], ["pg_catalog.int4_ops", "pg_catalog.int4_ops"], [0, 100], [0, 0]),
            ("i", "btree", 101, "academic_terms", True, True, True, True, False, 2, 2, None, None, ["academic_session_id", "term_number"], ["pg_catalog.int4_ops", "pg_catalog.int4_ops"], [0, 0], [1, 0]),
        ]
        for bad_num in bad_num_rows:
            bad_num_bind = _FakeBind(index_rows={"uq_academic_term_session_number": bad_num})
            with patch.object(_mig.context, "is_offline_mode", return_value=False), \
                 patch.object(_mig.op, "get_bind", return_value=bad_num_bind):
                with self.assertRaises(RuntimeError) as num_ctx:
                    _mig.upgrade()
                self.assertIn("conflicts with expected definition", str(num_ctx.exception))

        # 6. Downgrade refuses missing migration-owned index and never drops unowned index
        missing_down_bind = _FakeBind(index_rows={"uq_academic_term_session_number": valid_num_row})
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=missing_down_bind), \
             patch.object(_mig.op, "drop_index") as mock_drop_idx:
            with self.assertRaises(RuntimeError) as ctx:
                _mig.downgrade()
            self.assertIn("was not found", str(ctx.exception))
            mock_drop_idx.assert_not_called()

        # 7. Clean downgrade verifies both owned indexes (handling Postgres ::text cast) and drops both
        valid_ci_row = (
            "i",
            "btree",
            101,
            "academic_terms",
            True,
            True,
            True,
            True,
            False,
            2,
            2,
            None,
            "lower(btrim((name)::text))",
            ["academic_session_id", "__expr__"],
            ["pg_catalog.int4_ops", "pg_catalog.text_ops"],
            [0, 100],
            [0, 0],
        )
        valid_down_bind = _FakeBind(
            index_rows={
                "uq_academic_term_session_number": valid_num_row,
                "uq_academic_term_session_name_ci": valid_ci_row,
            }
        )
        with patch.object(_mig.context, "is_offline_mode", return_value=False), \
             patch.object(_mig.op, "get_bind", return_value=valid_down_bind), \
             patch.object(_mig.op, "drop_index") as mock_drop_idx:
            _mig.downgrade()
            self.assertEqual(
                valid_down_bind.executed_sql[0][0],
                "LOCK TABLE academic_terms IN SHARE ROW EXCLUSIVE MODE",
            )
            self.assertEqual(mock_drop_idx.call_count, 2)
            self.assertEqual(
                mock_drop_idx.call_args_list[0].args,
                ("uq_academic_term_session_name_ci",),
            )
            self.assertEqual(
                mock_drop_idx.call_args_list[1].args,
                ("uq_academic_term_session_number",),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
