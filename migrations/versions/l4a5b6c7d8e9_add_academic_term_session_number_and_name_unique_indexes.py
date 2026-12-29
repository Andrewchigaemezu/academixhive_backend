"""add unique indexes for academic_terms session term_number and case-insensitive trimmed name

Revision ID: l4a5b6c7d8e9
Revises: k3f4a5b6c7d8
Create Date: 2026-12-29 23:15:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'l4a5b6c7d8e9'
down_revision = 'k3f4a5b6c7d8'
branch_labels = None
depends_on = None

TABLE_NAME = 'academic_terms'
SESSION_NUMBER_INDEX = 'uq_academic_term_session_number'
SESSION_NAME_CI_INDEX = 'uq_academic_term_session_name_ci'
EXPECTED_NUMBER_COLUMNS = ['academic_session_id', 'term_number']
EXPECTED_NAME_EXPRESSION = 'lower(btrim(name))'
EXPECTED_NUMBER_OPCLASSES = ['pg_catalog.int4_ops', 'pg_catalog.int4_ops']
EXPECTED_NAME_OPCLASSES = ['pg_catalog.int4_ops', 'pg_catalog.text_ops']
EXPECTED_OPTIONS = [0, 0]
CANONICAL_LOWER_BTRIM_EXPRS = {
    'lower(btrim(name))',
    'lower(btrim((name)::text))',
    'lower(btrim((name)::character varying))',
    'lower(btrim(name::text))',
    'lower(btrim(name::character varying))',
}


def _is_offline_mode() -> bool:
    try:
        return bool(context.is_offline_mode())
    except NameError:
        return bool(op.get_context().as_sql)


def _strip_outer_parens(expr: str) -> str:
    cleaned = expr.strip()
    while cleaned.startswith('(') and cleaned.endswith(')'):
        inner = cleaned[1:-1].strip()
        depth = 0
        balanced = True
        for ch in inner:
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth < 0:
                    balanced = False
                    break
        if balanced and depth == 0:
            cleaned = inner
        else:
            break
    return cleaned


def _unwrap_single_call(expr: str, fn_name: str):
    """If expr is a single call `<fn_name>(<inner>)`, returns `<inner>`; otherwise None."""
    prefix = f"{fn_name}("
    if not expr.startswith(prefix) or not expr.endswith(")"):
        return None
    depth = 0
    for idx, ch in enumerate(expr):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and idx != len(expr) - 1:
                return None
            if depth < 0:
                return None
    return expr[len(prefix):-1].strip() if depth == 0 else None


def _normalize_expr(expr: str) -> str:
    """
    Normalizes PostgreSQL pg_get_expr() output for lower(btrim(name)) strictly.
    Accepts only exact PostgreSQL canonical forms of lower(btrim(name)) (including
    implicit ::text / ::character varying casts and outer parentheses), without
    collapsing arbitrary casts, arguments, or semantically different expressions.
    """
    cleaned = ' '.join((expr or '').strip().lower().split())
    cleaned = _strip_outer_parens(cleaned)
    inner_lower = _unwrap_single_call(cleaned, 'lower')
    if inner_lower is not None:
        cleaned = f'lower({_strip_outer_parens(inner_lower)})'
    if cleaned in CANONICAL_LOWER_BTRIM_EXPRS:
        return EXPECTED_NAME_EXPRESSION
    return cleaned


def _get_target_table_info(bind):
    """
    Resolves the ordinary unpartitioned PostgreSQL table `academic_terms` (relkind = 'r')
    along with its namespace and `name` column collation. Partitioned tables ('p') and
    partitioned indexes ('I') are intentionally unsupported because `academic_terms` is an
    ordinary table in this schema.
    """
    target_rel = bind.execute(
        sa.text(
            """
            SELECT
                tbl.oid,
                tbl.relnamespace,
                ns.nspname,
                name_att.attcollation AS name_attcollation
            FROM pg_class tbl
            JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
            JOIN pg_attribute name_att
                ON name_att.attrelid = tbl.oid
               AND name_att.attname = 'name'
               AND NOT name_att.attisdropped
            WHERE tbl.relname = :table_name
              AND tbl.relkind = 'r'
              AND pg_table_is_visible(tbl.oid)
            """
        ),
        {"table_name": TABLE_NAME},
    ).first()

    if target_rel is None:
        raise RuntimeError(
            f"Ordinary unpartitioned table '{TABLE_NAME}' (relkind='r', with column 'name') "
            "was not found in the active PostgreSQL search_path."
        )

    return target_rel


def _verify_existing_index_definition(bind, target_rel, index_name: str) -> bool:
    """
    Inspects PostgreSQL catalog metadata for `index_name` in the visible target table's schema:
    - Returns False if no index/relation named `index_name` exists in that schema.
    - Raises RuntimeError if `index_name` belongs to another table, is not a B-tree index,
      is invalid/not ready/non-unique/deferred/exclusion, has a WHERE predicate, has INCLUDE
      columns, uses unexpected operator classes/collations/ordering options, or does not match
      the exact expected columns/expression.
    - Returns True only when `index_name` matches the exact migration-owned definition.
    """
    target_tbl_oid, target_ns_oid, target_schema_name, expected_name_collation = target_rel

    row = bind.execute(
        sa.text(
            """
            SELECT
                idx.relkind,
                am.amname,
                ix.indrelid,
                bound_tbl.relname AS bound_table_name,
                ix.indisunique,
                ix.indisvalid,
                ix.indisready,
                ix.indimmediate,
                ix.indisexclusion,
                ix.indnatts,
                ix.indnkeyatts,
                pg_get_expr(ix.indpred, ix.indrelid) AS pred,
                pg_get_expr(ix.indexprs, ix.indrelid) AS indexprs,
                ARRAY(
                    SELECT COALESCE(att.attname, '__expr__')
                    FROM unnest(ix.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                    LEFT JOIN pg_attribute att
                        ON att.attrelid = ix.indrelid
                       AND att.attnum = k.attnum
                       AND k.attnum > 0
                    WHERE k.ord <= ix.indnkeyatts
                    ORDER BY k.ord
                ) AS col_slots,
                ARRAY(
                    SELECT CASE
                        WHEN opc.oid IS NOT NULL AND opc.opcdefault
                            THEN opc_ns.nspname || '.' || opc.opcname
                        WHEN opc.oid IS NOT NULL
                            THEN opc_ns.nspname || '.' || opc.opcname || '(nondefault)'
                        ELSE '__unknown__'
                    END
                    FROM unnest(ix.indclass::oid[]) WITH ORDINALITY AS c(opclass_oid, ord)
                    LEFT JOIN pg_opclass opc ON opc.oid = c.opclass_oid
                    LEFT JOIN pg_namespace opc_ns ON opc_ns.oid = opc.opcnamespace
                    WHERE c.ord <= ix.indnkeyatts
                    ORDER BY c.ord
                ) AS opclass_names,
                ARRAY(
                    SELECT col_oid::bigint
                    FROM unnest(ix.indcollation::oid[]) WITH ORDINALITY AS cl(col_oid, ord)
                    WHERE cl.ord <= ix.indnkeyatts
                    ORDER BY cl.ord
                ) AS collations,
                ARRAY(
                    SELECT opt::int
                    FROM unnest(ix.indoption::int2[]) WITH ORDINALITY AS o(opt, ord)
                    WHERE o.ord <= ix.indnkeyatts
                    ORDER BY o.ord
                ) AS indoptions
            FROM pg_class idx
            LEFT JOIN pg_am am ON am.oid = idx.relam
            LEFT JOIN pg_index ix ON ix.indexrelid = idx.oid
            LEFT JOIN pg_class bound_tbl ON bound_tbl.oid = ix.indrelid
            WHERE idx.relnamespace = :ns_oid
              AND idx.relname = :index_name
            """
        ),
        {"ns_oid": target_ns_oid, "index_name": index_name},
    ).first()

    if row is None:
        return False

    (
        relkind,
        amname,
        indrelid,
        bound_table_name,
        is_unique,
        is_valid,
        is_ready,
        is_immediate,
        is_exclusion,
        indnatts,
        indnkeyatts,
        pred_expr,
        indexprs,
        col_slots,
        opclass_names,
        collations,
        indoptions,
    ) = row
    slots = list(col_slots or [])
    opclasses = list(opclass_names or [])
    col_collations = [int(c) for c in (collations or [])]
    options = [int(o) for o in (indoptions or [])]

    base_invalid = (
        relkind != 'i'
        or amname != 'btree'
        or indrelid != target_tbl_oid
        or not is_unique
        or not is_valid
        or not is_ready
        or not is_immediate
        or bool(is_exclusion)
        or indnatts != 2
        or indnkeyatts != 2
        or pred_expr is not None
        or options != EXPECTED_OPTIONS
    )

    if index_name == SESSION_NUMBER_INDEX:
        expected_collations = [0, 0]
        if (
            base_invalid
            or indexprs is not None
            or slots != EXPECTED_NUMBER_COLUMNS
            or opclasses != EXPECTED_NUMBER_OPCLASSES
            or col_collations != expected_collations
        ):
            raise RuntimeError(
                f"Index '{index_name}' in schema '{target_schema_name}' conflicts with expected "
                f"definition (relkind={relkind!r}, am={amname!r}, bound_table={bound_table_name!r}, "
                f"unique={is_unique!r}, valid={is_valid!r}, ready={is_ready!r}, immediate={is_immediate!r}, "
                f"exclusion={is_exclusion!r}, indnatts={indnatts!r}, indnkeyatts={indnkeyatts!r}, "
                f"pred={pred_expr!r}, indexprs={indexprs!r}, columns={slots!r}, opclasses={opclasses!r}, "
                f"collations={col_collations!r}, options={options!r}). Expected table='{TABLE_NAME}', "
                f"relkind='i', am='btree', unique=True, valid=True, ready=True, immediate=True, "
                f"exclusion=False, indnatts=2, indnkeyatts=2, no WHERE predicate, "
                f"columns={EXPECTED_NUMBER_COLUMNS!r}, opclasses={EXPECTED_NUMBER_OPCLASSES!r}, "
                f"collations={expected_collations!r}, options={EXPECTED_OPTIONS!r}."
            )
        return True

    if index_name == SESSION_NAME_CI_INDEX:
        normalized_expr = _normalize_expr(indexprs)
        expected_collations = [0, int(expected_name_collation)]
        if (
            base_invalid
            or int(expected_name_collation) <= 0
            or slots != ['academic_session_id', '__expr__']
            or normalized_expr != EXPECTED_NAME_EXPRESSION
            or opclasses != EXPECTED_NAME_OPCLASSES
            or col_collations != expected_collations
        ):
            raise RuntimeError(
                f"Index '{index_name}' in schema '{target_schema_name}' conflicts with expected "
                f"definition (relkind={relkind!r}, am={amname!r}, bound_table={bound_table_name!r}, "
                f"unique={is_unique!r}, valid={is_valid!r}, ready={is_ready!r}, immediate={is_immediate!r}, "
                f"exclusion={is_exclusion!r}, indnatts={indnatts!r}, indnkeyatts={indnkeyatts!r}, "
                f"pred={pred_expr!r}, indexprs={indexprs!r}, columns={slots!r}, opclasses={opclasses!r}, "
                f"collations={col_collations!r}, options={options!r}). Expected table='{TABLE_NAME}', "
                f"relkind='i', am='btree', unique=True, valid=True, ready=True, immediate=True, "
                f"exclusion=False, indnatts=2, indnkeyatts=2, no WHERE predicate, "
                f"columns=['academic_session_id', '{EXPECTED_NAME_EXPRESSION}'], "
                f"opclasses={EXPECTED_NAME_OPCLASSES!r}, collations={expected_collations!r}, "
                f"options={EXPECTED_OPTIONS!r}."
            )
        return True

    raise RuntimeError(f"Unsupported index verification target: {index_name}")


def upgrade():
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline upgrade is refused for migration {revision}: PostgreSQL table locking, "
            f"duplicate checks, and existing-index checks on '{TABLE_NAME}' require an online "
            "database connection."
        )

    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError(
            "This migration requires PostgreSQL because its table lock, catalog inspection, "
            "and functional unique index definition are PostgreSQL-specific."
        )

    # Prevent concurrent INSERT/UPDATE/DELETE on academic_terms across verification and creation.
    bind.execute(sa.text(f"LOCK TABLE {TABLE_NAME} IN SHARE ROW EXCLUSIVE MODE"))

    target_rel = _get_target_table_info(bind)

    for index_name in (SESSION_NUMBER_INDEX, SESSION_NAME_CI_INDEX):
        if _verify_existing_index_definition(bind, target_rel, index_name):
            raise RuntimeError(
                f"Cannot apply migration {revision}: expected unique index '{index_name}' already "
                f"exists on '{TABLE_NAME}' and was not created by this migration. Reconcile the "
                f"existing index manually before applying migration {revision}."
            )

    number_duplicates = bind.execute(
        sa.text(
            f"""
            SELECT academic_session_id, term_number, COUNT(*) AS dup_count,
                   ARRAY_AGG(id ORDER BY id ASC) AS term_ids
            FROM {TABLE_NAME}
            GROUP BY academic_session_id, term_number
            HAVING COUNT(*) > 1
            ORDER BY academic_session_id ASC, term_number ASC
            """
        )
    ).fetchall()

    if number_duplicates:
        summary = ", ".join(
            f"(academic_session_id={row[0]}, term_number={row[1]}, count={row[2]}, term_ids={list(row[3])})"
            for row in number_duplicates[:10]
        )
        suffix = f" [and {len(number_duplicates) - 10} more]" if len(number_duplicates) > 10 else ""
        raise RuntimeError(
            f"Cannot create unique index '{SESSION_NUMBER_INDEX}': duplicate "
            f"(academic_session_id, term_number) rows found for {summary}{suffix}. "
            "Resolve conflicting records manually before retrying."
        )

    name_duplicates = bind.execute(
        sa.text(
            f"""
            SELECT academic_session_id, lower(btrim(name)) AS normalized_name, COUNT(*) AS dup_count,
                   ARRAY_AGG(id ORDER BY id ASC) AS term_ids
            FROM {TABLE_NAME}
            GROUP BY academic_session_id, lower(btrim(name))
            HAVING COUNT(*) > 1
            ORDER BY academic_session_id ASC, lower(btrim(name)) ASC
            """
        )
    ).fetchall()

    if name_duplicates:
        summary = ", ".join(
            f"(academic_session_id={row[0]}, normalized_name={row[1]!r}, count={row[2]}, term_ids={list(row[3])})"
            for row in name_duplicates[:10]
        )
        suffix = f" [and {len(name_duplicates) - 10} more]" if len(name_duplicates) > 10 else ""
        raise RuntimeError(
            f"Cannot create unique index '{SESSION_NAME_CI_INDEX}': duplicate "
            f"(academic_session_id, lower(btrim(name))) rows found for {summary}{suffix}. "
            "Resolve conflicting records manually before retrying."
        )

    op.create_index(
        SESSION_NUMBER_INDEX,
        TABLE_NAME,
        EXPECTED_NUMBER_COLUMNS,
        unique=True,
    )
    op.create_index(
        SESSION_NAME_CI_INDEX,
        TABLE_NAME,
        ['academic_session_id', sa.text(EXPECTED_NAME_EXPRESSION)],
        unique=True,
    )


def downgrade():
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline downgrade is refused for migration {revision}: index presence and "
            f"definition verification on '{TABLE_NAME}' require an online database connection."
        )

    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError(
            "This migration requires PostgreSQL because its table lock, catalog inspection, "
            "and index management are PostgreSQL-specific."
        )

    bind.execute(sa.text(f"LOCK TABLE {TABLE_NAME} IN SHARE ROW EXCLUSIVE MODE"))

    target_rel = _get_target_table_info(bind)

    for index_name in (SESSION_NAME_CI_INDEX, SESSION_NUMBER_INDEX):
        if not _verify_existing_index_definition(bind, target_rel, index_name):
            raise RuntimeError(
                f"Cannot downgrade migration {revision}: expected migration-owned index "
                f"'{index_name}' on '{TABLE_NAME}' was not found."
            )

    op.drop_index(SESSION_NAME_CI_INDEX, table_name=TABLE_NAME)
    op.drop_index(SESSION_NUMBER_INDEX, table_name=TABLE_NAME)
