"""add partial unique index for current student term placement

Revision ID: k3f4a5b6c7d8
Revises: j2e3f4a5b6c7
Create Date: 2026-12-29 22:55:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'k3f4a5b6c7d8'
down_revision = 'j2e3f4a5b6c7'
branch_labels = None
depends_on = None

INDEX_NAME = 'uq_student_term_placement_enrollment_term_current'
TABLE_NAME = 'student_term_placements'
EXPECTED_COLUMNS = ['student_enrollment_id', 'academic_term_id']


def _is_offline_mode() -> bool:
    try:
        return bool(context.is_offline_mode())
    except NameError:
        return bool(op.get_context().as_sql)


def _normalize_predicate(expr: str) -> str:
    """Normalizes a PostgreSQL index WHERE predicate string for exact comparison."""
    cleaned = ' '.join((expr or '').strip().lower().split())
    while cleaned.startswith('(') and cleaned.endswith(')'):
        inner = cleaned[1:-1].strip()
        if inner.count('(') == inner.count(')'):
            cleaned = inner
        else:
            break
    return cleaned


def _verify_existing_index_definition(bind) -> bool:
    """
    Inspects PostgreSQL catalog metadata for INDEX_NAME within the schema of the visible
    target TABLE_NAME (`pg_table_is_visible(tbl.oid)`):
    - Returns False if no index/relation named INDEX_NAME exists in the target table's schema.
    - Raises RuntimeError if an index named INDEX_NAME exists on another table in that schema,
      is invalid, is non-unique, or has conflicting columns or WHERE predicate.
    - Returns True only when INDEX_NAME exists on TABLE_NAME in that schema with the exact
      expected unique partial index definition (unique, valid, ready, indnatts=2, indnkeyatts=2,
      no INCLUDE columns, columns=EXPECTED_COLUMNS, predicate='is_current = TRUE').
    """
    target_rel = bind.execute(
        sa.text(
            """
            SELECT tbl.oid, tbl.relnamespace, ns.nspname
            FROM pg_class tbl
            JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
            WHERE tbl.relname = :table_name
              AND tbl.relkind IN ('r', 'p')
              AND pg_table_is_visible(tbl.oid)
            """
        ),
        {"table_name": TABLE_NAME},
    ).first()

    if target_rel is None:
        raise RuntimeError(
            f"Target table '{TABLE_NAME}' was not found in the active PostgreSQL search_path."
        )

    target_tbl_oid, target_ns_oid, target_schema_name = target_rel

    row = bind.execute(
        sa.text(
            """
            SELECT
                ix.indrelid,
                bound_tbl.relname AS bound_table_name,
                ix.indisunique,
                ix.indisvalid,
                ix.indisready,
                ix.indnatts,
                ix.indnkeyatts,
                pg_get_expr(ix.indpred, ix.indrelid) AS pred,
                ARRAY(
                    SELECT att.attname
                    FROM unnest(ix.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                    JOIN pg_attribute att
                        ON att.attrelid = ix.indrelid
                       AND att.attnum = k.attnum
                    WHERE k.ord <= ix.indnkeyatts
                    ORDER BY k.ord
                ) AS col_names
            FROM pg_class idx
            LEFT JOIN pg_index ix ON ix.indexrelid = idx.oid
            LEFT JOIN pg_class bound_tbl ON bound_tbl.oid = ix.indrelid
            WHERE idx.relnamespace = :ns_oid
              AND idx.relname = :index_name
            """
        ),
        {"ns_oid": target_ns_oid, "index_name": INDEX_NAME},
    ).first()

    if row is None:
        return False

    (
        indrelid,
        bound_table_name,
        is_unique,
        is_valid,
        is_ready,
        indnatts,
        indnkeyatts,
        pred_expr,
        col_names,
    ) = row
    normalized_pred = _normalize_predicate(pred_expr)
    cols = list(col_names or [])
    expected_arity = len(EXPECTED_COLUMNS)

    if (
        indrelid != target_tbl_oid
        or not is_unique
        or not is_valid
        or not is_ready
        or indnatts != expected_arity
        or indnkeyatts != expected_arity
        or cols != EXPECTED_COLUMNS
        or normalized_pred not in ("is_current = true", "is_current is true")
    ):
        raise RuntimeError(
            f"Index '{INDEX_NAME}' in schema '{target_schema_name}' conflicts with the expected "
            f"definition (bound_table={bound_table_name!r}, unique={is_unique!r}, valid={is_valid!r}, "
            f"ready={is_ready!r}, indnatts={indnatts!r}, indnkeyatts={indnkeyatts!r}, "
            f"columns={cols!r}, predicate={pred_expr!r}). Expected table='{TABLE_NAME}', "
            f"unique=True, valid=True, ready=True, indnatts={expected_arity}, "
            f"indnkeyatts={expected_arity} (no INCLUDE columns), "
            f"columns={EXPECTED_COLUMNS!r}, predicate='is_current = TRUE'."
        )

    return True


def upgrade():
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline upgrade is refused for migration {revision}: PostgreSQL table locking, "
            f"duplicate current-placement verification, and existing-index checks on '{TABLE_NAME}' "
            "require an online database connection."
        )

    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError(
            "This migration requires PostgreSQL because its table lock and partial unique index "
            "predicate (WHERE is_current = TRUE) are PostgreSQL-specific."
        )

    # Acquire table lock preventing concurrent INSERT/UPDATE/DELETE of placements while
    # validating existing indexes, duplicate rows, and creating the partial unique index.
    bind.execute(sa.text(f"LOCK TABLE {TABLE_NAME} IN SHARE ROW EXCLUSIVE MODE"))

    if _verify_existing_index_definition(bind):
        raise RuntimeError(
            f"Cannot apply migration {revision}: expected partial unique index '{INDEX_NAME}' "
            f"already exists on '{TABLE_NAME}' (columns={EXPECTED_COLUMNS!r}, WHERE is_current = TRUE) "
            "and was not created by this migration. Reconcile the existing index manually before "
            f"applying migration {revision}."
        )

    duplicates = bind.execute(
        sa.text(
            f"""
            SELECT student_enrollment_id, academic_term_id, COUNT(*) AS current_count
            FROM {TABLE_NAME}
            WHERE is_current = TRUE
            GROUP BY student_enrollment_id, academic_term_id
            HAVING COUNT(*) > 1
            ORDER BY student_enrollment_id ASC, academic_term_id ASC
            """
        )
    ).fetchall()

    if duplicates:
        summary = ", ".join(
            f"(student_enrollment_id={row[0]}, academic_term_id={row[1]}, count={row[2]})"
            for row in duplicates[:10]
        )
        suffix = f" [and {len(duplicates) - 10} more]" if len(duplicates) > 10 else ""
        raise RuntimeError(
            f"Cannot create partial unique index '{INDEX_NAME}': duplicate current placements "
            f"(is_current = TRUE) found for {summary}{suffix}. Resolve duplicate current placements "
            "before retrying."
        )

    op.create_index(
        INDEX_NAME,
        TABLE_NAME,
        EXPECTED_COLUMNS,
        unique=True,
        postgresql_where=sa.text('is_current = TRUE'),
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
            "This migration requires PostgreSQL because its index locking and management "
            "are PostgreSQL-specific."
        )

    bind.execute(sa.text(f"LOCK TABLE {TABLE_NAME} IN SHARE ROW EXCLUSIVE MODE"))

    if not _verify_existing_index_definition(bind):
        raise RuntimeError(
            f"Cannot downgrade migration {revision}: expected migration-owned index "
            f"'{INDEX_NAME}' on '{TABLE_NAME}' was not found."
        )

    op.drop_index(INDEX_NAME, table_name=TABLE_NAME)
