"""restrict scratch cards rbac to super admin

Revision ID: j2e3f4a5b6c7
Revises: i1d2e3f4a5b6
Create Date: 2026-12-29 20:35:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'j2e3f4a5b6c7'
down_revision = 'i1d2e3f4a5b6'
branch_labels = None
depends_on = None


TARGET_ROLE = 'SUPER_ADMIN'
TARGET_PERMISSION = 'print_scratch_cards'
OBSOLETE_PERMISSION_NAMES = (
    'manage_result_pins',
    'generate_student_pins',
    'recover_result_pins',
)


def _is_offline_mode() -> bool:
    try:
        return bool(context.is_offline_mode())
    except NameError:
        return bool(op.get_context().as_sql)


def _resolve_pg_visible_table(bind, table_name: str):
    """
    Resolves the ordinary table `table_name` visible on PostgreSQL's active
    search_path, returning (oid, schema_name). Raises RuntimeError if missing.
    """
    row = bind.execute(
        sa.text(
            """
            SELECT tbl.oid, ns.nspname
            FROM pg_class tbl
            JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
            WHERE tbl.relname = :table_name
              AND tbl.relkind = 'r'
              AND pg_table_is_visible(tbl.oid)
            """
        ),
        {"table_name": table_name},
    ).first()
    if row is None:
        raise RuntimeError(
            f"Cannot apply migration {revision}: target table '{table_name}' "
            "was not found in the active PostgreSQL search_path."
        )
    return row[0], row[1]


def _check_unexpected_permission_fks(
    bind,
    obsolete_perm_ids,
    perm_tbl_info=None,
    rp_tbl_info=None,
) -> None:
    """
    Inspects foreign-key constraints referencing permissions(id), including
    composite foreign keys and non-default schemas/search_path configurations.

    Aborts with RuntimeError if any referencing table (other than the canonical
    role_permissions.permission_id -> permissions.id FK already cleaned above)
    still holds rows referencing any ID in `obsolete_perm_ids`. Never deletes
    unexpected dependent records automatically.
    """
    if not obsolete_perm_ids:
        return

    if bind.dialect.name == 'postgresql':
        perm_tbl_oid, perm_schema = perm_tbl_info or _resolve_pg_visible_table(bind, 'permissions')
        rp_tbl_oid, _ = rp_tbl_info or _resolve_pg_visible_table(bind, 'role_permissions')

        fk_rows = bind.execute(
            sa.text(
                """
                SELECT
                    c.conname,
                    ref_ns.nspname AS referencing_schema,
                    ref_tbl.relname AS referencing_table,
                    c.conrelid,
                    ARRAY(
                        SELECT ref_att.attname
                        FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute ref_att
                          ON ref_att.attrelid = c.conrelid
                         AND ref_att.attnum = k.attnum
                        ORDER BY k.ord
                    ) AS constrained_cols,
                    ARRAY(
                        SELECT perm_att.attname
                        FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute perm_att
                          ON perm_att.attrelid = c.confrelid
                         AND perm_att.attnum = k.attnum
                        ORDER BY k.ord
                    ) AS referred_cols
                FROM pg_constraint c
                JOIN pg_class ref_tbl ON ref_tbl.oid = c.conrelid
                JOIN pg_namespace ref_ns ON ref_ns.oid = ref_tbl.relnamespace
                WHERE c.contype = 'f'
                  AND c.confrelid = :perm_tbl_oid
                ORDER BY ref_ns.nspname ASC, ref_tbl.relname ASC, c.conname ASC
                """
            ),
            {"perm_tbl_oid": perm_tbl_oid},
        ).fetchall()

        for conname, ref_schema, ref_table, conrelid, raw_constrained, raw_referred in fk_rows:
            constrained_cols = list(raw_constrained or [])
            referred_cols = list(raw_referred or [])
            if (
                conrelid == rp_tbl_oid
                and constrained_cols == ['permission_id']
                and referred_cols == ['id']
            ):
                continue

            if 'id' not in referred_cols or len(constrained_cols) != len(referred_cols):
                continue

            id_idx = referred_cols.index('id')
            fk_col = constrained_cols[id_idx]
            dep_tbl = sa.table(
                ref_table,
                *[sa.column(col) for col in constrained_cols],
                schema=ref_schema,
            )
            conditions = [dep_tbl.c[fk_col].in_(obsolete_perm_ids)]
            for col in constrained_cols:
                if col != fk_col:
                    conditions.append(dep_tbl.c[col].is_not(None))

            has_ref = bind.execute(
                sa.select(dep_tbl.c[fk_col]).where(sa.and_(*conditions)).limit(1)
            ).first()
            if has_ref is not None:
                raise RuntimeError(
                    f"Cannot delete obsolete permissions {obsolete_perm_ids!r}: "
                    f"foreign key reference exists in '{ref_schema}.{ref_table}' "
                    f"(constraint '{conname}', columns={constrained_cols!r} -> "
                    f"'{perm_schema}.permissions' {referred_cols!r})."
                )
        return

    # Non-PostgreSQL fallback (e.g., SQLite in isolated unit tests)
    inspector = sa.inspect(bind)
    default_schema = inspector.default_schema_name
    candidate_schemas = [s for s in (inspector.get_schema_names() or [default_schema]) if s]
    if default_schema and default_schema not in candidate_schemas:
        candidate_schemas.insert(0, default_schema)

    for schema_name in candidate_schemas:
        for table_name in inspector.get_table_names(schema=schema_name):
            for fk in inspector.get_foreign_keys(table_name, schema=schema_name) or []:
                if fk.get('referred_table') != 'permissions':
                    continue
                referred_schema = fk.get('referred_schema') or schema_name
                if default_schema is not None and referred_schema != default_schema:
                    continue

                constrained_cols = list(fk.get('constrained_columns') or [])
                referred_cols = list(fk.get('referred_columns') or [])
                if (
                    schema_name == default_schema
                    and table_name == 'role_permissions'
                    and constrained_cols == ['permission_id']
                    and referred_cols == ['id']
                ):
                    continue

                if 'id' not in referred_cols or len(constrained_cols) != len(referred_cols):
                    continue

                id_idx = referred_cols.index('id')
                fk_col = constrained_cols[id_idx]
                use_schema = None if schema_name == default_schema else schema_name
                dep_tbl = sa.table(
                    table_name,
                    *[sa.column(col) for col in constrained_cols],
                    schema=use_schema,
                )
                conditions = [dep_tbl.c[fk_col].in_(obsolete_perm_ids)]
                for col in constrained_cols:
                    if col != fk_col:
                        conditions.append(dep_tbl.c[col].is_not(None))

                has_ref = bind.execute(
                    sa.select(dep_tbl.c[fk_col]).where(sa.and_(*conditions)).limit(1)
                ).first()
                if has_ref is not None:
                    raise RuntimeError(
                        f"Cannot delete obsolete permissions {obsolete_perm_ids!r}: "
                        f"foreign key reference exists in '{schema_name}.{table_name}' "
                        f"(columns={constrained_cols!r} -> 'permissions' {referred_cols!r})."
                    )


def upgrade():
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline upgrade is refused for migration {revision}: RBAC role/permission "
            "validation and foreign-key inspection require an online database connection."
        )

    bind = op.get_bind()
    perm_tbl_info = None
    rp_tbl_info = None
    roles_schema = None
    perm_schema = None
    rp_schema = None

    if bind.dialect.name == 'postgresql':
        _, roles_schema = _resolve_pg_visible_table(bind, 'roles')
        perm_tbl_info = _resolve_pg_visible_table(bind, 'permissions')
        rp_tbl_info = _resolve_pg_visible_table(bind, 'role_permissions')
        perm_schema = perm_tbl_info[1]
        rp_schema = rp_tbl_info[1]

        prep = bind.dialect.identifier_preparer
        lock_targets = ", ".join(
            f"{prep.quote_identifier(sch)}.{prep.quote_identifier(tbl)}"
            for sch, tbl in (
                (roles_schema, 'roles'),
                (perm_schema, 'permissions'),
                (rp_schema, 'role_permissions'),
            )
        )
        bind.execute(sa.text(f"LOCK TABLE {lock_targets} IN SHARE ROW EXCLUSIVE MODE"))

    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        schema=roles_schema,
    )
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        sa.column('description', sa.String),
        schema=perm_schema,
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
        schema=rp_schema,
    )

    # 1. Require exact SUPER_ADMIN role
    sa_role_rows = bind.execute(
        sa.select(roles_table.c.id).where(roles_table.c.name == TARGET_ROLE)
    ).fetchall()
    if len(sa_role_rows) != 1:
        raise RuntimeError(
            f"Cannot apply migration {revision}: expected exactly one '{TARGET_ROLE}' role, "
            f"found {len(sa_role_rows)}."
        )
    sa_role_id = sa_role_rows[0][0]

    # 2. Require exact print_scratch_cards permission
    print_perm_rows = bind.execute(
        sa.select(permissions_table.c.id).where(permissions_table.c.name == TARGET_PERMISSION)
    ).fetchall()
    if len(print_perm_rows) != 1:
        raise RuntimeError(
            f"Cannot apply migration {revision}: expected exactly one '{TARGET_PERMISSION}' "
            f"permission, found {len(print_perm_rows)}."
        )
    print_perm_id = print_perm_rows[0][0]

    # 3. Remove print_scratch_cards from every role except SUPER_ADMIN (no hardcoded role exclusions)
    bind.execute(
        role_permissions_table.delete().where(
            sa.and_(
                role_permissions_table.c.permission_id == print_perm_id,
                role_permissions_table.c.role_id != sa_role_id,
            )
        )
    )

    # 4. Ensure SUPER_ADMIN holds print_scratch_cards without creating duplicate mappings
    existing_sa_mapping = bind.execute(
        sa.select(role_permissions_table.c.id).where(
            sa.and_(
                role_permissions_table.c.role_id == sa_role_id,
                role_permissions_table.c.permission_id == print_perm_id,
            )
        )
    ).first()
    if existing_sa_mapping is None:
        bind.execute(
            role_permissions_table.insert().values(
                role_id=sa_role_id,
                permission_id=print_perm_id,
            )
        )

    # 5. Clean up obsolete PIN permissions and verify no unexpected FK dependencies remain
    obsolete_perm_ids = [
        row[0]
        for row in bind.execute(
            sa.select(permissions_table.c.id).where(
                permissions_table.c.name.in_(OBSOLETE_PERMISSION_NAMES)
            )
        ).fetchall()
    ]
    if obsolete_perm_ids:
        bind.execute(
            role_permissions_table.delete().where(
                role_permissions_table.c.permission_id.in_(obsolete_perm_ids)
            )
        )
        _check_unexpected_permission_fks(
            bind,
            obsolete_perm_ids,
            perm_tbl_info=perm_tbl_info,
            rp_tbl_info=rp_tbl_info,
        )
        bind.execute(
            permissions_table.delete().where(
                permissions_table.c.id.in_(obsolete_perm_ids)
            )
        )


def downgrade():
    """
    Irreversible RBAC restriction and obsolete-permission cleanup migration.

    Upgrading removes `print_scratch_cards` from every role except `SUPER_ADMIN`
    (including any non-default roles), ensures `SUPER_ADMIN` holds `print_scratch_cards`,
    and deletes obsolete permissions (`manage_result_pins`, `generate_student_pins`,
    `recover_result_pins`) along with all `role_permissions` mappings referencing them.
    Because exact pre-upgrade per-role state cannot be guaranteed without risking granting
    permissions to roles that never held them or removing pre-existing `SUPER_ADMIN`
    mappings, automatic downgrade is refused. Restore from a pre-migration database
    backup/snapshot if rollback is required.
    """
    raise RuntimeError(
        f"Migration {revision} (revising {down_revision}) is irreversible: automatic "
        "downgrade refuses to reconstruct deleted obsolete PIN permissions or guess original "
        "non-SUPER_ADMIN/SUPER_ADMIN role-permission mappings. Restore from a pre-migration "
        "database backup/snapshot if rollback is required."
    )
