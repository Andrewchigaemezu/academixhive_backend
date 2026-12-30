"""add view_broadsheets to super admin

Revision ID: m5b6c7d8e9f0
Revises: l4a5b6c7d8e9
Create Date: 2026-12-30 11:05:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'm5b6c7d8e9f0'
down_revision = 'l4a5b6c7d8e9'
branch_labels = None
depends_on = None

TARGET_ROLE = 'SUPER_ADMIN'
TARGET_PERMISSION = 'view_broadsheets'


def _is_offline_mode() -> bool:
    try:
        return bool(context.is_offline_mode())
    except NameError:
        return bool(op.get_context().as_sql)


def _resolve_pg_visible_table(bind, table_name: str) -> str:
    """
    Resolves the schema of ordinary table `table_name` visible on PostgreSQL's
    active search_path. Fails clearly if the table cannot be resolved.
    """
    row = bind.execute(
        sa.text(
            """
            SELECT ns.nspname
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
            f"Cannot apply migration '{revision}': target table '{table_name}' "
            "was not found in the active PostgreSQL search_path."
        )
    return row[0]


def _prepare_locked_rbac_tables(bind, operation: str):
    """
    Enforces online PostgreSQL execution, resolves visible schemas for `roles`,
    `permissions`, and `role_permissions`, locks them in SHARE ROW EXCLUSIVE MODE,
    and returns lightweight SQLAlchemy table descriptors.
    """
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline {operation} is refused for migration '{revision}': "
            "RBAC role/permission validation requires an online PostgreSQL connection."
        )

    if bind.dialect.name != 'postgresql':
        raise RuntimeError(
            f"Migration '{revision}' requires PostgreSQL (found '{bind.dialect.name}')."
        )

    roles_schema = _resolve_pg_visible_table(bind, 'roles')
    perm_schema = _resolve_pg_visible_table(bind, 'permissions')
    rp_schema = _resolve_pg_visible_table(bind, 'role_permissions')

    prep = bind.dialect.identifier_preparer
    lock_targets = ', '.join(
        f'{prep.quote_identifier(sch)}.{prep.quote_identifier(tbl)}'
        for sch, tbl in (
            (roles_schema, 'roles'),
            (perm_schema, 'permissions'),
            (rp_schema, 'role_permissions'),
        )
    )
    bind.execute(sa.text(f'LOCK TABLE {lock_targets} IN SHARE ROW EXCLUSIVE MODE'))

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
        schema=perm_schema,
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
        schema=rp_schema,
    )
    return roles_table, permissions_table, role_permissions_table


def _resolve_single_entity_id(bind, table, entity_type: str, entity_name: str) -> int:
    """Resolve exactly one entity ID by name, raising ValueError if missing or duplicated."""
    rows = bind.execute(
        sa.select(table.c.id).where(table.c.name == entity_name)
    ).fetchall()
    if len(rows) == 0:
        raise ValueError(
            f"Cannot proceed with migration '{revision}': expected exactly one {entity_type} "
            f"named '{entity_name}', but found 0."
        )
    if len(rows) > 1:
        raise ValueError(
            f"Cannot proceed with migration '{revision}': expected exactly one {entity_type} "
            f"named '{entity_name}', but found {len(rows)} duplicate records."
        )
    return rows[0][0]


def upgrade():
    bind = op.get_bind()
    roles_table, permissions_table, role_permissions_table = _prepare_locked_rbac_tables(
        bind, operation='upgrade'
    )

    role_id = _resolve_single_entity_id(bind, roles_table, 'role', TARGET_ROLE)
    perm_id = _resolve_single_entity_id(bind, permissions_table, 'permission', TARGET_PERMISSION)

    existing_rows = bind.execute(
        sa.select(role_permissions_table.c.id).where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    ).fetchall()
    if existing_rows:
        raise ValueError(
            f"Cannot apply migration '{revision}': role-permission mapping for "
            f"role '{TARGET_ROLE}' and permission '{TARGET_PERMISSION}' already exists "
            f"({len(existing_rows)} record(s))."
        )

    bind.execute(
        role_permissions_table.insert().values(
            role_id=role_id,
            permission_id=perm_id,
        )
    )


def downgrade():
    bind = op.get_bind()
    roles_table, permissions_table, role_permissions_table = _prepare_locked_rbac_tables(
        bind, operation='downgrade'
    )

    role_id = _resolve_single_entity_id(bind, roles_table, 'role', TARGET_ROLE)
    perm_id = _resolve_single_entity_id(bind, permissions_table, 'permission', TARGET_PERMISSION)

    existing_rows = bind.execute(
        sa.select(role_permissions_table.c.id).where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    ).fetchall()
    if len(existing_rows) == 0:
        raise ValueError(
            f"Cannot downgrade migration '{revision}': expected role-permission mapping for "
            f"role '{TARGET_ROLE}' and permission '{TARGET_PERMISSION}' was not found."
        )
    if len(existing_rows) > 1:
        raise ValueError(
            f"Cannot downgrade migration '{revision}': ambiguous duplicate mappings found "
            f"for role '{TARGET_ROLE}' and permission '{TARGET_PERMISSION}' "
            f"({len(existing_rows)} records)."
        )

    target_mapping_id = existing_rows[0][0]
    bind.execute(
        role_permissions_table.delete().where(
            sa.and_(
                role_permissions_table.c.id == target_mapping_id,
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    )
