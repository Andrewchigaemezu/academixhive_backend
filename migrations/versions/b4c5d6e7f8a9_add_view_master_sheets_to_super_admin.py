"""add view_master_sheets to super admin

Revision ID: b4c5d6e7f8a9
Revises: a2b3c4d5e6f7
Create Date: 2026-10-24 17:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b4c5d6e7f8a9'
down_revision = 'a2b3c4d5e6f7'
branch_labels = None
depends_on = None

TARGET_ROLE = "SUPER_ADMIN"
TARGET_PERMISSION = "view_master_sheets"


def _resolve_single_entity_id(bind, table, entity_type: str, entity_name: str) -> int:
    """Resolve exactly one entity ID by name from the given table.

    Raises:
        ValueError: If the entity is not found or if multiple entities share the same name.
    """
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
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    # 1. Resolve SUPER_ADMIN role by name (must be exactly one)
    role_id = _resolve_single_entity_id(bind, roles_table, "role", TARGET_ROLE)

    # 2. Resolve view_master_sheets permission by name (must be exactly one)
    perm_id = _resolve_single_entity_id(bind, permissions_table, "permission", TARGET_PERMISSION)

    # 3. Check if mapping already exists
    existing = bind.execute(
        sa.select(role_permissions_table.c.role_id).where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    ).first()

    if existing:
        raise ValueError(
            f"Cannot apply migration '{revision}': role-permission mapping for "
            f"role '{TARGET_ROLE}' and permission '{TARGET_PERMISSION}' already exists. "
            "Migration cannot claim ownership of an existing mapping."
        )

    op.bulk_insert(
        role_permissions_table,
        [{"role_id": role_id, "permission_id": perm_id}],
    )


def downgrade():
    """Remove the view_master_sheets permission mapping from SUPER_ADMIN.

    Ownership assumption:
        This downgrade removes the mapping (SUPER_ADMIN, view_master_sheets)
        introduced by this revision, assuming no independent actor has
        subsequently taken ownership of that same mapping.
    """
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    # 1. Resolve SUPER_ADMIN role by name (must be exactly one)
    role_id = _resolve_single_entity_id(bind, roles_table, "role", TARGET_ROLE)

    # 2. Resolve view_master_sheets permission by name (must be exactly one)
    perm_id = _resolve_single_entity_id(bind, permissions_table, "permission", TARGET_PERMISSION)

    # 3. Remove only the specific mapping introduced by this revision
    bind.execute(
        role_permissions_table.delete().where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    )
