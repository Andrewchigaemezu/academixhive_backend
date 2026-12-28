"""add manage_score_entry_suspension to super admin

Revision ID: 9b3c4d5e6f7a
Revises: 8f2c3d4e5a6b
Create Date: 2026-09-23 15:10:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '9b3c4d5e6f7a'
down_revision = '8f2c3d4e5a6b'
branch_labels = None
depends_on = None

TARGET_ROLE = "SUPER_ADMIN"
TARGET_PERMISSION = "manage_score_entry_suspension"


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
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    role_row = bind.execute(
        sa.select(roles_table.c.id).where(roles_table.c.name == TARGET_ROLE)
    ).first()
    if not role_row:
        raise ValueError(f"Cannot update role permissions: role '{TARGET_ROLE}' not found.")
    role_id = role_row[0]

    perm_row = bind.execute(
        sa.select(permissions_table.c.id).where(permissions_table.c.name == TARGET_PERMISSION)
    ).first()
    if not perm_row:
        raise ValueError(
            f"Cannot update role permissions: permission '{TARGET_PERMISSION}' not found."
        )
    perm_id = perm_row[0]

    existing = bind.execute(
        sa.select(role_permissions_table.c.id).where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    ).first()

    if existing:
        raise ValueError(
            f"Cannot update role permissions: expected pre-migration state is inconsistent; "
            f"role '{TARGET_ROLE}' already has permission '{TARGET_PERMISSION}' assigned."
        )

    op.bulk_insert(
        role_permissions_table,
        [
            {
                "role_id": role_id,
                "permission_id": perm_id,
            }
        ],
    )


def downgrade():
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
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    role_row = bind.execute(
        sa.select(roles_table.c.id).where(roles_table.c.name == TARGET_ROLE)
    ).first()
    if not role_row:
        raise ValueError(f"Cannot downgrade role permissions: role '{TARGET_ROLE}' not found.")
    role_id = role_row[0]

    perm_row = bind.execute(
        sa.select(permissions_table.c.id).where(permissions_table.c.name == TARGET_PERMISSION)
    ).first()
    if not perm_row:
        raise ValueError(
            f"Cannot downgrade role permissions: permission '{TARGET_PERMISSION}' not found."
        )
    perm_id = perm_row[0]

    op.execute(
        role_permissions_table.delete().where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id == perm_id,
            )
        )
    )
