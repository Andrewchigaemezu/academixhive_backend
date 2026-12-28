"""add teacher assignment permissions to super admin

Revision ID: 1a2b3c4d5e6f
Revises: f9a0b1c2d3e4
Create Date: 2026-10-04 10:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '1a2b3c4d5e6f'
down_revision = 'f9a0b1c2d3e4'
branch_labels = None
depends_on = None

TARGET_ROLE = "SUPER_ADMIN"
TARGET_PERMISSIONS = [
    "assign_subject_teachers",
    "assign_form_teachers",
]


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

    rows_to_insert = []
    for perm_name in TARGET_PERMISSIONS:
        perm_row = bind.execute(
            sa.select(permissions_table.c.id).where(permissions_table.c.name == perm_name)
        ).first()
        if not perm_row:
            raise ValueError(
                f"Cannot update role permissions: permission '{perm_name}' not found."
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

        if not existing:
            rows_to_insert.append({
                "role_id": role_id,
                "permission_id": perm_id,
            })

    if rows_to_insert:
        op.bulk_insert(role_permissions_table, rows_to_insert)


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

    perm_ids = []
    for perm_name in TARGET_PERMISSIONS:
        perm_row = bind.execute(
            sa.select(permissions_table.c.id).where(permissions_table.c.name == perm_name)
        ).first()
        if perm_row:
            perm_ids.append(perm_row[0])

    if perm_ids:
        op.execute(
            role_permissions_table.delete().where(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id.in_(perm_ids),
                )
            )
        )
