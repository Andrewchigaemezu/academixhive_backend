"""consolidate super admin rbac permissions

Revision ID: c1a2b3d4e5f6
Revises: e7b1a2c3d4f5
Create Date: 2026-10-10 14:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c1a2b3d4e5f6'
down_revision = 'e7b1a2c3d4f5'
branch_labels = None
depends_on = None

TARGET_ROLE = "SUPER_ADMIN"
TARGET_PERMISSIONS = [
    "create_students",
    "view_students",
    "edit_students",
    "move_students",
    "view_score_sheets",
    "view_score_history",
    "manage_result_computation",
    "view_results",
    "publish_results",
    "unpublish_results",
    "print_scratch_cards",
    "manage_result_settings",
    "manage_psychomotor_skills",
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
        sa.column('description', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    # 1. Verify SUPER_ADMIN role exists exactly once
    role_rows = bind.execute(
        sa.select(roles_table.c.id, roles_table.c.name).where(roles_table.c.name == TARGET_ROLE)
    ).fetchall()
    if len(role_rows) != 1:
        raise ValueError(
            f"Cannot apply migration '{revision}': expected exactly one '{TARGET_ROLE}' role, "
            f"found {len(role_rows)}."
        )
    role_id = role_rows[0][0]

    # 2. Verify each of the 13 target permissions exists exactly once
    perm_id_map = {}
    for perm_name in TARGET_PERMISSIONS:
        perm_rows = bind.execute(
            sa.select(permissions_table.c.id).where(permissions_table.c.name == perm_name)
        ).fetchall()
        if len(perm_rows) == 0:
            raise ValueError(
                f"Cannot apply migration '{revision}': target permission '{perm_name}' not found in catalog."
            )
        if len(perm_rows) > 1:
            raise ValueError(
                f"Cannot apply migration '{revision}': duplicate permission '{perm_name}' found in catalog ({len(perm_rows)} records)."
            )
        perm_id_map[perm_name] = perm_rows[0][0]

    # 3. Verify that no mappings already exist for SUPER_ADMIN on any target permission
    for perm_name, perm_id in perm_id_map.items():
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
                f"Cannot apply migration '{revision}': role '{TARGET_ROLE}' already has "
                f"permission '{perm_name}' assigned."
            )

    # 4. Insert only the 13 missing SUPER_ADMIN role-permission mappings
    rows_to_insert = [
        {"role_id": role_id, "permission_id": perm_id}
        for perm_name, perm_id in perm_id_map.items()
    ]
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
        sa.column('description', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    # 1. Verify SUPER_ADMIN role exists exactly once
    role_rows = bind.execute(
        sa.select(roles_table.c.id, roles_table.c.name).where(roles_table.c.name == TARGET_ROLE)
    ).fetchall()
    if len(role_rows) != 1:
        raise ValueError(
            f"Cannot downgrade migration '{revision}': expected exactly one '{TARGET_ROLE}' role, "
            f"found {len(role_rows)}."
        )
    role_id = role_rows[0][0]

    # 2. Verify every target permission exists exactly once in catalog
    perm_id_map = {}
    for perm_name in TARGET_PERMISSIONS:
        perm_rows = bind.execute(
            sa.select(permissions_table.c.id).where(permissions_table.c.name == perm_name)
        ).fetchall()
        if len(perm_rows) == 0:
            raise ValueError(
                f"Cannot downgrade migration '{revision}': target permission '{perm_name}' not found in catalog."
            )
        if len(perm_rows) > 1:
            raise ValueError(
                f"Cannot downgrade migration '{revision}': duplicate permission '{perm_name}' found in catalog ({len(perm_rows)} records)."
            )
        perm_id_map[perm_name] = perm_rows[0][0]

    # 3. Verify exactly one role-permission mapping exists for each of the 13 target pairs
    # and no duplicate mappings exist
    for perm_name, perm_id in perm_id_map.items():
        rp_rows = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id == perm_id,
                )
            )
        ).fetchall()
        if len(rp_rows) == 0:
            raise ValueError(
                f"Cannot downgrade migration '{revision}': expected role-permission mapping for "
                f"role '{TARGET_ROLE}' and permission '{perm_name}' not found."
            )
        if len(rp_rows) > 1:
            raise ValueError(
                f"Cannot downgrade migration '{revision}': duplicate role-permission mappings found "
                f"for role '{TARGET_ROLE}' and permission '{perm_name}' ({len(rp_rows)} records)."
            )

    # 4. Delete only the 13 validated role_permissions mappings for SUPER_ADMIN
    target_perm_ids = list(perm_id_map.values())
    op.execute(
        role_permissions_table.delete().where(
            sa.and_(
                role_permissions_table.c.role_id == role_id,
                role_permissions_table.c.permission_id.in_(target_perm_ids),
            )
        )
    )
