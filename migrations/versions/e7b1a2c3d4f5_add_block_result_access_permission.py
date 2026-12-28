"""add_block_result_access_permission

Revision ID: e7b1a2c3d4f5
Revises: d2b39514cf02
Create Date: 2026-10-09 21:25:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e7b1a2c3d4f5'
down_revision = 'd2b39514cf02'
branch_labels = None
depends_on = None


TARGET_PERMISSION = 'block_result_access'
TARGET_DESCRIPTION = 'Block or unblock student result access for an authorized scope.'
TARGET_ROLES = ['PRINCIPAL', 'ICT_ADMIN', 'SUPER_ADMIN']


def upgrade():
    bind = op.get_bind()

    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        sa.column('description', sa.String),
    )
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    perm_id = bind.execute(
        sa.select(permissions_table.c.id).where(
            permissions_table.c.name == TARGET_PERMISSION
        )
    ).scalar()

    if perm_id is not None:
        raise ValueError(
            f"Cannot apply migration '{revision}': expected pre-migration state is inconsistent; "
            f"permission '{TARGET_PERMISSION}' already exists."
        )

    bind.execute(
        permissions_table.insert().values(
            name=TARGET_PERMISSION,
            description=TARGET_DESCRIPTION,
        )
    )
    perm_id = bind.execute(
        sa.select(permissions_table.c.id).where(
            permissions_table.c.name == TARGET_PERMISSION
        )
    ).scalar()

    role_rows = bind.execute(
        sa.select(roles_table.c.id, roles_table.c.name).where(
            roles_table.c.name.in_(TARGET_ROLES)
        )
    ).fetchall()

    found_role_names = {row[1] for row in role_rows}
    missing_roles = set(TARGET_ROLES) - found_role_names
    if missing_roles:
        raise ValueError(
            f"Cannot assign permissions: missing required system roles: {', '.join(sorted(missing_roles))}"
        )

    for role_id, role_name in role_rows:
        existing_rp = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id == perm_id,
                )
            )
        ).first()
        if existing_rp:
            raise ValueError(
                f"Cannot apply migration '{revision}': role '{role_name}' already has "
                f"permission '{TARGET_PERMISSION}' assigned."
            )

        bind.execute(
            role_permissions_table.insert().values(
                role_id=role_id,
                permission_id=perm_id,
            )
        )


def downgrade():
    bind = op.get_bind()

    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    perm_id = bind.execute(
        sa.select(permissions_table.c.id).where(
            permissions_table.c.name == TARGET_PERMISSION
        )
    ).scalar()

    if perm_id is not None:
        role_ids = [
            row[0]
            for row in bind.execute(
                sa.select(roles_table.c.id).where(
                    roles_table.c.name.in_(TARGET_ROLES)
                )
            ).fetchall()
        ]

        if role_ids:
            bind.execute(
                role_permissions_table.delete().where(
                    sa.and_(
                        role_permissions_table.c.permission_id == perm_id,
                        role_permissions_table.c.role_id.in_(role_ids),
                    )
                )
            )

        remaining_mappings = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                role_permissions_table.c.permission_id == perm_id
            )
        ).first()

        if remaining_mappings is None:
            bind.execute(
                permissions_table.delete().where(
                    permissions_table.c.id == perm_id
                )
            )
