"""add_manage_psychomotor_skills_permission

Revision ID: 374f8295e092
Revises: e4b7c9d12a35
Create Date: 2026-10-07 13:51:54.300811

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '374f8295e092'
down_revision = 'e4b7c9d12a35'
branch_labels = None
depends_on = None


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
            permissions_table.c.name == 'manage_psychomotor_skills'
        )
    ).scalar()

    if perm_id is None:
        bind.execute(
            permissions_table.insert().values(
                name='manage_psychomotor_skills',
                description="Create, update, and manage the school's psychomotor skill catalog.",
            )
        )
        perm_id = bind.execute(
            sa.select(permissions_table.c.id).where(
                permissions_table.c.name == 'manage_psychomotor_skills'
            )
        ).scalar()

    role_rows = bind.execute(
        sa.select(roles_table.c.id, roles_table.c.name).where(
            roles_table.c.name.in_(['PRINCIPAL', 'ICT_ADMIN'])
        )
    ).fetchall()

    for role_id, _ in role_rows:
        existing_rp = bind.execute(
            sa.select(role_permissions_table.c.id).where(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id == perm_id,
                )
            )
        ).first()
        if not existing_rp:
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
            permissions_table.c.name == 'manage_psychomotor_skills'
        )
    ).scalar()

    if perm_id is not None:
        role_ids = [
            row[0]
            for row in bind.execute(
                sa.select(roles_table.c.id).where(
                    roles_table.c.name.in_(['PRINCIPAL', 'ICT_ADMIN'])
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

