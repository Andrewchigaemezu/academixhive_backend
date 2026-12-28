"""seed system roles

Revision ID: 079fdc823062
Revises: 78af17229436
Create Date: 2026-08-28 23:22:53.450106

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '079fdc823062'
down_revision = '78af17229436'
branch_labels = None
depends_on = None


SYSTEM_ROLES = ["SUPER_ADMIN", "ICT_ADMIN", "PRINCIPAL", "TEACHER"]


def upgrade():
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )

    bind = op.get_bind()
    existing_roles = {
        row[0] for row in bind.execute(sa.select(roles_table.c.name)).fetchall()
    }

    roles_to_insert = [
        {"name": role_name}
        for role_name in SYSTEM_ROLES
        if role_name not in existing_roles
    ]

    if roles_to_insert:
        op.bulk_insert(roles_table, roles_to_insert)


def downgrade():
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )

    op.execute(
        roles_table.delete().where(roles_table.c.name.in_(SYSTEM_ROLES))
    )
