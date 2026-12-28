"""make user school_id nullable

Revision ID: 2f8d1e9c5a7b
Revises: ec4da8f99308
Create Date: 2026-09-16 12:15:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '2f8d1e9c5a7b'
down_revision = 'ec4da8f99308'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.alter_column(
            'school_id',
            existing_type=sa.Integer(),
            nullable=True,
        )


def downgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.alter_column(
            'school_id',
            existing_type=sa.Integer(),
            nullable=False,
        )
