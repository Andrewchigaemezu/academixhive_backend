"""add is_active column to schools table

Revision ID: f1a2b3c4d5e6
Revises: e5f6a7b8c9d0
Create Date: 2026-10-14 18:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f1a2b3c4d5e6'
down_revision = 'e5f6a7b8c9d0'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'schools',
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('TRUE')),
    )


def downgrade():
    op.drop_column('schools', 'is_active')
