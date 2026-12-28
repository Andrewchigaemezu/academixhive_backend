"""create psychomotor skills table

Revision ID: d5e8f2a10b47
Revises: a3f7c1d89e24
Create Date: 2026-09-17 20:10:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'd5e8f2a10b47'
down_revision = 'a3f7c1d89e24'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'psychomotor_skills',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'uq_psychomotor_skill_school_name_lower',
        'psychomotor_skills',
        ['school_id', sa.text('lower(name)')],
        unique=True,
    )


def downgrade():
    op.drop_index(
        'uq_psychomotor_skill_school_name_lower',
        table_name='psychomotor_skills',
    )
    op.drop_table('psychomotor_skills')
