"""make verification code school_id nullable and add registration check constraint

Revision ID: e4b7c9d12a35
Revises: 1a2b3c4d5e6f
Create Date: 2026-10-06 14:50:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e4b7c9d12a35'
down_revision = '1a2b3c4d5e6f'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('verification_codes', schema=None) as batch_op:
        batch_op.alter_column(
            'school_id',
            existing_type=sa.Integer(),
            nullable=True,
        )
        batch_op.create_check_constraint(
            'ck_verification_codes_registration_school_id',
            "(purpose != 'registration') OR (school_id IS NOT NULL)",
        )


def downgrade():
    with op.batch_alter_table('verification_codes', schema=None) as batch_op:
        batch_op.drop_constraint('ck_verification_codes_registration_school_id', type_='check')
        batch_op.alter_column(
            'school_id',
            existing_type=sa.Integer(),
            nullable=False,
        )
