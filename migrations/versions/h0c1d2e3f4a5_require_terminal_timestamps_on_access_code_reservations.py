"""require terminal timestamps on released and converted school access code reservations

Revision ID: h0c1d2e3f4a5
Revises: g9b0c1d2e3f4
Create Date: 2026-12-29 10:25:00.000000

Notes:
- Complements ck_school_access_code_reservations_released_status and
  ck_school_access_code_reservations_converted_status by requiring released_at
  when status = 'RELEASED' and converted_at when status = 'CONVERTED'.
- Preserves all existing data and fails safely if any existing reservation row
  violates either constraint.
"""
from alembic import op


# revision identifiers, used by Alembic.
revision = 'h0c1d2e3f4a5'
down_revision = 'g9b0c1d2e3f4'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('school_access_code_reservations', schema=None) as batch_op:
        batch_op.create_check_constraint(
            'ck_school_access_code_reservations_released_has_timestamp',
            "status != 'RELEASED' OR released_at IS NOT NULL",
        )
        batch_op.create_check_constraint(
            'ck_school_access_code_reservations_converted_has_timestamp',
            "status != 'CONVERTED' OR converted_at IS NOT NULL",
        )


def downgrade():
    with op.batch_alter_table('school_access_code_reservations', schema=None) as batch_op:
        batch_op.drop_constraint(
            'ck_school_access_code_reservations_converted_has_timestamp',
            type_='check',
        )
        batch_op.drop_constraint(
            'ck_school_access_code_reservations_released_has_timestamp',
            type_='check',
        )
