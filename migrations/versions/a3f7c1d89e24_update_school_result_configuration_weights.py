"""update school result configuration weights

Revision ID: a3f7c1d89e24
Revises: 2f8d1e9c5a7b
Create Date: 2026-09-17 18:45:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'a3f7c1d89e24'
down_revision = '2f8d1e9c5a7b'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('school_result_configurations', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_result_configuration_pass_mark_range', type_='check')
        batch_op.drop_column('pass_mark')
        batch_op.add_column(
            sa.Column('ca_weight', sa.Integer(), nullable=False, server_default='30')
        )
        batch_op.add_column(
            sa.Column('test_weight', sa.Integer(), nullable=False, server_default='20')
        )
        batch_op.add_column(
            sa.Column('exam_weight', sa.Integer(), nullable=False, server_default='50')
        )
        batch_op.alter_column('ca_weight', server_default=None, existing_type=sa.Integer())
        batch_op.alter_column('test_weight', server_default=None, existing_type=sa.Integer())
        batch_op.alter_column('exam_weight', server_default=None, existing_type=sa.Integer())
        batch_op.create_check_constraint(
            'ck_school_result_configuration_ca_weight_fixed',
            'ca_weight = 30',
        )
        batch_op.create_check_constraint(
            'ck_school_result_configuration_test_weight_fixed',
            'test_weight = 20',
        )
        batch_op.create_check_constraint(
            'ck_school_result_configuration_exam_weight_fixed',
            'exam_weight = 50',
        )
        batch_op.create_check_constraint(
            'ck_school_result_configuration_total_weight',
            'ca_weight + test_weight + exam_weight = 100',
        )


def downgrade():
    with op.batch_alter_table('school_result_configurations', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_result_configuration_total_weight', type_='check')
        batch_op.drop_constraint('ck_school_result_configuration_exam_weight_fixed', type_='check')
        batch_op.drop_constraint('ck_school_result_configuration_test_weight_fixed', type_='check')
        batch_op.drop_constraint('ck_school_result_configuration_ca_weight_fixed', type_='check')
        batch_op.drop_column('exam_weight')
        batch_op.drop_column('test_weight')
        batch_op.drop_column('ca_weight')
        batch_op.add_column(
            sa.Column('pass_mark', sa.Integer(), nullable=False, server_default='50')
        )
        batch_op.alter_column('pass_mark', server_default=None, existing_type=sa.Integer())
        batch_op.create_check_constraint(
            'ck_school_result_configuration_pass_mark_range',
            'pass_mark >= 0 AND pass_mark <= 100',
        )
