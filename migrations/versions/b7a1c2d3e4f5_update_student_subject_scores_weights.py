"""update student subject scores weights to 30/20/50

Revision ID: b7a1c2d3e4f5
Revises: d5e8f2a10b47
Create Date: 2026-09-18 13:48:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b7a1c2d3e4f5'
down_revision = 'd5e8f2a10b47'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('student_subject_scores', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('test_score', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.alter_column('test_score', server_default=None, existing_type=sa.Integer())
        batch_op.drop_constraint('ck_student_subject_score_ca_range', type_='check')
        batch_op.create_check_constraint(
            'ck_student_subject_score_ca_range',
            'ca_score >= 0 AND ca_score <= 30',
        )
        batch_op.drop_constraint('ck_student_subject_score_exam_range', type_='check')
        batch_op.create_check_constraint(
            'ck_student_subject_score_exam_range',
            'exam_score >= 0 AND exam_score <= 50',
        )
        batch_op.create_check_constraint(
            'ck_student_subject_score_test_range',
            'test_score >= 0 AND test_score <= 20',
        )


def downgrade():
    with op.batch_alter_table('student_subject_scores', schema=None) as batch_op:
        batch_op.drop_constraint('ck_student_subject_score_test_range', type_='check')
        batch_op.drop_constraint('ck_student_subject_score_exam_range', type_='check')
        batch_op.create_check_constraint(
            'ck_student_subject_score_exam_range',
            'exam_score >= 0 AND exam_score <= 60',
        )
        batch_op.drop_constraint('ck_student_subject_score_ca_range', type_='check')
        batch_op.create_check_constraint(
            'ck_student_subject_score_ca_range',
            'ca_score >= 0 AND ca_score <= 40',
        )
        batch_op.drop_column('test_score')
