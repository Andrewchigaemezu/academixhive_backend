"""create result computation tables

Revision ID: c7e2d1f4a5b8
Revises: b7a1c2d3e4f5
Create Date: 2026-09-19 14:25:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c7e2d1f4a5b8'
down_revision = 'b7a1c2d3e4f5'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Create result_computation_runs table
    op.create_table(
        'result_computation_runs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('academic_session_id', sa.Integer(), nullable=False),
        sa.Column('academic_term_id', sa.Integer(), nullable=False),
        sa.Column('school_class_id', sa.Integer(), nullable=False),
        sa.Column('computation_version', sa.Integer(), server_default='1', nullable=False),
        sa.Column('status', sa.String(length=20), server_default='COMPUTED', nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('divisor', sa.Integer(), nullable=False),
        sa.Column('student_count', sa.Integer(), server_default='0', nullable=False),
        sa.Column('computed_by', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('published_by', sa.Integer(), nullable=True),
        sa.Column('unlocked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('unlocked_by', sa.Integer(), nullable=True),
        sa.Column('unlock_reason', sa.Text(), nullable=True),
        sa.CheckConstraint(
            'computation_version > 0',
            name='ck_result_computation_run_version_positive',
        ),
        sa.CheckConstraint(
            'divisor > 0',
            name='ck_result_computation_run_divisor_positive',
        ),
        sa.CheckConstraint(
            'student_count >= 0',
            name='ck_result_computation_run_student_count_non_negative',
        ),
        sa.CheckConstraint(
            "status IN ('COMPUTED', 'PUBLISHED', 'UNLOCKED', 'SUPERSEDED')",
            name='ck_result_computation_run_status_valid',
        ),
        sa.ForeignKeyConstraint(['academic_session_id'], ['academic_sessions.id']),
        sa.ForeignKeyConstraint(['academic_term_id'], ['academic_terms.id']),
        sa.ForeignKeyConstraint(['computed_by'], ['users.id']),
        sa.ForeignKeyConstraint(['published_by'], ['users.id']),
        sa.ForeignKeyConstraint(['school_class_id'], ['school_classes.id']),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.ForeignKeyConstraint(['unlocked_by'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'school_class_id',
            'academic_term_id',
            'computation_version',
            name='uq_result_computation_run_class_term_version',
        ),
    )
    with op.batch_alter_table('result_computation_runs', schema=None) as batch_op:
        batch_op.create_index(
            'uq_active_result_computation_run_class_term',
            ['school_class_id', 'academic_term_id'],
            unique=True,
            postgresql_where=sa.text('is_active = TRUE'),
        )

    # 2. Create student_term_results table
    op.create_table(
        'student_term_results',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('computation_run_id', sa.Integer(), nullable=False),
        sa.Column('student_id', sa.Integer(), nullable=False),
        sa.Column('student_enrollment_id', sa.Integer(), nullable=False),
        sa.Column('student_term_placement_id', sa.Integer(), nullable=False),
        sa.Column('total_score', sa.Integer(), nullable=False),
        sa.Column('divisor', sa.Integer(), nullable=False),
        sa.Column('average_score', sa.Numeric(precision=5, scale=2), nullable=True),
        sa.Column('position', sa.Integer(), nullable=True),
        sa.Column('class_size', sa.Integer(), nullable=False),
        sa.Column('is_access_blocked', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            'total_score >= 0',
            name='ck_student_term_result_total_non_negative',
        ),
        sa.CheckConstraint(
            'divisor > 0',
            name='ck_student_term_result_divisor_positive',
        ),
        sa.CheckConstraint(
            'class_size >= 0',
            name='ck_student_term_result_class_size_non_negative',
        ),
        sa.CheckConstraint(
            'position IS NULL OR position > 0',
            name='ck_student_term_result_position_positive',
        ),
        sa.CheckConstraint(
            'average_score IS NULL OR average_score >= 0',
            name='ck_student_term_result_average_non_negative',
        ),
        sa.ForeignKeyConstraint(
            ['computation_run_id'],
            ['result_computation_runs.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(['student_enrollment_id'], ['student_enrollments.id']),
        sa.ForeignKeyConstraint(['student_id'], ['students.id']),
        sa.ForeignKeyConstraint(['student_term_placement_id'], ['student_term_placements.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'computation_run_id',
            'student_id',
            name='uq_student_term_result_run_student',
        ),
    )

    # 3. Create student_subject_results table
    op.create_table(
        'student_subject_results',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('student_term_result_id', sa.Integer(), nullable=False),
        sa.Column('computation_run_id', sa.Integer(), nullable=False),
        sa.Column('student_id', sa.Integer(), nullable=False),
        sa.Column('class_subject_offering_id', sa.Integer(), nullable=False),
        sa.Column('subject_id', sa.Integer(), nullable=False),
        sa.Column('raw_score_id', sa.Integer(), nullable=True),
        sa.Column('ca_score', sa.Integer(), nullable=False),
        sa.Column('test_score', sa.Integer(), nullable=False),
        sa.Column('exam_score', sa.Integer(), nullable=False),
        sa.Column('total_score', sa.Integer(), nullable=False),
        sa.Column('is_score_missing', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('grade', sa.String(length=50), nullable=True),
        sa.Column('remark', sa.String(length=100), nullable=True),
        sa.Column('grading_band_id', sa.Integer(), nullable=True),
        sa.Column('ca_weight', sa.Integer(), server_default='30', nullable=False),
        sa.Column('test_weight', sa.Integer(), server_default='20', nullable=False),
        sa.Column('exam_weight', sa.Integer(), server_default='50', nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            'ca_score >= 0 AND ca_score <= 30',
            name='ck_student_subject_result_ca_range',
        ),
        sa.CheckConstraint(
            'test_score >= 0 AND test_score <= 20',
            name='ck_student_subject_result_test_range',
        ),
        sa.CheckConstraint(
            'exam_score >= 0 AND exam_score <= 50',
            name='ck_student_subject_result_exam_range',
        ),
        sa.CheckConstraint(
            'total_score >= 0 AND total_score <= 100',
            name='ck_student_subject_result_total_range',
        ),
        sa.CheckConstraint(
            'total_score = ca_score + test_score + exam_score',
            name='ck_student_subject_result_total_sum',
        ),
        sa.CheckConstraint(
            'ca_weight = 30',
            name='ck_student_subject_result_ca_weight_fixed',
        ),
        sa.CheckConstraint(
            'test_weight = 20',
            name='ck_student_subject_result_test_weight_fixed',
        ),
        sa.CheckConstraint(
            'exam_weight = 50',
            name='ck_student_subject_result_exam_weight_fixed',
        ),
        sa.ForeignKeyConstraint(
            ['class_subject_offering_id'],
            ['class_subject_offerings.id'],
        ),
        sa.ForeignKeyConstraint(
            ['computation_run_id'],
            ['result_computation_runs.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['grading_band_id'],
            ['result_grading_bands.id'],
            ondelete='SET NULL',
        ),
        sa.ForeignKeyConstraint(
            ['raw_score_id'],
            ['student_subject_scores.id'],
            ondelete='SET NULL',
        ),
        sa.ForeignKeyConstraint(['student_id'], ['students.id']),
        sa.ForeignKeyConstraint(
            ['student_term_result_id'],
            ['student_term_results.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(['subject_id'], ['subjects.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'student_term_result_id',
            'class_subject_offering_id',
            name='uq_student_subject_result_term_offering',
        ),
    )


def downgrade():
    op.drop_table('student_subject_results')
    op.drop_table('student_term_results')
    with op.batch_alter_table('result_computation_runs', schema=None) as batch_op:
        batch_op.drop_index('uq_active_result_computation_run_class_term')
    op.drop_table('result_computation_runs')
