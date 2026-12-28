"""add essential foreign key indexes

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-10-12 13:20:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e5f6a7b8c9d0'
down_revision = 'd4e5f6a7b8c9'
branch_labels = None
depends_on = None


def upgrade():
    # 1. student_term_placements
    op.create_index(
        'ix_student_term_placements_class_term_current',
        'student_term_placements',
        ['school_class_id', 'academic_term_id', 'is_current'],
        unique=False,
    )
    op.create_index(
        'ix_student_term_placements_student_enrollment_id',
        'student_term_placements',
        ['student_enrollment_id'],
        unique=False,
    )
    op.create_index(
        'ix_student_term_placements_academic_term_id',
        'student_term_placements',
        ['academic_term_id'],
        unique=False,
    )

    # 2. student_subject_scores
    op.create_index(
        'ix_student_subject_scores_class_subject_offering_id',
        'student_subject_scores',
        ['class_subject_offering_id'],
        unique=False,
    )

    # 3. student_subject_results
    op.create_index(
        'ix_student_subject_results_computation_run_id',
        'student_subject_results',
        ['computation_run_id'],
        unique=False,
    )
    op.create_index(
        'ix_student_subject_results_raw_score_id',
        'student_subject_results',
        ['raw_score_id'],
        unique=False,
    )
    op.create_index(
        'ix_student_subject_results_student_id',
        'student_subject_results',
        ['student_id'],
        unique=False,
    )

    # 4. users
    op.create_index(
        'ix_users_school_id',
        'users',
        ['school_id'],
        unique=False,
    )

    # 5. academic_sessions
    op.create_index(
        'ix_academic_sessions_school_id',
        'academic_sessions',
        ['school_id'],
        unique=False,
    )

    # 6. academic_terms
    op.create_index(
        'ix_academic_terms_academic_session_id',
        'academic_terms',
        ['academic_session_id'],
        unique=False,
    )

    # 7. result_computation_runs
    op.create_index(
        'ix_result_computation_runs_school_id',
        'result_computation_runs',
        ['school_id'],
        unique=False,
    )
    op.create_index(
        'ix_result_computation_runs_academic_session_id',
        'result_computation_runs',
        ['academic_session_id'],
        unique=False,
    )


def downgrade():
    # Drop in reverse creation order
    op.drop_index(
        'ix_result_computation_runs_academic_session_id',
        table_name='result_computation_runs',
    )
    op.drop_index(
        'ix_result_computation_runs_school_id',
        table_name='result_computation_runs',
    )
    op.drop_index(
        'ix_academic_terms_academic_session_id',
        table_name='academic_terms',
    )
    op.drop_index(
        'ix_academic_sessions_school_id',
        table_name='academic_sessions',
    )
    op.drop_index(
        'ix_users_school_id',
        table_name='users',
    )
    op.drop_index(
        'ix_student_subject_results_student_id',
        table_name='student_subject_results',
    )
    op.drop_index(
        'ix_student_subject_results_raw_score_id',
        table_name='student_subject_results',
    )
    op.drop_index(
        'ix_student_subject_results_computation_run_id',
        table_name='student_subject_results',
    )
    op.drop_index(
        'ix_student_subject_scores_class_subject_offering_id',
        table_name='student_subject_scores',
    )
    op.drop_index(
        'ix_student_term_placements_academic_term_id',
        table_name='student_term_placements',
    )
    op.drop_index(
        'ix_student_term_placements_student_enrollment_id',
        table_name='student_term_placements',
    )
    op.drop_index(
        'ix_student_term_placements_class_term_current',
        table_name='student_term_placements',
    )
