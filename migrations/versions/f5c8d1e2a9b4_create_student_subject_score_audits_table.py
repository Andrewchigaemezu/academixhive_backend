"""create_student_subject_score_audits_table

Revision ID: f5c8d1e2a9b4
Revises: ab5b8c48a677
Create Date: 2026-10-07 16:02:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f5c8d1e2a9b4'
down_revision = 'ab5b8c48a677'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'student_subject_score_audits',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('student_subject_score_id', sa.Integer(), nullable=False),
        sa.Column('student_id', sa.Integer(), nullable=False),
        sa.Column('class_subject_offering_id', sa.Integer(), nullable=False),
        sa.Column('action', sa.String(length=20), nullable=False),
        sa.Column('old_ca_score', sa.Integer(), nullable=True),
        sa.Column('old_test_score', sa.Integer(), nullable=True),
        sa.Column('old_exam_score', sa.Integer(), nullable=True),
        sa.Column('new_ca_score', sa.Integer(), nullable=False),
        sa.Column('new_test_score', sa.Integer(), nullable=False),
        sa.Column('new_exam_score', sa.Integer(), nullable=False),
        sa.Column('changed_by', sa.Integer(), nullable=False),
        sa.Column('changed_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source', sa.String(length=50), nullable=True),
        sa.CheckConstraint(
            "action IN ('CREATE', 'UPDATE')",
            name='ck_student_subject_score_audit_action_valid',
        ),
        sa.CheckConstraint(
            'new_ca_score >= 0 AND new_ca_score <= 30',
            name='ck_student_subject_score_audit_new_ca_range',
        ),
        sa.CheckConstraint(
            'new_test_score >= 0 AND new_test_score <= 20',
            name='ck_student_subject_score_audit_new_test_range',
        ),
        sa.CheckConstraint(
            'new_exam_score >= 0 AND new_exam_score <= 50',
            name='ck_student_subject_score_audit_new_exam_range',
        ),
        sa.CheckConstraint(
            'old_ca_score IS NULL OR (old_ca_score >= 0 AND old_ca_score <= 30)',
            name='ck_student_subject_score_audit_old_ca_range',
        ),
        sa.CheckConstraint(
            'old_test_score IS NULL OR (old_test_score >= 0 AND old_test_score <= 20)',
            name='ck_student_subject_score_audit_old_test_range',
        ),
        sa.CheckConstraint(
            'old_exam_score IS NULL OR (old_exam_score >= 0 AND old_exam_score <= 50)',
            name='ck_student_subject_score_audit_old_exam_range',
        ),
        sa.ForeignKeyConstraint(
            ['class_subject_offering_id'],
            ['class_subject_offerings.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['changed_by'],
            ['users.id'],
        ),
        sa.ForeignKeyConstraint(
            ['school_id'],
            ['schools.id'],
        ),
        sa.ForeignKeyConstraint(
            ['student_id'],
            ['students.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['student_subject_score_id'],
            ['student_subject_scores.id'],
            ondelete='CASCADE',
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'ix_student_subject_score_audits_school_offering',
        'student_subject_score_audits',
        ['school_id', 'class_subject_offering_id'],
    )
    op.create_index(
        'ix_student_subject_score_audits_score_id',
        'student_subject_score_audits',
        ['student_subject_score_id'],
    )
    op.create_index(
        'ix_student_subject_score_audits_student_id',
        'student_subject_score_audits',
        ['student_id'],
    )
    op.create_index(
        'ix_student_subject_score_audits_changed_at',
        'student_subject_score_audits',
        ['changed_at'],
    )


def downgrade():
    op.drop_index(
        'ix_student_subject_score_audits_changed_at',
        table_name='student_subject_score_audits',
    )
    op.drop_index(
        'ix_student_subject_score_audits_student_id',
        table_name='student_subject_score_audits',
    )
    op.drop_index(
        'ix_student_subject_score_audits_score_id',
        table_name='student_subject_score_audits',
    )
    op.drop_index(
        'ix_student_subject_score_audits_school_offering',
        table_name='student_subject_score_audits',
    )
    op.drop_table('student_subject_score_audits')
