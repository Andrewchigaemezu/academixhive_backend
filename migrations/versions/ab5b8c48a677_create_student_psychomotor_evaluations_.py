"""create_student_psychomotor_evaluations_table

Revision ID: ab5b8c48a677
Revises: 374f8295e092
Create Date: 2026-10-07 14:15:09.862300

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'ab5b8c48a677'
down_revision = '374f8295e092'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'student_psychomotor_evaluations',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('student_id', sa.Integer(), nullable=False),
        sa.Column('academic_term_id', sa.Integer(), nullable=False),
        sa.Column('school_class_id', sa.Integer(), nullable=False),
        sa.Column('psychomotor_skill_id', sa.Integer(), nullable=False),
        sa.Column('rating', sa.Integer(), nullable=False),
        sa.Column('entered_by', sa.Integer(), nullable=False),
        sa.Column('updated_by', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            'rating >= 1 AND rating <= 4',
            name='ck_student_psychomotor_evaluation_rating_range',
        ),
        sa.ForeignKeyConstraint(['academic_term_id'], ['academic_terms.id']),
        sa.ForeignKeyConstraint(['entered_by'], ['users.id']),
        sa.ForeignKeyConstraint(['psychomotor_skill_id'], ['psychomotor_skills.id']),
        sa.ForeignKeyConstraint(['school_class_id'], ['school_classes.id']),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.ForeignKeyConstraint(['student_id'], ['students.id']),
        sa.ForeignKeyConstraint(['updated_by'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'student_id',
            'academic_term_id',
            'psychomotor_skill_id',
            name='uq_student_term_psychomotor_skill',
        ),
    )
    op.create_index(
        'ix_student_psychomotor_evaluations_school_id',
        'student_psychomotor_evaluations',
        ['school_id'],
    )
    op.create_index(
        'ix_student_psychomotor_evaluations_class_term',
        'student_psychomotor_evaluations',
        ['school_class_id', 'academic_term_id'],
    )


def downgrade():
    op.drop_index(
        'ix_student_psychomotor_evaluations_class_term',
        table_name='student_psychomotor_evaluations',
    )
    op.drop_index(
        'ix_student_psychomotor_evaluations_school_id',
        table_name='student_psychomotor_evaluations',
    )
    op.drop_table('student_psychomotor_evaluations')

