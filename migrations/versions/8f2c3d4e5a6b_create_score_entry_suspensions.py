"""create score entry suspensions

Revision ID: 8f2c3d4e5a6b
Revises: e2f3a4b5c6d7
Create Date: 2026-09-23 12:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '8f2c3d4e5a6b'
down_revision = 'e2f3a4b5c6d7'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Create score_entry_suspensions table
    op.create_table(
        'score_entry_suspensions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('scope', sa.String(length=20), nullable=False),
        sa.Column('school_class_id', sa.Integer(), nullable=True),
        sa.Column('academic_term_id', sa.Integer(), nullable=True),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('reason', sa.String(length=500), nullable=True),
        sa.Column('suspended_by', sa.Integer(), nullable=False),
        sa.Column('suspended_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('lifted_by', sa.Integer(), nullable=True),
        sa.Column('lifted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "scope IN ('GLOBAL', 'CLASS_TERM')",
            name='ck_score_entry_suspension_scope_valid',
        ),
        sa.CheckConstraint(
            "((scope = 'GLOBAL' AND school_class_id IS NULL AND academic_term_id IS NULL) OR "
            "(scope = 'CLASS_TERM' AND school_class_id IS NOT NULL AND academic_term_id IS NOT NULL))",
            name='ck_score_entry_suspension_scope_targets',
        ),
        sa.CheckConstraint(
            "((is_active = TRUE AND lifted_by IS NULL AND lifted_at IS NULL) OR "
            "(is_active = FALSE AND lifted_by IS NOT NULL AND lifted_at IS NOT NULL))",
            name='ck_score_entry_suspension_lifecycle_consistency',
        ),
        sa.CheckConstraint(
            "lifted_at IS NULL OR lifted_at >= suspended_at",
            name='ck_score_entry_suspension_lifted_after_suspended',
        ),
        sa.ForeignKeyConstraint(['academic_term_id'], ['academic_terms.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['lifted_by'], ['users.id']),
        sa.ForeignKeyConstraint(['school_class_id'], ['school_classes.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id']),
        sa.ForeignKeyConstraint(['suspended_by'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
    )

    # 2. Create partial unique indexes for active uniqueness
    op.create_index(
        'uq_active_score_entry_suspension_global',
        'score_entry_suspensions',
        ['school_id'],
        unique=True,
        postgresql_where=sa.text("is_active = TRUE AND scope = 'GLOBAL'"),
    )
    op.create_index(
        'uq_active_score_entry_suspension_class_term',
        'score_entry_suspensions',
        ['school_class_id', 'academic_term_id'],
        unique=True,
        postgresql_where=sa.text("is_active = TRUE AND scope = 'CLASS_TERM'"),
    )

    # 3. Create lookup indexes
    op.create_index(
        'ix_score_entry_suspensions_school_id',
        'score_entry_suspensions',
        ['school_id'],
    )
    op.create_index(
        'ix_score_entry_suspensions_school_class_id',
        'score_entry_suspensions',
        ['school_class_id'],
    )
    op.create_index(
        'ix_score_entry_suspensions_academic_term_id',
        'score_entry_suspensions',
        ['academic_term_id'],
    )


def downgrade():
    # 1. Drop lookup indexes
    op.drop_index('ix_score_entry_suspensions_academic_term_id', table_name='score_entry_suspensions')
    op.drop_index('ix_score_entry_suspensions_school_class_id', table_name='score_entry_suspensions')
    op.drop_index('ix_score_entry_suspensions_school_id', table_name='score_entry_suspensions')

    # 2. Drop partial unique indexes
    op.drop_index('uq_active_score_entry_suspension_class_term', table_name='score_entry_suspensions')
    op.drop_index('uq_active_score_entry_suspension_global', table_name='score_entry_suspensions')

    # 3. Drop table
    op.drop_table('score_entry_suspensions')
