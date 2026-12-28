"""create result_computation_run_grading_bands table

Revision ID: e7f8a9b0c1d2
Revises: d6e7f8a9b0c1
Create Date: 2026-12-28 20:00:00.000000

Notes:
- Forward-only schema creation for immutable, computation-run-level historical
  grading scale snapshots (`result_computation_run_grading_bands`).
- Requires parent tables `result_computation_runs` and `result_grading_bands`
  to already exist and aborts if `result_computation_run_grading_bands` already exists.
- Does not backfill or fabricate historical snapshots for pre-existing runs.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e7f8a9b0c1d2'
down_revision = 'd6e7f8a9b0c1'
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    required_parents = {'result_computation_runs', 'result_grading_bands'}
    missing_parents = sorted(required_parents - existing_tables)
    if missing_parents:
        raise RuntimeError(
            "Aborting migration e7f8a9b0c1d2: required parent table(s) missing: "
            f"{missing_parents}"
        )

    if 'result_computation_run_grading_bands' in existing_tables:
        raise RuntimeError(
            "Aborting migration e7f8a9b0c1d2: table "
            "'result_computation_run_grading_bands' already exists."
        )

    op.create_table(
        'result_computation_run_grading_bands',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('computation_run_id', sa.Integer(), nullable=False),
        sa.Column('source_grading_band_id', sa.Integer(), nullable=True),
        sa.Column('grade', sa.String(length=50), nullable=False),
        sa.Column('min_score', sa.Integer(), nullable=False),
        sa.Column('max_score', sa.Integer(), nullable=False),
        sa.Column('remark', sa.String(length=100), nullable=False),
        sa.Column('display_order', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            'min_score >= 0 AND min_score <= 100',
            name='ck_run_grading_band_min_score_range',
        ),
        sa.CheckConstraint(
            'max_score >= 0 AND max_score <= 100',
            name='ck_run_grading_band_max_score_range',
        ),
        sa.CheckConstraint(
            'min_score <= max_score',
            name='ck_run_grading_band_min_le_max',
        ),
        sa.CheckConstraint(
            'display_order > 0',
            name='ck_run_grading_band_display_order_positive',
        ),
        sa.CheckConstraint(
            'length(trim(grade)) > 0',
            name='ck_run_grading_band_grade_non_blank',
        ),
        sa.CheckConstraint(
            'length(trim(remark)) > 0',
            name='ck_run_grading_band_remark_non_blank',
        ),
        sa.ForeignKeyConstraint(
            ['computation_run_id'],
            ['result_computation_runs.id'],
            ondelete='CASCADE',
        ),
        sa.ForeignKeyConstraint(
            ['source_grading_band_id'],
            ['result_grading_bands.id'],
            ondelete='SET NULL',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'computation_run_id',
            'grade',
            name='uq_run_grading_band_run_grade',
        ),
        sa.UniqueConstraint(
            'computation_run_id',
            'display_order',
            name='uq_run_grading_band_run_display_order',
        ),
    )

    op.create_index(
        'ix_run_grading_bands_source_grading_band_id',
        'result_computation_run_grading_bands',
        ['source_grading_band_id'],
        unique=False,
    )


def downgrade():
    raise RuntimeError(
        "Downgrading migration e7f8a9b0c1d2 is unsupported because dropping "
        "'result_computation_run_grading_bands' would permanently destroy "
        "historical grading-scale snapshots."
    )
