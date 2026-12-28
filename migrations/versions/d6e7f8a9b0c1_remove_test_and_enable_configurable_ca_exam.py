"""remove test component and enable configurable ca/exam weights

Revision ID: d6e7f8a9b0c1
Revises: c5d6e7f8a9b0
Create Date: 2026-12-28 18:30:00.000000

Notes:
- Drops obsolete Test columns (`test_weight`, `test_score`, `old_test_score`,
  `new_test_score`) and fixed 30/20/50 check constraints cleanly (verified
  zero student scores prior to generation; no student score preservation or
  transformation logic is performed).
- If `school_result_configurations` contains legacy 30/20/50 configuration rows,
  updates them to CA=40, Exam=60 after dropping fixed constraints and before
  adding `ca_weight + exam_weight = 100`. Unexpected configuration values abort
  the migration loudly without blind overwrites.
- Updates `student_subject_results` database defaults from 30/50 to 40/60 to
  agree with SQLAlchemy model defaults (`school_result_configurations` has no
  database-level default in either the existing schema or SQLAlchemy model,
  only Python ORM defaults 40/60).
- Downgrade limitation (NOT lossless): Once schools configure custom weights or
  enter scores under the 2-component system (especially `ca_score > 30`,
  `exam_score > 50`, or `40/60` vs custom splits), downgrading cannot losslessly
  reconstruct removed Test scores/weights or revert custom rows to 30/20/50
  without data loss or constraint failure on non-empty tables.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'd6e7f8a9b0c1'
down_revision = 'c5d6e7f8a9b0'
branch_labels = None
depends_on = None


def upgrade():
    # 1. school_result_configurations: remove fixed 30/20/50 constraints, safely convert legacy 30/20/50 rows to 40/60 if present, then drop test_weight
    op.drop_constraint(
        'ck_school_result_configuration_total_weight',
        'school_result_configurations',
        type_='check',
    )
    op.drop_constraint(
        'ck_school_result_configuration_ca_weight_fixed',
        'school_result_configurations',
        type_='check',
    )
    op.drop_constraint(
        'ck_school_result_configuration_test_weight_fixed',
        'school_result_configurations',
        type_='check',
    )
    op.drop_constraint(
        'ck_school_result_configuration_exam_weight_fixed',
        'school_result_configurations',
        type_='check',
    )

    bind = op.get_bind()
    existing_configs = bind.execute(
        sa.text(
            "SELECT id, school_id, ca_weight, test_weight, exam_weight "
            "FROM school_result_configurations ORDER BY id ASC"
        )
    ).fetchall()
    if existing_configs:
        unexpected_configs = [
            tuple(row)
            for row in existing_configs
            if not (row[2] == 30 and row[3] == 20 and row[4] == 50)
        ]
        if unexpected_configs:
            raise RuntimeError(
                "Aborting migration: unexpected school_result_configurations values found "
                f"(id, school_id, ca_weight, test_weight, exam_weight): {unexpected_configs}"
            )
        bind.execute(
            sa.text(
                "UPDATE school_result_configurations "
                "SET ca_weight = 40, exam_weight = 60 "
                "WHERE ca_weight = 30 AND test_weight = 20 AND exam_weight = 50"
            )
        )

    op.drop_column('school_result_configurations', 'test_weight')
    op.create_check_constraint(
        'ck_school_result_configuration_ca_weight_range',
        'school_result_configurations',
        'ca_weight >= 1 AND ca_weight <= 99',
    )
    op.create_check_constraint(
        'ck_school_result_configuration_exam_weight_range',
        'school_result_configurations',
        'exam_weight >= 1 AND exam_weight <= 99',
    )
    op.create_check_constraint(
        'ck_school_result_configuration_total_weight',
        'school_result_configurations',
        'ca_weight + exam_weight = 100',
    )

    # 2. student_subject_scores: remove test_score & fixed 30/20/50 constraints
    op.drop_constraint(
        'ck_student_subject_score_test_range',
        'student_subject_scores',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_ca_range',
        'student_subject_scores',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_exam_range',
        'student_subject_scores',
        type_='check',
    )
    op.drop_column('student_subject_scores', 'test_score')
    op.create_check_constraint(
        'ck_student_subject_score_ca_range',
        'student_subject_scores',
        'ca_score >= 0 AND ca_score <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_score_exam_range',
        'student_subject_scores',
        'exam_score >= 0 AND exam_score <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_score_total_range',
        'student_subject_scores',
        'ca_score + exam_score >= 0 AND ca_score + exam_score <= 100',
    )

    # 3. student_subject_score_audits: remove old_test_score / new_test_score
    op.drop_constraint(
        'ck_student_subject_score_audit_old_test_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_audit_new_test_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_audit_old_ca_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_audit_new_ca_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_audit_old_exam_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_score_audit_new_exam_range',
        'student_subject_score_audits',
        type_='check',
    )
    op.drop_column('student_subject_score_audits', 'old_test_score')
    op.drop_column('student_subject_score_audits', 'new_test_score')
    op.create_check_constraint(
        'ck_student_subject_score_audit_new_ca_range',
        'student_subject_score_audits',
        'new_ca_score >= 0 AND new_ca_score <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_score_audit_new_exam_range',
        'student_subject_score_audits',
        'new_exam_score >= 0 AND new_exam_score <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_score_audit_new_total_range',
        'student_subject_score_audits',
        'new_ca_score + new_exam_score >= 0 AND new_ca_score + new_exam_score <= 100',
    )
    op.create_check_constraint(
        'ck_student_subject_score_audit_old_ca_range',
        'student_subject_score_audits',
        'old_ca_score IS NULL OR (old_ca_score >= 0 AND old_ca_score <= 99)',
    )
    op.create_check_constraint(
        'ck_student_subject_score_audit_old_exam_range',
        'student_subject_score_audits',
        'old_exam_score IS NULL OR (old_exam_score >= 0 AND old_exam_score <= 99)',
    )
    op.create_check_constraint(
        'ck_student_subject_score_audit_old_total_range',
        'student_subject_score_audits',
        '(old_ca_score IS NULL AND old_exam_score IS NULL) OR '
        '(old_ca_score IS NOT NULL AND old_exam_score IS NOT NULL AND old_ca_score + old_exam_score >= 0 AND old_ca_score + old_exam_score <= 100)',
    )

    # 4. student_subject_results: remove test_score & test_weight; dynamic weight checks
    op.drop_constraint(
        'ck_student_subject_result_total_sum',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_test_range',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_ca_range',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_exam_range',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_ca_weight_fixed',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_test_weight_fixed',
        'student_subject_results',
        type_='check',
    )
    op.drop_constraint(
        'ck_student_subject_result_exam_weight_fixed',
        'student_subject_results',
        type_='check',
    )
    op.drop_column('student_subject_results', 'test_score')
    op.drop_column('student_subject_results', 'test_weight')
    op.alter_column(
        'student_subject_results',
        'ca_weight',
        server_default='40',
        existing_type=sa.Integer(),
        existing_nullable=False,
    )
    op.alter_column(
        'student_subject_results',
        'exam_weight',
        server_default='60',
        existing_type=sa.Integer(),
        existing_nullable=False,
    )
    op.create_check_constraint(
        'ck_student_subject_result_ca_weight_range',
        'student_subject_results',
        'ca_weight >= 1 AND ca_weight <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_result_exam_weight_range',
        'student_subject_results',
        'exam_weight >= 1 AND exam_weight <= 99',
    )
    op.create_check_constraint(
        'ck_student_subject_result_weight_sum',
        'student_subject_results',
        'ca_weight + exam_weight = 100',
    )
    op.create_check_constraint(
        'ck_student_subject_result_ca_range',
        'student_subject_results',
        'ca_score >= 0 AND ca_score <= ca_weight',
    )
    op.create_check_constraint(
        'ck_student_subject_result_exam_range',
        'student_subject_results',
        'exam_score >= 0 AND exam_score <= exam_weight',
    )
    op.create_check_constraint(
        'ck_student_subject_result_total_sum',
        'student_subject_results',
        'total_score = ca_score + exam_score',
    )


def downgrade():
    """
    Reverts the 2-component CA/Exam schema back to the 3-component 30/20/50 structure.

    LIMITATIONS (NOT LOSSLESS):
    - Removed `test_score` / `old_test_score` / `new_test_score` and `test_weight` values
      cannot be recovered once dropped; downgrade inserts placeholder defaults (`0` / `20`).
    - Any `school_result_configurations` rows using custom weights or updated from 30/20/50
      to 40/60, and any `student_subject_scores` / `student_subject_score_audits` /
      `student_subject_results` rows with `ca_score > 30`, `exam_score > 50`, or custom
      snapshot weights, cannot be losslessly reverted and will violate restored 30/20/50
      check constraints if present.
    """
    # 4. student_subject_results
    op.drop_constraint('ck_student_subject_result_total_sum', 'student_subject_results', type_='check')
    op.drop_constraint('ck_student_subject_result_exam_range', 'student_subject_results', type_='check')
    op.drop_constraint('ck_student_subject_result_ca_range', 'student_subject_results', type_='check')
    op.drop_constraint('ck_student_subject_result_weight_sum', 'student_subject_results', type_='check')
    op.drop_constraint('ck_student_subject_result_exam_weight_range', 'student_subject_results', type_='check')
    op.drop_constraint('ck_student_subject_result_ca_weight_range', 'student_subject_results', type_='check')
    op.alter_column(
        'student_subject_results',
        'ca_weight',
        server_default='30',
        existing_type=sa.Integer(),
        existing_nullable=False,
    )
    op.alter_column(
        'student_subject_results',
        'exam_weight',
        server_default='50',
        existing_type=sa.Integer(),
        existing_nullable=False,
    )
    op.add_column('student_subject_results', sa.Column('test_score', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('student_subject_results', sa.Column('test_weight', sa.Integer(), nullable=False, server_default='20'))
    op.alter_column('student_subject_results', 'test_score', server_default=None, existing_type=sa.Integer())
    op.alter_column('student_subject_results', 'test_weight', server_default=None, existing_type=sa.Integer())
    op.create_check_constraint('ck_student_subject_result_ca_range', 'student_subject_results', 'ca_score >= 0 AND ca_score <= 30')
    op.create_check_constraint('ck_student_subject_result_test_range', 'student_subject_results', 'test_score >= 0 AND test_score <= 20')
    op.create_check_constraint('ck_student_subject_result_exam_range', 'student_subject_results', 'exam_score >= 0 AND exam_score <= 50')
    op.create_check_constraint('ck_student_subject_result_total_sum', 'student_subject_results', 'total_score = ca_score + test_score + exam_score')
    op.create_check_constraint('ck_student_subject_result_ca_weight_fixed', 'student_subject_results', 'ca_weight = 30')
    op.create_check_constraint('ck_student_subject_result_test_weight_fixed', 'student_subject_results', 'test_weight = 20')
    op.create_check_constraint('ck_student_subject_result_exam_weight_fixed', 'student_subject_results', 'exam_weight = 50')

    # 3. student_subject_score_audits
    op.drop_constraint('ck_student_subject_score_audit_old_total_range', 'student_subject_score_audits', type_='check')
    op.drop_constraint('ck_student_subject_score_audit_old_exam_range', 'student_subject_score_audits', type_='check')
    op.drop_constraint('ck_student_subject_score_audit_old_ca_range', 'student_subject_score_audits', type_='check')
    op.drop_constraint('ck_student_subject_score_audit_new_total_range', 'student_subject_score_audits', type_='check')
    op.drop_constraint('ck_student_subject_score_audit_new_exam_range', 'student_subject_score_audits', type_='check')
    op.drop_constraint('ck_student_subject_score_audit_new_ca_range', 'student_subject_score_audits', type_='check')
    op.add_column('student_subject_score_audits', sa.Column('old_test_score', sa.Integer(), nullable=True))
    op.add_column('student_subject_score_audits', sa.Column('new_test_score', sa.Integer(), nullable=False, server_default='0'))
    op.alter_column('student_subject_score_audits', 'new_test_score', server_default=None, existing_type=sa.Integer())
    op.create_check_constraint('ck_student_subject_score_audit_new_ca_range', 'student_subject_score_audits', 'new_ca_score >= 0 AND new_ca_score <= 30')
    op.create_check_constraint('ck_student_subject_score_audit_new_test_range', 'student_subject_score_audits', 'new_test_score >= 0 AND new_test_score <= 20')
    op.create_check_constraint('ck_student_subject_score_audit_new_exam_range', 'student_subject_score_audits', 'new_exam_score >= 0 AND new_exam_score <= 50')
    op.create_check_constraint('ck_student_subject_score_audit_old_ca_range', 'student_subject_score_audits', 'old_ca_score IS NULL OR (old_ca_score >= 0 AND old_ca_score <= 30)')
    op.create_check_constraint('ck_student_subject_score_audit_old_test_range', 'student_subject_score_audits', 'old_test_score IS NULL OR (old_test_score >= 0 AND old_test_score <= 20)')
    op.create_check_constraint('ck_student_subject_score_audit_old_exam_range', 'student_subject_score_audits', 'old_exam_score IS NULL OR (old_exam_score >= 0 AND old_exam_score <= 50)')

    # 2. student_subject_scores
    op.drop_constraint('ck_student_subject_score_total_range', 'student_subject_scores', type_='check')
    op.drop_constraint('ck_student_subject_score_exam_range', 'student_subject_scores', type_='check')
    op.drop_constraint('ck_student_subject_score_ca_range', 'student_subject_scores', type_='check')
    op.add_column('student_subject_scores', sa.Column('test_score', sa.Integer(), nullable=False, server_default='0'))
    op.alter_column('student_subject_scores', 'test_score', server_default=None, existing_type=sa.Integer())
    op.create_check_constraint('ck_student_subject_score_ca_range', 'student_subject_scores', 'ca_score >= 0 AND ca_score <= 30')
    op.create_check_constraint('ck_student_subject_score_test_range', 'student_subject_scores', 'test_score >= 0 AND test_score <= 20')
    op.create_check_constraint('ck_student_subject_score_exam_range', 'student_subject_scores', 'exam_score >= 0 AND exam_score <= 50')

    # 1. school_result_configurations
    op.drop_constraint('ck_school_result_configuration_total_weight', 'school_result_configurations', type_='check')
    op.drop_constraint('ck_school_result_configuration_exam_weight_range', 'school_result_configurations', type_='check')
    op.drop_constraint('ck_school_result_configuration_ca_weight_range', 'school_result_configurations', type_='check')
    op.add_column('school_result_configurations', sa.Column('test_weight', sa.Integer(), nullable=False, server_default='20'))
    op.alter_column('school_result_configurations', 'test_weight', server_default=None, existing_type=sa.Integer())
    op.create_check_constraint('ck_school_result_configuration_ca_weight_fixed', 'school_result_configurations', 'ca_weight = 30')
    op.create_check_constraint('ck_school_result_configuration_test_weight_fixed', 'school_result_configurations', 'test_weight = 20')
    op.create_check_constraint('ck_school_result_configuration_exam_weight_fixed', 'school_result_configurations', 'exam_weight = 50')
    op.create_check_constraint('ck_school_result_configuration_total_weight', 'school_result_configurations', 'ca_weight + test_weight + exam_weight = 100')
