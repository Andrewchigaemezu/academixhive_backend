"""add case insensitive subject uniqueness indexes

Revision ID: e8f9a0b1c2d3
Revises: d7e8f9a0b1c2
Create Date: 2026-09-24 17:15:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e8f9a0b1c2d3'
down_revision = 'd7e8f9a0b1c2'
branch_labels = None
depends_on = None

TABLE_NAME = 'subjects'
OLD_NAME_CONSTRAINT = 'uq_subject_school_name'
OLD_CODE_CONSTRAINT = 'uq_subject_school_code'
NEW_NAME_INDEX = 'uq_subject_school_name_ci'
NEW_CODE_INDEX = 'uq_subject_school_code_ci'


def upgrade():
    bind = op.get_bind()
    if bind is None:
        raise ValueError("Database connection bind is required.")

    inspector = sa.inspect(bind)

    existing_constraints = {
        uc.get('name'): uc.get('column_names')
        for uc in (inspector.get_unique_constraints(TABLE_NAME) or [])
        if uc.get('name')
    }
    existing_indexes = {
        idx.get('name'): idx.get('column_names')
        for idx in (inspector.get_indexes(TABLE_NAME) or [])
        if idx.get('name')
    }

    # Verify uq_subject_school_name exists with expected columns
    name_cols = existing_constraints.get(OLD_NAME_CONSTRAINT) or existing_indexes.get(OLD_NAME_CONSTRAINT)
    if name_cols is None or list(name_cols) != ['school_id', 'name']:
        raise ValueError(
            f"Expected unique constraint/index '{OLD_NAME_CONSTRAINT}' on columns ['school_id', 'name'] "
            f"on table '{TABLE_NAME}', but found: {name_cols}"
        )

    # Verify uq_subject_school_code exists with expected columns
    code_cols = existing_constraints.get(OLD_CODE_CONSTRAINT) or existing_indexes.get(OLD_CODE_CONSTRAINT)
    if code_cols is None or list(code_cols) != ['school_id', 'code']:
        raise ValueError(
            f"Expected unique constraint/index '{OLD_CODE_CONSTRAINT}' on columns ['school_id', 'code'] "
            f"on table '{TABLE_NAME}', but found: {code_cols}"
        )

    # 1. Drop existing exact unique constraints/indexes
    if OLD_NAME_CONSTRAINT in existing_constraints:
        op.drop_constraint(OLD_NAME_CONSTRAINT, TABLE_NAME, type_='unique')
    elif OLD_NAME_CONSTRAINT in existing_indexes:
        op.drop_index(OLD_NAME_CONSTRAINT, table_name=TABLE_NAME)

    if OLD_CODE_CONSTRAINT in existing_constraints:
        op.drop_constraint(OLD_CODE_CONSTRAINT, TABLE_NAME, type_='unique')
    elif OLD_CODE_CONSTRAINT in existing_indexes:
        op.drop_index(OLD_CODE_CONSTRAINT, table_name=TABLE_NAME)

    # 2. Create case-insensitive functional unique index on (school_id, lower(name))
    op.create_index(
        NEW_NAME_INDEX,
        TABLE_NAME,
        ['school_id', sa.text('lower(name)')],
        unique=True,
    )

    # 3. Create case-insensitive partial functional unique index on (school_id, lower(code)) WHERE code IS NOT NULL
    op.create_index(
        NEW_CODE_INDEX,
        TABLE_NAME,
        ['school_id', sa.text('lower(code)')],
        unique=True,
        postgresql_where=sa.text('code IS NOT NULL'),
    )


def downgrade():
    bind = op.get_bind()
    if bind is None:
        raise ValueError("Database connection bind is required.")

    inspector = sa.inspect(bind)
    existing_indexes = {
        idx.get('name')
        for idx in (inspector.get_indexes(TABLE_NAME) or [])
        if idx.get('name')
    }

    # 1. Drop the new case-insensitive indexes
    if NEW_NAME_INDEX in existing_indexes:
        op.drop_index(NEW_NAME_INDEX, table_name=TABLE_NAME)

    if NEW_CODE_INDEX in existing_indexes:
        op.drop_index(NEW_CODE_INDEX, table_name=TABLE_NAME)

    # 2. Recreate original exact unique indexes
    op.create_index(
        OLD_NAME_CONSTRAINT,
        TABLE_NAME,
        ['school_id', 'name'],
        unique=True,
    )
    op.create_index(
        OLD_CODE_CONSTRAINT,
        TABLE_NAME,
        ['school_id', 'code'],
        unique=True,
    )
