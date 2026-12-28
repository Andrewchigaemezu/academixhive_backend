"""increase school classes arm length and make uniqueness case-insensitive

Revision ID: e2f3a4b5c6d7
Revises: d1f2a3b4c5e6
Create Date: 2026-09-22 15:00:00.000000

"""
from alembic import op
from alembic.util import CommandError
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'e2f3a4b5c6d7'
down_revision = 'd1f2a3b4c5e6'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Alter school_classes.arm from VARCHAR(5) to VARCHAR(50)
    op.alter_column(
        'school_classes',
        'arm',
        existing_type=sa.VARCHAR(length=5),
        type_=sa.String(length=50),
        existing_nullable=False,
    )

    # 2. Drop the existing ordinary unique constraint
    op.drop_constraint(
        'uq_school_class_school_session_level_arm',
        'school_classes',
        type_='unique',
    )

    # 3. Create a UNIQUE PostgreSQL expression index enforcing case-insensitive uniqueness
    op.create_index(
        'uq_school_class_school_session_level_arm_ci',
        'school_classes',
        ['school_id', 'academic_session_id', sa.text('lower(level)'), sa.text('lower(arm)')],
        unique=True,
    )


def downgrade():
    bind = op.get_bind()

    # Precondition: verify that no existing rows have an arm value exceeding 5 characters
    long_arms_count = bind.execute(
        sa.text(
            "SELECT COUNT(*) "
            "FROM school_classes "
            "WHERE LENGTH(arm) > 5"
        )
    ).scalar()

    if long_arms_count > 0:
        raise CommandError(
            f"Cannot downgrade school_classes.arm from VARCHAR(50) to VARCHAR(5) because {long_arms_count} "
            "record(s) have arm values longer than 5 characters. "
            "Resolve or archive the conflicting arm data before downgrading."
        )

    # 1. Drop the case-insensitive unique expression index
    op.drop_index(
        'uq_school_class_school_session_level_arm_ci',
        table_name='school_classes',
    )

    # 2. Restore the original ordinary unique constraint
    op.create_unique_constraint(
        'uq_school_class_school_session_level_arm',
        'school_classes',
        ['school_id', 'academic_session_id', 'level', 'arm'],
    )

    # 3. Alter school_classes.arm back from VARCHAR(50) to VARCHAR(5)
    op.alter_column(
        'school_classes',
        'arm',
        existing_type=sa.String(length=50),
        type_=sa.VARCHAR(length=5),
        existing_nullable=False,
    )
