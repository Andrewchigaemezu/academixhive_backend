"""make school classes session scoped

Revision ID: d1f2a3b4c5e6
Revises: c7e2d1f4a5b8
Create Date: 2026-09-22 14:05:00.000000

"""
from alembic import op
from alembic.util import CommandError
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'd1f2a3b4c5e6'
down_revision = 'c7e2d1f4a5b8'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Add academic_session_id as NOT NULL to school_classes
    op.add_column(
        'school_classes',
        sa.Column('academic_session_id', sa.Integer(), nullable=False),
    )

    # 2. Add foreign key to academic_sessions.id with ON DELETE RESTRICT
    op.create_foreign_key(
        'fk_school_classes_academic_session_id_academic_sessions',
        'school_classes',
        'academic_sessions',
        ['academic_session_id'],
        ['id'],
        ondelete='RESTRICT',
    )

    # 3. Drop old uniqueness constraint uq_school_class_school_level_arm
    op.drop_constraint(
        'uq_school_class_school_level_arm',
        'school_classes',
        type_='unique',
    )

    # 4. Add session-scoped uniqueness constraint uq_school_class_school_session_level_arm
    op.create_unique_constraint(
        'uq_school_class_school_session_level_arm',
        'school_classes',
        ['school_id', 'academic_session_id', 'level', 'arm'],
    )

    # 5. Add index ix_school_classes_school_session on (school_id, academic_session_id)
    op.create_index(
        'ix_school_classes_school_session',
        'school_classes',
        ['school_id', 'academic_session_id'],
        unique=False,
    )


def downgrade():
    bind = op.get_bind()

    # Precondition 1: Every existing row must have a non-null academic_session_id
    null_count = bind.execute(
        sa.text(
            "SELECT COUNT(*) "
            "FROM school_classes "
            "WHERE academic_session_id IS NULL"
        )
    ).scalar()

    if null_count and null_count > 0:
        raise CommandError(
            "Cannot downgrade SchoolClass session scoping because existing session-scoped classes "
            "contain NULL academic_session_id values. "
            "Resolve or archive the conflicting class data before downgrading."
        )

    # Precondition 2: There must be no duplicate combination of (school_id, level, arm)
    duplicate_check_query = sa.text("""
        SELECT school_id, level, arm, COUNT(*) AS count
        FROM school_classes
        GROUP BY school_id, level, arm
        HAVING COUNT(*) > 1
    """)

    duplicates = bind.execute(duplicate_check_query).fetchall()

    if duplicates:
        raise CommandError(
            "Cannot downgrade SchoolClass session scoping because existing session-scoped classes "
            "cannot be represented by the legacy unique key (school_id, level, arm). "
            "Resolve or archive the conflicting class data before downgrading."
        )

    # 1. Remove index ix_school_classes_school_session
    op.drop_index(
        'ix_school_classes_school_session',
        table_name='school_classes',
    )

    # 2. Remove session-scoped uniqueness constraint
    op.drop_constraint(
        'uq_school_class_school_session_level_arm',
        'school_classes',
        type_='unique',
    )

    # 3. Restore old uniqueness constraint uq_school_class_school_level_arm
    op.create_unique_constraint(
        'uq_school_class_school_level_arm',
        'school_classes',
        ['school_id', 'level', 'arm'],
    )

    # 4. Remove foreign key
    op.drop_constraint(
        'fk_school_classes_academic_session_id_academic_sessions',
        'school_classes',
        type_='foreignkey',
    )

    # 5. Remove column academic_session_id
    op.drop_column('school_classes', 'academic_session_id')
