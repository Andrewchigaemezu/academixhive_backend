"""add partial unique index for active subject teacher assignments

Revision ID: 9e3b4a8c1f20
Revises: 7a3279b38110
Create Date: 2026-09-11 16:20:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '9e3b4a8c1f20'
down_revision = '7a3279b38110'
branch_labels = None
depends_on = None

INDEX_NAME = 'uq_active_subject_teacher_assignment_scope'
TABLE_NAME = 'subject_teacher_assignments'


def upgrade():
    bind = op.get_bind()
    existing_indexes = set()
    if bind is not None:
        inspector = sa.inspect(bind)
        existing_indexes = {
            idx.get('name')
            for idx in (inspector.get_indexes(TABLE_NAME) or [])
            if idx.get('name')
        }

    if INDEX_NAME not in existing_indexes:
        op.create_index(
            INDEX_NAME,
            TABLE_NAME,
            ['subject_id', 'school_class_id', 'academic_term_id'],
            unique=True,
            postgresql_where=sa.text('is_active = TRUE'),
        )


def downgrade():
    bind = op.get_bind()
    existing_indexes = set()
    if bind is not None:
        inspector = sa.inspect(bind)
        existing_indexes = {
            idx.get('name')
            for idx in (inspector.get_indexes(TABLE_NAME) or [])
            if idx.get('name')
        }

    if INDEX_NAME in existing_indexes:
        op.drop_index(
            INDEX_NAME,
            table_name=TABLE_NAME,
        )
