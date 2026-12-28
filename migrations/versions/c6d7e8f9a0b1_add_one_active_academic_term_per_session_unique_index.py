"""add partial unique index for active academic term per session

Revision ID: c6d7e8f9a0b1
Revises: b5c6d7e8f9a0
Create Date: 2026-09-24 15:52:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c6d7e8f9a0b1'
down_revision = 'b5c6d7e8f9a0'
branch_labels = None
depends_on = None

INDEX_NAME = 'uq_academic_term_one_active_per_session'
TABLE_NAME = 'academic_terms'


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
            ['academic_session_id'],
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
