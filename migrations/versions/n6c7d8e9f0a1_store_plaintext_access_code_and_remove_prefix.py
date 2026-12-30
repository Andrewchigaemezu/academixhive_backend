"""store plaintext access code and remove code_prefix

Revision ID: n6c7d8e9f0a1
Revises: m5b6c7d8e9f0
Create Date: 2026-12-30 21:15:00.000000

"""
from alembic import op
from alembic.util.exc import CommandError
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'n6c7d8e9f0a1'
down_revision = 'm5b6c7d8e9f0'
branch_labels = None
depends_on = None


def upgrade():
    """
    - Adds nullable `code` column (`VARCHAR(32)`) on `school_access_codes` so legacy
      hash-only records retain `code = NULL` while new records persist the complete
      `ACADEMIXHIVE-XXXXXXYYYY` plaintext access code.
    - Enforces global uniqueness of non-NULL `code` values via `uq_school_access_codes_code`
      while preserving `code_hash` (`uq_school_access_codes_code_hash`) for indexed lookup
      and backward compatibility with legacy access codes.
    - Removes the obsolete `code_prefix` column without disturbing reservations,
      redemptions, school bindings, or issuer ownership constraints.
    """
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute('LOCK TABLE school_access_codes IN SHARE ROW EXCLUSIVE MODE')

    with op.batch_alter_table('school_access_codes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('code', sa.String(length=32), nullable=True))
        batch_op.create_unique_constraint('uq_school_access_codes_code', ['code'])
        batch_op.drop_column('code_prefix')


def downgrade():
    """
    Irreversible migration: dropping `code_prefix` cannot safely restore the original
    `code_prefix` values for existing records, and stored plaintext `code` values
    in `school_access_codes` must not be discarded or overwritten by downgrade.
    """
    raise CommandError(
        "Migration 'n6c7d8e9f0a1' is irreversible: original 'code_prefix' values removed "
        "during upgrade cannot be safely restored, and stored plaintext 'code' data in "
        "'school_access_codes' must not be discarded."
    )
