"""add plaintext pin to scratch cards

Revision ID: a2b3c4d5e6f7
Revises: f1a2b3c4d5e6
Create Date: 2026-10-20 16:30:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'a2b3c4d5e6f7'
down_revision = 'f1a2b3c4d5e6'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('scratch_cards', schema=None) as batch_op:
        batch_op.add_column(sa.Column('pin', sa.String(length=12), nullable=True))
        batch_op.alter_column('pin_hash', existing_type=sa.String(length=255), nullable=True)
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_format',
            "pin IS NULL OR (length(pin) = 12 AND pin ~ '^[0-9]{12}$')",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_presence',
            "(pin IS NOT NULL AND length(pin) = 12 AND pin ~ '^[0-9]{12}$') OR (pin IS NULL AND pin_hash IS NOT NULL AND length(trim(pin_hash)) > 0)",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_fingerprint_format',
            "length(pin_fingerprint) = 64 AND pin_fingerprint ~ '^[0-9a-fA-F]{64}$'",
        )


def downgrade():
    if context.is_offline_mode():
        raise RuntimeError(
            "Offline downgrade is refused for this migration because credential safety checks "
            "(verifying that no scratch cards have pin_hash IS NULL) cannot be evaluated offline. "
            "Downgrading must be executed online against the target database."
        )

    bind = op.get_bind()
    null_hash_count = bind.execute(
        sa.text("SELECT count(*) FROM scratch_cards WHERE pin_hash IS NULL")
    ).scalar()
    if null_hash_count and null_hash_count > 0:
        raise RuntimeError(
            f"Cannot downgrade: {null_hash_count} scratch card record(s) have pin_hash IS NULL. "
            "Downgrading would restore pin_hash to NOT NULL and drop the plaintext pin column, "
            "destroying access credentials. The downgrade has been refused."
        )

    with op.batch_alter_table('scratch_cards', schema=None) as batch_op:
        batch_op.drop_constraint('ck_scratch_cards_pin_fingerprint_format', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_pin_format', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_pin_presence', type_='check')
        batch_op.alter_column('pin_hash', existing_type=sa.String(length=255), nullable=False)
        batch_op.drop_column('pin')
