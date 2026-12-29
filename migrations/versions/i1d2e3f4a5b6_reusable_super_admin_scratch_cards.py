"""reusable super admin scratch cards

Revision ID: i1d2e3f4a5b6
Revises: h0c1d2e3f4a5
Create Date: 2026-12-29 20:30:00.000000

"""
from alembic import context, op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'i1d2e3f4a5b6'
down_revision = 'h0c1d2e3f4a5'
branch_labels = None
depends_on = None


def _is_offline_mode() -> bool:
    try:
        return bool(context.is_offline_mode())
    except NameError:
        return bool(op.get_context().as_sql)


def _ensure_empty_scratch_cards_table(operation: str, detail: str) -> None:
    if _is_offline_mode():
        raise RuntimeError(
            f"Offline {operation} is refused for this migration because its empty-table "
            "safety requirement on scratch_cards cannot be verified offline. "
            f"The {operation} must be executed online against the target database."
        )

    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        raise RuntimeError(
            "This migration requires PostgreSQL. "
            "Its locking and constraint definitions are PostgreSQL-specific."
        )

    # Lock scratch_cards exclusively inside the migration transaction before counting so
    # no concurrent write can insert rows between the check and subsequent ALTER TABLE DDL.
    bind.execute(sa.text("LOCK TABLE scratch_cards IN ACCESS EXCLUSIVE MODE"))

    existing_count = bind.execute(sa.text("SELECT count(*) FROM scratch_cards")).scalar()
    if existing_count and existing_count > 0:
        raise RuntimeError(
            f"Cannot {operation}: scratch_cards contains {existing_count} record(s). {detail}"
        )


def upgrade():
    _ensure_empty_scratch_cards_table(
        operation="upgrade",
        detail=(
            "This migration requires an empty scratch_cards table and will not fabricate "
            "an arbitrary school_class_id or backfill legacy records."
        ),
    )

    with op.batch_alter_table('scratch_cards', schema=None) as batch_op:
        # Remove obsolete single-use and legacy hash constraints before changing columns/statuses
        batch_op.drop_constraint('ck_scratch_cards_status_lifecycle', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_status_valid', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_used_at_after_created', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_pin_presence', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_pin_format', type_='check')

        batch_op.drop_column('used_at')
        batch_op.drop_column('pin_hash')
        batch_op.alter_column('pin', existing_type=sa.String(length=12), nullable=False)

        # Immutable original class scope
        batch_op.add_column(sa.Column('school_class_id', sa.Integer(), nullable=False))
        batch_op.create_foreign_key(
            'scratch_cards_school_class_id_fkey',
            'school_classes',
            ['school_class_id'],
            ['id'],
            ondelete='RESTRICT',
        )

        # Reusable usage statistics
        batch_op.add_column(
            sa.Column(
                'usage_count',
                sa.Integer(),
                nullable=False,
                server_default=sa.text('0'),
            )
        )
        batch_op.add_column(
            sa.Column('first_used_at', sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True)
        )

        # New ACTIVE / REVOKED lifecycle & usage invariants
        batch_op.create_check_constraint(
            'ck_scratch_cards_status_valid',
            "status IN ('ACTIVE', 'REVOKED')",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_status_lifecycle',
            "(status = 'ACTIVE' AND revoked_at IS NULL) OR "
            "(status = 'REVOKED' AND revoked_at IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_usage_count_non_negative',
            'usage_count >= 0',
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_usage_timestamps_consistency',
            "(usage_count = 0 AND first_used_at IS NULL AND last_used_at IS NULL) OR "
            "(usage_count > 0 AND first_used_at IS NOT NULL AND last_used_at IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_first_used_after_created',
            'first_used_at IS NULL OR first_used_at >= created_at',
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_last_used_after_first',
            'last_used_at IS NULL OR first_used_at IS NULL OR last_used_at >= first_used_at',
        )

        batch_op.create_check_constraint(
            'ck_scratch_cards_revoked_at_after_last_used',
            'revoked_at IS NULL OR last_used_at IS NULL OR revoked_at >= last_used_at',
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_format',
            "length(pin) = 12 AND pin ~ '^[0-9]{12}$'",
        )

        # Indexes & active-card uniqueness (school_class_id intentionally excluded)
        batch_op.create_index('ix_scratch_cards_school_class_id', ['school_class_id'], unique=False)
        batch_op.create_index(
            'ix_scratch_cards_school_session_term_class_status',
            ['school_id', 'academic_session_id', 'academic_term_id', 'school_class_id', 'status'],
            unique=False,
        )
        batch_op.create_index(
            'uq_scratch_cards_active_student_scope',
            ['school_id', 'student_id', 'academic_session_id', 'academic_term_id'],
            unique=True,
            postgresql_where=sa.text("status = 'ACTIVE'"),
        )


def downgrade():
    _ensure_empty_scratch_cards_table(
        operation="downgrade",
        detail=(
            "This downgrade is destructive: it removes school_class_id, usage_count, "
            "first_used_at, and last_used_at and restores pin_hash whose historical values "
            "cannot be reconstructed, so it must not proceed automatically."
        ),
    )

    with op.batch_alter_table('scratch_cards', schema=None) as batch_op:
        batch_op.drop_index('uq_scratch_cards_active_student_scope')
        batch_op.drop_index('ix_scratch_cards_school_session_term_class_status')
        batch_op.drop_index('ix_scratch_cards_school_class_id')

        batch_op.drop_constraint('ck_scratch_cards_pin_format', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_revoked_at_after_last_used', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_last_used_after_first', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_first_used_after_created', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_usage_timestamps_consistency', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_usage_count_non_negative', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_status_lifecycle', type_='check')
        batch_op.drop_constraint('ck_scratch_cards_status_valid', type_='check')

        batch_op.alter_column('pin', existing_type=sa.String(length=12), nullable=True)
        batch_op.add_column(sa.Column('pin_hash', sa.String(length=255), nullable=True))
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_format',
            "pin IS NULL OR (length(pin) = 12 AND pin ~ '^[0-9]{12}$')",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_pin_presence',
            "(pin IS NOT NULL AND length(pin) = 12 AND pin ~ '^[0-9]{12}$') OR "
            "(pin IS NULL AND pin_hash IS NOT NULL AND length(trim(pin_hash)) > 0)",
        )

        batch_op.drop_column('last_used_at')
        batch_op.drop_column('first_used_at')
        batch_op.drop_column('usage_count')

        batch_op.drop_constraint('scratch_cards_school_class_id_fkey', type_='foreignkey')
        batch_op.drop_column('school_class_id')

        batch_op.add_column(sa.Column('used_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_check_constraint(
            'ck_scratch_cards_status_valid',
            "status IN ('ACTIVE', 'USED', 'REVOKED')",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_status_lifecycle',
            "(status = 'ACTIVE' AND used_at IS NULL AND revoked_at IS NULL) OR "
            "(status = 'USED' AND used_at IS NOT NULL AND revoked_at IS NULL) OR "
            "(status = 'REVOKED' AND used_at IS NULL AND revoked_at IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            'ck_scratch_cards_used_at_after_created',
            'used_at IS NULL OR used_at >= created_at',
        )
