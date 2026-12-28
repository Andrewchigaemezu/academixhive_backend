"""make verification codes reusable and add attempt tracking

Revision ID: b2c3d4e5f6a7
Revises: c1a2b3d4e5f6
Create Date: 2026-10-10 22:15:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b2c3d4e5f6a7'
down_revision = 'c1a2b3d4e5f6'
branch_labels = None
depends_on = None

ORIGINAL_PURPOSES = ('registration', 'password_reset')


def upgrade():
    with op.batch_alter_table('verification_codes', schema=None) as batch_op:
        # 1. Add attempts and max_attempts with temporary server defaults for existing rows
        batch_op.add_column(
            sa.Column('attempts', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.add_column(
            sa.Column('max_attempts', sa.Integer(), nullable=False, server_default='5')
        )
        batch_op.alter_column('attempts', server_default=None, existing_type=sa.Integer())
        batch_op.alter_column('max_attempts', server_default=None, existing_type=sa.Integer())

        # 2. Drop existing registration constraint before altering column type
        batch_op.drop_constraint('ck_verification_codes_registration_school_id', type_='check')

        # 3. Convert purpose from PostgreSQL enum 'verification_purpose' to VARCHAR(64)
        batch_op.alter_column(
            'purpose',
            existing_type=sa.Enum('registration', 'password_reset', name='verification_purpose'),
            type_=sa.String(length=64),
            existing_nullable=False,
            postgresql_using='purpose::text',
        )

        # 4. Recreate registration constraint
        batch_op.create_check_constraint(
            'ck_verification_codes_registration_school_id',
            "(purpose != 'registration') OR (school_id IS NOT NULL)",
        )

        # 5. Add attempt safety check constraints
        batch_op.create_check_constraint(
            'ck_verification_codes_attempts_non_negative',
            'attempts >= 0',
        )
        batch_op.create_check_constraint(
            'ck_verification_codes_max_attempts_positive',
            'max_attempts > 0',
        )
        batch_op.create_check_constraint(
            'ck_verification_codes_attempts_lte_max_attempts',
            'attempts <= max_attempts',
        )

        # 6. Add composite lookup index on (email, purpose, used_at)
        batch_op.create_index(
            'ix_verification_codes_lookup',
            ['email', 'purpose', 'used_at'],
            unique=False,
        )


def downgrade():
    bind = op.get_bind()
    verification_codes_table = sa.table(
        'verification_codes',
        sa.column('id', sa.Integer),
        sa.column('purpose', sa.String),
    )

    # 1. Non-destructive precondition: ensure no stored purpose values (including NULLs) violate the legacy enum
    invalid_rows = bind.execute(
        sa.select(verification_codes_table.c.purpose)
        .where(
            sa.or_(
                verification_codes_table.c.purpose.is_(None),
                verification_codes_table.c.purpose.notin_(list(ORIGINAL_PURPOSES)),
            )
        )
        .distinct()
    ).fetchall()

    if invalid_rows:
        unsupported_purposes = sorted([
            repr(row[0]) if row[0] is not None else '<NULL>'
            for row in invalid_rows
        ])
        raise ValueError(
            f"Cannot downgrade migration '{revision}': verification_codes table contains "
            f"unsupported purpose values ({', '.join(unsupported_purposes)}) that cannot be "
            f"converted to PostgreSQL enum 'verification_purpose'."
        )

    # 2. Reverse constraints, index, column conversion, and added columns
    with op.batch_alter_table('verification_codes', schema=None) as batch_op:
        batch_op.drop_constraint('ck_verification_codes_attempts_lte_max_attempts', type_='check')
        batch_op.drop_constraint('ck_verification_codes_max_attempts_positive', type_='check')
        batch_op.drop_constraint('ck_verification_codes_attempts_non_negative', type_='check')
        batch_op.drop_index('ix_verification_codes_lookup')
        batch_op.drop_constraint('ck_verification_codes_registration_school_id', type_='check')
        batch_op.alter_column(
            'purpose',
            existing_type=sa.String(length=64),
            type_=sa.Enum('registration', 'password_reset', name='verification_purpose'),
            existing_nullable=False,
            postgresql_using='purpose::verification_purpose',
        )
        batch_op.create_check_constraint(
            'ck_verification_codes_registration_school_id',
            "(purpose != 'registration') OR (school_id IS NOT NULL)",
        )
        batch_op.drop_column('max_attempts')
        batch_op.drop_column('attempts')



