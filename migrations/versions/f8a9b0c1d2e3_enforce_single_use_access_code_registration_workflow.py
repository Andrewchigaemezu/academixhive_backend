"""enforce single-use access code registration workflow

Revision ID: f8a9b0c1d2e3
Revises: e7f8a9b0c1d2
Create Date: 2026-12-29 08:00:00.000000

Notes:
- Assumes the clean school-tenant baseline already verified on academix_db:
  zero schools, zero school_registration_applications, zero school_access_codes,
  and zero school_access_code_redemptions.
- Enforces non-null School.owner_id and School.access_code_id with composite FK
  schools(access_code_id, owner_id) -> school_access_codes(id, issuer_id) ON DELETE RESTRICT.
- Removes multi-use columns (max_uses, times_redeemed, last_redeemed_at) and
  replaces EXHAUSTED with RESERVED and REDEEMED lifecycle states.
- Introduces school_access_code_reservations with one active reservation per code
  and mandatory application linkage on school_access_code_redemptions.
- Does not fabricate historical redemptions or repair/backfill legacy schools.
- Downgrade limitation (irreversible data loss): upgrade permanently drops
  max_uses, times_redeemed, and last_redeemed_at from school_access_codes;
  downgrade() recreates those columns with default values (1, 0, NULL) rather
  than restoring prior multi-use counts or timestamps.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f8a9b0c1d2e3'
down_revision = 'e7f8a9b0c1d2'
branch_labels = None
depends_on = None


def _assert_clean_baseline(bind) -> None:
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())
    required = {
        'schools',
        'school_access_codes',
        'school_access_code_redemptions',
        'school_registration_applications',
        'verification_codes',
    }
    missing = sorted(required - existing_tables)
    if missing:
        raise RuntimeError(
            f"Aborting migration f8a9b0c1d2e3: required table(s) missing: {missing}"
        )

    if 'school_access_code_reservations' in existing_tables:
        raise RuntimeError(
            "Aborting migration f8a9b0c1d2e3: table 'school_access_code_reservations' already exists."
        )

    for tbl in (
        'schools',
        'school_access_codes',
        'school_access_code_redemptions',
        'school_registration_applications',
    ):
        count = bind.execute(sa.text(f"SELECT COUNT(*) FROM {tbl}")).scalar()
        if count and count > 0:
            raise RuntimeError(
                f"Aborting migration f8a9b0c1d2e3: expected clean baseline with 0 rows in '{tbl}', found {count}."
            )


def upgrade():
    bind = op.get_bind()
    _assert_clean_baseline(bind)

    # 1. Update school_access_codes to strict single-use lifecycle
    with op.batch_alter_table('school_access_codes', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_access_codes_times_redeemed_lte_max_uses', type_='check')
        batch_op.drop_constraint('ck_school_access_codes_times_redeemed_non_negative', type_='check')
        batch_op.drop_constraint('ck_school_access_codes_max_uses_positive', type_='check')
        batch_op.drop_constraint('ck_school_access_codes_status_valid', type_='check')
        batch_op.drop_column('last_redeemed_at')
        batch_op.drop_column('times_redeemed')
        batch_op.drop_column('max_uses')
        batch_op.add_column(sa.Column('reserved_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('redeemed_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_unique_constraint('uq_school_access_codes_id_issuer', ['id', 'issuer_id'])
        batch_op.create_check_constraint(
            'ck_school_access_codes_status_valid',
            "status IN ('ACTIVE', 'RESERVED', 'REDEEMED', 'REVOKED', 'EXPIRED')",
        )

    # 2. Enforce non-null School.owner_id, School.access_code_id, uniqueness, and owner==issuer composite FK
    with op.batch_alter_table('schools', schema=None) as batch_op:
        batch_op.drop_constraint('fk_schools_access_code_id', type_='foreignkey')
        batch_op.drop_index('ix_schools_access_code_id')
        batch_op.alter_column('owner_id', existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column('access_code_id', existing_type=sa.Integer(), nullable=False)
        batch_op.create_unique_constraint('uq_schools_access_code_id', ['access_code_id'])
        batch_op.create_foreign_key(
            'fk_schools_access_code_owner_match',
            'school_access_codes',
            ['access_code_id', 'owner_id'],
            ['id', 'issuer_id'],
            ondelete='RESTRICT',
        )

    # 3. Require access_code_id and verified principal email binding on school_registration_applications
    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.drop_constraint('fk_school_registration_applications_access_code_id', type_='foreignkey')
        batch_op.alter_column('access_code_id', existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key(
            'fk_school_registration_applications_access_code_id',
            'school_access_codes',
            ['access_code_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.add_column(sa.Column('verification_code_id', sa.Integer(), nullable=False))
        batch_op.add_column(
            sa.Column(
                'principal_email_verified',
                sa.Boolean(),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column('principal_email_verified_at', sa.DateTime(timezone=True), nullable=False)
        )
        batch_op.create_foreign_key(
            'fk_school_reg_apps_verification_code_id',
            'verification_codes',
            ['verification_code_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.create_unique_constraint(
            'uq_school_reg_apps_id_access_code',
            ['id', 'access_code_id'],
        )
        batch_op.create_unique_constraint(
            'uq_school_registration_applications_verification_code_id',
            ['verification_code_id'],
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_principal_email_verified',
            'principal_email_verified = true',
        )

    # 4. Create explicit school_access_code_reservations table
    op.create_table(
        'school_access_code_reservations',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('access_code_id', sa.Integer(), nullable=False),
        sa.Column('application_id', sa.Integer(), nullable=False),
        sa.Column('applicant_email', sa.String(length=255), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='ACTIVE', nullable=False),
        sa.Column('reserved_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('released_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('converted_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ['access_code_id'],
            ['school_access_codes.id'],
            name='fk_school_access_code_reservations_access_code_id',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['application_id'],
            ['school_registration_applications.id'],
            name='fk_school_access_code_reservations_application_id',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['application_id', 'access_code_id'],
            [
                'school_registration_applications.id',
                'school_registration_applications.access_code_id',
            ],
            name='fk_school_access_code_reservations_app_code_match',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id', name='pk_school_access_code_reservations'),
        sa.UniqueConstraint(
            'application_id',
            name='uq_school_access_code_reservations_application_id',
        ),
        sa.CheckConstraint(
            "status IN ('ACTIVE', 'CONVERTED', 'RELEASED')",
            name='ck_school_access_code_reservations_status_valid',
        ),
        sa.CheckConstraint(
            "released_at IS NULL OR status = 'RELEASED'",
            name='ck_school_access_code_reservations_released_status',
        ),
        sa.CheckConstraint(
            "converted_at IS NULL OR status = 'CONVERTED'",
            name='ck_school_access_code_reservations_converted_status',
        ),
        sa.CheckConstraint(
            'NOT (released_at IS NOT NULL AND converted_at IS NOT NULL)',
            name='ck_school_access_code_reservations_exclusive_terminal_ts',
        ),
    )
    op.create_index(
        'ix_school_access_code_reservations_access_code_id',
        'school_access_code_reservations',
        ['access_code_id'],
        unique=False,
    )
    op.create_index(
        'uq_school_access_code_reservations_active_code',
        'school_access_code_reservations',
        ['access_code_id'],
        unique=True,
        postgresql_where=sa.text("status IN ('ACTIVE', 'CONVERTED')"),
        sqlite_where=sa.text("status IN ('ACTIVE', 'CONVERTED')"),
    )

    # 5. Tighten school_access_code_redemptions to require application_id and enforce one redemption per code
    with op.batch_alter_table('school_access_code_redemptions', schema=None) as batch_op:
        batch_op.drop_constraint('fk_school_access_code_redemptions_application_id', type_='foreignkey')
        batch_op.alter_column('application_id', existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key(
            'fk_school_access_code_redemptions_application_id',
            'school_registration_applications',
            ['application_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.create_foreign_key(
            'fk_school_access_code_redemptions_app_code_match',
            'school_registration_applications',
            ['application_id', 'access_code_id'],
            ['id', 'access_code_id'],
            ondelete='RESTRICT',
        )
        batch_op.create_unique_constraint(
            'uq_school_access_code_redemptions_access_code_id',
            ['access_code_id'],
        )


def downgrade():
    # 1. Restore school_access_code_redemptions
    with op.batch_alter_table('school_access_code_redemptions', schema=None) as batch_op:
        batch_op.drop_constraint('uq_school_access_code_redemptions_access_code_id', type_='unique')
        batch_op.drop_constraint('fk_school_access_code_redemptions_app_code_match', type_='foreignkey')
        batch_op.drop_constraint('fk_school_access_code_redemptions_application_id', type_='foreignkey')
        batch_op.alter_column('application_id', existing_type=sa.Integer(), nullable=True)
        batch_op.create_foreign_key(
            'fk_school_access_code_redemptions_application_id',
            'school_registration_applications',
            ['application_id'],
            ['id'],
            ondelete='SET NULL',
        )

    # 2. Drop school_access_code_reservations
    op.drop_index('uq_school_access_code_reservations_active_code', table_name='school_access_code_reservations')
    op.drop_index('ix_school_access_code_reservations_access_code_id', table_name='school_access_code_reservations')
    op.drop_table('school_access_code_reservations')

    # 3. Revert school_registration_applications verification and code columns
    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_reg_apps_principal_email_verified', type_='check')
        batch_op.drop_constraint('uq_school_registration_applications_verification_code_id', type_='unique')
        batch_op.drop_constraint('uq_school_reg_apps_id_access_code', type_='unique')
        batch_op.drop_constraint('fk_school_reg_apps_verification_code_id', type_='foreignkey')
        batch_op.drop_column('principal_email_verified_at')
        batch_op.drop_column('principal_email_verified')
        batch_op.drop_column('verification_code_id')
        batch_op.drop_constraint('fk_school_registration_applications_access_code_id', type_='foreignkey')
        batch_op.alter_column('access_code_id', existing_type=sa.Integer(), nullable=True)
        batch_op.create_foreign_key(
            'fk_school_registration_applications_access_code_id',
            'school_access_codes',
            ['access_code_id'],
            ['id'],
            ondelete='SET NULL',
        )

    # 4. Revert schools nullable columns & FK
    with op.batch_alter_table('schools', schema=None) as batch_op:
        batch_op.drop_constraint('fk_schools_access_code_owner_match', type_='foreignkey')
        batch_op.drop_constraint('uq_schools_access_code_id', type_='unique')
        batch_op.alter_column('access_code_id', existing_type=sa.Integer(), nullable=True)
        batch_op.alter_column('owner_id', existing_type=sa.Integer(), nullable=True)
        batch_op.create_index('ix_schools_access_code_id', ['access_code_id'], unique=False)
        batch_op.create_foreign_key(
            'fk_schools_access_code_id',
            'school_access_codes',
            ['access_code_id'],
            ['id'],
            ondelete='SET NULL',
        )

    # 5. Revert school_access_codes back to c5d6e7f8a9b0 schema
    with op.batch_alter_table('school_access_codes', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_access_codes_status_valid', type_='check')
        batch_op.drop_constraint('uq_school_access_codes_id_issuer', type_='unique')
        batch_op.drop_column('redeemed_at')
        batch_op.drop_column('reserved_at')
        batch_op.add_column(sa.Column('max_uses', sa.Integer(), server_default='1', nullable=False))
        batch_op.add_column(sa.Column('times_redeemed', sa.Integer(), server_default='0', nullable=False))
        batch_op.add_column(sa.Column('last_redeemed_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.create_check_constraint(
            'ck_school_access_codes_status_valid',
            "status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')",
        )
        batch_op.create_check_constraint('ck_school_access_codes_max_uses_positive', 'max_uses > 0')
        batch_op.create_check_constraint('ck_school_access_codes_times_redeemed_non_negative', 'times_redeemed >= 0')
        batch_op.create_check_constraint('ck_school_access_codes_times_redeemed_lte_max_uses', 'times_redeemed <= max_uses')
