"""add school access codes and permanent ownership

Revision ID: c5d6e7f8a9b0
Revises: b4c5d6e7f8a9
Create Date: 2026-10-25 15:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c5d6e7f8a9b0'
down_revision = 'b4c5d6e7f8a9'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Create school_access_codes table
    op.create_table(
        'school_access_codes',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('code_prefix', sa.String(length=32), nullable=False),
        sa.Column('issuer_id', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='ACTIVE', nullable=False),
        sa.Column('max_uses', sa.Integer(), server_default='1', nullable=False),
        sa.Column('times_redeemed', sa.Integer(), server_default='0', nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_by_id', sa.Integer(), nullable=True),
        sa.Column('revocation_reason', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_redeemed_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['issuer_id'], ['users.id'], name='fk_school_access_codes_issuer_id', ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['revoked_by_id'], ['users.id'], name='fk_school_access_codes_revoked_by_id', ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name='pk_school_access_codes'),
        sa.UniqueConstraint('code_hash', name='uq_school_access_codes_code_hash'),
        sa.CheckConstraint("status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')", name='ck_school_access_codes_status_valid'),
        sa.CheckConstraint('max_uses > 0', name='ck_school_access_codes_max_uses_positive'),
        sa.CheckConstraint('times_redeemed >= 0', name='ck_school_access_codes_times_redeemed_non_negative'),
        sa.CheckConstraint('times_redeemed <= max_uses', name='ck_school_access_codes_times_redeemed_lte_max_uses'),
    )
    op.create_index('ix_school_access_codes_issuer_id', 'school_access_codes', ['issuer_id'], unique=False)
    op.create_index('ix_school_access_codes_issuer_status', 'school_access_codes', ['issuer_id', 'status'], unique=False)

    # 2. Add owner_id and access_code_id to schools table
    with op.batch_alter_table('schools', schema=None) as batch_op:
        batch_op.add_column(sa.Column('owner_id', sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column('access_code_id', sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            'fk_schools_owner_id',
            'users',
            ['owner_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.create_foreign_key(
            'fk_schools_access_code_id',
            'school_access_codes',
            ['access_code_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_index('ix_schools_owner_id', ['owner_id'], unique=False)
        batch_op.create_index('ix_schools_access_code_id', ['access_code_id'], unique=False)

    # 3. Add access_code_id to school_registration_applications table
    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.add_column(sa.Column('access_code_id', sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            'fk_school_registration_applications_access_code_id',
            'school_access_codes',
            ['access_code_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_index('ix_school_registration_applications_access_code_id', ['access_code_id'], unique=False)

    # 4. Create school_access_code_redemptions audit table
    op.create_table(
        'school_access_code_redemptions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('access_code_id', sa.Integer(), nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('application_id', sa.Integer(), nullable=True),
        sa.Column('redeemed_by_applicant_email', sa.String(length=255), nullable=False),
        sa.Column('redeemed_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['access_code_id'], ['school_access_codes.id'], name='fk_school_access_code_redemptions_access_code_id', ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], name='fk_school_access_code_redemptions_school_id', ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['application_id'], ['school_registration_applications.id'], name='fk_school_access_code_redemptions_application_id', ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name='pk_school_access_code_redemptions'),
        sa.UniqueConstraint('school_id', name='uq_school_access_code_redemptions_school_id'),
        sa.UniqueConstraint('application_id', name='uq_school_access_code_redemptions_application_id'),
    )
    op.create_index(
        'ix_school_access_code_redemptions_code_redeemed_at',
        'school_access_code_redemptions',
        ['access_code_id', 'redeemed_at'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_school_access_code_redemptions_code_redeemed_at', table_name='school_access_code_redemptions')
    op.drop_table('school_access_code_redemptions')

    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.drop_constraint('fk_school_registration_applications_access_code_id', type_='foreignkey')
        batch_op.drop_index('ix_school_registration_applications_access_code_id')
        batch_op.drop_column('access_code_id')

    with op.batch_alter_table('schools', schema=None) as batch_op:
        batch_op.drop_constraint('fk_schools_access_code_id', type_='foreignkey')
        batch_op.drop_constraint('fk_schools_owner_id', type_='foreignkey')
        batch_op.drop_index('ix_schools_access_code_id')
        batch_op.drop_index('ix_schools_owner_id')
        batch_op.drop_column('access_code_id')
        batch_op.drop_column('owner_id')

    op.drop_index('ix_school_access_codes_issuer_status', table_name='school_access_codes')
    op.drop_index('ix_school_access_codes_issuer_id', table_name='school_access_codes')
    op.drop_table('school_access_codes')
