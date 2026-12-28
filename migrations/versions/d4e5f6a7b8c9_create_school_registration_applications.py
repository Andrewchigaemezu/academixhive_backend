"""create school_registration_applications and schools email unique index

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-10-11 18:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'd4e5f6a7b8c9'
down_revision = 'c3d4e5f6a7b8'
branch_labels = None
depends_on = None


def upgrade():
    # 1. Create school_registration_applications table
    op.create_table(
        'school_registration_applications',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('school_name', sa.String(length=255), nullable=False),
        sa.Column('school_email', sa.String(length=255), nullable=False),
        sa.Column('school_phone', sa.String(length=30), nullable=False),
        sa.Column('school_address', sa.String(length=255), nullable=False),
        sa.Column('applicant_name', sa.String(length=255), nullable=False),
        sa.Column('applicant_email', sa.String(length=255), nullable=False),
        sa.Column('applicant_phone', sa.String(length=30), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='PENDING', nullable=False),
        sa.Column('rejection_reason', sa.Text(), nullable=True),
        sa.Column('reviewed_by_user_id', sa.Integer(), nullable=True),
        sa.Column('reviewed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_school_id', sa.Integer(), nullable=True),
        sa.Column('created_principal_id', sa.Integer(), nullable=True),
        sa.Column('credential_email_sent', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('credential_email_error', sa.Text(), nullable=True),
        sa.Column('credential_email_sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED')",
            name='ck_school_registration_applications_status_valid',
        ),
        sa.ForeignKeyConstraint(
            ['reviewed_by_user_id'],
            ['users.id'],
            name='fk_school_reg_apps_reviewed_by_user_id',
            ondelete='SET NULL',
        ),
        sa.ForeignKeyConstraint(
            ['created_school_id'],
            ['schools.id'],
            name='fk_school_reg_apps_created_school_id',
            ondelete='SET NULL',
        ),
        sa.ForeignKeyConstraint(
            ['created_principal_id'],
            ['users.id'],
            name='fk_school_reg_apps_created_principal_id',
            ondelete='SET NULL',
        ),
    )

    # 2. Create status and creation-time index
    op.create_index(
        'ix_school_registration_applications_status_created_at',
        'school_registration_applications',
        ['status', 'created_at'],
        unique=False,
    )

    # 3. Create non-unique email lookup indexes
    op.create_index(
        'ix_school_registration_applications_school_email',
        'school_registration_applications',
        ['school_email'],
        unique=False,
    )
    op.create_index(
        'ix_school_registration_applications_applicant_email',
        'school_registration_applications',
        ['applicant_email'],
        unique=False,
    )

    # 4. Create partial unique index on pending school_email
    op.create_index(
        'uq_school_registration_applications_pending_email',
        'school_registration_applications',
        [sa.text('lower(trim(school_email))')],
        unique=True,
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    # 5. Create functional unique index on schools.email
    op.create_index(
        'uq_schools_email_ci',
        'schools',
        [sa.text('lower(trim(email))')],
        unique=True,
    )


def downgrade():
    # 1. Drop functional unique index on schools.email
    op.drop_index('uq_schools_email_ci', table_name='schools')

    # 2. Drop partial unique index on pending school_email
    op.drop_index(
        'uq_school_registration_applications_pending_email',
        table_name='school_registration_applications',
    )

    # 3. Drop non-unique lookup indexes
    op.drop_index(
        'ix_school_registration_applications_applicant_email',
        table_name='school_registration_applications',
    )
    op.drop_index(
        'ix_school_registration_applications_school_email',
        table_name='school_registration_applications',
    )
    op.drop_index(
        'ix_school_registration_applications_status_created_at',
        table_name='school_registration_applications',
    )

    # 4. Drop table
    op.drop_table('school_registration_applications')
