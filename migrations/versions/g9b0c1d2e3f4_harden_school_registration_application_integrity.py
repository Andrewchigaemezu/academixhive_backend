"""harden school_registration_applications integrity, restrictive audit FKs, and state checks

Revision ID: g9b0c1d2e3f4
Revises: f8a9b0c1d2e3
Create Date: 2026-12-29 08:45:00.000000

Notes:
- Consolidated application integrity hardening revising f8a9b0c1d2e3 directly
  (incorporating invariant check constraints originally drafted separately as
  h1c2d3e4f5a6).
- principal_email_verified already has no server_default as created in
  f8a9b0c1d2e3.
- Converts reviewed_by_user_id, created_school_id, and created_principal_id
  foreign keys from ON DELETE SET NULL to ON DELETE RESTRICT to permanently
  protect review provenance and provisioning history (SchoolService.delete_school()
  preserves approved application provenance and rejects physical deletion of
  application-provisioned schools rather than nullifying references).
- Adds unique constraints on created_school_id and created_principal_id (1:1 per
  approved application) and complementary status-invariant check constraints:
  1. PENDING/REJECTED applications cannot have created_school_id or created_principal_id.
  2. APPROVED applications must have non-NULL created_school_id and created_principal_id.
  3. PENDING/APPROVED applications cannot have rejection_reason.
  4. REJECTED applications must have non-empty trimmed rejection_reason.
  5. PENDING applications must have NULL reviewed_by_user_id and reviewed_at.
  6. APPROVED/REJECTED applications must have non-NULL reviewed_by_user_id and reviewed_at.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'g9b0c1d2e3f4'
down_revision = 'f8a9b0c1d2e3'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.drop_constraint('fk_school_reg_apps_reviewed_by_user_id', type_='foreignkey')
        batch_op.drop_constraint('fk_school_reg_apps_created_school_id', type_='foreignkey')
        batch_op.drop_constraint('fk_school_reg_apps_created_principal_id', type_='foreignkey')

        batch_op.create_foreign_key(
            'fk_school_reg_apps_reviewed_by_user_id',
            'users',
            ['reviewed_by_user_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.create_foreign_key(
            'fk_school_reg_apps_created_school_id',
            'schools',
            ['created_school_id'],
            ['id'],
            ondelete='RESTRICT',
        )
        batch_op.create_foreign_key(
            'fk_school_reg_apps_created_principal_id',
            'users',
            ['created_principal_id'],
            ['id'],
            ondelete='RESTRICT',
        )

        batch_op.create_unique_constraint(
            'uq_school_registration_applications_created_school_id',
            ['created_school_id'],
        )
        batch_op.create_unique_constraint(
            'uq_school_registration_applications_created_principal_id',
            ['created_principal_id'],
        )

        batch_op.create_check_constraint(
            'ck_school_reg_apps_provisioned_refs_approved_only',
            "status = 'APPROVED' OR (created_school_id IS NULL AND created_principal_id IS NULL)",
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_approved_has_provisioned_refs',
            "status != 'APPROVED' OR (created_school_id IS NOT NULL AND created_principal_id IS NOT NULL)",
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_rejection_reason_rejected_only',
            "status = 'REJECTED' OR rejection_reason IS NULL",
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_rejected_has_reason',
            "status != 'REJECTED' OR (rejection_reason IS NOT NULL AND length(trim(rejection_reason)) > 0)",
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_pending_unreviewed',
            "status != 'PENDING' OR (reviewed_by_user_id IS NULL AND reviewed_at IS NULL)",
        )
        batch_op.create_check_constraint(
            'ck_school_reg_apps_terminal_has_review_metadata',
            "status = 'PENDING' OR (reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL)",
        )


def downgrade():
    with op.batch_alter_table('school_registration_applications', schema=None) as batch_op:
        batch_op.drop_constraint('ck_school_reg_apps_terminal_has_review_metadata', type_='check')
        batch_op.drop_constraint('ck_school_reg_apps_pending_unreviewed', type_='check')
        batch_op.drop_constraint('ck_school_reg_apps_rejected_has_reason', type_='check')
        batch_op.drop_constraint('ck_school_reg_apps_rejection_reason_rejected_only', type_='check')
        batch_op.drop_constraint('ck_school_reg_apps_approved_has_provisioned_refs', type_='check')
        batch_op.drop_constraint('ck_school_reg_apps_provisioned_refs_approved_only', type_='check')

        batch_op.drop_constraint('uq_school_registration_applications_created_principal_id', type_='unique')
        batch_op.drop_constraint('uq_school_registration_applications_created_school_id', type_='unique')

        batch_op.drop_constraint('fk_school_reg_apps_created_principal_id', type_='foreignkey')
        batch_op.drop_constraint('fk_school_reg_apps_created_school_id', type_='foreignkey')
        batch_op.drop_constraint('fk_school_reg_apps_reviewed_by_user_id', type_='foreignkey')

        batch_op.create_foreign_key(
            'fk_school_reg_apps_reviewed_by_user_id',
            'users',
            ['reviewed_by_user_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_foreign_key(
            'fk_school_reg_apps_created_school_id',
            'schools',
            ['created_school_id'],
            ['id'],
            ondelete='SET NULL',
        )
        batch_op.create_foreign_key(
            'fk_school_reg_apps_created_principal_id',
            'users',
            ['created_principal_id'],
            ['id'],
            ondelete='SET NULL',
        )
