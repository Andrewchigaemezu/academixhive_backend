"""seed system permissions

Revision ID: c4ee2404dda9
Revises: 079fdc823062
Create Date: 2026-08-29 01:14:52.461655

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c4ee2404dda9'
down_revision = '079fdc823062'
branch_labels = None
depends_on = None


SYSTEM_PERMISSIONS = [
    # School
    {"name": "manage_school", "description": "Manage the school's core information and settings."},
    {"name": "manage_school_branding", "description": "Manage school logo, stamp, and branding information."},
    {"name": "submit_exemption_request", "description": "Submit a school exemption request."},
    {"name": "process_exemption_requests", "description": "Review and process school exemption requests."},
    {"name": "manage_school_announcements", "description": "Create, edit, publish, and manage school announcements."},

    # Users
    {"name": "view_users", "description": "View users and staff accounts within the authorized scope."},
    {"name": "create_users", "description": "Create user and staff accounts within the authorized scope."},
    {"name": "manage_users", "description": "Manage user and staff accounts within the authorized scope."},
    {"name": "assign_roles", "description": "Assign or change roles for authorized users."},
    {"name": "reset_user_password", "description": "Reset another user's password through an authorized administrative workflow."},
    {"name": "view_registration_codes", "description": "View registration-code records within the authorized scope."},
    {"name": "view_password_reset_codes", "description": "View password-reset-code records within the authorized scope."},

    # Academics
    {"name": "manage_academic_sessions", "description": "Create and manage academic sessions."},
    {"name": "manage_classes", "description": "Create and manage classes and class arms."},
    {"name": "manage_subjects", "description": "Create and manage subjects."},
    {"name": "assign_subject_teachers", "description": "Assign teachers to subjects and authorized classes."},
    {"name": "assign_form_teachers", "description": "Assign teachers to form/class portfolios."},

    # Students
    {"name": "create_students", "description": "Register students within the authorized school scope."},
    {"name": "view_students", "description": "View student records within the authorized scope."},
    {"name": "edit_students", "description": "Edit student records within the authorized scope."},
    {"name": "delete_students", "description": "Delete student records within the authorized scope."},
    {"name": "export_students", "description": "Export student lists within the authorized scope."},
    {"name": "move_students", "description": "Move students between authorized classes or arms."},
    {"name": "migrate_students", "description": "Perform student migration between academic sessions or years."},
    {"name": "view_student_population", "description": "View student population counts and summaries."},
    {"name": "restore_student_data", "description": "Restore student data from an approved backup."},

    # Assessment
    {"name": "view_score_sheets", "description": "View authorized score sheets."},
    {"name": "enter_scores", "description": "Enter subject scores for authorized classes and subjects."},
    {"name": "edit_scores", "description": "Edit authorized scores before result locking."},
    {"name": "view_score_history", "description": "View score entry history within the authorized scope."},
    {"name": "enter_psychomotor_scores", "description": "Enter psychomotor assessment scores for authorized students."},
    {"name": "manage_score_entry_suspension", "description": "Suspend or resume score entry for authorized classes or terms."},

    # Results
    {"name": "manage_result_computation", "description": "Manage result-computation operations and controls."},
    {"name": "compute_results", "description": "Execute result computation for an authorized scope."},
    {"name": "manage_evaluation_settings", "description": "Manage result evaluation and divisor settings."},
    {"name": "manage_grading_settings", "description": "Manage grading scales, grades, remarks, and summaries."},
    {"name": "manage_pass_mark", "description": "Set and manage the school's pass mark."},
    {"name": "view_results", "description": "View authorized computed results."},
    {"name": "publish_results", "description": "Publish results to students and parents."},
    {"name": "unpublish_results", "description": "Unpublish or deactivate previously published results."},
    {"name": "manage_result_access", "description": "Manage broader result-access controls."},
    {"name": "manage_individual_result_access", "description": "Block or unblock an individual student's result."},
    {"name": "manage_master_sheets", "description": "Set up and manage master sheets."},
    {"name": "view_master_sheets", "description": "View authorized master sheets."},
    {"name": "manage_broadsheets", "description": "Set up and manage broadsheets."},
    {"name": "view_broadsheets", "description": "View authorized broadsheets."},

    # PINs
    {"name": "manage_result_pins", "description": "Manage result-access PIN operations."},
    {"name": "generate_student_pins", "description": "Generate student result-access PINs."},
    {"name": "print_scratch_cards", "description": "Generate or print scratch-card result PINs."},
    {"name": "recover_result_pins", "description": "Recover result-access PINs through an authorized workflow."},

    # Finance
    {"name": "view_wallet", "description": "View the school's wallet and current balance."},
    {"name": "submit_wallet_funding_request", "description": "Submit a wallet funding request with supporting evidence."},
    {"name": "view_wallet_transactions", "description": "View wallet funding and debit transaction history."},
    {"name": "manage_wallet", "description": "Manage authorized school-wallet operations."},

    # Backup
    {"name": "request_backup", "description": "Request a database or student-data backup."},
    {"name": "download_backup", "description": "Download an authorized backup."},

    # Personal
    {"name": "view_own_bonus", "description": "View the authenticated user's own bonus or earnings information."},
]


def upgrade():
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        sa.column('description', sa.String),
    )

    bind = op.get_bind()
    existing_permissions = {
        row[0] for row in bind.execute(sa.select(permissions_table.c.name)).fetchall()
    }

    permissions_to_insert = [
        perm for perm in SYSTEM_PERMISSIONS
        if perm["name"] not in existing_permissions
    ]

    if permissions_to_insert:
        op.bulk_insert(permissions_table, permissions_to_insert)


def downgrade():
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
        sa.column('description', sa.String),
    )

    seeded_names = [perm["name"] for perm in SYSTEM_PERMISSIONS]
    op.execute(
        permissions_table.delete().where(permissions_table.c.name.in_(seeded_names))
    )
