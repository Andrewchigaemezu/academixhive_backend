"""seed role permissions

Revision ID: 65859f4857cf
Revises: c4ee2404dda9
Create Date: 2026-08-29 09:38:14.778405

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '65859f4857cf'
down_revision = 'c4ee2404dda9'
branch_labels = None
depends_on = None


ROLE_PERMISSIONS = {
    "SUPER_ADMIN": [
        "manage_school",
        "view_users",
        "create_users",
        "manage_users",
        "assign_roles",
        "reset_user_password",
        "view_registration_codes",
        "view_password_reset_codes",
        "process_exemption_requests",
        "manage_school_announcements",
        "request_backup",
        "download_backup",
        "restore_student_data",
    ],
    "ICT_ADMIN": [
        "manage_school",
        "manage_school_branding",
        "submit_exemption_request",
        "manage_school_announcements",
        "view_users",
        "create_users",
        "manage_users",
        "assign_roles",
        "reset_user_password",
        "view_registration_codes",
        "view_password_reset_codes",
        "manage_academic_sessions",
        "manage_classes",
        "manage_subjects",
        "assign_subject_teachers",
        "assign_form_teachers",
        "create_students",
        "view_students",
        "edit_students",
        "delete_students",
        "export_students",
        "move_students",
        "migrate_students",
        "view_student_population",
        "restore_student_data",
        "view_score_sheets",
        "manage_score_entry_suspension",
        "manage_result_computation",
        "compute_results",
        "manage_evaluation_settings",
        "manage_grading_settings",
        "manage_pass_mark",
        "view_results",
        "publish_results",
        "unpublish_results",
        "manage_result_access",
        "manage_individual_result_access",
        "manage_master_sheets",
        "view_master_sheets",
        "manage_broadsheets",
        "view_broadsheets",
        "manage_result_pins",
        "generate_student_pins",
        "print_scratch_cards",
        "recover_result_pins",
        "view_wallet",
        "submit_wallet_funding_request",
        "view_wallet_transactions",
        "manage_wallet",
        "request_backup",
        "download_backup",
    ],
    "PRINCIPAL": [
        "view_users",
        "view_students",
        "export_students",
        "manage_academic_sessions",
        "view_score_sheets",
        "view_score_history",
        "view_results",
        "compute_results",
        "manage_result_computation",
        "manage_evaluation_settings",
        "manage_grading_settings",
        "manage_pass_mark",
        "publish_results",
        "unpublish_results",
        "manage_result_access",
        "manage_individual_result_access",
        "view_master_sheets",
        "view_broadsheets",
        "view_wallet",
        "view_wallet_transactions",
        "view_own_bonus",
    ],
    "TEACHER": [
        "view_students",
        "view_score_sheets",
        "enter_scores",
        "edit_scores",
        "view_score_history",
        "enter_psychomotor_scores",
        "view_results",
        "view_own_bonus",
    ],
}


def upgrade():
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    roles = {
        row[0]: row[1]
        for row in bind.execute(sa.select(roles_table.c.name, roles_table.c.id)).fetchall()
    }

    permissions = {
        row[0]: row[1]
        for row in bind.execute(sa.select(permissions_table.c.name, permissions_table.c.id)).fetchall()
    }

    missing_roles = set(ROLE_PERMISSIONS.keys()) - set(roles.keys())
    all_referenced_permissions = {perm for perms in ROLE_PERMISSIONS.values() for perm in perms}
    missing_permissions = all_referenced_permissions - set(permissions.keys())

    if missing_roles:
        raise ValueError(
            f"Cannot seed role permissions: missing roles: {', '.join(sorted(missing_roles))}"
        )
    if missing_permissions:
        raise ValueError(
            f"Cannot seed role permissions: missing permissions: {', '.join(sorted(missing_permissions))}"
        )

    existing_assignments = {
        (row[0], row[1])
        for row in bind.execute(
            sa.select(role_permissions_table.c.role_id, role_permissions_table.c.permission_id)
        ).fetchall()
    }

    assignments_to_insert = []
    for role_name, perm_names in ROLE_PERMISSIONS.items():
        role_id = roles[role_name]
        for perm_name in perm_names:
            perm_id = permissions[perm_name]
            if (role_id, perm_id) not in existing_assignments:
                assignments_to_insert.append({
                    "role_id": role_id,
                    "permission_id": perm_id,
                })
                existing_assignments.add((role_id, perm_id))

    if assignments_to_insert:
        op.bulk_insert(role_permissions_table, assignments_to_insert)


def downgrade():
    roles_table = sa.table(
        'roles',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    permissions_table = sa.table(
        'permissions',
        sa.column('id', sa.Integer),
        sa.column('name', sa.String),
    )
    role_permissions_table = sa.table(
        'role_permissions',
        sa.column('id', sa.Integer),
        sa.column('role_id', sa.Integer),
        sa.column('permission_id', sa.Integer),
    )

    bind = op.get_bind()

    roles = {
        row[0]: row[1]
        for row in bind.execute(sa.select(roles_table.c.name, roles_table.c.id)).fetchall()
    }

    permissions = {
        row[0]: row[1]
        for row in bind.execute(sa.select(permissions_table.c.name, permissions_table.c.id)).fetchall()
    }

    missing_roles = set(ROLE_PERMISSIONS.keys()) - set(roles.keys())
    all_referenced_permissions = {perm for perms in ROLE_PERMISSIONS.values() for perm in perms}
    missing_permissions = all_referenced_permissions - set(permissions.keys())

    if missing_roles:
        raise ValueError(
            f"Cannot downgrade role permissions: missing roles: {', '.join(sorted(missing_roles))}"
        )
    if missing_permissions:
        raise ValueError(
            f"Cannot downgrade role permissions: missing permissions: {', '.join(sorted(missing_permissions))}"
        )

    delete_conditions = []
    for role_name, perm_names in ROLE_PERMISSIONS.items():
        role_id = roles[role_name]
        perm_ids = [permissions[p] for p in perm_names]
        if perm_ids:
            delete_conditions.append(
                sa.and_(
                    role_permissions_table.c.role_id == role_id,
                    role_permissions_table.c.permission_id.in_(perm_ids),
                )
            )

    if delete_conditions:
        op.execute(
            role_permissions_table.delete().where(sa.or_(*delete_conditions))
        )


