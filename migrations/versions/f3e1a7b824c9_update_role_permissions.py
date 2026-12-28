"""update role permissions

Revision ID: f3e1a7b824c9
Revises: 0d14d31bb709
Create Date: 2026-09-06 10:45:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f3e1a7b824c9'
down_revision = '0d14d31bb709'
branch_labels = None
depends_on = None


ROLE_PERMISSIONS_TO_ADD = {
    "PRINCIPAL": [
        "create_users",
        "manage_users",
        "assign_roles",
        "reset_user_password",
        "view_registration_codes",
        "view_password_reset_codes",
        "manage_school",
        "manage_school_branding",
        "submit_exemption_request",
        "manage_school_announcements",
        "create_students",
        "edit_students",
        "delete_students",
        "move_students",
        "migrate_students",
        "view_student_population",
        "manage_classes",
        "manage_subjects",
        "assign_subject_teachers",
        "assign_form_teachers",
        "manage_score_entry_suspension",
        "manage_master_sheets",
        "manage_broadsheets",
        "generate_student_pins",
        "print_scratch_cards",
        "recover_result_pins",
        "manage_result_pins",
        "request_backup",
        "download_backup",
    ],
    "ICT_ADMIN": [
        "view_score_history",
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

    missing_roles = set(ROLE_PERMISSIONS_TO_ADD.keys()) - set(roles.keys())
    all_referenced_permissions = {perm for perms in ROLE_PERMISSIONS_TO_ADD.values() for perm in perms}
    missing_permissions = all_referenced_permissions - set(permissions.keys())

    if missing_roles:
        raise ValueError(
            f"Cannot update role permissions: missing roles: {', '.join(sorted(missing_roles))}"
        )
    if missing_permissions:
        raise ValueError(
            f"Cannot update role permissions: missing permissions: {', '.join(sorted(missing_permissions))}"
        )

    existing_assignments = {
        (row[0], row[1])
        for row in bind.execute(
            sa.select(role_permissions_table.c.role_id, role_permissions_table.c.permission_id)
        ).fetchall()
    }

    assignments_to_insert = []
    for role_name, perm_names in ROLE_PERMISSIONS_TO_ADD.items():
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

    missing_roles = set(ROLE_PERMISSIONS_TO_ADD.keys()) - set(roles.keys())
    all_referenced_permissions = {perm for perms in ROLE_PERMISSIONS_TO_ADD.values() for perm in perms}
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
    for role_name, perm_names in ROLE_PERMISSIONS_TO_ADD.items():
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
