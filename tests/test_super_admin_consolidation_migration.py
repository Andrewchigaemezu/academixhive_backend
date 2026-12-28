import unittest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic import op

# Import the migration module
from migrations.versions.c1a2b3d4e5f6_consolidate_super_admin_rbac_permissions import (
    upgrade,
    downgrade,
    revision,
    down_revision,
    TARGET_ROLE,
    TARGET_PERMISSIONS,
)

# Verified database catalog and baseline mappings (from donec_dev at e7b1a2c3d4f5)
CATALOG_PERMISSIONS = [
    (1, "manage_school", "Manage core school info"),
    (2, "manage_school_branding", "Manage school branding"),
    (3, "submit_exemption_request", "Submit school exemption request"),
    (4, "process_exemption_requests", "Review and process exemption requests"),
    (5, "manage_school_announcements", "Manage school announcements"),
    (6, "view_users", "View user accounts"),
    (7, "create_users", "Create user accounts"),
    (8, "manage_users", "Manage user accounts"),
    (9, "assign_roles", "Assign roles to users"),
    (10, "reset_user_password", "Reset user password"),
    (11, "view_registration_codes", "View registration codes"),
    (12, "view_password_reset_codes", "View password reset codes"),
    (13, "manage_academic_sessions", "Manage academic sessions"),
    (14, "manage_classes", "Manage classes"),
    (15, "manage_subjects", "Manage subjects"),
    (16, "assign_subject_teachers", "Assign subject teachers"),
    (17, "assign_form_teachers", "Assign form teachers"),
    (18, "create_students", "Create students"),
    (19, "view_students", "View students"),
    (20, "edit_students", "Edit students"),
    (21, "delete_students", "Delete students"),
    (22, "export_students", "Export students"),
    (23, "move_students", "Move students"),
    (24, "migrate_students", "Migrate students"),
    (25, "view_student_population", "View student population"),
    (26, "restore_student_data", "Restore student data"),
    (27, "view_score_sheets", "View score sheets"),
    (28, "enter_scores", "Enter scores"),
    (29, "edit_scores", "Edit scores"),
    (30, "view_score_history", "View score history"),
    (31, "enter_psychomotor_scores", "Enter psychomotor scores"),
    (32, "manage_score_entry_suspension", "Manage score entry suspension"),
    (33, "manage_result_computation", "Manage result computation"),
    (34, "compute_results", "Compute results"),
    (35, "manage_evaluation_settings", "Manage evaluation settings"),
    (36, "manage_grading_settings", "Manage grading settings"),
    (37, "manage_pass_mark", "Manage pass mark"),
    (38, "view_results", "View results"),
    (39, "publish_results", "Publish results"),
    (40, "unpublish_results", "Unpublish results"),
    (41, "manage_result_access", "Manage result access"),
    (42, "manage_individual_result_access", "Manage individual result access"),
    (43, "manage_master_sheets", "Manage master sheets"),
    (44, "view_master_sheets", "View master sheets"),
    (45, "manage_broadsheets", "Manage broadsheets"),
    (46, "view_broadsheets", "View broadsheets"),
    (47, "manage_result_pins", "Manage result pins"),
    (48, "generate_student_pins", "Generate student pins"),
    (49, "print_scratch_cards", "Print scratch cards"),
    (50, "recover_result_pins", "Recover result pins"),
    (51, "view_wallet", "View wallet"),
    (52, "submit_wallet_funding_request", "Submit wallet funding request"),
    (53, "view_wallet_transactions", "View wallet transactions"),
    (54, "manage_wallet", "Manage wallet"),
    (55, "request_backup", "Request backup"),
    (56, "download_backup", "Download backup"),
    (57, "view_own_bonus", "View own bonus"),
    (58, "manage_result_settings", "Manage result settings"),
    (65, "manage_psychomotor_skills", "Manage psychomotor skills"),
    (73, "block_result_access", "Block result access"),
]

# Baseline SUPER_ADMIN mappings (20 total) before this migration
BASELINE_SUPER_ADMIN_PERMISSIONS = [
    "assign_form_teachers",
    "assign_roles",
    "assign_subject_teachers",
    "block_result_access",
    "create_users",
    "download_backup",
    "manage_academic_sessions",
    "manage_classes",
    "manage_school",
    "manage_school_announcements",
    "manage_score_entry_suspension",
    "manage_subjects",
    "manage_users",
    "process_exemption_requests",
    "request_backup",
    "reset_user_password",
    "restore_student_data",
    "view_password_reset_codes",
    "view_registration_codes",
    "view_users",
]

# Baseline PRINCIPAL mappings (53 total)
BASELINE_PRINCIPAL_PERMISSIONS = [
    "assign_form_teachers", "assign_roles", "assign_subject_teachers", "block_result_access",
    "compute_results", "create_students", "create_users", "delete_students", "download_backup",
    "edit_students", "export_students", "generate_student_pins", "manage_academic_sessions",
    "manage_broadsheets", "manage_classes", "manage_evaluation_settings", "manage_grading_settings",
    "manage_individual_result_access", "manage_master_sheets", "manage_pass_mark",
    "manage_psychomotor_skills", "manage_result_access", "manage_result_computation",
    "manage_result_pins", "manage_result_settings", "manage_school", "manage_school_announcements",
    "manage_school_branding", "manage_score_entry_suspension", "manage_subjects", "manage_users",
    "migrate_students", "move_students", "print_scratch_cards", "publish_results",
    "recover_result_pins", "request_backup", "reset_user_password", "submit_exemption_request",
    "unpublish_results", "view_broadsheets", "view_master_sheets", "view_own_bonus",
    "view_password_reset_codes", "view_registration_codes", "view_results", "view_score_history",
    "view_score_sheets", "view_student_population", "view_students", "view_users", "view_wallet",
    "view_wallet_transactions"
]

# Baseline ICT_ADMIN mappings (52 total)
BASELINE_ICT_ADMIN_PERMISSIONS = [
    "assign_form_teachers", "assign_roles", "assign_subject_teachers", "block_result_access",
    "compute_results", "create_students", "create_users", "delete_students", "download_backup",
    "edit_students", "export_students", "generate_student_pins", "manage_academic_sessions",
    "manage_broadsheets", "manage_classes", "manage_evaluation_settings", "manage_grading_settings",
    "manage_individual_result_access", "manage_master_sheets", "manage_pass_mark",
    "manage_psychomotor_skills", "manage_result_access", "manage_result_computation",
    "manage_result_pins", "manage_result_settings", "manage_school", "manage_school_announcements",
    "manage_school_branding", "manage_score_entry_suspension", "manage_subjects", "manage_users",
    "manage_wallet", "migrate_students", "move_students", "print_scratch_cards",
    "publish_results", "recover_result_pins", "request_backup", "reset_user_password",
    "restore_student_data", "submit_exemption_request", "submit_wallet_funding_request",
    "unpublish_results", "view_broadsheets", "view_master_sheets", "view_password_reset_codes",
    "view_registration_codes", "view_results", "view_score_history", "view_score_sheets",
    "view_student_population", "view_students", "view_users", "view_wallet", "view_wallet_transactions"
]

# Baseline TEACHER mappings (8 total)
BASELINE_TEACHER_PERMISSIONS = [
    "edit_scores", "enter_psychomotor_scores", "enter_scores", "view_own_bonus",
    "view_results", "view_score_history", "view_score_sheets", "view_students"
]

INTENTIONAL_EXCLUSIONS = [
    "enter_scores",
    "edit_scores",
    "enter_psychomotor_scores",
    "view_own_bonus",
    "submit_exemption_request",
    "submit_wallet_funding_request",
    "compute_results",
    "migrate_students",
]


class TestSuperAdminConsolidationMigration(unittest.TestCase):
    """
    Isolated unit test suite for migration c1a2b3d4e5f6.
    Uses an in-memory SQLite database to verify migration safety without touching live databases.
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        self.roles_table = sa.Table(
            "roles",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, nullable=False),
        )

        self.permissions_table = sa.Table(
            "permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String, nullable=False),
            sa.Column("description", sa.String),
        )

        self.role_permissions_table = sa.Table(
            "role_permissions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("role_id", sa.Integer, sa.ForeignKey("roles.id"), nullable=False),
            sa.Column("permission_id", sa.Integer, sa.ForeignKey("permissions.id"), nullable=False),
        )

        self.metadata.create_all(self.engine)
        self._populate_baseline_state()

    def _populate_baseline_state(self):
        with self.engine.begin() as conn:
            # Insert 4 system roles
            conn.execute(
                self.roles_table.insert(),
                [
                    {"id": 1, "name": "SUPER_ADMIN"},
                    {"id": 2, "name": "PRINCIPAL"},
                    {"id": 3, "name": "ICT_ADMIN"},
                    {"id": 4, "name": "TEACHER"},
                ],
            )

            # Insert all 60 permissions
            conn.execute(
                self.permissions_table.insert(),
                [
                    {"id": pid, "name": pname, "description": pdesc}
                    for pid, pname, pdesc in CATALOG_PERMISSIONS
                ],
            )

            # Build permission name-to-id map
            perm_map = {pname: pid for pid, pname, _ in CATALOG_PERMISSIONS}

            # Map SUPER_ADMIN baseline (20 permissions)
            sa_mappings = [
                {"role_id": 1, "permission_id": perm_map[pname]}
                for pname in BASELINE_SUPER_ADMIN_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), sa_mappings)

            # Map PRINCIPAL baseline
            princ_mappings = [
                {"role_id": 2, "permission_id": perm_map[pname]}
                for pname in BASELINE_PRINCIPAL_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), princ_mappings)

            # Map ICT_ADMIN baseline
            ict_mappings = [
                {"role_id": 3, "permission_id": perm_map[pname]}
                for pname in BASELINE_ICT_ADMIN_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), ict_mappings)

            # Map TEACHER baseline
            teacher_mappings = [
                {"role_id": 4, "permission_id": perm_map[pname]}
                for pname in BASELINE_TEACHER_PERMISSIONS
            ]
            conn.execute(self.role_permissions_table.insert(), teacher_mappings)

    def _execute_in_alembic_context(self, func):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            func()

    def _get_role_permissions(self, role_name: str):
        with self.engine.connect() as conn:
            rows = conn.execute(
                sa.select(self.permissions_table.c.name)
                .select_from(
                    self.role_permissions_table.join(
                        self.roles_table, self.roles_table.c.id == self.role_permissions_table.c.role_id
                    ).join(
                        self.permissions_table, self.permissions_table.c.id == self.role_permissions_table.c.permission_id
                    )
                )
                .where(self.roles_table.c.name == role_name)
            ).scalars().all()
            return sorted(list(rows))

    def test_migration_metadata(self):
        """Verify revision ID, down_revision, and target constants."""
        self.assertEqual(revision, "c1a2b3d4e5f6")
        self.assertEqual(down_revision, "e7b1a2c3d4f5")
        self.assertEqual(TARGET_ROLE, "SUPER_ADMIN")
        self.assertEqual(len(TARGET_PERMISSIONS), 13)
        self.assertEqual(len(set(TARGET_PERMISSIONS)), 13)

    def test_upgrade_increases_super_admin_permissions_from_20_to_33(self):
        """Verify upgrade adds exactly 13 target permissions to SUPER_ADMIN."""
        initial_perms = self._get_role_permissions("SUPER_ADMIN")
        self.assertEqual(len(initial_perms), 20)
        for target in TARGET_PERMISSIONS:
            self.assertNotIn(target, initial_perms)

        # Run upgrade
        self._execute_in_alembic_context(upgrade)

        # Post-upgrade state
        post_perms = self._get_role_permissions("SUPER_ADMIN")
        self.assertEqual(len(post_perms), 33)

        # All 13 target permissions are now present exactly once
        for target in TARGET_PERMISSIONS:
            self.assertIn(target, post_perms)
            with self.engine.connect() as conn:
                count = conn.execute(
                    sa.select(sa.func.count(self.role_permissions_table.c.id))
                    .select_from(
                        self.role_permissions_table.join(
                            self.roles_table, self.roles_table.c.id == self.role_permissions_table.c.role_id
                        ).join(
                            self.permissions_table, self.permissions_table.c.id == self.role_permissions_table.c.permission_id
                        )
                    )
                    .where(
                        self.roles_table.c.name == "SUPER_ADMIN",
                        self.permissions_table.c.name == target,
                    )
                ).scalar()
                self.assertEqual(count, 1)

        # Original 20 baseline permissions are still present
        for base in BASELINE_SUPER_ADMIN_PERMISSIONS:
            self.assertIn(base, post_perms)

    def test_upgrade_preserves_other_roles_and_permission_catalog(self):
        """Verify upgrade does not modify PRINCIPAL, ICT_ADMIN, TEACHER, or catalog."""
        principal_before = self._get_role_permissions("PRINCIPAL")
        ict_admin_before = self._get_role_permissions("ICT_ADMIN")
        teacher_before = self._get_role_permissions("TEACHER")

        self._execute_in_alembic_context(upgrade)

        principal_after = self._get_role_permissions("PRINCIPAL")
        ict_admin_after = self._get_role_permissions("ICT_ADMIN")
        teacher_after = self._get_role_permissions("TEACHER")

        self.assertEqual(principal_before, principal_after)
        self.assertEqual(ict_admin_before, ict_admin_after)
        self.assertEqual(teacher_before, teacher_after)

        # Verify catalog count is still exactly 60
        with self.engine.connect() as conn:
            cat_count = conn.execute(sa.select(sa.func.count(self.permissions_table.c.id))).scalar()
            self.assertEqual(cat_count, 60)

    def test_intentional_exclusions_remain_unmapped(self):
        """Verify intentional exclusions are never mapped to SUPER_ADMIN."""
        self._execute_in_alembic_context(upgrade)
        post_perms = self._get_role_permissions("SUPER_ADMIN")

        for excluded in INTENTIONAL_EXCLUSIONS:
            self.assertNotIn(excluded, post_perms)

    def test_downgrade_restores_exact_baseline(self):
        """Verify downgrade removes only the 13 added mappings and preserves catalog & other roles."""
        # Upgrade to 33
        self._execute_in_alembic_context(upgrade)
        self.assertEqual(len(self._get_role_permissions("SUPER_ADMIN")), 33)

        # Downgrade back to 20
        self._execute_in_alembic_context(downgrade)
        post_downgrade_perms = self._get_role_permissions("SUPER_ADMIN")

        self.assertEqual(len(post_downgrade_perms), 20)
        self.assertEqual(post_downgrade_perms, sorted(BASELINE_SUPER_ADMIN_PERMISSIONS))

        # Catalog and other roles remain intact
        with self.engine.connect() as conn:
            cat_count = conn.execute(sa.select(sa.func.count(self.permissions_table.c.id))).scalar()
            self.assertEqual(cat_count, 60)

        self.assertEqual(self._get_role_permissions("PRINCIPAL"), sorted(BASELINE_PRINCIPAL_PERMISSIONS))
        self.assertEqual(self._get_role_permissions("ICT_ADMIN"), sorted(BASELINE_ICT_ADMIN_PERMISSIONS))
        self.assertEqual(self._get_role_permissions("TEACHER"), sorted(BASELINE_TEACHER_PERMISSIONS))

    def test_upgrade_fails_when_role_missing(self):
        """Verify upgrade fails if SUPER_ADMIN role does not exist."""
        with self.engine.begin() as conn:
            conn.execute(self.role_permissions_table.delete().where(self.role_permissions_table.c.role_id == 1))
            conn.execute(self.roles_table.delete().where(self.roles_table.c.name == "SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one 'SUPER_ADMIN' role", str(ctx.exception))

    def test_upgrade_fails_when_duplicate_role_exists(self):
        """Verify upgrade fails if duplicate SUPER_ADMIN role exists."""
        with self.engine.begin() as conn:
            conn.execute(self.roles_table.insert().values(name="SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("expected exactly one 'SUPER_ADMIN' role, found 2", str(ctx.exception))

    def test_upgrade_fails_when_target_permission_missing(self):
        """Verify upgrade fails if any of the 13 target permissions is missing from catalog."""
        with self.engine.begin() as conn:
            conn.execute(
                self.permissions_table.delete().where(self.permissions_table.c.name == "create_students")
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("target permission 'create_students' not found in catalog", str(ctx.exception))

    def test_upgrade_fails_when_duplicate_permission_exists(self):
        """Verify upgrade fails if duplicate permission exists in catalog."""
        with self.engine.begin() as conn:
            conn.execute(
                self.permissions_table.insert().values(
                    id=999,
                    name="view_students",
                    description="Duplicate view students",
                )
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("duplicate permission 'view_students' found in catalog", str(ctx.exception))

    def test_upgrade_fails_when_mapping_already_exists(self):
        """Verify upgrade fails if SUPER_ADMIN already has one of the target permissions mapped."""
        with self.engine.begin() as conn:
            perm_id = conn.execute(
                sa.select(self.permissions_table.c.id).where(self.permissions_table.c.name == "publish_results")
            ).scalar()
            conn.execute(
                self.role_permissions_table.insert().values(
                    role_id=1,
                    permission_id=perm_id,
                )
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(upgrade)
        self.assertIn("already has permission 'publish_results' assigned", str(ctx.exception))

    def test_downgrade_fails_when_role_missing(self):
        """Verify downgrade fails if SUPER_ADMIN role is missing."""
        self._execute_in_alembic_context(upgrade)

        with self.engine.begin() as conn:
            conn.execute(self.role_permissions_table.delete().where(self.role_permissions_table.c.role_id == 1))
            conn.execute(self.roles_table.delete().where(self.roles_table.c.name == "SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one 'SUPER_ADMIN' role", str(ctx.exception))

    def test_downgrade_fails_when_duplicate_role_exists(self):
        """Verify downgrade fails if duplicate SUPER_ADMIN role exists."""
        self._execute_in_alembic_context(upgrade)

        with self.engine.begin() as conn:
            conn.execute(self.roles_table.insert().values(name="SUPER_ADMIN"))

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected exactly one 'SUPER_ADMIN' role, found 2", str(ctx.exception))

    def test_downgrade_fails_when_target_permission_missing(self):
        """Verify downgrade fails if target permission is missing from catalog."""
        self._execute_in_alembic_context(upgrade)

        with self.engine.begin() as conn:
            conn.execute(
                self.permissions_table.delete().where(self.permissions_table.c.name == "manage_result_settings")
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("target permission 'manage_result_settings' not found in catalog", str(ctx.exception))

    def test_downgrade_fails_when_duplicate_permission_exists(self):
        """Verify downgrade fails if duplicate permission exists in catalog."""
        self._execute_in_alembic_context(upgrade)

        with self.engine.begin() as conn:
            conn.execute(
                self.permissions_table.insert().values(
                    id=999,
                    name="manage_psychomotor_skills",
                    description="Duplicate manage psychomotor skills",
                )
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("duplicate permission 'manage_psychomotor_skills' found in catalog", str(ctx.exception))

    def test_downgrade_fails_when_target_mapping_missing(self):
        """Verify downgrade fails if an expected target mapping is missing before downgrade."""
        self._execute_in_alembic_context(upgrade)

        # Manually delete one target mapping
        with self.engine.begin() as conn:
            perm_id = conn.execute(
                sa.select(self.permissions_table.c.id).where(self.permissions_table.c.name == "print_scratch_cards")
            ).scalar()
            conn.execute(
                self.role_permissions_table.delete().where(
                    sa.and_(
                        self.role_permissions_table.c.role_id == 1,
                        self.role_permissions_table.c.permission_id == perm_id,
                    )
                )
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("expected role-permission mapping for role 'SUPER_ADMIN' and permission 'print_scratch_cards' not found", str(ctx.exception))

    def test_downgrade_fails_when_target_mapping_duplicated(self):
        """Verify downgrade fails if a target mapping has duplicates."""
        self._execute_in_alembic_context(upgrade)

        # Insert duplicate mapping for a target permission
        with self.engine.begin() as conn:
            perm_id = conn.execute(
                sa.select(self.permissions_table.c.id).where(self.permissions_table.c.name == "unpublish_results")
            ).scalar()
            conn.execute(
                self.role_permissions_table.insert().values(
                    role_id=1,
                    permission_id=perm_id,
                )
            )

        with self.assertRaises(ValueError) as ctx:
            self._execute_in_alembic_context(downgrade)
        self.assertIn("duplicate role-permission mappings found for role 'SUPER_ADMIN' and permission 'unpublish_results' (2 records)", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
