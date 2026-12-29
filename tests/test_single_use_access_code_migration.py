import unittest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic import op

from migrations.versions.f8a9b0c1d2e3_enforce_single_use_access_code_registration_workflow import (
    upgrade,
    downgrade,
    revision,
    down_revision,
)
from migrations.versions.g9b0c1d2e3f4_harden_school_registration_application_integrity import (
    upgrade as upgrade_g9,
    downgrade as downgrade_g9,
    revision as revision_g9,
    down_revision as down_revision_g9,
)
from migrations.versions.h0c1d2e3f4a5_require_terminal_timestamps_on_access_code_reservations import (
    upgrade as upgrade_h0,
    downgrade as downgrade_h0,
    revision as revision_h0,
    down_revision as down_revision_h0,
)


class TestSingleUseAccessCodeMigration(unittest.TestCase):
    """
    Isolated in-memory SQLite test suite for migration f8a9b0c1d2e3.
    Verifies revision chaining, clean-baseline preconditions, upgrade constraints,
    and clean downgrade without connecting to academix_db or any persistent database.
    """

    def setUp(self):
        self.engine = sa.create_engine("sqlite:///:memory:")
        self.metadata = sa.MetaData()

        self.users = sa.Table(
            "users",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("email", sa.String(255), nullable=False),
        )
        self.verification_codes = sa.Table(
            "verification_codes",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("email", sa.String(255), nullable=False),
        )
        self.school_access_codes = sa.Table(
            "school_access_codes",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("code_hash", sa.String(64), nullable=False),
            sa.Column("code_prefix", sa.String(32), nullable=False),
            sa.Column("issuer_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("status", sa.String(20), nullable=False, server_default="ACTIVE"),
            sa.Column("max_uses", sa.Integer, nullable=False, server_default="1"),
            sa.Column("times_redeemed", sa.Integer, nullable=False, server_default="0"),
            sa.Column("last_redeemed_at", sa.DateTime(timezone=True), nullable=True),
            sa.CheckConstraint(
                "status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')",
                name="ck_school_access_codes_status_valid",
            ),
            sa.CheckConstraint("max_uses > 0", name="ck_school_access_codes_max_uses_positive"),
            sa.CheckConstraint(
                "times_redeemed >= 0", name="ck_school_access_codes_times_redeemed_non_negative"
            ),
            sa.CheckConstraint(
                "times_redeemed <= max_uses",
                name="ck_school_access_codes_times_redeemed_lte_max_uses",
            ),
        )
        self.schools = sa.Table(
            "schools",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("name", sa.String(255), nullable=False),
            sa.Column("email", sa.String(255), nullable=False),
            sa.Column(
                "owner_id",
                sa.Integer,
                sa.ForeignKey("users.id", name="fk_schools_owner_id", ondelete="RESTRICT"),
                nullable=True,
            ),
            sa.Column(
                "access_code_id",
                sa.Integer,
                sa.ForeignKey(
                    "school_access_codes.id",
                    name="fk_schools_access_code_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
                index=True,
            ),
        )
        self.apps = sa.Table(
            "school_registration_applications",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column("school_name", sa.String(255), nullable=False),
            sa.Column("status", sa.String(20), nullable=False, server_default="PENDING"),
            sa.Column("rejection_reason", sa.Text, nullable=True),
            sa.Column(
                "reviewed_by_user_id",
                sa.Integer,
                sa.ForeignKey(
                    "users.id",
                    name="fk_school_reg_apps_reviewed_by_user_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
            ),
            sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column(
                "created_school_id",
                sa.Integer,
                sa.ForeignKey(
                    "schools.id",
                    name="fk_school_reg_apps_created_school_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
            ),
            sa.Column(
                "created_principal_id",
                sa.Integer,
                sa.ForeignKey(
                    "users.id",
                    name="fk_school_reg_apps_created_principal_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
            ),
            sa.Column(
                "access_code_id",
                sa.Integer,
                sa.ForeignKey(
                    "school_access_codes.id",
                    name="fk_school_registration_applications_access_code_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
            ),
        )
        self.redemptions = sa.Table(
            "school_access_code_redemptions",
            self.metadata,
            sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
            sa.Column(
                "access_code_id",
                sa.Integer,
                sa.ForeignKey(
                    "school_access_codes.id",
                    name="fk_school_access_code_redemptions_access_code_id",
                    ondelete="RESTRICT",
                ),
                nullable=False,
            ),
            sa.Column(
                "school_id",
                sa.Integer,
                sa.ForeignKey(
                    "schools.id",
                    name="fk_school_access_code_redemptions_school_id",
                    ondelete="CASCADE",
                ),
                nullable=False,
            ),
            sa.Column(
                "application_id",
                sa.Integer,
                sa.ForeignKey(
                    "school_registration_applications.id",
                    name="fk_school_access_code_redemptions_application_id",
                    ondelete="SET NULL",
                ),
                nullable=True,
            ),
        )
        self.metadata.create_all(self.engine)

    def _run_migration(self, func):
        with self.engine.begin() as conn:
            ctx = MigrationContext.configure(conn)
            op._proxy = Operations(ctx)
            func()

    def test_01_revision_metadata(self):
        self.assertEqual(revision, "f8a9b0c1d2e3")
        self.assertEqual(down_revision, "e7f8a9b0c1d2")

    def test_02_upgrade_aborts_when_preexisting_schools_exist(self):
        with self.engine.begin() as conn:
            conn.execute(self.users.insert().values(id=1, email="sa@test.com"))
            conn.execute(
                self.schools.insert().values(id=1, name="Legacy", email="leg@test.com")
            )

        with self.assertRaises(RuntimeError) as ctx:
            self._run_migration(upgrade)
        self.assertIn("expected clean baseline", str(ctx.exception).lower())

    def test_03_upgrade_and_downgrade_schema(self):
        self._run_migration(upgrade)

        inspector = sa.inspect(self.engine)
        tables = set(inspector.get_table_names())
        self.assertIn("school_access_code_reservations", tables)

        # 1. Multi-use columns removed from school_access_codes
        ac_cols = {c["name"]: c for c in inspector.get_columns("school_access_codes")}
        self.assertNotIn("max_uses", ac_cols)
        self.assertNotIn("times_redeemed", ac_cols)
        self.assertNotIn("last_redeemed_at", ac_cols)
        self.assertIn("reserved_at", ac_cols)
        self.assertIn("redeemed_at", ac_cols)

        ac_uqs = {uq["name"]: uq["column_names"] for uq in inspector.get_unique_constraints("school_access_codes")}
        self.assertIn("uq_school_access_codes_id_issuer", ac_uqs)
        self.assertEqual(ac_uqs["uq_school_access_codes_id_issuer"], ["id", "issuer_id"])

        # 2. schools columns NOT NULL + composite FK RESTRICT + unique access_code_id
        sch_cols = {c["name"]: c for c in inspector.get_columns("schools")}
        self.assertFalse(sch_cols["owner_id"]["nullable"])
        self.assertFalse(sch_cols["access_code_id"]["nullable"])

        sch_uqs = {uq["name"]: uq["column_names"] for uq in inspector.get_unique_constraints("schools")}
        self.assertIn("uq_schools_access_code_id", sch_uqs)

        sch_fks = {fk["name"]: fk for fk in inspector.get_foreign_keys("schools")}
        self.assertIn("fk_schools_access_code_owner_match", sch_fks)
        comp_fk = sch_fks["fk_schools_access_code_owner_match"]
        self.assertEqual(comp_fk["constrained_columns"], ["access_code_id", "owner_id"])
        self.assertEqual(comp_fk["referred_columns"], ["id", "issuer_id"])
        self.assertEqual(comp_fk["options"].get("ondelete"), "RESTRICT")

        # 3. applications require access_code_id & verification_code_id (with NO server default on principal_email_verified)
        app_cols = {c["name"]: c for c in inspector.get_columns("school_registration_applications")}
        self.assertFalse(app_cols["access_code_id"]["nullable"])
        self.assertFalse(app_cols["verification_code_id"]["nullable"])
        self.assertFalse(app_cols["principal_email_verified"]["nullable"])
        self.assertIsNone(app_cols["principal_email_verified"]["default"])
        self.assertFalse(app_cols["principal_email_verified_at"]["nullable"])

        # 4. reservations composite app/code FK & redemptions require application_id + unique access_code_id
        res_fks = {fk["name"]: fk for fk in inspector.get_foreign_keys("school_access_code_reservations")}
        self.assertIn("fk_school_access_code_reservations_app_code_match", res_fks)
        self.assertEqual(
            res_fks["fk_school_access_code_reservations_app_code_match"]["constrained_columns"],
            ["application_id", "access_code_id"],
        )

        red_cols = {c["name"]: c for c in inspector.get_columns("school_access_code_redemptions")}
        self.assertFalse(red_cols["application_id"]["nullable"])
        red_uqs = {uq["name"]: uq["column_names"] for uq in inspector.get_unique_constraints("school_access_code_redemptions")}
        self.assertIn("uq_school_access_code_redemptions_access_code_id", red_uqs)
        red_fks = {fk["name"]: fk for fk in inspector.get_foreign_keys("school_access_code_redemptions")}
        self.assertIn("fk_school_access_code_redemptions_app_code_match", red_fks)

        # 5. Downgrade cleanly restores previous schema
        self._run_migration(downgrade)
        inspector2 = sa.inspect(self.engine)
        self.assertNotIn("school_access_code_reservations", inspector2.get_table_names())
        sch_cols2 = {c["name"]: c for c in inspector2.get_columns("schools")}
        self.assertTrue(sch_cols2["owner_id"]["nullable"])
        self.assertTrue(sch_cols2["access_code_id"]["nullable"])
        ac_cols2 = {c["name"]: c for c in inspector2.get_columns("school_access_codes")}
        self.assertIn("max_uses", ac_cols2)
        self.assertIn("times_redeemed", ac_cols2)

    def test_04_hardening_migration_g9b0c1d2e3f4_upgrade_and_downgrade(self):
        self.assertEqual(revision_g9, "g9b0c1d2e3f4")
        self.assertEqual(down_revision_g9, "f8a9b0c1d2e3")

        self._run_migration(upgrade)
        self._run_migration(upgrade_g9)

        inspector = sa.inspect(self.engine)
        app_cols = {c["name"]: c for c in inspector.get_columns("school_registration_applications")}
        self.assertFalse(app_cols["principal_email_verified"]["nullable"])
        self.assertIsNone(app_cols["principal_email_verified"]["default"])

        app_fks = {fk["name"]: fk for fk in inspector.get_foreign_keys("school_registration_applications")}
        for fk_name in (
            "fk_school_reg_apps_reviewed_by_user_id",
            "fk_school_reg_apps_created_school_id",
            "fk_school_reg_apps_created_principal_id",
        ):
            self.assertIn(fk_name, app_fks)
            self.assertEqual(app_fks[fk_name]["options"].get("ondelete"), "RESTRICT")

        app_uqs = {uq["name"] for uq in inspector.get_unique_constraints("school_registration_applications")}
        self.assertIn("uq_school_registration_applications_created_school_id", app_uqs)
        self.assertIn("uq_school_registration_applications_created_principal_id", app_uqs)

        app_cks = {ck["name"] for ck in inspector.get_check_constraints("school_registration_applications")}
        for ck_name in (
            "ck_school_reg_apps_provisioned_refs_approved_only",
            "ck_school_reg_apps_approved_has_provisioned_refs",
            "ck_school_reg_apps_rejection_reason_rejected_only",
            "ck_school_reg_apps_rejected_has_reason",
            "ck_school_reg_apps_pending_unreviewed",
            "ck_school_reg_apps_terminal_has_review_metadata",
        ):
            self.assertIn(ck_name, app_cks)

        # Downgrade reverts cleanly back to f8a9b0c1d2e3 state
        self._run_migration(downgrade_g9)
        inspector_down = sa.inspect(self.engine)
        app_fks_down = {fk["name"]: fk for fk in inspector_down.get_foreign_keys("school_registration_applications")}
        for fk_name in (
            "fk_school_reg_apps_reviewed_by_user_id",
            "fk_school_reg_apps_created_school_id",
            "fk_school_reg_apps_created_principal_id",
        ):
            self.assertEqual(app_fks_down[fk_name]["options"].get("ondelete"), "SET NULL")
        app_cks_down = {ck["name"] for ck in inspector_down.get_check_constraints("school_registration_applications")}
        for ck_name in (
            "ck_school_reg_apps_provisioned_refs_approved_only",
            "ck_school_reg_apps_approved_has_provisioned_refs",
            "ck_school_reg_apps_rejection_reason_rejected_only",
            "ck_school_reg_apps_rejected_has_reason",
            "ck_school_reg_apps_pending_unreviewed",
            "ck_school_reg_apps_terminal_has_review_metadata",
        ):
            self.assertNotIn(ck_name, app_cks_down)

    def test_05_reservation_timestamp_migration_h0c1d2e3f4a5_upgrade_and_downgrade(self):
        self.assertEqual(revision_h0, "h0c1d2e3f4a5")
        self.assertEqual(down_revision_h0, "g9b0c1d2e3f4")

        self._run_migration(upgrade)
        self._run_migration(upgrade_g9)
        self._run_migration(upgrade_h0)

        inspector = sa.inspect(self.engine)
        res_cks = {ck["name"] for ck in inspector.get_check_constraints("school_access_code_reservations")}
        self.assertIn("ck_school_access_code_reservations_released_has_timestamp", res_cks)
        self.assertIn("ck_school_access_code_reservations_converted_has_timestamp", res_cks)
        self.assertIn("ck_school_access_code_reservations_released_status", res_cks)
        self.assertIn("ck_school_access_code_reservations_converted_status", res_cks)
        self.assertIn("ck_school_access_code_reservations_exclusive_terminal_ts", res_cks)

        # Downgrade drops only the two new check constraints while preserving existing checks
        self._run_migration(downgrade_h0)
        inspector_down = sa.inspect(self.engine)
        res_cks_down = {ck["name"] for ck in inspector_down.get_check_constraints("school_access_code_reservations")}
        self.assertNotIn("ck_school_access_code_reservations_released_has_timestamp", res_cks_down)
        self.assertNotIn("ck_school_access_code_reservations_converted_has_timestamp", res_cks_down)
        self.assertIn("ck_school_access_code_reservations_released_status", res_cks_down)
        self.assertIn("ck_school_access_code_reservations_converted_status", res_cks_down)
        self.assertIn("ck_school_access_code_reservations_exclusive_terminal_ts", res_cks_down)

        # Re-upgrade fails safely if an existing row violates either constraint
        with self.engine.begin() as conn:
            conn.execute(self.users.insert().values(id=1, email="sa@test.com"))
            conn.execute(self.verification_codes.insert().values(id=1, email="p@test.com"))
            conn.execute(
                sa.text(
                    "INSERT INTO school_access_codes (id, code_hash, code_prefix, issuer_id, status) "
                    "VALUES (1, 'h1', 'PRE', 1, 'ACTIVE')"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO school_registration_applications "
                    "(id, school_name, status, access_code_id, verification_code_id, "
                    "principal_email_verified, principal_email_verified_at) "
                    "VALUES (1, 'Sch', 'PENDING', 1, 1, 1, CURRENT_TIMESTAMP)"
                )
            )
            conn.execute(
                sa.text(
                    "INSERT INTO school_access_code_reservations "
                    "(id, access_code_id, application_id, applicant_email, status, reserved_at, released_at) "
                    "VALUES (1, 1, 1, 'p@test.com', 'RELEASED', CURRENT_TIMESTAMP, NULL)"
                )
            )
        with self.assertRaises(sa.exc.IntegrityError):
            self._run_migration(upgrade_h0)


if __name__ == "__main__":
    unittest.main()
