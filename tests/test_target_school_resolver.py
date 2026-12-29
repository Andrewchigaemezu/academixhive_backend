import logging
import os
import secrets
import time
import unittest
import psycopg
from sqlalchemy import event
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.target_school_resolver import TargetSchoolResolver
from tests.test_schema_isolation_helper import create_test_school

logger = logging.getLogger(__name__)


class TestTargetSchoolResolver(unittest.TestCase):
    """
    Focused test suite verifying strict school ownership and tenant isolation in TargetSchoolResolver.
    Ensures:
    1. A SUPER_ADMIN caller can resolve only schools they strictly own (school.owner_id == user.id).
    2. Schools owned by a different SUPER_ADMIN are rejected with PermissionError.
    3. Schools with owner_id = None are rejected with PermissionError for any SUPER_ADMIN.
    4. An inactive school owned by that SUPER_ADMIN is resolved without active-school restriction.
    5. Invalid or missing school IDs retain standard validation (ValueError).
    6. School-bound users (e.g. Principal) retain existing tenant isolation and deactivated school protection.
    7. Operates inside an isolated dynamic PostgreSQL schema, guaranteeing zero changes to donec_dev/public.
    """

    @classmethod
    def setUpClass(cls):
        raw_db_url = os.environ.get("DATABASE_URL")
        if not raw_db_url:
            from app.config import Config
            raw_db_url = Config.DATABASE_URL
        if not raw_db_url:
            raise RuntimeError("DATABASE_URL is not set.")
        cls.psycopg_conn_str = raw_db_url.replace("postgresql+psycopg://", "postgresql://")

        cls.schema_name = f"test_tsr_{int(time.time())}_{secrets.token_hex(4)}"
        raw_conn = psycopg.connect(cls.psycopg_conn_str)
        raw_conn.autocommit = True
        with raw_conn.cursor() as cur:
            cur.execute(f"CREATE SCHEMA IF NOT EXISTS {cls.schema_name};")
        raw_conn.close()

        cls.app = create_app()
        cls.app.config["ACADEMIXHIVE_ENV"] = "testing"
        cls.app.config["TESTING"] = True
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

        db.engine.dispose()

        def set_search_path_on_connect(dbapi_connection, connection_record):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        def set_search_path_on_checkout(dbapi_connection, connection_record, connection_proxy):
            with dbapi_connection.cursor() as cursor:
                cursor.execute(f"SET search_path TO {cls.schema_name};")

        cls._on_connect = set_search_path_on_connect
        cls._on_checkout = set_search_path_on_checkout
        event.listen(db.engine, "connect", cls._on_connect)
        event.listen(db.engine, "checkout", cls._on_checkout)

        db.create_all()

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # Roles
        cls.role_super_admin = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        db.session.add_all([cls.role_super_admin, cls.role_principal])
        db.session.flush()

        # Super Admins A, B, and Third Super Admin C (for third-party school)
        cls.user_super_admin_a = User(
            full_name="Super Admin Alpha",
            email="sa_alpha_tsr@test.com",
            phone="08091110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_b = User(
            full_name="Super Admin Beta",
            email="sa_beta_tsr@test.com",
            phone="08091110002",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_c = User(
            full_name="Super Admin Gamma",
            email="sa_gamma_tsr@test.com",
            phone="08091110004",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_inactive = User(
            full_name="Super Admin Inactive",
            email="sa_inactive_tsr@test.com",
            phone="08091110003",
            school_id=None,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add_all([
            cls.user_super_admin_a,
            cls.user_super_admin_b,
            cls.user_super_admin_c,
            cls.user_super_admin_inactive,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_super_admin_a.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_c.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_inactive.id, role_id=cls.role_super_admin.id, school_id=None),
        ])

        # Schools with valid owner-bound single-use access codes
        cls.school_alpha = create_test_school(
            owner_id=cls.user_super_admin_a.id,
            name="TSR Alpha School",
            email="alpha_tsr@test.com",
            phone="08092220001",
            address="1 Alpha Ave",
            is_active=True,
        )
        cls.school_alpha_inactive = create_test_school(
            owner_id=cls.user_super_admin_a.id,
            name="TSR Alpha Inactive School",
            email="alpha_inactive_tsr@test.com",
            phone="08092220002",
            address="2 Alpha Ave",
            is_active=False,
        )
        cls.school_beta = create_test_school(
            owner_id=cls.user_super_admin_b.id,
            name="TSR Beta School",
            email="beta_tsr@test.com",
            phone="08092220003",
            address="3 Beta Ave",
            is_active=True,
        )
        cls.school_beta_inactive = create_test_school(
            owner_id=cls.user_super_admin_b.id,
            name="TSR Beta Inactive School",
            email="beta_inactive_tsr@test.com",
            phone="08092220004",
            address="4 Beta Ave",
            is_active=False,
        )
        cls.school_third_party = create_test_school(
            owner_id=cls.user_super_admin_c.id,
            name="TSR Third-Party School",
            email="third_party_tsr@test.com",
            phone="08092220005",
            address="5 Gamma Ave",
            is_active=True,
        )

        # Principals
        cls.user_principal_alpha = User(
            full_name="Principal Alpha",
            email="principal_alpha_tsr@test.com",
            phone="08093330001",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_beta = User(
            full_name="Principal Beta",
            email="principal_beta_tsr@test.com",
            phone="08093330002",
            school_id=cls.school_beta.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_inactive_school = User(
            full_name="Principal Inactive School",
            email="principal_inact_tsr@test.com",
            phone="08093330003",
            school_id=cls.school_beta_inactive.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_no_school = User(
            full_name="User No School",
            email="no_school_tsr@test.com",
            phone="08093330004",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_principal_alpha,
            cls.user_principal_beta,
            cls.user_principal_inactive_school,
            cls.user_no_school,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_principal_alpha.id, role_id=cls.role_principal.id, school_id=cls.school_alpha.id),
            UserRole(user_id=cls.user_principal_beta.id, role_id=cls.role_principal.id, school_id=cls.school_beta.id),
            UserRole(user_id=cls.user_principal_inactive_school.id, role_id=cls.role_principal.id, school_id=cls.school_beta_inactive.id),
            UserRole(user_id=cls.user_no_school.id, role_id=cls.role_principal.id, school_id=None),
        ])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            event.remove(db.engine, "connect", cls._on_connect)
            event.remove(db.engine, "checkout", cls._on_checkout)
            db.session.rollback()
            db.session.remove()
            db.engine.dispose()
            raw_conn = psycopg.connect(cls.psycopg_conn_str)
            raw_conn.autocommit = True
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema_name} CASCADE;")
            raw_conn.close()
        except Exception as e:
            logger.error("Error tearing down isolated schema %s: %s", cls.schema_name, e)
        finally:
            cls.app_context.pop()

    # =========================================================================
    # resolve_calling_user() Validation Tests
    # =========================================================================

    def test_01_resolve_calling_user_validation(self):
        """Calling user resolution rejects None, inactive accounts, and nonexistent users."""
        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_calling_user(None)
        self.assertIn("Calling user is required", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_calling_user(self.user_super_admin_inactive)
        self.assertIn("User account is inactive", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_calling_user(9999999)
        self.assertIn("Calling user not found", str(ctx.exception))

    # =========================================================================
    # resolve_target_school() SUPER_ADMIN Strict Ownership Tests
    # =========================================================================

    def test_02_super_admin_resolve_target_school_owned_accepted(self):
        """Super Admin resolving an explicitly owned school succeeds."""
        resolved = TargetSchoolResolver.resolve_target_school(
            calling_user=self.user_super_admin_a,
            explicit_school_id=self.school_alpha.id,
        )
        self.assertEqual(resolved.id, self.school_alpha.id)
        self.assertEqual(resolved.owner_id, self.user_super_admin_a.id)

    def test_03_super_admin_resolve_target_school_other_super_admin_rejected(self):
        """Super Admin resolving another Super Admin's school raises PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_super_admin_a,
                explicit_school_id=self.school_beta.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_super_admin_b,
                explicit_school_id=self.school_alpha.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

    def test_04_super_admin_resolve_target_school_unowned_rejected(self):
        """Super Admin resolving an unowned (defensive owner_id=None) or third-party school raises PermissionError."""
        from types import SimpleNamespace
        from unittest.mock import patch

        unowned_stub = SimpleNamespace(
            id=999001,
            name="TSR Defensive Unowned School",
            owner_id=None,
            is_active=True,
        )
        orig_get = db.session.get

        def _fake_get(model, ident, *args, **kwargs):
            if model is School and ident == unowned_stub.id:
                return unowned_stub
            return orig_get(model, ident, *args, **kwargs)

        with patch.object(db.session, "get", side_effect=_fake_get):
            for sa in (self.user_super_admin_a, self.user_super_admin_b):
                with self.assertRaises(PermissionError) as ctx:
                    TargetSchoolResolver.resolve_target_school(
                        calling_user=sa,
                        explicit_school_id=unowned_stub.id,
                    )
                self.assertIn("do not own this school", str(ctx.exception))

        for sa in (self.user_super_admin_a, self.user_super_admin_b):
            with self.assertRaises(PermissionError) as ctx:
                TargetSchoolResolver.resolve_target_school(
                    calling_user=sa,
                    explicit_school_id=self.school_third_party.id,
                )
            self.assertIn("do not own this school", str(ctx.exception))

    def test_05_super_admin_resolve_target_school_inactive_owned_accepted(self):
        """Super Admin resolving an inactive school that they own succeeds without active-school restriction."""
        resolved = TargetSchoolResolver.resolve_target_school(
            calling_user=self.user_super_admin_a,
            explicit_school_id=self.school_alpha_inactive.id,
        )
        self.assertEqual(resolved.id, self.school_alpha_inactive.id)
        self.assertFalse(resolved.is_active)

    def test_06_super_admin_resolve_target_school_invalid_id_validation(self):
        """Super Admin omitting or supplying an invalid explicit school ID raises ValueError."""
        for invalid_id in [None, 0, -1, -999, True, False, "123", 1.5]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_target_school(
                    calling_user=self.user_super_admin_a,
                    explicit_school_id=invalid_id,
                )
            self.assertIn("Target school_id is required", str(ctx.exception))

        nonexistent_id = 9999999
        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_super_admin_a,
                explicit_school_id=nonexistent_id,
            )
        self.assertIn(f"School with ID {nonexistent_id} not found", str(ctx.exception))

    # =========================================================================
    # resolve_resource_school() SUPER_ADMIN Strict Ownership Tests
    # =========================================================================

    def test_07_super_admin_resolve_resource_school_owned_accepted(self):
        """Super Admin resolving a resource school they own succeeds."""
        resolved = TargetSchoolResolver.resolve_resource_school(
            calling_user=self.user_super_admin_a,
            resource_school_id=self.school_alpha.id,
        )
        self.assertEqual(resolved.id, self.school_alpha.id)
        self.assertEqual(resolved.owner_id, self.user_super_admin_a.id)

    def test_08_super_admin_resolve_resource_school_other_super_admin_rejected(self):
        """Super Admin resolving a resource school owned by another Super Admin raises PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_super_admin_a,
                resource_school_id=self.school_beta.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_super_admin_b,
                resource_school_id=self.school_alpha.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

    def test_09_super_admin_resolve_resource_school_unowned_rejected(self):
        """Super Admin resolving an unowned (defensive owner_id=None) or third-party resource school raises PermissionError."""
        from types import SimpleNamespace
        from unittest.mock import patch

        unowned_stub = SimpleNamespace(
            id=999002,
            name="TSR Defensive Unowned School",
            owner_id=None,
            is_active=True,
        )
        orig_get = db.session.get

        def _fake_get(model, ident, *args, **kwargs):
            if model is School and ident == unowned_stub.id:
                return unowned_stub
            return orig_get(model, ident, *args, **kwargs)

        with patch.object(db.session, "get", side_effect=_fake_get):
            for sa in (self.user_super_admin_a, self.user_super_admin_b):
                with self.assertRaises(PermissionError) as ctx:
                    TargetSchoolResolver.resolve_resource_school(
                        calling_user=sa,
                        resource_school_id=unowned_stub.id,
                    )
                self.assertIn("do not own this school", str(ctx.exception))

        for sa in (self.user_super_admin_a, self.user_super_admin_b):
            with self.assertRaises(PermissionError) as ctx:
                TargetSchoolResolver.resolve_resource_school(
                    calling_user=sa,
                    resource_school_id=self.school_third_party.id,
                )
            self.assertIn("do not own this school", str(ctx.exception))

    def test_10_super_admin_resolve_resource_school_inactive_owned_accepted(self):
        """Super Admin resolving an inactive resource school that they own succeeds without active-school restriction."""
        resolved = TargetSchoolResolver.resolve_resource_school(
            calling_user=self.user_super_admin_a,
            resource_school_id=self.school_alpha_inactive.id,
        )
        self.assertEqual(resolved.id, self.school_alpha_inactive.id)
        self.assertFalse(resolved.is_active)

    def test_11_super_admin_resolve_resource_school_invalid_id_validation(self):
        """Super Admin supplying an invalid or nonexistent resource school ID raises ValueError."""
        for invalid_id in [None, 0, -1, -999, True, False, "123", 1.5]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_resource_school(
                    calling_user=self.user_super_admin_a,
                    resource_school_id=invalid_id,
                )
            self.assertIn("Valid resource school ID is required", str(ctx.exception))

        nonexistent_id = 9999999
        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_super_admin_a,
                resource_school_id=nonexistent_id,
            )
        self.assertIn(f"School with ID {nonexistent_id} not found", str(ctx.exception))

    # =========================================================================
    # School-Bound User Tenant Isolation & Protection Tests
    # =========================================================================

    def test_12_school_bound_user_resolve_target_school_own_school(self):
        """School-bound user resolving own school (default or explicit) succeeds."""
        # Default (explicit_school_id=None)
        res_default = TargetSchoolResolver.resolve_target_school(
            calling_user=self.user_principal_alpha,
            explicit_school_id=None,
        )
        self.assertEqual(res_default.id, self.school_alpha.id)

        # Explicit matching ID
        res_explicit = TargetSchoolResolver.resolve_target_school(
            calling_user=self.user_principal_alpha,
            explicit_school_id=self.school_alpha.id,
        )
        self.assertEqual(res_explicit.id, self.school_alpha.id)

    def test_13_school_bound_user_resolve_target_school_cross_school_rejected(self):
        """School-bound user attempting to resolve another school raises PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_principal_alpha,
                explicit_school_id=self.school_beta.id,
            )
        self.assertIn("Cannot access or operate on another school", str(ctx.exception))

    def test_14_school_bound_user_resolve_target_school_inactive_rejected(self):
        """School-bound user whose school is deactivated raises PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_principal_inactive_school,
                explicit_school_id=self.school_beta_inactive.id,
            )
        self.assertIn("School is deactivated", str(ctx.exception))

    def test_15_school_bound_user_resolve_target_school_no_school_assigned(self):
        """Non-admin user without a school association raises PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_no_school,
                explicit_school_id=self.school_alpha.id,
            )
        self.assertIn("User is not associated with any school", str(ctx.exception))

    def test_16_school_bound_user_resolve_target_school_invalid_explicit_id(self):
        """School-bound user providing a boolean or non-integer explicit school ID raises ValueError."""
        for invalid_id in [True, False, "123", 1.5]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_target_school(
                    calling_user=self.user_principal_alpha,
                    explicit_school_id=invalid_id,
                )
            self.assertIn("Invalid school ID supplied", str(ctx.exception))

    def test_17_school_bound_user_resolve_resource_school(self):
        """School-bound user resolving resource school succeeds for own school, fails for other or deactivated school."""
        # Own school succeeds
        resolved = TargetSchoolResolver.resolve_resource_school(
            calling_user=self.user_principal_alpha,
            resource_school_id=self.school_alpha.id,
        )
        self.assertEqual(resolved.id, self.school_alpha.id)

        # Other school raises PermissionError
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_principal_alpha,
                resource_school_id=self.school_beta.id,
            )
        self.assertIn("User does not have permission to access resources from another school", str(ctx.exception))

        # Deactivated school raises PermissionError
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_principal_inactive_school,
                resource_school_id=self.school_beta_inactive.id,
            )
        self.assertIn("School is deactivated", str(ctx.exception))

    # =========================================================================
    # Isolation and Regression Checks
    # =========================================================================

    def test_18_isolation_and_ownership_invariance(self):
        """Failed ownership checks never mutate School data or reassign ownership."""
        db.session.expire_all()
        initial_owner_alpha = self.school_alpha.owner_id
        initial_owner_beta = self.school_beta.owner_id
        initial_owner_third_party = self.school_third_party.owner_id

        self.assertEqual(initial_owner_alpha, self.user_super_admin_a.id)
        self.assertEqual(initial_owner_beta, self.user_super_admin_b.id)
        self.assertEqual(initial_owner_third_party, self.user_super_admin_c.id)

        # 1. Super Admin A attempts to resolve School Beta (target and resource)
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_target_school(
                calling_user=self.user_super_admin_a,
                explicit_school_id=self.school_beta.id,
            )
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_resource_school(
                calling_user=self.user_super_admin_a,
                resource_school_id=self.school_beta.id,
            )

        # 2. Super Admin A & B attempt to resolve third-party school (target and resource)
        for sa in [self.user_super_admin_a, self.user_super_admin_b]:
            with self.assertRaises(PermissionError):
                TargetSchoolResolver.resolve_target_school(
                    calling_user=sa,
                    explicit_school_id=self.school_third_party.id,
                )
            with self.assertRaises(PermissionError):
                TargetSchoolResolver.resolve_resource_school(
                    calling_user=sa,
                    resource_school_id=self.school_third_party.id,
                )

        # 3. Verify ownership was never silently changed
        db.session.expire_all()
        reloaded_alpha = db.session.get(School, self.school_alpha.id)
        reloaded_beta = db.session.get(School, self.school_beta.id)
        reloaded_third = db.session.get(School, self.school_third_party.id)

        self.assertEqual(reloaded_alpha.owner_id, initial_owner_alpha)
        self.assertEqual(reloaded_beta.owner_id, initial_owner_beta)
        self.assertEqual(reloaded_third.owner_id, initial_owner_third_party)
        self.assertEqual(reloaded_third.name, "TSR Third-Party School")


if __name__ == "__main__":
    unittest.main()
