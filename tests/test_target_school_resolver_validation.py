import hashlib
import unittest
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.target_school_resolver import TargetSchoolResolver
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestTargetSchoolResolverValidation(unittest.TestCase):
    """
    PostgreSQL-backed regression tests for TargetSchoolResolver input validation,
    boolean/non-positive ID rejection, SUPER_ADMIN ownership checks, school-bound
    tenant isolation, and inactive user/school enforcement.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_tsr_val")

        cls.password_hash = generate_password_hash("SecureTSRPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        if not cls.role_super_admin or not cls.role_principal:
            raise RuntimeError("Required system roles are missing.")

        cls.sa_alpha = User(
            full_name="TSR Val SA Alpha",
            email="sa_alpha_tsrval@test.com",
            phone="08060000001",
            school_id=None,
            password_hash=cls.password_hash,
            is_active=True,
        )
        cls.sa_beta = User(
            full_name="TSR Val SA Beta",
            email="sa_beta_tsrval@test.com",
            phone="08060000002",
            school_id=None,
            password_hash=cls.password_hash,
            is_active=True,
        )
        cls.sa_inactive = User(
            full_name="TSR Val SA Inactive",
            email="sa_inact_tsrval@test.com",
            phone="08060000003",
            school_id=None,
            password_hash=cls.password_hash,
            is_active=False,
        )
        db.session.add_all([cls.sa_alpha, cls.sa_beta, cls.sa_inactive])
        db.session.flush()

        db.session.add_all(
            [
                UserRole(user_id=cls.sa_alpha.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.sa_beta.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.sa_inactive.id, role_id=cls.role_super_admin.id, school_id=None),
            ]
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_hash=hashlib.sha256(b"TSR_VAL_CODE_A").hexdigest(),
            code_prefix="ACX-TSRA",
            issuer_id=cls.sa_alpha.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_a_inact = SchoolAccessCode(
            code_hash=hashlib.sha256(b"TSR_VAL_CODE_AI").hexdigest(),
            code_prefix="ACX-TSRAI",
            issuer_id=cls.sa_alpha.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_hash=hashlib.sha256(b"TSR_VAL_CODE_B").hexdigest(),
            code_prefix="ACX-TSRB",
            issuer_id=cls.sa_beta.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b_inact = SchoolAccessCode(
            code_hash=hashlib.sha256(b"TSR_VAL_CODE_BI").hexdigest(),
            code_prefix="ACX-TSRBI",
            issuer_id=cls.sa_beta.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_a_inact, code_b, code_b_inact])
        db.session.flush()

        cls.school_alpha = School(
            name="TSR Val Alpha Active",
            email="alpha_tsrval@test.com",
            phone="08061110001",
            address="1 Alpha St",
            owner_id=cls.sa_alpha.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_alpha_inactive = School(
            name="TSR Val Alpha Inactive",
            email="alpha_inact_tsrval@test.com",
            phone="08061110002",
            address="2 Alpha St",
            owner_id=cls.sa_alpha.id,
            access_code_id=code_a_inact.id,
            is_active=False,
        )
        cls.school_beta = School(
            name="TSR Val Beta Active",
            email="beta_tsrval@test.com",
            phone="08061110003",
            address="3 Beta St",
            owner_id=cls.sa_beta.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        cls.school_beta_inactive = School(
            name="TSR Val Beta Inactive",
            email="beta_inact_tsrval@test.com",
            phone="08061110004",
            address="4 Beta St",
            owner_id=cls.sa_beta.id,
            access_code_id=code_b_inact.id,
            is_active=False,
        )
        db.session.add_all(
            [
                cls.school_alpha,
                cls.school_alpha_inactive,
                cls.school_beta,
                cls.school_beta_inactive,
            ]
        )
        db.session.flush()

        cls.principal_alpha = User(
            full_name="TSR Val Principal Alpha",
            email="p_alpha_tsrval@test.com",
            phone="08062220001",
            school_id=cls.school_alpha.id,
            password_hash=cls.password_hash,
            is_active=True,
        )
        cls.principal_beta_inactive = User(
            full_name="TSR Val Principal Beta InactiveSchool",
            email="p_betainact_tsrval@test.com",
            phone="08062220002",
            school_id=cls.school_beta_inactive.id,
            password_hash=cls.password_hash,
            is_active=True,
        )
        db.session.add_all([cls.principal_alpha, cls.principal_beta_inactive])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(
                    user_id=cls.principal_alpha.id,
                    role_id=cls.role_principal.id,
                    school_id=cls.school_alpha.id,
                ),
                UserRole(
                    user_id=cls.principal_beta_inactive.id,
                    role_id=cls.role_principal.id,
                    school_id=cls.school_beta_inactive.id,
                ),
            ]
        )
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def test_01_resolve_calling_user_rejects_booleans_zero_negative_and_invalid_types(self):
        """True/False, 0, negative ints, and non-int/non-User types never resolve a user."""
        with self.assertRaises(ValueError):
            TargetSchoolResolver.resolve_calling_user(None)

        # Ensure True is NEVER interpreted as User id=1
        for bad_user in [True, False, 0, -1, -999, "1", "", 1.5, [], {"id": 1}]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_calling_user(bad_user)
            self.assertIn("Valid calling user is required", str(ctx.exception))

        # Valid positive int and User work
        self.assertEqual(TargetSchoolResolver.resolve_calling_user(self.sa_alpha.id).id, self.sa_alpha.id)
        self.assertEqual(TargetSchoolResolver.resolve_calling_user(self.sa_alpha).id, self.sa_alpha.id)

        # Nonexistent positive integer
        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_calling_user(9999999)
        self.assertIn("Calling user not found", str(ctx.exception))

    def test_02_resolve_calling_user_rejects_inactive_users(self):
        """Inactive users are rejected whether passed as ORM object or positive int ID."""
        for candidate in (self.sa_inactive, self.sa_inactive.id):
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_calling_user(candidate)
            self.assertIn("User account is inactive", str(ctx.exception))

    def test_03_resolve_target_school_rejects_booleans_zero_and_negative_ids(self):
        """Both platform SUPER_ADMIN and school-bound callers reject bool, 0, negative, and invalid IDs."""
        # Platform SUPER_ADMIN (explicit_school_id required and must be positive int)
        for bad_sid in [None, True, False, 0, -1, -50, "1", 1.5]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_target_school(self.sa_alpha, explicit_school_id=bad_sid)
            self.assertIn("Target school_id is required", str(ctx.exception))

        # School-bound user (explicit_school_id None uses own school; invalid explicit ID raises ValueError)
        for bad_sid in [True, False, 0, -1, -50, "1", 1.5]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_target_school(self.principal_alpha, explicit_school_id=bad_sid)
            self.assertIn("Invalid school ID supplied", str(ctx.exception))

    def test_04_resolve_resource_school_rejects_booleans_zero_negative_and_invalid_ids(self):
        """resolve_resource_school requires a positive non-bool integer school ID."""
        for bad_sid in [None, True, False, 0, -1, -999, "1", 1.5, []]:
            with self.assertRaises(ValueError) as ctx:
                TargetSchoolResolver.resolve_resource_school(self.sa_alpha, bad_sid)
            self.assertIn("Valid resource school ID is required", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            TargetSchoolResolver.resolve_resource_school(self.sa_alpha, 9999999)
        self.assertIn("not found", str(ctx.exception))

    def test_05_super_admin_ownership_and_school_bound_tenant_isolation(self):
        """SUPER_ADMIN ownership checks and school-bound tenant/inactive-school rules remain intact."""
        # SUPER_ADMIN owns school_alpha (active and inactive)
        self.assertEqual(
            TargetSchoolResolver.resolve_target_school(self.sa_alpha, self.school_alpha.id).id,
            self.school_alpha.id,
        )
        self.assertEqual(
            TargetSchoolResolver.resolve_target_school(self.sa_alpha, self.school_alpha_inactive.id).id,
            self.school_alpha_inactive.id,
        )
        self.assertEqual(
            TargetSchoolResolver.resolve_resource_school(self.sa_alpha, self.school_alpha_inactive.id).id,
            self.school_alpha_inactive.id,
        )

        # SUPER_ADMIN cannot access another SUPER_ADMIN's school
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_target_school(self.sa_alpha, self.school_beta.id)
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_resource_school(self.sa_alpha, self.school_beta.id)

        # School-bound user succeeds for own active school (omitted or matching ID)
        self.assertEqual(
            TargetSchoolResolver.resolve_target_school(self.principal_alpha).id,
            self.school_alpha.id,
        )
        self.assertEqual(
            TargetSchoolResolver.resolve_target_school(self.principal_alpha, self.school_alpha.id).id,
            self.school_alpha.id,
        )
        self.assertEqual(
            TargetSchoolResolver.resolve_resource_school(self.principal_alpha, self.school_alpha.id).id,
            self.school_alpha.id,
        )

        # School-bound user rejected from another school
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_target_school(self.principal_alpha, self.school_beta.id)
        with self.assertRaises(PermissionError):
            TargetSchoolResolver.resolve_resource_school(self.principal_alpha, self.school_beta.id)

        # School-bound user rejected when their school is deactivated
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(self.principal_beta_inactive)
        self.assertIn("School is deactivated", str(ctx.exception))
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(
                self.principal_beta_inactive, self.school_beta_inactive.id
            )
        self.assertIn("School is deactivated", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
