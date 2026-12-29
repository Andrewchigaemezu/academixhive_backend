import hashlib
import unittest
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.auth.authorization_service import AuthorizationService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestAuthorizationServiceRoleScope(unittest.TestCase):
    """
    PostgreSQL-backed regression tests verifying strict platform vs school role-scope
    enforcement, SUPER_ADMIN (school_id IS NULL) requirements, cross-school isolation,
    role revocation, inactive-user handling, and boolean/invalid ID rejection across
    all AuthorizationService methods.
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_authz_scope")

        cls.password_hash = generate_password_hash("SecureAuthzPass123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all(
            [cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]
        ):
            raise RuntimeError("Required system roles are missing.")

        cls.platform_owner = User(
            full_name="Scope Platform Owner",
            email="platform_owner_authz_scope@test.com",
            phone="08070000001",
            school_id=None,
            password_hash=cls.password_hash,
            is_active=True,
        )
        db.session.add(cls.platform_owner)
        db.session.flush()
        db.session.add(
            UserRole(
                user_id=cls.platform_owner.id,
                role_id=cls.role_super_admin.id,
                school_id=None,
            )
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_hash=hashlib.sha256(b"AUTHZ_SCOPE_CODE_A").hexdigest(),
            code_prefix="ACX-AZSA",
            issuer_id=cls.platform_owner.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_hash=hashlib.sha256(b"AUTHZ_SCOPE_CODE_B").hexdigest(),
            code_prefix="ACX-AZSB",
            issuer_id=cls.platform_owner.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Authz Scope School Alpha",
            email="alpha_authz_scope@test.com",
            phone="08071110001",
            address="1 Scope Alpha Rd",
            owner_id=cls.platform_owner.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Authz Scope School Beta",
            email="beta_authz_scope@test.com",
            phone="08071110002",
            address="2 Scope Beta Rd",
            owner_id=cls.platform_owner.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _create_user(
        self,
        email_prefix: str,
        school_id=None,
        is_active: bool = True,
    ) -> User:
        user = User(
            full_name=f"User {email_prefix}",
            email=f"{email_prefix}_authz_scope@test.com",
            phone="08079990000",
            school_id=school_id,
            password_hash=self.password_hash,
            is_active=is_active,
        )
        db.session.add(user)
        db.session.commit()
        return user

    # -------------------------------------------------------------------------
    # 1. Genuine platform SUPER_ADMIN (school_id IS NULL)
    # -------------------------------------------------------------------------
    def test_01_genuine_platform_super_admin(self):
        """Universal SUPER_ADMIN with UserRole.school_id IS NULL works across all schools."""
        for user_arg in (self.platform_owner, self.platform_owner.id):
            self.assertTrue(AuthorizationService.is_super_admin(user_arg))
            self.assertTrue(AuthorizationService.has_permission(user_arg, "manage_school"))
            self.assertTrue(
                AuthorizationService.has_permission_for_school(
                    user_arg, "manage_school", self.school_a.id
                )
            )
            self.assertTrue(
                AuthorizationService.has_permission_for_school(
                    user_arg, "manage_school", self.school_b.id
                )
            )
            self.assertEqual(AuthorizationService.get_user_roles(user_arg), ["SUPER_ADMIN"])
            perms = AuthorizationService.get_user_permissions(user_arg)
            self.assertIn("manage_school", perms)
            self.assertIn("create_students", perms)
            self.assertNotIn("enter_scores", perms)

    # -------------------------------------------------------------------------
    # 2. School-scoped SUPER_ADMIN assignment
    # -------------------------------------------------------------------------
    def test_02_school_scoped_super_admin_cannot_grant_universal_privileges(self):
        """A SUPER_ADMIN UserRole bound to a school_id must never grant universal privileges."""
        # 2a. Platform user (school_id=None) given school-scoped SUPER_ADMIN for School A
        platform_bad = self._create_user("plat_scoped_sa", school_id=None)
        db.session.add(
            UserRole(
                user_id=platform_bad.id,
                role_id=self.role_super_admin.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(platform_bad))
        self.assertFalse(AuthorizationService.is_super_admin(platform_bad.id))
        self.assertFalse(AuthorizationService.has_permission(platform_bad, "manage_school"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                platform_bad, "manage_school", self.school_b.id
            )
        )
        self.assertEqual(AuthorizationService.get_user_roles(platform_bad), [])
        self.assertEqual(AuthorizationService.get_user_permissions(platform_bad), [])

        # 2b. Tenant user belonging to School B given school-scoped SUPER_ADMIN for School A
        tenant_b = self._create_user("tenant_b_scoped_sa", school_id=self.school_b.id)
        db.session.add(
            UserRole(
                user_id=tenant_b.id,
                role_id=self.role_teacher.id,
                school_id=self.school_b.id,
            )
        )
        db.session.add(
            UserRole(
                user_id=tenant_b.id,
                role_id=self.role_super_admin.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(tenant_b))
        self.assertFalse(AuthorizationService.has_permission(tenant_b, "manage_school"))
        self.assertTrue(AuthorizationService.has_permission(tenant_b, "enter_scores"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                tenant_b, "manage_school", self.school_b.id
            )
        )
        self.assertEqual(AuthorizationService.get_user_roles(tenant_b), ["TEACHER"])
        perms_b = AuthorizationService.get_user_permissions(tenant_b)
        self.assertIn("enter_scores", perms_b)
        self.assertNotIn("manage_school", perms_b)

    # -------------------------------------------------------------------------
    # 3. Ordinary school-scoped role
    # -------------------------------------------------------------------------
    def test_03_ordinary_school_scoped_role(self):
        """Ordinary tenant roles apply only to their assigned school."""
        principal_a = self._create_user("principal_a_ord", school_id=self.school_a.id)
        db.session.add(
            UserRole(
                user_id=principal_a.id,
                role_id=self.role_principal.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(principal_a))
        self.assertTrue(AuthorizationService.has_permission(principal_a, "publish_results"))
        self.assertTrue(
            AuthorizationService.has_permission_for_school(
                principal_a, "publish_results", self.school_a.id
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                principal_a, "publish_results", self.school_b.id
            )
        )
        self.assertEqual(AuthorizationService.get_user_roles(principal_a), ["PRINCIPAL"])

    # -------------------------------------------------------------------------
    # 4, 6 & 7. Multi-school assignments + role/permission retrieval across scopes
    # -------------------------------------------------------------------------
    def test_04_multi_school_assignments_and_authoritative_scope_isolation(self):
        """
        A user with TEACHER in School A and PRINCIPAL in School B only hydrates/evaluates
        their authoritative User.school_id (School A) in get_user_roles, get_user_permissions,
        and has_permission, while has_permission_for_school enforces the requested school.
        """
        multi_user = self._create_user("multi_school_user", school_id=self.school_a.id)
        db.session.add_all(
            [
                UserRole(
                    user_id=multi_user.id,
                    role_id=self.role_teacher.id,
                    school_id=self.school_a.id,
                ),
                UserRole(
                    user_id=multi_user.id,
                    role_id=self.role_principal.id,
                    school_id=self.school_b.id,
                ),
            ]
        )
        db.session.commit()

        # Authoritative context (School A = TEACHER) excludes School B PRINCIPAL
        self.assertFalse(AuthorizationService.is_super_admin(multi_user))
        self.assertEqual(AuthorizationService.get_user_roles(multi_user), ["TEACHER"])
        perms = AuthorizationService.get_user_permissions(multi_user)
        self.assertIn("enter_scores", perms)
        self.assertNotIn("publish_results", perms)

        # has_permission() matches get_user_permissions() authoritative scope
        self.assertTrue(AuthorizationService.has_permission(multi_user, "enter_scores"))
        self.assertFalse(AuthorizationService.has_permission(multi_user, "publish_results"))

        # Explicit school checks remain isolated per school_id
        self.assertTrue(
            AuthorizationService.has_permission_for_school(
                multi_user, "enter_scores", self.school_a.id
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                multi_user, "publish_results", self.school_a.id
            )
        )
        self.assertTrue(
            AuthorizationService.has_permission_for_school(
                multi_user, "publish_results", self.school_b.id
            )
        )

    # -------------------------------------------------------------------------
    # 5. Platform user with no platform SUPER_ADMIN assignment
    # -------------------------------------------------------------------------
    def test_05_platform_user_without_super_admin_assignment(self):
        """A platform user (school_id=None) with no platform SUPER_ADMIN assignment has no privileges."""
        plain_platform_user = self._create_user("plain_platform", school_id=None)
        self.assertFalse(AuthorizationService.is_super_admin(plain_platform_user))
        self.assertFalse(AuthorizationService.has_permission(plain_platform_user, "manage_school"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                plain_platform_user, "manage_school", self.school_a.id
            )
        )
        self.assertEqual(AuthorizationService.get_user_roles(plain_platform_user), [])
        self.assertEqual(AuthorizationService.get_user_permissions(plain_platform_user), [])

    # -------------------------------------------------------------------------
    # 8. Revocation of platform SUPER_ADMIN assignment
    # -------------------------------------------------------------------------
    def test_06_revocation_of_platform_super_admin_assignment(self):
        """
        Revoking the platform-scoped (school_id=None) SUPER_ADMIN UserRole immediately
        removes universal privileges across AuthorizationService and SchoolService,
        even if a stale school-scoped SUPER_ADMIN UserRole exists.
        """
        sa2 = self._create_user("revocable_plat_sa", school_id=None)
        plat_role = UserRole(
            user_id=sa2.id,
            role_id=self.role_super_admin.id,
            school_id=None,
        )
        stale_scoped_role = UserRole(
            user_id=sa2.id,
            role_id=self.role_super_admin.id,
            school_id=self.school_a.id,
        )
        db.session.add_all([plat_role, stale_scoped_role])
        db.session.flush()

        code_rev = SchoolAccessCode(
            code_hash=hashlib.sha256(b"AUTHZ_REV_CODE").hexdigest(),
            code_prefix="ACX-AZREV",
            issuer_id=sa2.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(code_rev)
        db.session.flush()

        owned_school = School(
            name="Authz Revocable Owned School",
            email="rev_owned_authz@test.com",
            phone="08078880001",
            address="9 Revocation Way",
            owner_id=sa2.id,
            access_code_id=code_rev.id,
            is_active=True,
        )
        db.session.add(owned_school)
        db.session.commit()

        self.assertTrue(AuthorizationService.is_super_admin(sa2))

        # Revoke ONLY the platform-scoped UserRole (leave school-scoped row intact)
        db.session.delete(plat_role)
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(sa2))
        self.assertFalse(AuthorizationService.has_permission(sa2, "manage_school"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                sa2, "manage_school", self.school_b.id
            )
        )
        self.assertEqual(AuthorizationService.get_user_roles(sa2), [])
        self.assertEqual(AuthorizationService.get_user_permissions(sa2), [])

        with self.assertRaises(PermissionError):
            SchoolService.deactivate_school(sa2, owned_school.id)

        # Clean up test school/code in isolated schema
        db.session.delete(stale_scoped_role)
        db.session.delete(owned_school)
        db.session.delete(code_rev)
        db.session.commit()

    # -------------------------------------------------------------------------
    # 9. Inactive users
    # -------------------------------------------------------------------------
    def test_07_inactive_user_rejected_even_from_stale_orm_or_id(self):
        """Inactive users return False / [] across all AuthorizationService methods."""
        inactive_sa = self._create_user("inactive_sa", school_id=None, is_active=True)
        db.session.add(
            UserRole(
                user_id=inactive_sa.id,
                role_id=self.role_super_admin.id,
                school_id=None,
            )
        )
        db.session.commit()

        # Simulate stale ORM copy while DB flips is_active=False
        stale_copy = User(
            id=inactive_sa.id,
            full_name=inactive_sa.full_name,
            email=inactive_sa.email,
            phone=inactive_sa.phone,
            school_id=None,
            password_hash=inactive_sa.password_hash,
            is_active=True,
        )
        User.query.filter_by(id=inactive_sa.id).update(
            {"is_active": False}, synchronize_session=False
        )
        db.session.commit()
        db.session.refresh(inactive_sa)

        for candidate in (inactive_sa, inactive_sa.id, stale_copy):
            self.assertFalse(AuthorizationService.is_super_admin(candidate))
            self.assertFalse(AuthorizationService.has_permission(candidate, "manage_school"))
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    candidate, "manage_school", self.school_a.id
                )
            )
            self.assertEqual(AuthorizationService.get_user_roles(candidate), [])
            self.assertEqual(AuthorizationService.get_user_permissions(candidate), [])

    # -------------------------------------------------------------------------
    # 10. Invalid IDs and boolean inputs
    # -------------------------------------------------------------------------
    def test_08_invalid_ids_boolean_inputs_and_invalid_permissions_rejected(self):
        """Booleans, non-positive integers, non-ints, unsaved users, and empty permission names fail safely."""
        # User argument checks (specifically ensure True never maps to User id=1)
        unsaved_user = User(
            full_name="Unsaved",
            email="unsaved_authz@test.com",
            password_hash=self.password_hash,
            is_active=True,
        )
        invalid_users = [None, True, False, 0, -1, -999, "1", 1.5, [], unsaved_user]
        for bad_user in invalid_users:
            self.assertFalse(AuthorizationService.is_super_admin(bad_user))
            self.assertFalse(AuthorizationService.has_permission(bad_user, "manage_school"))
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    bad_user, "manage_school", self.school_a.id
                )
            )
            self.assertEqual(AuthorizationService.get_user_roles(bad_user), [])
            self.assertEqual(AuthorizationService.get_user_permissions(bad_user), [])

        # School ID checks (specifically ensure True never maps to School id=1)
        principal_a = self._create_user("principal_invalid_sid", school_id=self.school_a.id)
        db.session.add(
            UserRole(
                user_id=principal_a.id,
                role_id=self.role_principal.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        invalid_schools = [None, True, False, 0, -1, -42, "1", 1.5, []]
        for bad_school in invalid_schools:
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    principal_a, "publish_results", bad_school
                )
            )
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    self.platform_owner, "manage_school", bad_school
                )
            )

        # Invalid permission names
        invalid_perms = [None, "", "   ", True, False, 123, []]
        for bad_perm in invalid_perms:
            self.assertFalse(AuthorizationService.has_permission(self.platform_owner, bad_perm))
            self.assertFalse(
                AuthorizationService.has_permission_for_school(
                    self.platform_owner, bad_perm, self.school_a.id
                )
            )

    # -------------------------------------------------------------------------
    # 11. Same-school SUPER_ADMIN & NULL-scoped non-SUPER_ADMIN rejection
    # -------------------------------------------------------------------------
    def test_09_same_school_super_admin_and_null_scoped_non_super_admin_excluded(self):
        """
        - A tenant user with User.school_id == school_a.id and a malformed UserRole
          (SUPER_ADMIN, school_id == school_a.id) must not be treated as SUPER_ADMIN,
          must have SUPER_ADMIN excluded from get_user_roles(), and must not gain
          SUPER_ADMIN permissions via has_permission_for_school().
        - Valid school-scoped TEACHER/ICT_ADMIN/PRINCIPAL roles on that tenant remain intact.
        - A platform user (school_id=None) with a non-SUPER_ADMIN NULL-scoped assignment
          must not gain roles or permissions.
        """
        tenant_same_school_sa = self._create_user(
            "tenant_same_school_sa", school_id=self.school_a.id
        )
        db.session.add(
            UserRole(
                user_id=tenant_same_school_sa.id,
                role_id=self.role_super_admin.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(tenant_same_school_sa))
        self.assertEqual(AuthorizationService.get_user_roles(tenant_same_school_sa), [])
        self.assertEqual(AuthorizationService.get_user_permissions(tenant_same_school_sa), [])
        self.assertFalse(AuthorizationService.has_permission(tenant_same_school_sa, "manage_school"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                tenant_same_school_sa, "manage_school", self.school_a.id
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                tenant_same_school_sa, "create_users", self.school_a.id
            )
        )

        # Adding a valid school-scoped TEACHER role retains only TEACHER permissions
        db.session.add(
            UserRole(
                user_id=tenant_same_school_sa.id,
                role_id=self.role_teacher.id,
                school_id=self.school_a.id,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(tenant_same_school_sa))
        self.assertEqual(AuthorizationService.get_user_roles(tenant_same_school_sa), ["TEACHER"])
        perms = AuthorizationService.get_user_permissions(tenant_same_school_sa)
        self.assertIn("enter_scores", perms)
        self.assertNotIn("manage_school", perms)
        self.assertTrue(
            AuthorizationService.has_permission_for_school(
                tenant_same_school_sa, "enter_scores", self.school_a.id
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                tenant_same_school_sa, "manage_school", self.school_a.id
            )
        )
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                tenant_same_school_sa, "create_users", self.school_a.id
            )
        )

        # Valid ICT_ADMIN & PRINCIPAL continue retaining their normal permissions
        ict_a = self._create_user("valid_ict_a", school_id=self.school_a.id)
        principal_a = self._create_user("valid_principal_a", school_id=self.school_a.id)
        db.session.add_all(
            [
                UserRole(user_id=ict_a.id, role_id=self.role_ict_admin.id, school_id=self.school_a.id),
                UserRole(user_id=principal_a.id, role_id=self.role_principal.id, school_id=self.school_a.id),
            ]
        )
        db.session.commit()
        self.assertEqual(AuthorizationService.get_user_roles(ict_a), ["ICT_ADMIN"])
        self.assertTrue(
            AuthorizationService.has_permission_for_school(ict_a, "create_users", self.school_a.id)
        )
        self.assertEqual(AuthorizationService.get_user_roles(principal_a), ["PRINCIPAL"])
        self.assertTrue(
            AuthorizationService.has_permission_for_school(principal_a, "create_users", self.school_a.id)
        )

        # Platform user (school_id=None) with malformed NULL-scoped PRINCIPAL UserRole
        plat_bad_non_sa = self._create_user("plat_null_principal", school_id=None)
        db.session.add(
            UserRole(
                user_id=plat_bad_non_sa.id,
                role_id=self.role_principal.id,
                school_id=None,
            )
        )
        db.session.commit()

        self.assertFalse(AuthorizationService.is_super_admin(plat_bad_non_sa))
        self.assertEqual(AuthorizationService.get_user_roles(plat_bad_non_sa), [])
        self.assertEqual(AuthorizationService.get_user_permissions(plat_bad_non_sa), [])
        self.assertFalse(AuthorizationService.has_permission(plat_bad_non_sa, "publish_results"))
        self.assertFalse(
            AuthorizationService.has_permission_for_school(
                plat_bad_non_sa, "publish_results", self.school_a.id
            )
        )


if __name__ == "__main__":
    unittest.main()
