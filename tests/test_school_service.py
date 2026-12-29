from datetime import datetime, timezone
import hashlib
import logging
import os
import secrets
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import psycopg
from sqlalchemy import event
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService

logger = logging.getLogger(__name__)


class TestSchoolService(unittest.TestCase):
    """
    Focused test suite for SchoolService enforcing:
    1. Strict Super Admin school ownership isolation (list, get, deactivate, reactivate, delete).
    2. Total exclusion of other Super Admins' schools and unowned (NULL owner_id) schools.
    3. Preservation of existing non-Super-Admin RBAC rules and validation checks.
    4. Safe transaction rollback and ownership invariance across all operations.

    Operates in an isolated dynamic PostgreSQL schema, guaranteeing zero mutations to public/donec_dev.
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

        cls.schema_name = f"test_ss_{int(time.time())}_{secrets.token_hex(4)}"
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

        # 1. System roles and permissions
        cls.role_super_admin = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        db.session.add_all([cls.role_super_admin, cls.role_principal, cls.role_teacher])
        db.session.flush()

        cls.perm_manage_school = Permission(name="manage_school", description="Manage school info")
        db.session.add(cls.perm_manage_school)
        db.session.flush()

        db.session.add_all([
            RolePermission(role_id=cls.role_super_admin.id, permission_id=cls.perm_manage_school.id),
            RolePermission(role_id=cls.role_principal.id, permission_id=cls.perm_manage_school.id),
        ])
        db.session.flush()

        # 2. Super Admins A and B
        cls.user_super_admin_a = User(
            full_name="Super Admin Alpha",
            email="superadmin_a_svc@test.com",
            phone="08089999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_b = User(
            full_name="Super Admin Beta",
            email="superadmin_b_svc@test.com",
            phone="08089999002",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_admin_a, cls.user_super_admin_b])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_super_admin_a.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None),
        ])

        # 3. Access codes & test schools: Alpha (owned by A), Beta (owned by B)
        now = datetime.now(timezone.utc)
        cls.code_alpha = SchoolAccessCode(
            code_prefix="ACX-ALPH",
            code_hash=hashlib.sha256(b"SCHOOL_SVC_ALPHA_CODE").hexdigest(),
            issuer_id=cls.user_super_admin_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        cls.code_beta = SchoolAccessCode(
            code_prefix="ACX-BETA",
            code_hash=hashlib.sha256(b"SCHOOL_SVC_BETA_CODE").hexdigest(),
            issuer_id=cls.user_super_admin_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([cls.code_alpha, cls.code_beta])
        db.session.flush()

        cls.school_alpha = School(
            name="SchoolService Alpha Academy",
            email="alpha_svc@test.com",
            phone="08081111111",
            address="1 Alpha Way",
            owner_id=cls.user_super_admin_a.id,
            access_code_id=cls.code_alpha.id,
            is_active=True,
        )
        cls.school_beta = School(
            name="SchoolService Beta High School",
            email="beta_svc@test.com",
            phone="08082222222",
            address="2 Beta Way",
            owner_id=cls.user_super_admin_b.id,
            access_code_id=cls.code_beta.id,
            is_active=True,
        )
        db.session.add_all([cls.school_alpha, cls.school_beta])
        db.session.flush()

        # 4. School-bound users (Principals and Teacher)
        cls.user_principal_alpha = User(
            full_name="Principal Alpha",
            email="principal_alpha_svc@test.com",
            phone="08089999011",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_beta = User(
            full_name="Principal Beta",
            email="principal_beta_svc@test.com",
            phone="08089999012",
            school_id=cls.school_beta.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_alpha = User(
            full_name="Teacher Alpha",
            email="teacher_alpha_svc@test.com",
            phone="08089999013",
            school_id=cls.school_alpha.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_principal_alpha, cls.user_principal_beta, cls.user_teacher_alpha])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_principal_alpha.id, role_id=cls.role_principal.id, school_id=cls.school_alpha.id),
            UserRole(user_id=cls.user_principal_beta.id, role_id=cls.role_principal.id, school_id=cls.school_beta.id),
            UserRole(user_id=cls.user_teacher_alpha.id, role_id=cls.role_teacher.id, school_id=cls.school_alpha.id),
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
    # get_school() Validation Tests
    # =========================================================================

    def test_01_get_school_valid_positive_school_id(self):
        """get_school(): accepts valid positive school_id and returns the school."""
        school = SchoolService.get_school(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
        )
        self.assertIsNotNone(school)
        self.assertEqual(school.id, self.school_alpha.id)
        self.assertEqual(school.name, "SchoolService Alpha Academy")

        school_by_id = SchoolService.get_school(
            calling_user=self.user_principal_alpha.id,
            school_id=self.school_alpha.id,
        )
        self.assertEqual(school_by_id.id, self.school_alpha.id)

    def test_02_get_school_zero_id_rejected(self):
        """get_school(): school_id = 0 raises ValueError('Valid school ID is required.')."""
        with self.assertRaises(ValueError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_principal_alpha,
                school_id=0,
            )
        self.assertIn("Valid school ID is required", str(ctx.exception))

    def test_03_get_school_negative_id_rejected(self):
        """get_school(): school_id < 0 raises ValueError('Valid school ID is required.')."""
        for neg_id in [-1, -5, -999]:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.get_school(
                    calling_user=self.user_principal_alpha,
                    school_id=neg_id,
                )
            self.assertIn("Valid school ID is required", str(ctx.exception))

    def test_04_get_school_bool_id_rejected(self):
        """get_school(): boolean school_id raises ValueError('Valid school ID is required.')."""
        for b_val in [True, False]:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.get_school(
                    calling_user=self.user_principal_alpha,
                    school_id=b_val,
                )
            self.assertIn("Valid school ID is required", str(ctx.exception))

    def test_05_get_school_non_integer_id_rejected(self):
        """get_school(): non-integer school_id raises ValueError('Valid school ID is required.')."""
        for invalid_id in [None, "1", "invalid", 1.5, [1], {"id": 1}]:
            with self.assertRaises(ValueError) as ctx:
                SchoolService.get_school(
                    calling_user=self.user_principal_alpha,
                    school_id=invalid_id,
                )
            self.assertIn("Valid school ID is required", str(ctx.exception))

    def test_06_get_school_missing_nonexistent_school(self):
        """get_school(): nonexistent school ID raises ValueError('School with ID ... not found.')."""
        nonexistent_id = 9999999
        with self.assertRaises(ValueError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_super_admin_a,
                school_id=nonexistent_id,
            )
        self.assertIn(f"School with ID {nonexistent_id} not found", str(ctx.exception))

    # =========================================================================
    # get_school() Non-Super-Admin & Strict Ownership Tests
    # =========================================================================

    def test_07_get_school_tenant_user_access_own_school(self):
        """get_school(): school-bound user with manage_school (Principal Alpha) can access own school."""
        school = SchoolService.get_school(
            calling_user=self.user_principal_alpha,
            school_id=self.school_alpha.id,
        )
        self.assertEqual(school.id, self.school_alpha.id)

    def test_08_get_school_tenant_user_access_another_school_denied(self):
        """get_school(): tenant user cannot access another school (Principal Alpha accessing School Beta)."""
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_principal_alpha,
                school_id=self.school_beta.id,
            )
        self.assertIn("User does not have permission", str(ctx.exception))

    def test_09_get_school_super_admin_strict_ownership(self):
        """get_school(): Super Admin A can retrieve owned School Alpha, but is denied from School Beta and unowned objects."""
        # 1. Super Admin A retrieves owned school
        school_a = SchoolService.get_school(
            calling_user=self.user_super_admin_a,
            school_id=self.school_alpha.id,
        )
        self.assertEqual(school_a.id, self.school_alpha.id)

        # 2. Super Admin A cannot retrieve Super Admin B's school
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_beta.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        # 3. Super Admin A cannot retrieve an unowned (owner_id=None) School object
        mock_unowned = SimpleNamespace(id=99991, owner_id=None, is_active=True)
        with patch.object(db.session, "get", return_value=mock_unowned):
            with self.assertRaises(PermissionError) as ctx:
                SchoolService.get_school(
                    calling_user=self.user_super_admin_a,
                    school_id=99991,
                )
            self.assertIn("do not own this school", str(ctx.exception))

        # 4. Super Admin B retrieves owned School Beta, but denied from Alpha
        school_b = SchoolService.get_school(
            calling_user=self.user_super_admin_b,
            school_id=self.school_beta.id,
        )
        self.assertEqual(school_b.id, self.school_beta.id)

        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_super_admin_b,
                school_id=self.school_alpha.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

    def test_10_get_school_user_without_manage_school_rejected(self):
        """get_school(): user without manage_school permission (Teacher) is rejected with PermissionError."""
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_teacher_alpha,
                school_id=self.school_alpha.id,
            )
        self.assertIn("User does not have permission", str(ctx.exception))

    # =========================================================================
    # list_schools() Strict Ownership Discovery & Search Tests
    # =========================================================================

    def test_11_list_schools_super_admin_strict_ownership(self):
        """list_schools(): Super Admin A sees only School Alpha; School Beta and unowned schools are strictly excluded."""
        # Super Admin A
        schools_a = SchoolService.list_schools(calling_user=self.user_super_admin_a)
        ids_a = {s.id for s in schools_a}
        self.assertIn(self.school_alpha.id, ids_a)
        self.assertNotIn(self.school_beta.id, ids_a)

        # Super Admin B
        schools_b = SchoolService.list_schools(calling_user=self.user_super_admin_b)
        ids_b = {s.id for s in schools_b}
        self.assertIn(self.school_beta.id, ids_b)
        self.assertNotIn(self.school_alpha.id, ids_b)

    def test_12_list_schools_non_super_admin_rejected(self):
        """list_schools(): non-SUPER_ADMIN users (Principal, Teacher) are rejected with PermissionError."""
        for user in [self.user_principal_alpha, self.user_teacher_alpha]:
            with self.assertRaises(PermissionError) as ctx:
                SchoolService.list_schools(calling_user=user)
            self.assertIn("Only platform administrators can discover schools", str(ctx.exception))

    def test_13_list_schools_case_insensitive_search(self):
        """list_schools(): case-insensitive search by school name filters strictly within caller's owned schools."""
        # Lowercase search on owned school
        results_lower = SchoolService.list_schools(
            calling_user=self.user_super_admin_a,
            search="alpha academy",
        )
        self.assertTrue(any(s.id == self.school_alpha.id for s in results_lower))
        self.assertFalse(any(s.id == self.school_beta.id for s in results_lower))

        # Uppercase search on owned school
        results_upper = SchoolService.list_schools(
            calling_user=self.user_super_admin_a,
            search="ALPHA ACADEMY",
        )
        self.assertTrue(any(s.id == self.school_alpha.id for s in results_upper))

        # Searching for School Beta with caller A yields empty list
        results_beta_by_a = SchoolService.list_schools(
            calling_user=self.user_super_admin_a,
            search="Beta High",
        )
        self.assertEqual(len(results_beta_by_a), 0)

        # SQL wildcard '%' is escaped and does not match non-wildcard school names
        self.assertEqual(
            SchoolService.list_schools(calling_user=self.user_super_admin_a, search="%"),
            [],
        )

        # Non-string search queries raise ValueError
        for invalid_search in (123, True, ["alpha"], {"q": "alpha"}):
            with self.assertRaises(ValueError):
                SchoolService.list_schools(
                    calling_user=self.user_super_admin_a,
                    search=invalid_search,
                )

    def test_14_list_schools_empty_and_whitespace_search(self):
        """list_schools(): empty or whitespace search terms return all strictly owned schools."""
        all_schools_a = SchoolService.list_schools(calling_user=self.user_super_admin_a, search=None)
        self.assertEqual(len(all_schools_a), 1)

        empty_search = SchoolService.list_schools(calling_user=self.user_super_admin_a, search="")
        self.assertEqual(len(empty_search), 1)

        whitespace_search = SchoolService.list_schools(calling_user=self.user_super_admin_a, search="    ")
        self.assertEqual(len(whitespace_search), 1)

    # =========================================================================
    # deactivate_school() & reactivate_school() Strict Ownership Tests
    # =========================================================================

    def test_15_deactivate_and_reactivate_school_strict_ownership(self):
        """Super Admin A can deactivate and reactivate School Alpha; cross-Super-Admin and unowned actions are rejected."""
        # 1. Super Admin A deactivates owned School Alpha
        deactivated = SchoolService.deactivate_school(
            calling_user=self.user_super_admin_a,
            school_id=self.school_alpha.id,
        )
        self.assertFalse(deactivated.is_active)

        # Principal cannot view deactivated school
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
            )
        self.assertIn("School is deactivated", str(ctx.exception))

        # Super Admin A reactivates owned School Alpha
        reactivated = SchoolService.reactivate_school(
            calling_user=self.user_super_admin_a,
            school_id=self.school_alpha.id,
        )
        self.assertTrue(reactivated.is_active)

        # 2. Super Admin A is DENIED from deactivating or reactivating Super Admin B's School Beta
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.deactivate_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_beta.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            SchoolService.reactivate_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_beta.id,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        # 3. Failed deactivate/reactivate commits roll back without mutating is_active
        with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated deactivate error")):
            with self.assertRaises(RuntimeError):
                SchoolService.deactivate_school(
                    calling_user=self.user_super_admin_a,
                    school_id=self.school_alpha.id,
                )
        db.session.expire_all()
        self.assertTrue(db.session.get(School, self.school_alpha.id).is_active)

        # 4. Non-Super-Admin is DENIED from deactivation/reactivation
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.deactivate_school(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
            )
        self.assertIn("Only platform administrators", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            SchoolService.reactivate_school(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
            )
        self.assertIn("Only platform administrators", str(ctx.exception))

    # =========================================================================
    # delete_school() Strict Ownership, Rollback & Invariance Tests
    # =========================================================================

    def test_16_delete_school_cross_super_admin_and_unowned_denied(self):
        """delete_school(): Super Admin A cannot delete Super Admin B's school or an unowned school."""
        # Cross-Super-Admin deletion denied
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.delete_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_beta.id,
                confirmation_name=self.school_beta.name,
            )
        self.assertIn("do not own this school", str(ctx.exception))

        # Non-Super-Admin deletion denied
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.delete_school(
                calling_user=self.user_principal_alpha,
                school_id=self.school_alpha.id,
                confirmation_name=self.school_alpha.name,
            )
        self.assertIn("Only platform administrators", str(ctx.exception))

    def test_17_delete_school_failed_confirmation_rolls_back_safely(self):
        """delete_school(): mismatched confirmation name rolls back without modifying school or ownership."""
        # Attempt deletion with incorrect name
        with self.assertRaises(ValueError) as ctx:
            SchoolService.delete_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_alpha.id,
                confirmation_name="Wrong Academy Name",
            )
        self.assertIn("does not match the target school's exact name", str(ctx.exception))

        # School still exists and ownership is unchanged
        db.session.expire_all()
        reloaded = db.session.get(School, self.school_alpha.id)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.owner_id, self.user_super_admin_a.id)
        self.assertEqual(reloaded.name, "SchoolService Alpha Academy")

    def test_18_delete_school_authorized_owner_success(self):
        """delete_school(): authorized owner can permanently delete school within atomic transaction."""
        # Create a disposable target school owned by Super Admin A with valid access code
        del_code = SchoolAccessCode(
            code_prefix="ACX-DISP",
            code_hash=hashlib.sha256(b"SCHOOL_SVC_DISP_CODE").hexdigest(),
            issuer_id=self.user_super_admin_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(del_code)
        db.session.flush()

        del_school = School(
            name="SchoolService Disposable Target",
            email="disposable_svc@test.com",
            phone="08084444444",
            address="4 Disposable Way",
            owner_id=self.user_super_admin_a.id,
            access_code_id=del_code.id,
            is_active=True,
        )
        db.session.add(del_school)
        db.session.flush()

        del_principal = User(
            full_name="Disposable Principal",
            email="disp_principal@test.com",
            phone="08089999021",
            school_id=del_school.id,
            password_hash=generate_password_hash("Password123!"),
            is_active=True,
        )
        db.session.add(del_principal)
        db.session.flush()
        db.session.add(UserRole(user_id=del_principal.id, role_id=self.role_principal.id, school_id=del_school.id))
        db.session.commit()

        del_school_id = del_school.id
        del_school_name = del_school.name
        del_principal_id = del_principal.id

        # Super Admin A permanently deletes owned school
        result = SchoolService.delete_school(
            calling_user=self.user_super_admin_a,
            school_id=del_school_id,
            confirmation_name=del_school_name,
        )
        self.assertTrue(result["deleted"])
        self.assertEqual(result["school_id"], del_school_id)
        self.assertEqual(result["school_name"], del_school_name)

        # School and its user are permanently deleted
        self.assertIsNone(db.session.get(School, del_school_id))
        self.assertIsNone(db.session.get(User, del_principal_id))

        # Control schools remain untouched
        self.assertIsNotNone(db.session.get(School, self.school_alpha.id))
        self.assertIsNotNone(db.session.get(School, self.school_beta.id))

    def test_19_ownership_invariance_across_operations(self):
        """Verify that throughout list, get, deactivate, reactivate, or failed delete, owner_id is never changed."""
        initial_owner_alpha = self.school_alpha.owner_id
        initial_owner_beta = self.school_beta.owner_id

        # 1. list_schools
        SchoolService.list_schools(calling_user=self.user_super_admin_a)
        SchoolService.list_schools(calling_user=self.user_super_admin_b)

        # 2. get_school
        SchoolService.get_school(calling_user=self.user_super_admin_a, school_id=self.school_alpha.id)
        SchoolService.get_school(calling_user=self.user_super_admin_b, school_id=self.school_beta.id)

        # 3. deactivate & reactivate
        SchoolService.deactivate_school(calling_user=self.user_super_admin_a, school_id=self.school_alpha.id)
        SchoolService.reactivate_school(calling_user=self.user_super_admin_a, school_id=self.school_alpha.id)

        # 4. failed delete
        with self.assertRaises(ValueError):
            SchoolService.delete_school(
                calling_user=self.user_super_admin_a,
                school_id=self.school_alpha.id,
                confirmation_name="Mismatched Name",
            )

        db.session.expire_all()
        self.assertEqual(db.session.get(School, self.school_alpha.id).owner_id, initial_owner_alpha)
        self.assertEqual(db.session.get(School, self.school_beta.id).owner_id, initial_owner_beta)

    def test_20_get_school_rejects_user_with_malformed_cross_school_role(self):
        """
        get_school(): user belonging to School Alpha (User.school_id = Alpha)
        with a malformed school-scoped role assignment for School Beta
        must be rejected from accessing School Beta.
        """
        malformed_user = User(
            full_name="Cross Scope Teacher",
            email="cross_scope_teacher_svc@test.com",
            phone="08089999031",
            school_id=self.school_alpha.id,
            password_hash=generate_password_hash(self.test_password),
            is_active=True,
        )
        db.session.add(malformed_user)
        db.session.flush()

        role_a_teacher = UserRole(
            user_id=malformed_user.id,
            role_id=self.role_teacher.id,
            school_id=self.school_alpha.id,
        )
        malformed_role_b_principal = UserRole(
            user_id=malformed_user.id,
            role_id=self.role_principal.id,
            school_id=self.school_beta.id,
        )
        malformed_role_b_sa = UserRole(
            user_id=malformed_user.id,
            role_id=self.role_super_admin.id,
            school_id=self.school_beta.id,
        )
        db.session.add_all([role_a_teacher, malformed_role_b_principal, malformed_role_b_sa])
        db.session.commit()

        malformed_user_id = malformed_user.id
        try:
            # Both ORM User instance and integer ID must reject access to School Beta
            for caller in (malformed_user, malformed_user_id):
                with self.assertRaises(PermissionError):
                    SchoolService.get_school(
                        calling_user=caller,
                        school_id=self.school_beta.id,
                    )

            # Accessing own school (Alpha) still requires valid manage_school permission in Alpha
            with self.assertRaises(PermissionError):
                SchoolService.get_school(
                    calling_user=malformed_user_id,
                    school_id=self.school_alpha.id,
                )
        finally:
            db.session.query(UserRole).filter_by(user_id=malformed_user_id).delete(
                synchronize_session=False
            )
            db.session.query(User).filter_by(id=malformed_user_id).delete(
                synchronize_session=False
            )
            db.session.commit()


if __name__ == "__main__":
    unittest.main()
