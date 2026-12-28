import hashlib
import json
import logging
import os
import secrets
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import psycopg
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.integrations.ses import EmailDeliveryError
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import SchoolAccessCodeService
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class TestSchoolRegistrationOwnershipAudit(unittest.TestCase):
    """
    Comprehensive audit test suite for School Registration Service:
    1. Permanent School ownership attribution from persisted access code issuer.
    2. Rejection of forged issuer/owner fields.
    3. Rejection of invalid, expired, revoked, exhausted, and inactive-issuer codes.
    4. Rejection of codes whose issuer was demoted (no longer has SUPER_ADMIN role).
    5. Atomic transaction rollback across School, Principal, UserRole, application, redemption, and times_redeemed.
    6. Atomic verification code consumption.
    7. Concurrency enforcement: concurrent requests cannot exceed max_uses.
    8. Post-registration code revocation or expiry preserves School ownership.
    9. Manual-approval path consistency: approving admin becomes owner when unlinked; code issuer becomes owner when linked.
    10. Email delivery failure does not roll back registration, and credentials are not leaked.
    11. Registration path consistency (/apply vs /register) for absent, null, empty, whitespace, and invalid codes.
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

        cls.schema_name = f"test_reg_audit_{int(time.time())}_{secrets.token_hex(4)}"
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
        cls.client = cls.app.test_client()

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

        # 1. Roles & Permissions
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

        # 2. Super Admin A, Super Admin B, and Inactive Super Admin
        cls.user_super_admin_a = User(
            full_name="Super Admin Alpha",
            email="sa_alpha_audit@test.com",
            phone="08091110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_b = User(
            full_name="Super Admin Beta",
            email="sa_beta_audit@test.com",
            phone="08091110002",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_inactive = User(
            full_name="Super Admin Inactive",
            email="sa_inactive_audit@test.com",
            phone="08091110003",
            school_id=None,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add_all([cls.user_super_admin_a, cls.user_super_admin_b, cls.user_super_admin_inactive])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_super_admin_a.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_super_admin_inactive.id, role_id=cls.role_super_admin.id, school_id=None),
        ])
        db.session.commit()

        cls.token_sa_a = AuthService.create_access_token(user=cls.user_super_admin_a)
        cls.token_sa_b = AuthService.create_access_token(user=cls.user_super_admin_b)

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

    def _setup_verification_code(self, email: str) -> str:
        plaintext_code, _ = VerificationService.generate_code(
            email=email.strip().lower(),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            exact_scope=True,
        )
        return plaintext_code

    def _headers(self, token: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    # =========================================================================
    # Requirement 1: Permanent Ownership Attribution & Forgery Prevention
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_01_registration_assigns_persisted_issuer_as_owner(self, mock_email):
        """Successful access code registration permanently assigns the code's persisted issuer as School owner."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_owner_01@donec.test"
        vc = self._setup_verification_code(email)

        reg_data = {
            "school_name": "Audit Academy Alpha",
            "school_email": "alpha_audit@donec.test",
            "school_phone": "08011110001",
            "school_address": "1 Alpha Way",
            "applicant_name": "Principal Alpha",
            "applicant_email": email,
            "applicant_phone": "08011110002",
            "verification_code": vc,
            "access_code": code_info["code"],
        }

        result = SchoolRegistrationService.register_school_with_access_code(reg_data)
        school_id = result["school"]["id"]

        school = db.session.get(School, school_id)
        self.assertIsNotNone(school)
        self.assertEqual(school.owner_id, self.user_super_admin_a.id)
        self.assertEqual(school.access_code_id, code_info["id"])

        # Check redemption audit record
        redemption = SchoolAccessCodeRedemption.query.filter_by(school_id=school_id).first()
        self.assertIsNotNone(redemption)
        self.assertEqual(redemption.access_code_id, code_info["id"])
        self.assertEqual(redemption.redeemed_by_applicant_email, email)

    def test_02_forged_owner_or_issuer_fields_rejected(self):
        """Passing owner_id, issuer_id, super_admin_id in registration payload is rejected."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_forgery_02@donec.test"
        vc = self._setup_verification_code(email)

        for forged_key in ["owner_id", "issuer_id", "super_admin_id"]:
            payload = {
                "school_name": f"Forgery School {forged_key}",
                "school_email": f"forgery_{forged_key}@donec.test",
                "school_phone": "08011110003",
                "school_address": "2 Forgery Ave",
                "applicant_name": "Attacker",
                "applicant_email": email,
                "applicant_phone": "08011110004",
                "verification_code": vc,
                "access_code": code_info["code"],
                forged_key: 9999,
            }
            with self.assertRaises(ValueError) as ctx:
                SchoolRegistrationService.register_school_with_access_code(payload)
            self.assertIn(f"Fields not allowed: {forged_key}", str(ctx.exception))

            # HTTP route check as well
            res = self.client.post("/api/school-registrations/register", json=payload)
            self.assertEqual(res.status_code, 400)
            self.assertIn(f"Fields not allowed: {forged_key}", res.get_json()["error"])

    # =========================================================================
    # Requirement 2 & 4: Access Code Issuer Validation & Lifecycle Checks
    # =========================================================================

    def test_03_registration_fails_with_invalid_revoked_expired_exhausted_codes(self):
        """Registration fails safely when access code is invalid, revoked, expired, or exhausted."""
        email = "applicant_code_checks_03@donec.test"

        # 1. Nonexistent code
        vc1 = self._setup_verification_code(email)
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Invalid Code School",
                "school_email": "inv_code@donec.test",
                "school_phone": "08011110010",
                "school_address": "1 Invalid St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110011",
                "verification_code": vc1,
                "access_code": "DONEC-XXXX-XXXX-XXXX-XXXX",
            })
        self.assertIn("Invalid access code", str(ctx.exception))

        # 2. Revoked code
        code_rev = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        SchoolAccessCodeService.revoke_access_code(calling_user=self.user_super_admin_a, code_id=code_rev["id"])
        vc2 = self._setup_verification_code(email)
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Revoked Code School",
                "school_email": "rev_code@donec.test",
                "school_phone": "08011110012",
                "school_address": "2 Revoked St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110013",
                "verification_code": vc2,
                "access_code": code_rev["code"],
            })
        self.assertIn("revoked", str(ctx.exception).lower())

        # 3. Expired code
        code_exp = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        ac = db.session.get(SchoolAccessCode, code_exp["id"])
        ac.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        db.session.commit()

        vc3 = self._setup_verification_code(email)
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Expired Code School",
                "school_email": "exp_code@donec.test",
                "school_phone": "08011110014",
                "school_address": "3 Expired St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110015",
                "verification_code": vc3,
                "access_code": code_exp["code"],
            })
        self.assertIn("expired", str(ctx.exception).lower())

    def test_04_registration_fails_if_issuer_is_inactive(self):
        """Registration rejects a code whose issuer account is inactive."""
        # Create code directly with inactive issuer
        raw_code = "DONEC-INACT-0001-0002-0003"
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        code_obj = SchoolAccessCode(
            code_hash=code_hash,
            code_prefix="DONEC",
            issuer_id=self.user_super_admin_inactive.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
            max_uses=1,
            times_redeemed=0,
        )
        db.session.add(code_obj)
        db.session.commit()

        email = "applicant_inact_issuer@donec.test"
        vc = self._setup_verification_code(email)

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Inactive Issuer School",
                "school_email": "inact_issuer@donec.test",
                "school_phone": "08011110020",
                "school_address": "20 Inact St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110021",
                "verification_code": vc,
                "access_code": raw_code,
            })
        self.assertIn("invalid or inactive", str(ctx.exception).lower())

    def test_05_registration_fails_if_issuer_no_longer_super_admin(self):
        """Registration rejects a code if the issuer has lost the SUPER_ADMIN role (demoted)."""
        # Create a temporary admin user who is SUPER_ADMIN
        demoted_admin = User(
            full_name="Demoted Admin",
            email="demoted_admin@donec.test",
            phone="08091110099",
            school_id=None,
            password_hash=generate_password_hash("Password123!"),
            is_active=True,
        )
        db.session.add(demoted_admin)
        db.session.flush()

        ur = UserRole(user_id=demoted_admin.id, role_id=self.role_super_admin.id, school_id=None)
        db.session.add(ur)
        db.session.commit()

        # Generate code while still super admin
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=demoted_admin)

        # Now demote the user by deleting their SUPER_ADMIN role
        UserRole.query.filter_by(user_id=demoted_admin.id, role_id=self.role_super_admin.id).delete()
        db.session.commit()

        email = "applicant_demoted_issuer@donec.test"
        vc = self._setup_verification_code(email)

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Demoted Issuer School",
                "school_email": "demoted_issuer@donec.test",
                "school_phone": "08011110030",
                "school_address": "30 Demoted St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110031",
                "verification_code": vc,
                "access_code": code_info["code"],
            })
        self.assertIn("no longer has administrator privileges", str(ctx.exception).lower())

    # =========================================================================
    # Requirement 4: Atomic Rollback on Failure & Verification Code Atomicity
    # =========================================================================

    def test_06_failure_during_provisioning_rolls_back_entire_transaction(self):
        """A database constraint collision during registration rolls back all entities and leaves code unconsumed."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_rollback_06@donec.test"
        vc = self._setup_verification_code(email)

        # Pre-seed a school with email 'duplicate_school@donec.test'
        pre_existing = School(
            name="Existing School",
            email="duplicate_school@donec.test",
            phone="08099990001",
            address="1 Existing St",
            owner_id=self.user_super_admin_a.id,
            is_active=True,
        )
        db.session.add(pre_existing)
        db.session.commit()

        # Attempt to register with the duplicate school email
        reg_data = {
            "school_name": "Colliding School",
            "school_email": "duplicate_school@donec.test",
            "school_phone": "08011110040",
            "school_address": "40 Collide St",
            "applicant_name": "Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110041",
            "verification_code": vc,
            "access_code": code_info["code"],
        }

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.register_school_with_access_code(reg_data)
        self.assertIn("already registered", str(ctx.exception).lower())

        # Verify access code was NOT consumed
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertEqual(ac.times_redeemed, 0)
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)

        # Verify no applicant user or redemption was created
        self.assertIsNone(User.query.filter_by(email=email).first())
        self.assertEqual(SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_info["id"]).count(), 0)

    # =========================================================================
    # Requirement 4: Concurrency & max_uses Limits
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_07_concurrent_redemptions_cannot_exceed_max_uses(self, mock_email):
        """Row-level locking guarantees concurrent redemptions of a single-use code allow exactly 1 success."""
        code_info = SchoolAccessCodeService.generate_access_code(
            calling_user=self.user_super_admin_a,
            max_uses=1,
        )
        raw_code = code_info["code"]

        num_threads = 4
        vc_map = {}
        for i in range(num_threads):
            em = f"concurrent_applicant_{i}@donec.test"
            vc_map[i] = {
                "email": em,
                "vc": self._setup_verification_code(em),
                "school_name": f"Concurrent School {i}",
                "school_email": f"concurrent_school_{i}@donec.test",
            }

        success_count = 0
        exhausted_count = 0

        def attempt_registration(idx: int):
            item = vc_map[idx]
            try:
                # Use separate app context per worker thread
                with self.app.app_context():
                    SchoolRegistrationService.register_school_with_access_code({
                        "school_name": item["school_name"],
                        "school_email": item["school_email"],
                        "school_phone": f"080999900{idx}0",
                        "school_address": f"{idx} Concurrent St",
                        "applicant_name": f"Applicant {idx}",
                        "applicant_email": item["email"],
                        "applicant_phone": f"080999900{idx}1",
                        "verification_code": item["vc"],
                        "access_code": raw_code,
                    })
                    return "SUCCESS"
            except ValueError as e:
                if "exhausted" in str(e).lower():
                    return "EXHAUSTED"
                return f"ERROR: {e}"

        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(attempt_registration, i) for i in range(num_threads)]
            results = [f.result() for f in futures]

        success_count = results.count("SUCCESS")
        exhausted_count = results.count("EXHAUSTED")

        self.assertEqual(success_count, 1)
        self.assertEqual(exhausted_count, num_threads - 1)

        # Inspect database record
        db.session.expire_all()
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertEqual(ac.times_redeemed, 1)
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_EXHAUSTED)

    # =========================================================================
    # Requirement 4: Post-Registration Code Invalidation Preserves Ownership
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_08_revoking_code_after_registration_preserves_school_ownership(self, mock_email):
        """Revoking or expiring a code after registration never alters or clears the School's owner_id."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_b)
        email = "applicant_revoke_preserve_08@donec.test"
        vc = self._setup_verification_code(email)

        reg_res = SchoolRegistrationService.register_school_with_access_code({
            "school_name": "Preserved Ownership Academy",
            "school_email": "preserved_owner_08@donec.test",
            "school_phone": "08011110050",
            "school_address": "50 Preserve St",
            "applicant_name": "Principal Preserve",
            "applicant_email": email,
            "applicant_phone": "08011110051",
            "verification_code": vc,
            "access_code": code_info["code"],
        })
        school_id = reg_res["school"]["id"]

        # Super Admin B revokes the code
        SchoolAccessCodeService.revoke_access_code(calling_user=self.user_super_admin_b, code_id=code_info["id"])

        # School remains active and permanently owned by Super Admin B
        db.session.expire_all()
        school = db.session.get(School, school_id)
        self.assertIsNotNone(school)
        self.assertTrue(school.is_active)
        self.assertEqual(school.owner_id, self.user_super_admin_b.id)

    # =========================================================================
    # Requirement 3 & 4: Registration Path Consistency (/apply vs /register)
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_09_registration_endpoint_consistency(self, mock_email):
        """Tests endpoint behavior for absent, null, empty, whitespace, and invalid access codes."""
        email = "applicant_paths_09@donec.test"

        # --- A: POST /api/school-registrations/register requires access_code ---
        # 1. Absent code -> 400
        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "No Code School",
            "school_email": "no_code_reg@donec.test",
            "school_phone": "08011110060",
            "school_address": "60 St",
            "applicant_name": "Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110061",
            "verification_code": "123456",
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("access_code is required", res.get_json()["error"])

        # 2. Null code -> 400
        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "Null Code School",
            "school_email": "null_code_reg@donec.test",
            "school_phone": "08011110062",
            "school_address": "62 St",
            "applicant_name": "Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110063",
            "verification_code": "123456",
            "access_code": None,
        })
        self.assertEqual(res.status_code, 400)

        # 3. Empty string code -> 400
        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "Empty Code School",
            "school_email": "empty_code_reg@donec.test",
            "school_phone": "08011110064",
            "school_address": "64 St",
            "applicant_name": "Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110065",
            "verification_code": "123456",
            "access_code": "",
        })
        self.assertEqual(res.status_code, 400)

        # 4. Whitespace code -> 400
        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "WS Code School",
            "school_email": "ws_code_reg@donec.test",
            "school_phone": "08011110066",
            "school_address": "66 St",
            "applicant_name": "Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110067",
            "verification_code": "123456",
            "access_code": "   ",
        })
        self.assertEqual(res.status_code, 400)

        # --- B: POST /api/school-registrations/apply supports manual approval ---
        # 1. Absent code -> stages PENDING application
        vc_manual = self._setup_verification_code(email)
        res = self.client.post("/api/school-registrations/apply", json={
            "school_name": "Manual Apply School",
            "school_email": "manual_apply@donec.test",
            "school_phone": "08011110070",
            "school_address": "70 St",
            "applicant_name": "Manual Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110071",
            "verification_code": vc_manual,
        })
        self.assertEqual(res.status_code, 201)
        app_data = res.get_json()
        self.assertEqual(app_data["status"], "PENDING")

        # 2. Invalid code on /apply -> raises 400 and NEVER creates a pending application
        email_inv = "applicant_inv_apply@donec.test"
        vc_inv = self._setup_verification_code(email_inv)
        res = self.client.post("/api/school-registrations/apply", json={
            "school_name": "Invalid Apply School",
            "school_email": "invalid_apply@donec.test",
            "school_phone": "08011110072",
            "school_address": "72 St",
            "applicant_name": "Applicant",
            "applicant_email": email_inv,
            "applicant_phone": "08011110073",
            "verification_code": vc_inv,
            "access_code": "NONEXISTENT-CODE",
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid access code", res.get_json()["error"])
        # Confirm no pending application was staged
        self.assertIsNone(SchoolRegistrationApplication.query.filter_by(school_email="invalid_apply@donec.test").first())

    # =========================================================================
    # Requirement 1 & 4: Manual Approval Ownership Rules
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_10_manual_approval_ownership_behavior(self, mock_email):
        """
        Manual approval rule:
        - When application has access_code_id=None, approving Super Admin becomes the permanent owner.
        - When application has linked access_code_id, the code's issuer becomes the permanent owner.
        """
        # Case A: Standard manual application (access_code_id is None)
        email_a = "manual_applicant_10a@donec.test"
        vc_a = self._setup_verification_code(email_a)
        app_a = SchoolRegistrationService.submit_application({
            "school_name": "Manual School Unlinked",
            "school_email": "manual_unlinked_10a@donec.test",
            "school_phone": "08011110080",
            "school_address": "80 St",
            "applicant_name": "Applicant A",
            "applicant_email": email_a,
            "applicant_phone": "08011110081",
            "verification_code": vc_a,
        })
        self.assertIsNone(app_a.access_code_id)

        # Super Admin A approves app_a
        approval_a = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_a,
            application_id=app_a.id,
        )
        school_a_id = approval_a["school"].id
        school_a = db.session.get(School, school_a_id)
        self.assertEqual(school_a.owner_id, self.user_super_admin_a.id)

        # Case B: Staged application with linked access_code_id belonging to Super Admin B
        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_b)
        email_b = "manual_applicant_10b@donec.test"
        app_b = SchoolRegistrationApplication(
            school_name="Manual School Linked B",
            school_email="manual_linked_10b@donec.test",
            school_phone="08011110082",
            school_address="82 St",
            applicant_name="Applicant B",
            applicant_email=email_b,
            applicant_phone="08011110083",
            status=SchoolRegistrationApplication.STATUS_PENDING,
            access_code_id=code_b["id"],
        )
        db.session.add(app_b)
        db.session.commit()

        # Super Admin A approves app_b, but owner must derive from code issuer (Super Admin B)
        approval_b = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_a,
            application_id=app_b.id,
        )
        school_b_id = approval_b["school"].id
        school_b = db.session.get(School, school_b_id)
        self.assertEqual(school_b.owner_id, self.user_super_admin_b.id)
        self.assertEqual(school_b.access_code_id, code_b["id"])

        # Verify access code usage counter and status
        ac_b = db.session.get(SchoolAccessCode, code_b["id"])
        self.assertEqual(ac_b.times_redeemed, 1)
        self.assertEqual(ac_b.status, SchoolAccessCode.STATUS_EXHAUSTED)

        # Verify redemption record was created
        redemption_b = SchoolAccessCodeRedemption.query.filter_by(application_id=app_b.id).first()
        self.assertIsNotNone(redemption_b)
        self.assertEqual(redemption_b.access_code_id, code_b["id"])
        self.assertEqual(redemption_b.school_id, school_b.id)

    # =========================================================================
    # Requirement 4: Email Delivery Failure Resilience & Confidentiality
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", side_effect=EmailDeliveryError("SMTP timeout"))
    def test_11_email_delivery_failure_does_not_rollback_committed_registration(self, mock_email):
        """Email delivery failure does not roll back committed registration entities."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_email_fail_11@donec.test"
        vc = self._setup_verification_code(email)

        reg_data = {
            "school_name": "Email Fail School",
            "school_email": "email_fail_11@donec.test",
            "school_phone": "08011110090",
            "school_address": "90 St",
            "applicant_name": "Principal Email Fail",
            "applicant_email": email,
            "applicant_phone": "08011110091",
            "verification_code": vc,
            "access_code": code_info["code"],
        }

        # Should NOT raise, registration succeeds
        result = SchoolRegistrationService.register_school_with_access_code(reg_data)
        self.assertFalse(result["email_sent"])
        self.assertIn("SMTP timeout", result["email_error"])

        # School and Principal exist in database
        school = db.session.get(School, result["school"]["id"])
        self.assertIsNotNone(school)
        self.assertEqual(school.owner_id, self.user_super_admin_a.id)

        principal = db.session.get(User, result["principal"]["id"])
        self.assertIsNotNone(principal)
        self.assertTrue(principal.must_change_password)

        # Confirm credential_email_error is persisted on application
        app_record = db.session.get(SchoolRegistrationApplication, result["application"]["id"])
        self.assertFalse(app_record.credential_email_sent)
        self.assertEqual(app_record.credential_email_error, "SMTP timeout")

    # =========================================================================
    # Requirement 2 & 4: Code-Linked Approval Usage Limits & Safe Rejection
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_12_code_linked_approval_safety_and_limits(self, mock_email):
        """
        Verify code-linked pending applications cannot bypass usage limits or code lifecycle:
        - Rejects approval if linked code is revoked.
        - Rejects approval if linked code is exhausted.
        - Rejects approval if linked code is expired.
        - Rejects approval if linked code issuer was demoted.
        """
        # Case A: Linked code is revoked
        code_revoked = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        SchoolAccessCodeService.revoke_access_code(
            calling_user=self.user_super_admin_a,
            code_id=code_revoked["id"],
        )
        app_revoked = SchoolRegistrationApplication(
            school_name="Revoked Code School",
            school_email="revoked_code_app@donec.test",
            school_phone="08012345601",
            school_address="Revoked St",
            applicant_name="Revoked Applicant",
            applicant_email="revoked_applicant@donec.test",
            applicant_phone="08012345602",
            status=SchoolRegistrationApplication.STATUS_PENDING,
            access_code_id=code_revoked["id"],
        )
        db.session.add(app_revoked)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_b,
                application_id=app_revoked.id,
            )
        self.assertIn("revoked", str(ctx.exception).lower())

        # Case B: Linked code is exhausted
        code_exhausted = SchoolAccessCodeService.generate_access_code(
            calling_user=self.user_super_admin_a,
            max_uses=1,
        )
        # Redeem once via direct registration
        email_exhaust = "exhaust_app_user@donec.test"
        vc_exhaust = self._setup_verification_code(email_exhaust)
        SchoolRegistrationService.register_school_with_access_code({
            "school_name": "First School Exhausting",
            "school_email": "first_exhaust@donec.test",
            "school_phone": "08012345603",
            "school_address": "Exhaust St",
            "applicant_name": "Exhaust Applicant 1",
            "applicant_email": email_exhaust,
            "applicant_phone": "08012345604",
            "verification_code": vc_exhaust,
            "access_code": code_exhausted["code"],
        })

        # Now stage a pending application pointing to the now-exhausted code
        app_exhausted = SchoolRegistrationApplication(
            school_name="Second School Attempting Exhausted",
            school_email="second_exhaust@donec.test",
            school_phone="08012345605",
            school_address="Exhaust St 2",
            applicant_name="Exhaust Applicant 2",
            applicant_email="exhaust_applicant_2@donec.test",
            applicant_phone="08012345606",
            status=SchoolRegistrationApplication.STATUS_PENDING,
            access_code_id=code_exhausted["id"],
        )
        db.session.add(app_exhausted)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_b,
                application_id=app_exhausted.id,
            )
        self.assertIn("exhausted", str(ctx.exception).lower())

        # Case C: Linked code issuer was demoted
        user_c = User(
            full_name="Temporary Super Admin C",
            email="temp_superadmin_c@donec.test",
            password_hash=generate_password_hash("TempPass123!"),
            is_active=True,
            school_id=None,
        )
        db.session.add(user_c)
        db.session.flush()
        ur_c = UserRole(user_id=user_c.id, role_id=self.role_super_admin.id, school_id=None)
        db.session.add(ur_c)
        db.session.commit()

        code_c = SchoolAccessCodeService.generate_access_code(calling_user=user_c)

        # Demote user C
        db.session.delete(ur_c)
        db.session.commit()

        app_demoted = SchoolRegistrationApplication(
            school_name="Demoted Issuer School",
            school_email="demoted_issuer_app@donec.test",
            school_phone="08012345607",
            school_address="Demoted St",
            applicant_name="Demoted Applicant",
            applicant_email="demoted_app_user@donec.test",
            applicant_phone="08012345608",
            status=SchoolRegistrationApplication.STATUS_PENDING,
            access_code_id=code_c["id"],
        )
        db.session.add(app_demoted)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_a,
                application_id=app_demoted.id,
            )
        self.assertIn("administrator privileges", str(ctx.exception).lower())

    # =========================================================================
    # Requirement 4: Failure After Database Locks Releases Locks & Cleans Session
    # =========================================================================

    def test_13_failure_after_locks_releases_row_locks_and_leaves_session_clean(self):
        """
        Verify that failures occurring after row-level locks are acquired:
        1. Fully roll back uncommitted changes.
        2. Release row-level locks immediately.
        3. Leave db.session in a usable, clean state for subsequent queries.
        """
        # Step 1: Create an access code and a valid verification code
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "lock_release_test@donec.test"
        vc = self._setup_verification_code(email)

        # Trigger failure after lock acquisition in register_school_with_access_code:
        # Patch db.session.flush to simulate a database failure during provisioning
        with patch.object(db.session, "flush", side_effect=IntegrityError("Simulated flush fail", None, None)):
            with self.assertRaises(IntegrityError):
                SchoolRegistrationService.register_school_with_access_code({
                    "school_name": "Lock Release School",
                    "school_email": "lock_release_school@donec.test",
                    "school_phone": "08012345690",
                    "school_address": "Lock St",
                    "applicant_name": "Lock Applicant",
                    "applicant_email": email,
                    "applicant_phone": "08012345691",
                    "verification_code": vc,
                    "access_code": code_info["code"],
                })

        # Session must be usable immediately without calling rollback manually
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertIsNotNone(ac)
        self.assertEqual(ac.times_redeemed, 0)
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)

        # No partial school or application exists
        self.assertIsNone(School.query.filter_by(email="lock_release_school@donec.test").first())
        self.assertEqual(SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_info["id"]).count(), 0)

        # Step 2: Now register legitimately using the SAME code and clean session
        new_vc = self._setup_verification_code(email)
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            success_result = SchoolRegistrationService.register_school_with_access_code({
                "school_name": "Lock Release School",
                "school_email": "lock_release_school@donec.test",
                "school_phone": "08012345690",
                "school_address": "Lock St",
                "applicant_name": "Lock Applicant",
                "applicant_email": email,
                "applicant_phone": "08012345691",
                "verification_code": new_vc,
                "access_code": code_info["code"],
            })
        self.assertTrue(success_result["registration_committed"])
        self.assertEqual(success_result["ownership"]["owner_id"], self.user_super_admin_a.id)

    # =========================================================================
    # Requirement 5 & 3: Public /register Response Privacy & Code Types
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_14_register_public_response_privacy_and_access_code_validation(self, mock_email):
        """
        Public /register endpoint:
        - Rejects non-string access_code (e.g. integer, bool, list) with 400.
        - On successful registration, public response NEVER exposes owner_id,
          issuing_super_admin_id, ownership object, password, or password_hash.
        """
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "public_privacy_test@donec.test"
        vc = self._setup_verification_code(email)

        # 1. Non-string access_code rejected with 400
        for bad_code in [12345, True, ["code"], {"code": "val"}]:
            res = self.client.post("/api/school-registrations/register", json={
                "school_name": "Bad Type School",
                "school_email": "bad_type@donec.test",
                "school_phone": "08012345999",
                "school_address": "Type St",
                "applicant_name": "Type Applicant",
                "applicant_email": email,
                "applicant_phone": "08012345998",
                "verification_code": vc,
                "access_code": bad_code,
            })
            self.assertEqual(res.status_code, 400)
            self.assertEqual(res.get_json()["error"], "access_code is required.")

        # 2. Successful public registration response privacy check
        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "Public Privacy School",
            "school_email": "privacy_reg@donec.test",
            "school_phone": "08012345997",
            "school_address": "Privacy St",
            "applicant_name": "Privacy Applicant",
            "applicant_email": email,
            "applicant_phone": "08012345996",
            "verification_code": vc,
            "access_code": code_info["code"],
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()

        # Public response must NOT contain ownership metadata
        self.assertNotIn("ownership", data)
        self.assertNotIn("owner_id", data.get("school", {}))
        self.assertNotIn("issuing_super_admin_id", data)

        # Public response must NOT expose credentials or secret tokens
        for forbidden in ["password", "password_hash", "temporary_password", "verification_code"]:
            self.assertNotIn(forbidden, data)
            self.assertNotIn(forbidden, data.get("principal", {}))
            self.assertNotIn(forbidden, data.get("application", {}))

    # =========================================================================
    # Requirement 1 & 7: Admin Endpoints Auth & Request Validation
    # =========================================================================

    def test_15_admin_endpoints_auth_and_body_validation(self):
        """
        Administrative registration endpoints:
        - Return 401 when unauthenticated.
        - Return 403 when authenticated as a non-Super-Admin.
        - GET endpoints reject unexpected non-empty request bodies with 400.
        """
        # Create a non-Super-Admin user (Teacher)
        teacher_user = User(
            full_name="Regular Teacher",
            email="teacher_audit@donec.test",
            password_hash=generate_password_hash("TeacherPass123!"),
            is_active=True,
            school_id=None,
        )
        db.session.add(teacher_user)
        db.session.flush()
        ur_teacher = UserRole(user_id=teacher_user.id, role_id=self.role_teacher.id, school_id=None)
        db.session.add(ur_teacher)
        db.session.commit()
        teacher_token = AuthService.create_access_token(user=teacher_user)

        # Stage a test application
        app_test = SchoolRegistrationApplication(
            school_name="Admin Auth Test School",
            school_email="auth_test_app@donec.test",
            school_phone="08011119999",
            school_address="Auth St",
            applicant_name="Auth Applicant",
            applicant_email="auth_app_user@donec.test",
            applicant_phone="08011119998",
            status=SchoolRegistrationApplication.STATUS_PENDING,
        )
        db.session.add(app_test)
        db.session.commit()

        admin_endpoints = [
            ("GET", "/api/admin/school-registrations", None),
            ("GET", f"/api/admin/school-registrations/{app_test.id}", None),
            ("POST", f"/api/admin/school-registrations/{app_test.id}/approve", {}),
            ("POST", f"/api/admin/school-registrations/{app_test.id}/reject", {"rejection_reason": "Test"}),
            ("POST", f"/api/admin/school-registrations/{app_test.id}/resend-credentials", {}),
        ]

        for method, url, body in admin_endpoints:
            # 1. Unauthenticated -> 401
            if method == "GET":
                res_unauth = self.client.get(url)
            else:
                res_unauth = self.client.post(url, json=body)
            self.assertEqual(res_unauth.status_code, 401, f"{method} {url} unauthenticated expected 401")

            # 2. Non-Super-Admin -> 403
            headers_teacher = self._headers(teacher_token)
            if method == "GET":
                res_forbid = self.client.get(url, headers=headers_teacher)
            else:
                res_forbid = self.client.post(url, json=body, headers=headers_teacher)
            self.assertEqual(res_forbid.status_code, 403, f"{method} {url} non-super-admin expected 403")

        # 3. GET endpoints reject unexpected request body with fields
        headers_sa = self._headers(self.token_sa_a)
        res_get_body = self.client.get(
            "/api/admin/school-registrations",
            json={"unexpected": True},
            headers=headers_sa,
        )
        self.assertEqual(res_get_body.status_code, 400)
        self.assertIn("Fields not allowed", res_get_body.get_json()["error"])

        res_get_detail_body = self.client.get(
            f"/api/admin/school-registrations/{app_test.id}",
            json={"unexpected": True},
            headers=headers_sa,
        )
        self.assertEqual(res_get_detail_body.status_code, 400)
        self.assertIn("Fields not allowed", res_get_detail_body.get_json()["error"])


if __name__ == "__main__":
    unittest.main()


