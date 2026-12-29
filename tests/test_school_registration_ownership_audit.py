import hashlib
import json
import logging
import os
import secrets
import threading
import time
import traceback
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
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import ConflictError, SchoolAccessCodeService
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class TestSchoolRegistrationOwnershipAudit(unittest.TestCase):
    """
    Comprehensive audit test suite for Single-Use Access Code & Approval Registration Service:
    1. Permanent School ownership attribution from persisted access code issuer on approval.
    2. Rejection of forged issuer/owner fields.
    3. Rejection of invalid, expired, revoked, reserved, redeemed, and inactive-issuer codes.
    4. Rejection of codes whose issuer was demoted (no longer has SUPER_ADMIN role).
    5. Atomic transaction rollback across School, Principal, UserRole, application, reservation, and redemption.
    6. Atomic verification code consumption.
    7. Concurrency enforcement: concurrent submissions cannot double-reserve a single-use code.
    8. Issuer-only review and REDEEMED code immutability preserve School ownership.
    9. Approval-path enforcement: missing/unverified/revoked/expired code blocks approval.
    10. Email delivery failure does not roll back approval, and credentials are not leaked.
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

    def _create_consumed_vc_record(self, email: str) -> VerificationCode:
        plaintext_code, _ = VerificationService.generate_code(
            email=email.strip().lower(),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            exact_scope=True,
        )
        return VerificationService.verify_code_and_get_record(
            email=email.strip().lower(),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            code=plaintext_code,
            school_id=None,
            exact_scope=True,
            commit=True,
        )

    def _setup_verification_token(self, email: str, raw_code: str) -> str:
        otp = self._setup_verification_code(email)
        return SchoolRegistrationService.verify_applicant_email(
            applicant_email=email,
            access_code=raw_code,
            verification_code=otp,
        )["verification_token"]

    def _mint_token_for_code_id(self, email: str, code_id: int) -> str:
        vc_rec = self._create_consumed_vc_record(email)
        return SchoolRegistrationService._create_verification_token(
            vc_id=vc_rec.id,
            applicant_email=email.strip().lower(),
            access_code_id=code_id,
        )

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
        """Approving a single-use application assigns the code's issuer as permanent School owner."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_owner_01@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Audit Academy Alpha",
            "school_email": "alpha_audit@donec.test",
            "school_phone": "08011110001",
            "school_address": "1 Alpha Way",
            "applicant_name": "Principal Alpha",
            "applicant_email": email,
            "applicant_phone": "08011110002",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        result = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_a,
            application_id=app_record.id,
        )
        school_id = result["school"].id

        school = db.session.get(School, school_id)
        self.assertIsNotNone(school)
        self.assertEqual(school.owner_id, self.user_super_admin_a.id)
        self.assertEqual(school.access_code_id, code_info["id"])

        # Check redemption audit record
        redemption = SchoolAccessCodeRedemption.query.filter_by(school_id=school_id).first()
        self.assertIsNotNone(redemption)
        self.assertEqual(redemption.access_code_id, code_info["id"])
        self.assertEqual(redemption.application_id, app_record.id)
        self.assertEqual(redemption.redeemed_by_applicant_email, email)

    def test_02_forged_owner_or_issuer_fields_rejected(self):
        """Passing owner_id, issuer_id, super_admin_id in registration payload is rejected."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_forgery_02@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        for forged_key in ["owner_id", "issuer_id", "super_admin_id"]:
            payload = {
                "school_name": f"Forgery School {forged_key}",
                "school_email": f"forgery_{forged_key}@donec.test",
                "school_phone": "08011110003",
                "school_address": "2 Forgery Ave",
                "applicant_name": "Attacker",
                "applicant_email": email,
                "applicant_phone": "08011110004",
                "verification_token": tok,
                "access_code": code_info["code"],
                forged_key: 9999,
            }
            with self.assertRaises(ValueError) as ctx:
                SchoolRegistrationService.submit_application(payload)
            self.assertIn(f"Fields not allowed: {forged_key}", str(ctx.exception))

            # HTTP route check as well
            res = self.client.post("/api/school-registrations/register", json=payload)
            self.assertEqual(res.status_code, 400)
            self.assertIn(f"Fields not allowed: {forged_key}", res.get_json()["error"])

    # =========================================================================
    # Requirement 2 & 4: Access Code Issuer Validation & Lifecycle Checks
    # =========================================================================

    def test_03_registration_fails_with_invalid_revoked_expired_reserved_codes(self):
        """Submission fails with uniform non-enumerating message for invalid, revoked, and expired codes."""
        email = "applicant_code_checks_03@donec.test"

        # 1. Nonexistent code
        tok1 = self._mint_token_for_code_id(email, 999999)
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Invalid Code School",
                "school_email": "inv_code@donec.test",
                "school_phone": "08011110010",
                "school_address": "1 Invalid St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110011",
                "verification_token": tok1,
                "access_code": "DONEC-XXXX-XXXX-XXXX-XXXX",
            })
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

        # 2. Revoked code
        code_rev = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        SchoolAccessCodeService.revoke_access_code(calling_user=self.user_super_admin_a, code_id=code_rev["id"])
        tok2 = self._mint_token_for_code_id(email, code_rev["id"])
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Revoked Code School",
                "school_email": "rev_code@donec.test",
                "school_phone": "08011110012",
                "school_address": "2 Revoked St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110013",
                "verification_token": tok2,
                "access_code": code_rev["code"],
            })
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

        # 3. Expired code
        code_exp = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        ac = db.session.get(SchoolAccessCode, code_exp["id"])
        ac.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        db.session.commit()

        tok3 = self._mint_token_for_code_id(email, code_exp["id"])
        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Expired Code School",
                "school_email": "exp_code@donec.test",
                "school_phone": "08011110014",
                "school_address": "3 Expired St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110015",
                "verification_token": tok3,
                "access_code": code_exp["code"],
            })
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    def test_04_registration_fails_if_issuer_is_inactive(self):
        """Submission rejects a code whose issuer account is inactive without disclosing issuer state."""
        raw_code = "DONEC-INACT-0001-0002-0003"
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        code_obj = SchoolAccessCode(
            code_hash=code_hash,
            code_prefix="DONEC",
            issuer_id=self.user_super_admin_inactive.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(code_obj)
        db.session.commit()

        email = "applicant_inact_issuer@donec.test"
        tok = self._mint_token_for_code_id(email, code_obj.id)

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Inactive Issuer School",
                "school_email": "inact_issuer@donec.test",
                "school_phone": "08011110020",
                "school_address": "20 Inact St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110021",
                "verification_token": tok,
                "access_code": raw_code,
            })
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    def test_05_registration_fails_if_issuer_no_longer_super_admin(self):
        """Submission rejects a code if the issuer lost SUPER_ADMIN without disclosing issuer privilege state."""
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

        code_info = SchoolAccessCodeService.generate_access_code(calling_user=demoted_admin)

        UserRole.query.filter_by(user_id=demoted_admin.id, role_id=self.role_super_admin.id).delete()
        db.session.commit()

        email = "applicant_demoted_issuer@donec.test"
        tok = self._mint_token_for_code_id(email, code_info["id"])

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Demoted Issuer School",
                "school_email": "demoted_issuer@donec.test",
                "school_phone": "08011110030",
                "school_address": "30 Demoted St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110031",
                "verification_token": tok,
                "access_code": code_info["code"],
            })
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    # =========================================================================
    # Requirement 4: Atomic Rollback on Failure & Verification Code Atomicity
    # =========================================================================

    def test_06_failure_during_submission_rolls_back_entire_transaction(self):
        """A duplicate-school validation error during submission rolls back and leaves code ACTIVE."""
        seed_code = SchoolAccessCode(
            code_hash=hashlib.sha256(b"PRE_EXISTING_SCHOOL_SEED").hexdigest(),
            code_prefix="ACX-SEED",
            issuer_id=self.user_super_admin_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(seed_code)
        db.session.flush()

        pre_existing = School(
            name="Existing School",
            email="duplicate_school@donec.test",
            phone="08099990001",
            address="1 Existing St",
            owner_id=self.user_super_admin_a.id,
            access_code_id=seed_code.id,
            is_active=True,
        )
        db.session.add(pre_existing)
        db.session.commit()

        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_rollback_06@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        with self.assertRaises(ConflictError) as ctx:
            SchoolRegistrationService.submit_application({
                "school_name": "Colliding School",
                "school_email": "duplicate_school@donec.test",
                "school_phone": "08011110040",
                "school_address": "40 Collide St",
                "applicant_name": "Applicant",
                "applicant_email": email,
                "applicant_phone": "08011110041",
                "verification_token": tok,
                "access_code": code_info["code"],
            })
        self.assertIn("already registered", str(ctx.exception).lower())

        # Verify access code stayed ACTIVE and no reservation/app/redemption was created
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(ac.reserved_at)
        self.assertIsNone(User.query.filter_by(email=email).first())
        self.assertEqual(SchoolAccessCodeReservation.query.filter_by(access_code_id=code_info["id"]).count(), 0)
        self.assertEqual(SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_info["id"]).count(), 0)

    # =========================================================================
    # Requirement 4: Concurrency & Single-Use Reservation Enforcement
    # =========================================================================

    def test_07_concurrent_submissions_allow_exactly_one_reservation(self):
        """Row-level locking + partial unique index guarantee concurrent submissions reserve once."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        raw_code = code_info["code"]

        num_threads = 4
        vc_map = {}
        for i in range(num_threads):
            em = f"concurrent_applicant_{i}@donec.test"
            vc_map[i] = {
                "email": em,
                "tok": self._setup_verification_token(em, raw_code),
                "school_name": f"Concurrent School {i}",
                "school_email": f"concurrent_school_{i}@donec.test",
            }

        def attempt_submission(idx: int):
            item = vc_map[idx]
            try:
                with self.app.app_context():
                    SchoolRegistrationService.submit_application({
                        "school_name": item["school_name"],
                        "school_email": item["school_email"],
                        "school_phone": f"080999900{idx}0",
                        "school_address": f"{idx} Concurrent St",
                        "applicant_name": f"Applicant {idx}",
                        "applicant_email": item["email"],
                        "applicant_phone": f"080999900{idx}1",
                        "verification_token": item["tok"],
                        "access_code": raw_code,
                    })
                    return "SUCCESS"
            except (ConflictError, ValueError) as e:
                if isinstance(e, ConflictError) or str(e) == "Invalid or ineligible access code.":
                    return "CONFLICT"
                return f"ERROR: {e}"
            except Exception as e:
                return f"ERROR: {e}"
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(attempt_submission, i) for i in range(num_threads)]
            results = [f.result() for f in futures]

        self.assertEqual(results.count("SUCCESS"), 1)
        self.assertEqual(results.count("CONFLICT"), num_threads - 1)

        db.session.expire_all()
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_RESERVED)
        self.assertEqual(
            SchoolAccessCodeReservation.query.filter_by(
                access_code_id=code_info["id"],
                status=SchoolAccessCodeReservation.STATUS_ACTIVE,
            ).count(),
            1,
        )

    # =========================================================================
    # Requirement 4: Post-Approval Code Invalidation Blocked & Ownership Preserved
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_08_redeemed_code_cannot_be_revoked_and_preserves_school_ownership(self, mock_email):
        """After approval, REDEEMED code cannot be revoked and School ownership remains intact."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_b)
        email = "applicant_revoke_preserve_08@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Preserved Ownership Academy",
            "school_email": "preserved_owner_08@donec.test",
            "school_phone": "08011110050",
            "school_address": "50 Preserve St",
            "applicant_name": "Principal Preserve",
            "applicant_email": email,
            "applicant_phone": "08011110051",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        reg_res = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_b,
            application_id=app_record.id,
        )
        school_id = reg_res["school"].id

        with self.assertRaises(ConflictError):
            SchoolAccessCodeService.revoke_access_code(
                calling_user=self.user_super_admin_b,
                code_id=code_info["id"],
            )

        db.session.expire_all()
        school = db.session.get(School, school_id)
        self.assertIsNotNone(school)
        self.assertTrue(school.is_active)
        self.assertEqual(school.owner_id, self.user_super_admin_b.id)

    # =========================================================================
    # Requirement 3 & 4: Registration Path Consistency (/apply vs /register)
    # =========================================================================

    def test_09_registration_endpoint_consistency(self):
        """Both /register and /apply require valid access_code and reserve without instant provisioning."""
        email = "applicant_paths_09@donec.test"

        # Absent, None, empty, whitespace access_code rejected on BOTH endpoints
        for endpoint in ("/api/school-registrations/register", "/api/school-registrations/apply"):
            for bad_val in (None, "", "   "):
                payload = {
                    "school_name": "Bad Code School",
                    "school_email": "bad_code_ep@donec.test",
                    "school_phone": "08011110060",
                    "school_address": "60 St",
                    "applicant_name": "Applicant",
                    "applicant_email": email,
                    "applicant_phone": "08011110061",
                    "verification_token": "dummy.token",
                }
                if bad_val is not None:
                    payload["access_code"] = bad_val
                res = self.client.post(endpoint, json=payload)
                self.assertEqual(res.status_code, 400)
                self.assertIn("access_code is required", res.get_json()["error"])

            # Invalid non-existent access_code rejected uniformly without creating pending application
            tok_inv = self._mint_token_for_code_id("applicant_inv_ep@donec.test", 999999)
            res_inv = self.client.post(endpoint, json={
                "school_name": "Invalid Endpoint School",
                "school_email": "invalid_ep@donec.test",
                "school_phone": "08011110072",
                "school_address": "72 St",
                "applicant_name": "Applicant",
                "applicant_email": "applicant_inv_ep@donec.test",
                "applicant_phone": "08011110073",
                "verification_token": tok_inv,
                "access_code": "NONEXISTENT-CODE",
            })
            self.assertEqual(res_inv.status_code, 400)
            self.assertEqual(res_inv.get_json()["error"], "Invalid or ineligible access code.")
            self.assertIsNone(SchoolRegistrationApplication.query.filter_by(school_email="invalid_ep@donec.test").first())

        # Valid submission on /apply stages PENDING application and RESERVED code without School
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        tok_ok = self._setup_verification_token(email, code_info["code"])
        res_ok = self.client.post("/api/school-registrations/apply", json={
            "school_name": "Staged Apply School",
            "school_email": "staged_apply@donec.test",
            "school_phone": "08011110070",
            "school_address": "70 St",
            "applicant_name": "Staged Applicant",
            "applicant_email": email,
            "applicant_phone": "08011110071",
            "verification_token": tok_ok,
            "access_code": code_info["code"],
        })
        self.assertEqual(res_ok.status_code, 201)
        app_data = res_ok.get_json()
        self.assertEqual(app_data["status"], "PENDING")
        self.assertEqual(db.session.get(SchoolAccessCode, code_info["id"]).status, SchoolAccessCode.STATUS_RESERVED)
        self.assertIsNone(School.query.filter_by(email="staged_apply@donec.test").first())

    # =========================================================================
    # Requirement 1 & 4: Issuer-Only Approval Ownership Rules
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_10_issuer_only_approval_ownership_behavior(self, mock_email):
        """
        Issuer-only approval rule:
        - Non-issuing Super Admin cannot approve an application linked to another Super Admin's code.
        - Issuing Super Admin approves and becomes School.owner_id with permanent redemption.
        """
        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_b)
        email_b = "issuer_only_app@donec.test"
        tok_b = self._setup_verification_token(email_b, code_b["code"])
        app_b = SchoolRegistrationService.submit_application({
            "school_name": "Issuer Only School B",
            "school_email": "issuer_only_10b@donec.test",
            "school_phone": "08011110082",
            "school_address": "82 St",
            "applicant_name": "Applicant B",
            "applicant_email": email_b,
            "applicant_phone": "08011110083",
            "verification_token": tok_b,
            "access_code": code_b["code"],
        })

        # Super Admin A cannot approve Super Admin B's application
        with self.assertRaises(PermissionError):
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_a,
                application_id=app_b.id,
            )

        # Super Admin B approves app_b -> owns school_b and marks code REDEEMED
        approval_b = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_b,
            application_id=app_b.id,
        )
        school_b = db.session.get(School, approval_b["school"].id)
        self.assertEqual(school_b.owner_id, self.user_super_admin_b.id)
        self.assertEqual(school_b.access_code_id, code_b["id"])

        ac_b = db.session.get(SchoolAccessCode, code_b["id"])
        self.assertEqual(ac_b.status, SchoolAccessCode.STATUS_REDEEMED)

        redemption_b = SchoolAccessCodeRedemption.query.filter_by(application_id=app_b.id).first()
        self.assertIsNotNone(redemption_b)
        self.assertEqual(redemption_b.access_code_id, code_b["id"])
        self.assertEqual(redemption_b.school_id, school_b.id)

    # =========================================================================
    # Requirement 4: Email Delivery Failure Resilience & Confidentiality
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", side_effect=EmailDeliveryError("SMTP timeout"))
    def test_11_email_delivery_failure_does_not_rollback_committed_approval(self, mock_email):
        """Email delivery failure during approval does not roll back committed entities."""
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "applicant_email_fail_11@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Email Fail School",
            "school_email": "email_fail_11@donec.test",
            "school_phone": "08011110090",
            "school_address": "90 St",
            "applicant_name": "Principal Email Fail",
            "applicant_email": email,
            "applicant_phone": "08011110091",
            "verification_token": tok,
            "access_code": code_info["code"],
        })

        result = SchoolRegistrationService.approve_application(
            calling_user=self.user_super_admin_a,
            application_id=app_record.id,
        )
        self.assertFalse(result["email_sent"])
        self.assertEqual(result["email_error"], "Email delivery failed.")

        school = db.session.get(School, result["school"].id)
        self.assertIsNotNone(school)
        self.assertEqual(school.owner_id, self.user_super_admin_a.id)

        principal = db.session.get(User, result["principal"].id)
        self.assertIsNotNone(principal)
        self.assertTrue(principal.must_change_password)

        app_after = db.session.get(SchoolRegistrationApplication, app_record.id)
        self.assertFalse(app_after.credential_email_sent)
        self.assertEqual(app_after.credential_email_error, "Email delivery failed at transport level.")

    # =========================================================================
    # Requirement 2 & 4: Code-Linked Approval Lifecycle & Demoted Issuer Guard
    # =========================================================================

    def test_12_code_linked_approval_safety_and_lifecycle(self):
        """
        Verify pending applications cannot bypass revoked, expired, or demoted-issuer codes at approval:
        - Rejects approval if linked code is revoked while PENDING.
        - Rejects approval if linked code expired while PENDING.
        - Rejects approval if linked code issuer was demoted.
        """
        # Case A: Linked code is revoked while application is pending
        code_rev = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email_rev = "revoked_while_pending@donec.test"
        tok_rev = self._setup_verification_token(email_rev, code_rev["code"])
        app_revoked = SchoolRegistrationService.submit_application({
            "school_name": "Revoked Code School",
            "school_email": "revoked_code_app@donec.test",
            "school_phone": "08012345601",
            "school_address": "Revoked St",
            "applicant_name": "Revoked Applicant",
            "applicant_email": email_rev,
            "applicant_phone": "08012345602",
            "verification_token": tok_rev,
            "access_code": code_rev["code"],
        })
        SchoolAccessCodeService.revoke_access_code(
            calling_user=self.user_super_admin_a,
            code_id=code_rev["id"],
        )

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_a,
                application_id=app_revoked.id,
            )
        self.assertIn("revoked", str(ctx.exception).lower())

        # Case B: Linked code expired while application is pending
        code_exp = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email_exp = "expired_while_pending@donec.test"
        tok_exp = self._setup_verification_token(email_exp, code_exp["code"])
        app_exp = SchoolRegistrationService.submit_application({
            "school_name": "Expired Code Approval School",
            "school_email": "exp_code_approval@donec.test",
            "school_phone": "08012345603",
            "school_address": "Expired St",
            "applicant_name": "Expired Applicant",
            "applicant_email": email_exp,
            "applicant_phone": "08012345604",
            "verification_token": tok_exp,
            "access_code": code_exp["code"],
        })
        ac_exp = db.session.get(SchoolAccessCode, code_exp["id"])
        ac_exp.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.commit()

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_a,
                application_id=app_exp.id,
            )
        self.assertIn("expired", str(ctx.exception).lower())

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
        email_c = "demoted_app_user@donec.test"
        tok_c = self._setup_verification_token(email_c, code_c["code"])
        app_demoted = SchoolRegistrationService.submit_application({
            "school_name": "Demoted Issuer School",
            "school_email": "demoted_issuer_app@donec.test",
            "school_phone": "08012345607",
            "school_address": "Demoted St",
            "applicant_name": "Demoted Applicant",
            "applicant_email": email_c,
            "applicant_phone": "08012345608",
            "verification_token": tok_c,
            "access_code": code_c["code"],
        })

        db.session.delete(ur_c)
        db.session.commit()

        with self.assertRaises(PermissionError):
            SchoolRegistrationService.approve_application(
                calling_user=user_c,
                application_id=app_demoted.id,
            )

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
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "lock_release_test@donec.test"
        tok_fail = self._setup_verification_token(email, code_info["code"])

        with patch.object(db.session, "flush", side_effect=IntegrityError("Simulated flush fail", None, None)):
            with self.assertRaises(IntegrityError):
                SchoolRegistrationService.submit_application({
                    "school_name": "Lock Release School",
                    "school_email": "lock_release_school@donec.test",
                    "school_phone": "08012345690",
                    "school_address": "Lock St",
                    "applicant_name": "Lock Applicant",
                    "applicant_email": email,
                    "applicant_phone": "08012345691",
                    "verification_token": tok_fail,
                    "access_code": code_info["code"],
                })

        # Session must be usable immediately without calling rollback manually
        ac = db.session.get(SchoolAccessCode, code_info["id"])
        self.assertIsNotNone(ac)
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(School.query.filter_by(email="lock_release_school@donec.test").first())
        self.assertEqual(SchoolAccessCodeReservation.query.filter_by(access_code_id=code_info["id"]).count(), 0)

        # Now submit and approve legitimately using the SAME code and clean session
        tok_ok = self._setup_verification_token(email, code_info["code"])
        app_ok = SchoolRegistrationService.submit_application({
            "school_name": "Lock Release School",
            "school_email": "lock_release_school@donec.test",
            "school_phone": "08012345690",
            "school_address": "Lock St",
            "applicant_name": "Lock Applicant",
            "applicant_email": email,
            "applicant_phone": "08012345691",
            "verification_token": tok_ok,
            "access_code": code_info["code"],
        })
        with patch("app.services.auth.school_registration_service.send_email", return_value=True):
            success_result = SchoolRegistrationService.approve_application(
                calling_user=self.user_super_admin_a,
                application_id=app_ok.id,
            )
        self.assertEqual(success_result["school"].owner_id, self.user_super_admin_a.id)

    # =========================================================================
    # Requirement 5 & 3: Public /register Response Privacy & Code Types
    # =========================================================================

    def test_14_register_public_response_privacy_and_access_code_validation(self):
        """
        Public /register endpoint:
        - Rejects non-string access_code (e.g. integer, bool, list) with 400.
        - On successful submission, stages PENDING application without provisioning School/Principal
          and NEVER exposes owner_id, issuing_super_admin_id, access_code_hash, or credentials.
        """
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        email = "public_privacy_test@donec.test"
        tok = self._setup_verification_token(email, code_info["code"])

        for bad_code in [12345, True, ["code"], {"code": "val"}]:
            res = self.client.post("/api/school-registrations/register", json={
                "school_name": "Bad Type School",
                "school_email": "bad_type@donec.test",
                "school_phone": "08012345999",
                "school_address": "Type St",
                "applicant_name": "Type Applicant",
                "applicant_email": email,
                "applicant_phone": "08012345998",
                "verification_token": tok,
                "access_code": bad_code,
            })
            self.assertEqual(res.status_code, 400)
            self.assertEqual(res.get_json()["error"], "access_code is required.")

        res = self.client.post("/api/school-registrations/register", json={
            "school_name": "Public Privacy School",
            "school_email": "privacy_reg@donec.test",
            "school_phone": "08012345997",
            "school_address": "Privacy St",
            "applicant_name": "Privacy Applicant",
            "applicant_email": email,
            "applicant_phone": "08012345996",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["status"], "PENDING")
        self.assertIsNone(School.query.filter_by(email="privacy_reg@donec.test").first())

        for forbidden in [
            "ownership",
            "owner_id",
            "issuing_super_admin_id",
            "code_hash",
            "password",
            "password_hash",
            "temporary_password",
            "verification_code",
        ]:
            self.assertNotIn(forbidden, data)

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

        # Stage a valid single-use application
        code_auth = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        tok_auth = self._setup_verification_token("auth_app_user@donec.test", code_auth["code"])
        app_test = SchoolRegistrationService.submit_application({
            "school_name": "Admin Auth Test School",
            "school_email": "auth_test_app@donec.test",
            "school_phone": "08011119999",
            "school_address": "Auth St",
            "applicant_name": "Auth Applicant",
            "applicant_email": "auth_app_user@donec.test",
            "applicant_phone": "08011119998",
            "verification_token": tok_auth,
            "access_code": code_auth["code"],
        })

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

    # =========================================================================
    # Requirement 8: Concurrent Approval & Rejection PostgreSQL Row Contention
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_16_concurrent_approvals_allow_exactly_one_provisioning(self, mock_email):
        """
        Two concurrent PostgreSQL sessions calling approve_application() on the same
        PENDING application must produce exactly one approval/provisioning and one
        ConflictError without deadlocks, timeouts, or duplicate records.
        """
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        school_email = "concurrent_approve_16@donec.test"
        applicant_email = "concurrent_approve_user_16@donec.test"
        tok = self._setup_verification_token(applicant_email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Concurrent Approval Academy 16",
            "school_email": school_email,
            "school_phone": "08077770016",
            "school_address": "16 Contention Way",
            "applicant_name": "Principal Concurrent 16",
            "applicant_email": applicant_email,
            "applicant_phone": "08077770116",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        app_id = app_record.id
        issuer_id = self.user_super_admin_a.id
        code_id = code_info["id"]

        barrier = threading.Barrier(2)

        def worker():
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    res = SchoolRegistrationService.approve_application(
                        calling_user=issuer_id,
                        application_id=app_id,
                    )
                    return ("SUCCESS", res["school"].id, res["principal"].id)
            except ConflictError as exc:
                return ("CONFLICT", str(exc))
            except Exception as exc:
                return ("ERROR", type(exc).__name__, str(exc), traceback.format_exc())
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(worker), executor.submit(worker)]
            results = [f.result(timeout=15) for f in futures]

        statuses = [r[0] for r in results]
        errors = [r for r in results if r[0] == "ERROR"]
        self.assertEqual(errors, [], f"Unexpected concurrency error(s): {errors}")
        self.assertEqual(statuses.count("SUCCESS"), 1, f"Expected 1 success, got: {results}")
        self.assertEqual(statuses.count("CONFLICT"), 1, f"Expected 1 conflict, got: {results}")

        # Verify authoritative database state from a fresh snapshot on the main session
        db.session.expire_all()
        app_after = db.session.get(SchoolRegistrationApplication, app_id)
        self.assertIsNotNone(app_after)
        self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_APPROVED)
        self.assertEqual(app_after.reviewed_by_user_id, issuer_id)
        self.assertIsNotNone(app_after.reviewed_at)
        self.assertIsNotNone(app_after.created_school_id)
        self.assertIsNotNone(app_after.created_principal_id)

        schools = School.query.filter_by(access_code_id=code_id).all()
        self.assertEqual(len(schools), 1)
        school = schools[0]
        self.assertEqual(school.id, app_after.created_school_id)
        self.assertEqual(school.owner_id, issuer_id)
        self.assertEqual(school.email, school_email)

        principals = User.query.filter_by(school_id=school.id).all()
        self.assertEqual(len(principals), 1)
        principal = principals[0]
        self.assertEqual(principal.id, app_after.created_principal_id)
        self.assertEqual(principal.email, applicant_email)

        user_roles = UserRole.query.filter_by(school_id=school.id).all()
        self.assertEqual(len(user_roles), 1)
        self.assertEqual(user_roles[0].user_id, principal.id)
        self.assertEqual(user_roles[0].role_id, self.role_principal.id)

        redemptions = SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_id).all()
        self.assertEqual(len(redemptions), 1)
        self.assertEqual(redemptions[0].school_id, school.id)
        self.assertEqual(redemptions[0].application_id, app_id)

        reservations = SchoolAccessCodeReservation.query.filter_by(application_id=app_id).all()
        self.assertEqual(len(reservations), 1)
        self.assertEqual(reservations[0].status, SchoolAccessCodeReservation.STATUS_CONVERTED)
        self.assertIsNotNone(reservations[0].converted_at)
        self.assertIsNone(reservations[0].released_at)

        code_after = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(code_after.status, SchoolAccessCode.STATUS_REDEEMED)
        self.assertIsNotNone(code_after.redeemed_at)

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_17_concurrent_approval_and_rejection_yields_single_consistent_outcome(self, mock_email):
        """
        Simultaneous approve_application() and reject_application() calls on the same
        PENDING application must result in exactly one terminal state transition and
        one ConflictError, with strictly consistent database state for whichever won.
        """
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_b)
        school_email = "concurrent_app_rej_17@donec.test"
        applicant_email = "concurrent_app_rej_user_17@donec.test"
        tok = self._setup_verification_token(applicant_email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Concurrent Race Academy 17",
            "school_email": school_email,
            "school_phone": "08077770017",
            "school_address": "17 Contention Way",
            "applicant_name": "Applicant Race 17",
            "applicant_email": applicant_email,
            "applicant_phone": "08077770117",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        app_id = app_record.id
        issuer_id = self.user_super_admin_b.id
        code_id = code_info["id"]
        rejection_reason = "Concurrent rejection beat approval cleanly"

        barrier = threading.Barrier(2)

        def approve_worker():
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    res = SchoolRegistrationService.approve_application(
                        calling_user=issuer_id,
                        application_id=app_id,
                    )
                    return ("APPROVE_SUCCESS", res["school"].id, res["principal"].id)
            except ConflictError as exc:
                return ("APPROVE_CONFLICT", str(exc))
            except Exception as exc:
                return ("ERROR", "approve", type(exc).__name__, str(exc), traceback.format_exc())
            finally:
                with self.app.app_context():
                    db.session.remove()

        def reject_worker():
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    app_rej = SchoolRegistrationService.reject_application(
                        calling_user=issuer_id,
                        application_id=app_id,
                        rejection_reason=rejection_reason,
                    )
                    return ("REJECT_SUCCESS", app_rej.id)
            except ConflictError as exc:
                return ("REJECT_CONFLICT", str(exc))
            except Exception as exc:
                return ("ERROR", "reject", type(exc).__name__, str(exc), traceback.format_exc())
            finally:
                with self.app.app_context():
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as executor:
            f_approve = executor.submit(approve_worker)
            f_reject = executor.submit(reject_worker)
            approve_res = f_approve.result(timeout=15)
            reject_res = f_reject.result(timeout=15)

        self.assertNotEqual(approve_res[0], "ERROR", f"Approve thread failed unexpectedly: {approve_res}")
        self.assertNotEqual(reject_res[0], "ERROR", f"Reject thread failed unexpectedly: {reject_res}")

        valid_outcomes = {
            ("APPROVE_SUCCESS", "REJECT_CONFLICT"),
            ("APPROVE_CONFLICT", "REJECT_SUCCESS"),
        }
        self.assertIn(
            (approve_res[0], reject_res[0]),
            valid_outcomes,
            f"Unexpected outcome pair: approve={approve_res}, reject={reject_res}",
        )

        # Verify authoritative database state from a fresh snapshot on the main session
        db.session.expire_all()
        app_after = db.session.get(SchoolRegistrationApplication, app_id)
        code_after = db.session.get(SchoolAccessCode, code_id)
        reservations = SchoolAccessCodeReservation.query.filter_by(application_id=app_id).all()
        redemptions = SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_id).all()
        schools = School.query.filter_by(access_code_id=code_id).all()
        users = User.query.filter_by(email=applicant_email).all()

        self.assertEqual(len(reservations), 1)

        if approve_res[0] == "APPROVE_SUCCESS":
            self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_APPROVED)
            self.assertIsNone(app_after.rejection_reason)
            self.assertEqual(len(schools), 1)
            self.assertEqual(len(users), 1)
            self.assertEqual(app_after.created_school_id, schools[0].id)
            self.assertEqual(app_after.created_principal_id, users[0].id)
            self.assertEqual(
                UserRole.query.filter_by(school_id=schools[0].id, user_id=users[0].id).count(),
                1,
            )
            self.assertEqual(len(redemptions), 1)
            self.assertEqual(reservations[0].status, SchoolAccessCodeReservation.STATUS_CONVERTED)
            self.assertEqual(code_after.status, SchoolAccessCode.STATUS_REDEEMED)
        else:
            self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_REJECTED)
            self.assertEqual(app_after.rejection_reason, rejection_reason)
            self.assertIsNone(app_after.created_school_id)
            self.assertIsNone(app_after.created_principal_id)
            self.assertEqual(len(schools), 0)
            self.assertEqual(len(users), 0)
            self.assertEqual(len(redemptions), 0)
            self.assertEqual(reservations[0].status, SchoolAccessCodeReservation.STATUS_RELEASED)
            self.assertIsNotNone(reservations[0].released_at)
            self.assertIsNone(reservations[0].converted_at)
            self.assertEqual(code_after.status, SchoolAccessCode.STATUS_ACTIVE)
            self.assertIsNone(code_after.reserved_at)

    def test_18_concurrent_rejections_allow_exactly_one_release(self):
        """
        Two concurrent PostgreSQL sessions calling reject_application() on the same
        PENDING application must yield exactly one rejection + reservation release and
        one ConflictError, with zero provisioned entities and an eligible ACTIVE code.
        """
        code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
        school_email = "concurrent_reject_18@donec.test"
        applicant_email = "concurrent_reject_user_18@donec.test"
        tok = self._setup_verification_token(applicant_email, code_info["code"])

        app_record = SchoolRegistrationService.submit_application({
            "school_name": "Concurrent Reject Academy 18",
            "school_email": school_email,
            "school_phone": "08077770018",
            "school_address": "18 Contention Way",
            "applicant_name": "Applicant Reject 18",
            "applicant_email": applicant_email,
            "applicant_phone": "08077770118",
            "verification_token": tok,
            "access_code": code_info["code"],
        })
        app_id = app_record.id
        issuer_id = self.user_super_admin_a.id
        code_id = code_info["id"]

        barrier = threading.Barrier(2)

        def reject_worker(reason: str):
            try:
                with self.app.app_context():
                    barrier.wait(timeout=10)
                    rejected = SchoolRegistrationService.reject_application(
                        calling_user=issuer_id,
                        application_id=app_id,
                        rejection_reason=reason,
                    )
                    return ("SUCCESS", rejected.rejection_reason)
            except ConflictError as exc:
                return ("CONFLICT", str(exc))
            except Exception as exc:
                return ("ERROR", type(exc).__name__, str(exc), traceback.format_exc())
            finally:
                with self.app.app_context():
                    db.session.remove()

        reasons = ["First concurrent rejection", "Second concurrent rejection"]
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(reject_worker, r) for r in reasons]
            results = [f.result(timeout=15) for f in futures]

        statuses = [r[0] for r in results]
        errors = [r for r in results if r[0] == "ERROR"]
        self.assertEqual(errors, [], f"Unexpected concurrency error(s): {errors}")
        self.assertEqual(statuses.count("SUCCESS"), 1, f"Expected 1 success, got: {results}")
        self.assertEqual(statuses.count("CONFLICT"), 1, f"Expected 1 conflict, got: {results}")
        winning_reason = [r[1] for r in results if r[0] == "SUCCESS"][0]

        # Verify authoritative database state from a fresh snapshot on the main session
        db.session.expire_all()
        app_after = db.session.get(SchoolRegistrationApplication, app_id)
        self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_REJECTED)
        self.assertEqual(app_after.rejection_reason, winning_reason)
        self.assertEqual(app_after.reviewed_by_user_id, issuer_id)
        self.assertIsNotNone(app_after.reviewed_at)
        self.assertIsNone(app_after.created_school_id)
        self.assertIsNone(app_after.created_principal_id)

        self.assertEqual(School.query.filter_by(access_code_id=code_id).count(), 0)
        self.assertEqual(School.query.filter_by(email=school_email).count(), 0)
        self.assertEqual(User.query.filter_by(email=applicant_email).count(), 0)
        self.assertEqual(SchoolAccessCodeRedemption.query.filter_by(access_code_id=code_id).count(), 0)

        reservations = SchoolAccessCodeReservation.query.filter_by(application_id=app_id).all()
        self.assertEqual(len(reservations), 1)
        self.assertEqual(reservations[0].status, SchoolAccessCodeReservation.STATUS_RELEASED)
        self.assertIsNotNone(reservations[0].released_at)
        self.assertIsNone(reservations[0].converted_at)

        code_after = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(code_after.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(code_after.reserved_at)

    def test_19_reject_application_access_code_lifecycle_integrity(self):
        """
        reject_application() permits rejection only when linked_code is RESERVED or REVOKED
        (with an ACTIVE reservation), preserves historical reservation timestamps, and raises
        ConflictError + rolls back without mutation when linked_code is ACTIVE, REDEEMED, or EXPIRED.
        """
        def _submit_pending(suffix: str):
            code_info = SchoolAccessCodeService.generate_access_code(calling_user=self.user_super_admin_a)
            applicant_email = f"rej_life_{suffix}@donec.test"
            tok = self._setup_verification_token(applicant_email, code_info["code"])
            app_rec = SchoolRegistrationService.submit_application({
                "school_name": f"Rejection Lifecycle {suffix}",
                "school_email": f"rej_life_sch_{suffix}@donec.test",
                "school_phone": "08088880001",
                "school_address": f"{suffix} Lifecycle Ave",
                "applicant_name": f"Applicant {suffix}",
                "applicant_email": applicant_email,
                "applicant_phone": "08088880002",
                "verification_token": tok,
                "access_code": code_info["code"],
            })
            res_rec = SchoolAccessCodeReservation.query.filter_by(application_id=app_rec.id).first()
            return code_info["id"], app_rec.id, res_rec.id

        # 1. RESERVED + valid ACTIVE reservation -> ACTIVE + RELEASED + REJECTED
        c1_id, app1_id, res1_id = _submit_pending("19a")
        orig_res1_ts = db.session.get(SchoolAccessCodeReservation, res1_id).reserved_at
        SchoolRegistrationService.reject_application(
            self.user_super_admin_a.id, app1_id, "Valid RESERVED rejection"
        )
        db.session.expire_all()
        app1 = db.session.get(SchoolRegistrationApplication, app1_id)
        code1 = db.session.get(SchoolAccessCode, c1_id)
        res1 = db.session.get(SchoolAccessCodeReservation, res1_id)
        self.assertEqual(app1.status, SchoolRegistrationApplication.STATUS_REJECTED)
        self.assertEqual(app1.rejection_reason, "Valid RESERVED rejection")
        self.assertEqual(app1.reviewed_by_user_id, self.user_super_admin_a.id)
        self.assertIsNotNone(app1.reviewed_at)
        self.assertEqual(code1.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(code1.reserved_at)
        self.assertEqual(res1.status, SchoolAccessCodeReservation.STATUS_RELEASED)
        self.assertEqual(res1.reserved_at, orig_res1_ts)
        self.assertIsNotNone(res1.released_at)

        # 2. RESERVED + expired code -> stays RESERVED until review, becomes EXPIRED on rejection
        c2_id, app2_id, res2_id = _submit_pending("19b")
        code2 = db.session.get(SchoolAccessCode, c2_id)
        orig_res2_ts = db.session.get(SchoolAccessCodeReservation, res2_id).reserved_at
        code2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.commit()
        SchoolRegistrationService.reject_application(
            self.user_super_admin_a.id, app2_id, "Expired RESERVED rejection"
        )
        db.session.expire_all()
        app2 = db.session.get(SchoolRegistrationApplication, app2_id)
        code2 = db.session.get(SchoolAccessCode, c2_id)
        res2 = db.session.get(SchoolAccessCodeReservation, res2_id)
        self.assertEqual(app2.status, SchoolRegistrationApplication.STATUS_REJECTED)
        self.assertEqual(code2.status, SchoolAccessCode.STATUS_EXPIRED)
        self.assertIsNone(code2.reserved_at)
        self.assertEqual(res2.status, SchoolAccessCodeReservation.STATUS_RELEASED)
        self.assertEqual(res2.reserved_at, orig_res2_ts)
        self.assertIsNotNone(res2.released_at)

        # 3. REVOKED + valid ACTIVE reservation -> remains REVOKED with metadata preserved & reserved_at cleared
        c3_id, app3_id, res3_id = _submit_pending("19c")
        orig_res3_ts = db.session.get(SchoolAccessCodeReservation, res3_id).reserved_at
        SchoolAccessCodeService.revoke_access_code(
            self.user_super_admin_a.id, c3_id, "Revoked pending app"
        )
        code3_before = db.session.get(SchoolAccessCode, c3_id)
        revoked_ts = code3_before.revoked_at
        revoked_by = code3_before.revoked_by_id
        revocation_reason = code3_before.revocation_reason
        SchoolRegistrationService.reject_application(
            self.user_super_admin_a.id, app3_id, "REVOKED rejection"
        )
        db.session.expire_all()
        app3 = db.session.get(SchoolRegistrationApplication, app3_id)
        code3 = db.session.get(SchoolAccessCode, c3_id)
        res3 = db.session.get(SchoolAccessCodeReservation, res3_id)
        self.assertEqual(app3.status, SchoolRegistrationApplication.STATUS_REJECTED)
        self.assertEqual(code3.status, SchoolAccessCode.STATUS_REVOKED)
        self.assertEqual(code3.revoked_at, revoked_ts)
        self.assertEqual(code3.revoked_by_id, revoked_by)
        self.assertEqual(code3.revocation_reason, revocation_reason)
        self.assertIsNone(code3.reserved_at)
        self.assertEqual(res3.status, SchoolAccessCodeReservation.STATUS_RELEASED)
        self.assertEqual(res3.reserved_at, orig_res3_ts)
        self.assertIsNotNone(res3.released_at)

        # 4, 5, 6, 7, 8: Disallowed or inconsistent linked_code states + ACTIVE reservation -> ConflictError + rollback
        now_ts = datetime.now(timezone.utc)
        invalid_scenarios = [
            ("ACTIVE", SchoolAccessCode.STATUS_ACTIVE, None),
            ("REDEEMED", SchoolAccessCode.STATUS_REDEEMED, None),
            ("EXPIRED", SchoolAccessCode.STATUS_EXPIRED, None),
            ("RESERVED_WITH_REVOKED_AT", SchoolAccessCode.STATUS_RESERVED, now_ts),
            ("REVOKED_WITHOUT_REVOKED_AT", SchoolAccessCode.STATUS_REVOKED, None),
        ]
        for idx, (label, target_status, target_revoked_at) in enumerate(invalid_scenarios, start=1):
            c_bad_id, app_bad_id, res_bad_id = _submit_pending(f"19bad_{idx}")
            code_bad = db.session.get(SchoolAccessCode, c_bad_id)
            orig_code_reserved_at = code_bad.reserved_at
            orig_res_reserved_at = db.session.get(SchoolAccessCodeReservation, res_bad_id).reserved_at
            code_bad.status = target_status
            code_bad.revoked_at = target_revoked_at
            db.session.commit()

            with self.assertRaises(ConflictError):
                SchoolRegistrationService.reject_application(
                    self.user_super_admin_a.id,
                    app_bad_id,
                    f"Attempt reject in {label}",
                )

            db.session.expire_all()
            app_after = db.session.get(SchoolRegistrationApplication, app_bad_id)
            code_after = db.session.get(SchoolAccessCode, c_bad_id)
            res_after = db.session.get(SchoolAccessCodeReservation, res_bad_id)
            self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_PENDING)
            self.assertIsNone(app_after.rejection_reason)
            self.assertIsNone(app_after.reviewed_by_user_id)
            self.assertIsNone(app_after.reviewed_at)
            self.assertEqual(code_after.status, target_status)
            self.assertEqual(code_after.revoked_at, target_revoked_at)
            self.assertEqual(code_after.reserved_at, orig_code_reserved_at)
            self.assertEqual(res_after.status, SchoolAccessCodeReservation.STATUS_ACTIVE)
            self.assertEqual(res_after.reserved_at, orig_res_reserved_at)
            self.assertIsNone(res_after.released_at)


if __name__ == "__main__":
    unittest.main()


