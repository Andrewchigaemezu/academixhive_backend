import json
import logging
import os
import secrets
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from unittest.mock import patch
import psycopg
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.permission import Permission
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode, SchoolAccessCodeRedemption
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.academic.school_service import SchoolService
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import ConflictError, SchoolAccessCodeService
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.target_school_resolver import TargetSchoolResolver
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class TestSchoolAccessCodesAndOwnership(unittest.TestCase):
    """
    Comprehensive automated test suite for Super Admin Access Code Generation,
    School Registration, Permanent School Ownership, and Multi-Super-Admin Isolation.
    """

    @classmethod
    def setUpClass(cls):
        # 1. Establish database connection and create isolated test schema
        raw_db_url = os.environ.get("DATABASE_URL")
        if not raw_db_url:
            from app.config import Config
            raw_db_url = Config.DATABASE_URL
        if not raw_db_url:
            raise RuntimeError("DATABASE_URL is not set.")
        cls.psycopg_conn_str = raw_db_url.replace("postgresql+psycopg://", "postgresql://")

        cls.schema_name = f"test_ac_{int(time.time())}_{secrets.token_hex(4)}"
        raw_conn = psycopg.connect(cls.psycopg_conn_str)
        raw_conn.autocommit = True
        with raw_conn.cursor() as cur:
            cur.execute(f"CREATE SCHEMA IF NOT EXISTS {cls.schema_name};")
        raw_conn.close()

        # 2. Initialize Flask app with search_path pointing strictly to the isolated test schema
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

        # 3. Create tables in the isolated test schema
        db.create_all()

        # 4. Roles and Permissions
        cls.test_password = "TestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        cls.role_super_admin = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        cls.role_ict_admin = Role(name="ICT_ADMIN")
        db.session.add_all([cls.role_super_admin, cls.role_principal, cls.role_teacher, cls.role_ict_admin])
        db.session.flush()

        perms = {
            "manage_school": "Manage core school info",
            "view_users": "View user accounts",
            "manage_users": "Manage user accounts",
            "view_registration_codes": "View registration codes",
        }
        cls.perm_objs = {}
        for p_name, p_desc in perms.items():
            p = Permission(name=p_name, description=p_desc)
            db.session.add(p)
            cls.perm_objs[p_name] = p
        db.session.flush()

        # SUPER_ADMIN gets manage_school, view_users, manage_users
        for p_name in perms:
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=cls.perm_objs[p_name].id))
        # PRINCIPAL gets manage_school
        db.session.add(RolePermission(role_id=cls.role_principal.id, permission_id=cls.perm_objs["manage_school"].id))
        db.session.flush()

        # 5. Create Super Admin A (Issuer A)
        cls.super_admin_a = User(
            full_name="Super Admin Alpha",
            email="super_admin_a@donec.test",
            phone="08011112222",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        # 6. Create Super Admin B (Issuer B)
        cls.super_admin_b = User(
            full_name="Super Admin Beta",
            email="super_admin_b@donec.test",
            phone="08033334444",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add_all([cls.super_admin_a, cls.super_admin_b])
        db.session.flush()

        cls.dummy_code = SchoolAccessCode(
            issuer_id=cls.super_admin_a.id,
            code_hash=hashlib.sha256(b"OWNERSHIP_DUMMY_CODE").hexdigest(),
            code_prefix="ACX-OWN0",
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.dummy_code)
        db.session.flush()

        # 7. Create Non-Admin User (Teacher)
        cls.dummy_school = School(
            name="Fixture Baseline School",
            email="fixture_baseline@donec.test",
            phone="08055556666",
            address="1 Baseline Avenue",
            owner_id=cls.super_admin_a.id,
            access_code_id=cls.dummy_code.id,
        )
        db.session.add(cls.dummy_school)
        db.session.flush()

        cls.teacher_user = User(
            full_name="Teacher Tester",
            email="teacher_tester@donec.test",
            phone="08077778888",
            school_id=cls.dummy_school.id,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(cls.teacher_user)
        db.session.flush()

        db.session.add(UserRole(user_id=cls.super_admin_a.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.teacher_user.id, role_id=cls.role_teacher.id, school_id=cls.dummy_school.id))
        db.session.commit()

        cls.client = cls.app.test_client()

        # Generate auth tokens
        cls.token_super_admin_a = AuthService.create_access_token(cls.super_admin_a)
        cls.token_super_admin_b = AuthService.create_access_token(cls.super_admin_b)
        cls.token_teacher = AuthService.create_access_token(cls.teacher_user)

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.remove()
            try:
                if hasattr(cls, "_on_connect"):
                    event.remove(db.engine, "connect", cls._on_connect)
                if hasattr(cls, "_on_checkout"):
                    event.remove(db.engine, "checkout", cls._on_checkout)
            except Exception:
                pass
            db.engine.dispose()
            raw_conn = psycopg.connect(cls.psycopg_conn_str)
            raw_conn.autocommit = True
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP SCHEMA IF EXISTS {cls.schema_name} CASCADE;")
            raw_conn.close()
        finally:
            cls.app_context.pop()

    def setUp(self):
        db.session.execute(text(f"SET search_path TO {self.schema_name};"))

    def tearDown(self):
        db.session.rollback()

    def _headers(self, token: str):
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    # =========================================================================
    # Part 1: Access Code Generation, Security, and Lifecycle
    # =========================================================================

    def test_01_super_admin_can_generate_access_code(self):
        """Authenticated Super Admin generates single-use access code; plaintext returned once, hash stored."""
        res = SchoolAccessCodeService.generate_access_code(
            calling_user=self.super_admin_a,
            expires_in_days=30,
        )
        self.assertIn("code", res)
        self.assertTrue(res["code"].startswith("ACADEMIXHIVE-"))
        self.assertEqual(res["issuer_id"], self.super_admin_a.id)
        self.assertEqual(res["status"], "ACTIVE")
        self.assertNotIn("max_uses", res)
        self.assertNotIn("times_redeemed", res)
        self.assertIsNotNone(res["expires_at"])

        # Check DB record stores SHA-256 hash, not plaintext
        code_record = db.session.get(SchoolAccessCode, res["id"])
        self.assertIsNotNone(code_record)
        self.assertNotEqual(code_record.code_hash, res["code"])
        self.assertEqual(len(code_record.code_hash), 64)  # SHA-256 hex length
        self.assertEqual(code_record.issuer_id, self.super_admin_a.id)

    def test_02_non_super_admin_denied_from_generating_code(self):
        """Teachers and non-super-admin users are strictly denied from code generation."""
        with self.assertRaises(PermissionError) as ctx:
            SchoolAccessCodeService.generate_access_code(
                calling_user=self.teacher_user,
            )
        self.assertIn("platform administrators", str(ctx.exception))

        # Test endpoint returns 403
        resp = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_teacher),
            json={"expires_in_days": 7},
        )
        self.assertEqual(resp.status_code, 403)

    def test_03_caller_cannot_forge_issuer_id(self):
        """Issuer is permanently bound to authenticated caller; caller cannot specify another issuer."""
        res = SchoolAccessCodeService.generate_access_code(
            calling_user=self.super_admin_a,
        )
        self.assertEqual(res["issuer_id"], self.super_admin_a.id)
        self.assertNotEqual(res["issuer_id"], self.super_admin_b.id)

    def test_04_list_codes_isolated_to_authenticated_issuer(self):
        """Super Admin A only sees their own codes; Super Admin B cannot see Super Admin A's codes."""
        code_a = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_b)

        list_a = SchoolAccessCodeService.list_access_codes(calling_user=self.super_admin_a)
        ids_a = [c["id"] for c in list_a["items"]]
        self.assertIn(code_a["id"], ids_a)
        self.assertNotIn(code_b["id"], ids_a)

        list_b = SchoolAccessCodeService.list_access_codes(calling_user=self.super_admin_b)
        ids_b = [c["id"] for c in list_b["items"]]
        self.assertIn(code_b["id"], ids_b)
        self.assertNotIn(code_a["id"], ids_b)

    def test_05_get_code_detail_and_cross_admin_rejection(self):
        """Super Admin A can inspect their code; Super Admin B gets identical not-found isolation."""
        code_a = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)

        detail_a = SchoolAccessCodeService.get_access_code(
            calling_user=self.super_admin_a,
            code_id=code_a["id"],
        )
        self.assertEqual(detail_a["id"], code_a["id"])

        # Super Admin B cannot view Super Admin A's code or distinguish it from nonexistent ID
        with self.assertRaises(ValueError) as ctx_cross:
            SchoolAccessCodeService.get_access_code(
                calling_user=self.super_admin_b,
                code_id=code_a["id"],
            )
        with self.assertRaises(ValueError) as ctx_missing:
            SchoolAccessCodeService.get_access_code(
                calling_user=self.super_admin_b,
                code_id=999999,
            )
        self.assertIn("not found", str(ctx_cross.exception))
        self.assertIn("not found", str(ctx_missing.exception))

    def test_06_revoke_access_code_and_cross_admin_rejection(self):
        """Super Admin A revokes their code; Super Admin B cannot revoke or enumerate it."""
        code_a = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)

        # Super Admin B cannot revoke
        with self.assertRaises(ValueError) as ctx_cross:
            SchoolAccessCodeService.revoke_access_code(
                calling_user=self.super_admin_b,
                code_id=code_a["id"],
            )
        self.assertIn("not found", str(ctx_cross.exception))

        # Super Admin A revokes
        rev_res = SchoolAccessCodeService.revoke_access_code(
            calling_user=self.super_admin_a,
            code_id=code_a["id"],
            reason="Testing revocation lifecycle",
        )
        self.assertEqual(rev_res["status"], "REVOKED")
        self.assertIsNotNone(rev_res["revoked_at"])

        # Already revoked code cannot be revoked again
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(
                calling_user=self.super_admin_a,
                code_id=code_a["id"],
            )
        self.assertIn("already revoked", str(ctx.exception))

    # =========================================================================
    # Part 2: School Registration with Access Code & Transaction Integrity
    # =========================================================================

    def _setup_verification_code(self, email: str) -> str:
        code, _ = VerificationService.generate_code(
            email=email,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
        )
        return code

    def _setup_verification_token(self, email: str, raw_code: str) -> str:
        otp = self._setup_verification_code(email)
        return SchoolRegistrationService.verify_applicant_email(
            applicant_email=email,
            access_code=raw_code,
            verification_code=otp,
        )["verification_token"]

    def _mint_token_direct(self, email: str, code_id: int) -> str:
        otp = self._setup_verification_code(email)
        vc_rec = VerificationService.verify_code_and_get_record(
            email=email.strip().lower(),
            code=otp,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
            exact_scope=True,
            commit=True,
        )
        return SchoolRegistrationService._create_verification_token(
            vc_id=vc_rec.id,
            applicant_email=email.strip().lower(),
            access_code_id=code_id,
        )

    def _apply_and_approve(self, issuer, reg_data: dict):
        app = SchoolRegistrationService.submit_application(reg_data)
        return SchoolRegistrationService.approve_application(
            calling_user=issuer,
            application_id=app.id,
        )

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_07_successful_registration_with_valid_access_code(self, mock_email):
        """
        Submission reserves code without provisioning; approval by issuing Super Admin
        provisions School, Principal, permanent ownership, marks code REDEEMED, and creates redemption.
        """
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        raw_code = code_res["code"]

        applicant_email = "applicant_success_01@donec.test"
        v_token = self._setup_verification_token(applicant_email, raw_code)

        reg_data = {
            "school_name": "Alpha Academy 01",
            "school_email": "alpha_academy_01@donec.test",
            "school_phone": "08012345678",
            "school_address": "100 Alpha Way, Lagos",
            "applicant_name": "Chief Principal Alpha",
            "applicant_email": applicant_email,
            "applicant_phone": "08012345679",
            "verification_token": v_token,
            "access_code": raw_code,
        }

        app = SchoolRegistrationService.submit_application(reg_data)
        self.assertEqual(app.status, SchoolRegistrationApplication.STATUS_PENDING)
        ac_reserved = db.session.get(SchoolAccessCode, code_res["id"])
        self.assertEqual(ac_reserved.status, SchoolAccessCode.STATUS_RESERVED)
        self.assertIsNone(School.query.filter_by(email="alpha_academy_01@donec.test").first())

        result = SchoolRegistrationService.approve_application(
            calling_user=self.super_admin_a,
            application_id=app.id,
        )

        # Verify School permanent owner
        school = db.session.get(School, result["school"].id)
        self.assertIsNotNone(school)
        self.assertEqual(school.owner_id, self.super_admin_a.id)
        self.assertEqual(school.access_code_id, code_res["id"])

        # Verify Access Code consumed
        ac = db.session.get(SchoolAccessCode, code_res["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_REDEEMED)
        self.assertIsNotNone(ac.redeemed_at)

        # Verify Redemption Audit
        redemptions = SchoolAccessCodeRedemption.query.filter_by(access_code_id=ac.id).all()
        self.assertEqual(len(redemptions), 1)
        self.assertEqual(redemptions[0].school_id, school.id)
        self.assertEqual(redemptions[0].application_id, app.id)
        self.assertEqual(redemptions[0].redeemed_by_applicant_email, applicant_email)

    def test_08_registration_fails_with_invalid_code(self):
        """Non-existent access code is rejected with uniform non-enumerating error."""
        applicant_email = "applicant_bad_code@donec.test"
        v_tok = self._mint_token_direct(applicant_email, 999999)

        reg_data = {
            "school_name": "Fake Code Academy",
            "school_email": "fake_code_school@donec.test",
            "school_phone": "08012345678",
            "school_address": "100 Fake St",
            "applicant_name": "Fake Principal",
            "applicant_email": applicant_email,
            "applicant_phone": "08012345679",
            "verification_token": v_tok,
            "access_code": "DONEC-FAK1-CODE-9999-0000",
        }

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application(reg_data)
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    def test_09_registration_fails_with_expired_code(self):
        """Expired access code is rejected with uniform non-enumerating error."""
        expired_at = datetime.now(timezone.utc) - timedelta(hours=1)
        code_res = SchoolAccessCodeService.generate_access_code(
            calling_user=self.super_admin_a,
        )
        code_rec = db.session.get(SchoolAccessCode, code_res["id"])
        code_rec.expires_at = expired_at
        db.session.commit()

        applicant_email = "applicant_expired@donec.test"
        v_tok = self._mint_token_direct(applicant_email, code_res["id"])

        reg_data = {
            "school_name": "Expired School",
            "school_email": "expired_school@donec.test",
            "school_phone": "08012345678",
            "school_address": "100 Expired St",
            "applicant_name": "Expired Principal",
            "applicant_email": applicant_email,
            "applicant_phone": "08012345679",
            "verification_token": v_tok,
            "access_code": code_res["code"],
        }

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application(reg_data)
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    def test_10_registration_fails_with_revoked_code(self):
        """Revoked access code is rejected with uniform non-enumerating error."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        SchoolAccessCodeService.revoke_access_code(calling_user=self.super_admin_a, code_id=code_res["id"])

        applicant_email = "applicant_revoked@donec.test"
        v_tok = self._mint_token_direct(applicant_email, code_res["id"])

        reg_data = {
            "school_name": "Revoked Code School",
            "school_email": "revoked_school@donec.test",
            "school_phone": "08012345678",
            "school_address": "100 Revoked St",
            "applicant_name": "Revoked Principal",
            "applicant_email": applicant_email,
            "applicant_phone": "08012345679",
            "verification_token": v_tok,
            "access_code": code_res["code"],
        }

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application(reg_data)
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_11_single_use_code_cannot_be_redeemed_twice(self, mock_email):
        """Reserved or redeemed single-use code rejects subsequent submission attempts uniformly."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        raw_code = code_res["code"]

        # First submission reserves the code
        email1 = "app_once_1@donec.test"
        v_tok1 = self._setup_verification_token(email1, raw_code)
        app1 = SchoolRegistrationService.submit_application({
            "school_name": "Single Use School 1",
            "school_email": "single_use_1@donec.test",
            "school_phone": "08011112222",
            "school_address": "1 St",
            "applicant_name": "P1",
            "applicant_email": email1,
            "applicant_phone": "08011112223",
            "verification_token": v_tok1,
            "access_code": raw_code,
        })

        # Second submission while RESERVED fails with uniform ValueError (non-ConflictError)
        email2 = "app_once_2@donec.test"
        v_tok2 = self._mint_token_direct(email2, code_res["id"])
        with self.assertRaises(ValueError) as ctx_res:
            SchoolRegistrationService.submit_application({
                "school_name": "Single Use School 2",
                "school_email": "single_use_2@donec.test",
                "school_phone": "08011113333",
                "school_address": "2 St",
                "applicant_name": "P2",
                "applicant_email": email2,
                "applicant_phone": "08011113334",
                "verification_token": v_tok2,
                "access_code": raw_code,
            })
        self.assertNotIsInstance(ctx_res.exception, ConflictError)
        self.assertEqual(str(ctx_res.exception), "Invalid or ineligible access code.")

        # Approve first application -> REDEEMED; subsequent reuse remains rejected uniformly
        SchoolRegistrationService.approve_application(calling_user=self.super_admin_a, application_id=app1.id)
        email3 = "app_once_3@donec.test"
        v_tok3 = self._mint_token_direct(email3, code_res["id"])
        with self.assertRaises(ValueError) as ctx_red:
            SchoolRegistrationService.submit_application({
                "school_name": "Single Use School 3",
                "school_email": "single_use_3@donec.test",
                "school_phone": "08011113335",
                "school_address": "3 St",
                "applicant_name": "P3",
                "applicant_email": email3,
                "applicant_phone": "08011113336",
                "verification_token": v_tok3,
                "access_code": raw_code,
            })
        self.assertNotIsInstance(ctx_red.exception, ConflictError)
        self.assertEqual(str(ctx_red.exception), "Invalid or ineligible access code.")

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_12_rejection_releases_code_for_single_reuse(self, mock_email):
        """Rejecting a pending application releases the reservation so the code can be used once more."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        raw_code = code_res["code"]

        e1 = "reuse_1@donec.test"
        tok1 = self._setup_verification_token(e1, raw_code)
        app1 = SchoolRegistrationService.submit_application({
            "school_name": "Release School 1",
            "school_email": "release_school_1@donec.test",
            "school_phone": "08011114444",
            "school_address": "4 St",
            "applicant_name": "RP1",
            "applicant_email": e1,
            "applicant_phone": "08011114445",
            "verification_token": tok1,
            "access_code": raw_code,
        })
        SchoolRegistrationService.reject_application(
            calling_user=self.super_admin_a,
            application_id=app1.id,
            rejection_reason="Incomplete documentation",
        )
        ac = db.session.get(SchoolAccessCode, code_res["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)

        e2 = "reuse_2@donec.test"
        tok2 = self._setup_verification_token(e2, raw_code)
        app2 = SchoolRegistrationService.submit_application({
            "school_name": "Release School 2",
            "school_email": "release_school_2@donec.test",
            "school_phone": "08011115555",
            "school_address": "5 St",
            "applicant_name": "RP2",
            "applicant_email": e2,
            "applicant_phone": "08011115556",
            "verification_token": tok2,
            "access_code": raw_code,
        })
        SchoolRegistrationService.approve_application(calling_user=self.super_admin_a, application_id=app2.id)
        ac = db.session.get(SchoolAccessCode, code_res["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_REDEEMED)

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_13_redeemed_code_cannot_be_revoked_and_school_stays_intact(self, mock_email):
        """Rule D: A REDEEMED code cannot be revoked; school remains active and permanently owned."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        email = "applicant_rev_preserve@donec.test"
        tok = self._setup_verification_token(email, code_res["code"])

        reg_res = self._apply_and_approve(self.super_admin_a, {
            "school_name": "Preserved School",
            "school_email": "preserved_school@donec.test",
            "school_phone": "08088881111",
            "school_address": "100 Preserved St",
            "applicant_name": "Preserved Principal",
            "applicant_email": email,
            "applicant_phone": "08088881112",
            "verification_token": tok,
            "access_code": code_res["code"],
        })
        school_id = reg_res["school"].id

        with self.assertRaises(ConflictError):
            SchoolAccessCodeService.revoke_access_code(calling_user=self.super_admin_a, code_id=code_res["id"])

        # The school is still active and owned by Super Admin A!
        school = db.session.get(School, school_id)
        self.assertIsNotNone(school)
        self.assertTrue(school.is_active)
        self.assertEqual(school.owner_id, self.super_admin_a.id)

    def test_14_frontend_cannot_forge_owner_id(self):
        """Frontend submitting 'owner_id' or 'issuer_id' is rejected with validation error."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        email = "applicant_forgery@donec.test"
        tok = self._setup_verification_token(email, code_res["code"])

        reg_data = {
            "school_name": "Forgery School",
            "school_email": "forgery_school@donec.test",
            "school_phone": "08099991111",
            "school_address": "1 Forgery St",
            "applicant_name": "Attacker",
            "applicant_email": email,
            "applicant_phone": "08099991112",
            "verification_token": tok,
            "access_code": code_res["code"],
            "owner_id": 9999,  # Forgery attempt
        }

        with self.assertRaises(ValueError) as ctx:
            SchoolRegistrationService.submit_application(reg_data)
        self.assertIn("Fields not allowed: owner_id", str(ctx.exception))

    def test_15_registration_failure_rolls_back_atomically(self):
        """If verification token is invalid, transaction rolls back; code stays ACTIVE without reservation."""
        code_res = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        raw_code = code_res["code"]

        reg_data = {
            "school_name": "Rollback Test School",
            "school_email": "rollback_school@donec.test",
            "school_phone": "08077771111",
            "school_address": "1 Rollback St",
            "applicant_name": "Rollback Principal",
            "applicant_email": "rollback_applicant@donec.test",
            "applicant_phone": "08077771112",
            "verification_token": "invalid.rollback.token",
            "access_code": raw_code,
        }

        with self.assertRaises(ValueError):
            SchoolRegistrationService.submit_application(reg_data)

        # Confirm school was not created
        school = School.query.filter_by(email="rollback_school@donec.test").first()
        self.assertIsNone(school)

        # Confirm code was NOT reserved
        ac = db.session.get(SchoolAccessCode, code_res["id"])
        self.assertEqual(ac.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(ac.reserved_at)

    # =========================================================================
    # Part 3: Multi-Super-Admin Ownership and Tenant Isolation (Rule B & Section 7)
    # =========================================================================

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_16_multi_super_admin_isolation_get_and_list_schools(self, mock_email):
        """
        Super Admin A owns School Alpha. Super Admin B owns School Beta.
        Super Admin A can only access School Alpha.
        Super Admin B can only access School Beta.
        Cross-access is strictly denied.
        """
        # Super Admin A issues code and approves School Alpha
        code_a = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        e_a = "principal_alpha_reg@donec.test"
        tok_a = self._setup_verification_token(e_a, code_a["code"])
        reg_a = self._apply_and_approve(self.super_admin_a, {
            "school_name": "School Alpha Distinct",
            "school_email": "school_alpha_distinct@donec.test",
            "school_phone": "08011110001",
            "school_address": "Alpha Ave",
            "applicant_name": "Principal Alpha",
            "applicant_email": e_a,
            "applicant_phone": "08011110002",
            "verification_token": tok_a,
            "access_code": code_a["code"],
        })
        school_alpha_id = reg_a["school"].id

        # Super Admin B issues code and approves School Beta
        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_b)
        e_b = "principal_beta_reg@donec.test"
        tok_b = self._setup_verification_token(e_b, code_b["code"])
        reg_b = self._apply_and_approve(self.super_admin_b, {
            "school_name": "School Beta Distinct",
            "school_email": "school_beta_distinct@donec.test",
            "school_phone": "08022220001",
            "school_address": "Beta Blvd",
            "applicant_name": "Principal Beta",
            "applicant_email": e_b,
            "applicant_phone": "08022220002",
            "verification_token": tok_b,
            "access_code": code_b["code"],
        })
        school_beta_id = reg_b["school"].id

        # 1. Super Admin A can retrieve School Alpha
        s_alpha = SchoolService.get_school(calling_user=self.super_admin_a, school_id=school_alpha_id)
        self.assertEqual(s_alpha.id, school_alpha_id)

        # 2. Super Admin A is DENIED from retrieving School Beta
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(calling_user=self.super_admin_a, school_id=school_beta_id)
        self.assertIn("do not own this school", str(ctx.exception))

        # 3. Super Admin B can retrieve School Beta
        s_beta = SchoolService.get_school(calling_user=self.super_admin_b, school_id=school_beta_id)
        self.assertEqual(s_beta.id, school_beta_id)

        # 4. Super Admin B is DENIED from retrieving School Alpha
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.get_school(calling_user=self.super_admin_b, school_id=school_alpha_id)
        self.assertIn("do not own this school", str(ctx.exception))

        # 5. Route tests: GET /api/schools/<id>
        resp_a_on_beta = self.client.get(
            f"/api/schools/{school_beta_id}",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_a_on_beta.status_code, 403)

        resp_b_on_alpha = self.client.get(
            f"/api/schools/{school_alpha_id}",
            headers=self._headers(self.token_super_admin_b),
        )
        self.assertEqual(resp_b_on_alpha.status_code, 403)

        # 6. List isolation: SchoolService.list_schools
        schools_a = SchoolService.list_schools(calling_user=self.super_admin_a)
        ids_for_a = [s.id for s in schools_a]
        self.assertIn(school_alpha_id, ids_for_a)
        self.assertNotIn(school_beta_id, ids_for_a)

        schools_b = SchoolService.list_schools(calling_user=self.super_admin_b)
        ids_for_b = [s.id for s in schools_b]
        self.assertIn(school_beta_id, ids_for_b)
        self.assertNotIn(school_alpha_id, ids_for_b)

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_17_cross_super_admin_target_school_resolver_denial(self, mock_email):
        """TargetSchoolResolver denies cross-Super-Admin access; DB forbids unowned schools."""
        # Setup owned schools
        code_a = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_a)
        ea = "resolver_alpha@donec.test"
        tok_a = self._setup_verification_token(ea, code_a["code"])
        rega = self._apply_and_approve(self.super_admin_a, {
            "school_name": "Resolver School Alpha",
            "school_email": "resolver_alpha@donec.test",
            "school_phone": "08033330001",
            "school_address": "A Rd",
            "applicant_name": "RA",
            "applicant_email": ea,
            "applicant_phone": "08033330002",
            "verification_token": tok_a,
            "access_code": code_a["code"],
        })
        sa_id = rega["school"].id

        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_b)
        eb = "resolver_beta@donec.test"
        tok_b = self._setup_verification_token(eb, code_b["code"])
        regb = self._apply_and_approve(self.super_admin_b, {
            "school_name": "Resolver School Beta",
            "school_email": "resolver_beta@donec.test",
            "school_phone": "08044440001",
            "school_address": "B Rd",
            "applicant_name": "RB",
            "applicant_email": eb,
            "applicant_phone": "08044440002",
            "verification_token": tok_b,
            "access_code": code_b["code"],
        })
        sb_id = regb["school"].id

        # resolve_target_school
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(calling_user=self.super_admin_a, explicit_school_id=sb_id)
        self.assertIn("do not own this school", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_target_school(calling_user=self.super_admin_b, explicit_school_id=sa_id)
        self.assertIn("do not own this school", str(ctx.exception))

        # resolve_resource_school
        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(calling_user=self.super_admin_a, resource_school_id=sb_id)
        self.assertIn("do not own this school", str(ctx.exception))

        with self.assertRaises(PermissionError) as ctx:
            TargetSchoolResolver.resolve_resource_school(calling_user=self.super_admin_b, resource_school_id=sa_id)
        self.assertIn("do not own this school", str(ctx.exception))

        # Unowned / codeless schools are impossible at the database constraint level
        unowned_school = School(
            name="Unowned Resolver Target",
            email="unowned_resolver@donec.test",
            phone="08055550999",
            address="Unowned Way",
            owner_id=None,
            access_code_id=None,
            is_active=True,
        )
        db.session.add(unowned_school)
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_18_cross_super_admin_deactivation_and_deletion_denied(self, mock_email):
        """Super Admin A cannot deactivate, reactivate, or delete Super Admin B's school."""
        code_b = SchoolAccessCodeService.generate_access_code(calling_user=self.super_admin_b)
        eb = "deact_beta@donec.test"
        tok_b = self._setup_verification_token(eb, code_b["code"])
        regb = self._apply_and_approve(self.super_admin_b, {
            "school_name": "Deact School Beta",
            "school_email": "deact_beta@donec.test",
            "school_phone": "08055550001",
            "school_address": "Beta St",
            "applicant_name": "DB",
            "applicant_email": eb,
            "applicant_phone": "08055550002",
            "verification_token": tok_b,
            "access_code": code_b["code"],
        })
        sb_id = regb["school"].id

        # Super Admin A cannot deactivate School Beta
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.deactivate_school(calling_user=self.super_admin_a, school_id=sb_id)
        self.assertIn("do not own this school", str(ctx.exception))

        # Super Admin A cannot delete School Beta
        with self.assertRaises(PermissionError) as ctx:
            SchoolService.delete_school(calling_user=self.super_admin_a, school_id=sb_id, confirmation_name="Deact School Beta")
        self.assertIn("do not own this school", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
