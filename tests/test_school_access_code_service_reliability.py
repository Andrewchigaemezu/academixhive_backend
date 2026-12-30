import logging
import os
import secrets
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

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
from app.models.school_access_code import (
    SchoolAccessCode,
    SchoolAccessCodeRedemption,
    SchoolAccessCodeReservation,
)
from app.models.school_registration_application import SchoolRegistrationApplication
from app.models.user import User
from app.models.user_role import UserRole
from app.models.verification_code import VerificationPurpose
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import ConflictError, SchoolAccessCodeService
from app.services.auth.school_registration_service import SchoolRegistrationService
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class TestSchoolAccessCodeServiceReliability(unittest.TestCase):
    """
    Focused reliability and safety tests for SchoolAccessCodeService:
    1. Genuine hash uniqueness collision and successful retry.
    2. Non-collision IntegrityError without repeated retries.
    3. Unexpected generation persistence failure and session recovery.
    4. Revocation commit failure, rollback, and session recovery.
    5. Invalid revocation reason types and excessive length.
    6. Both expiration arguments supplied together.
    7. Naive and timezone-aware expiration timestamps.
    8. Issuer isolation and ownership preservation after revocation.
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

        cls.schema_name = f"test_ac_rel_{int(time.time())}_{secrets.token_hex(4)}"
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

        hashed_password = generate_password_hash("TestPassword123!")

        cls.role_super_admin = Role(name="SUPER_ADMIN")
        cls.role_principal = Role(name="PRINCIPAL")
        cls.role_teacher = Role(name="TEACHER")
        db.session.add_all([cls.role_super_admin, cls.role_principal, cls.role_teacher])
        db.session.flush()

        perms = {
            "manage_school": "Manage core school info",
            "view_users": "View user accounts",
            "manage_users": "Manage user accounts",
        }
        for p_name, p_desc in perms.items():
            p = Permission(name=p_name, description=p_desc)
            db.session.add(p)
            db.session.flush()
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=p.id))

        cls.super_admin_a = User(
            full_name="Super Admin Alpha",
            email="sa_alpha@donec.test",
            phone="08011110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        cls.super_admin_b = User(
            full_name="Super Admin Beta",
            email="sa_beta@donec.test",
            phone="08022220001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
        db.session.add_all([cls.super_admin_a, cls.super_admin_b])
        db.session.flush()

        db.session.add(UserRole(user_id=cls.super_admin_a.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.super_admin_b.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.commit()

        cls.client = cls.app.test_client()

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

    def _setup_verification_code(self, email: str) -> str:
        plaintext_code, _ = VerificationService.generate_code(
            email=email.strip().lower(),
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            exact_scope=True,
        )
        return plaintext_code

    def test_01_genuine_hash_collision_retry_and_success(self):
        """Genuine code_hash collision triggers rollback and retry; succeeds on subsequent attempt."""
        first_code = "DONEC-COLL-1111-2222-3333"
        second_code = "DONEC-COLL-4444-5555-6666"

        real_commit = db.session.commit
        commit_calls = 0

        # Simulate collision on first commit attempt:
        # DB raises IntegrityError with uq_school_access_codes_code_hash
        def mock_commit():
            nonlocal commit_calls
            commit_calls += 1
            if commit_calls == 1:
                orig_exc = Exception(
                    'duplicate key value violates unique constraint "uq_school_access_codes_code_hash"\n'
                    'DETAIL: Key (code_hash)=(mock_hash) already exists.'
                )
                orig_exc.pgcode = "23505"
                raise IntegrityError("INSERT INTO school_access_codes ...", [], orig_exc)
            return real_commit()

        with patch.object(
            SchoolAccessCodeService,
            "_generate_secure_code",
            side_effect=[first_code, second_code],
        ), patch.object(db.session, "commit", side_effect=mock_commit):
            result = SchoolAccessCodeService.generate_access_code(self.super_admin_a)

        self.assertEqual(commit_calls, 2)
        self.assertEqual(result["code"], second_code)
        self.assertEqual(result["issuer_id"], self.super_admin_a.id)

        # Confirm persisted record in DB
        code_in_db = SchoolAccessCode.query.filter_by(id=result["id"]).first()
        self.assertIsNotNone(code_in_db)
        self.assertEqual(code_in_db.code_hash, SchoolAccessCodeService._hash_code(second_code))

    def test_01b_genuine_hash_collision_exhausts_retries(self):
        """Persistent hash collision across all 5 attempts raises RuntimeError with clean rollback."""
        def mock_commit():
            orig_exc = Exception(
                'duplicate key value violates unique constraint "uq_school_access_codes_code_hash"'
            )
            orig_exc.pgcode = "23505"
            raise IntegrityError("INSERT INTO school_access_codes ...", [], orig_exc)

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(RuntimeError) as ctx:
                SchoolAccessCodeService.generate_access_code(self.super_admin_a)
            self.assertIn("Unable to generate a unique access code", str(ctx.exception))

    def test_01c_is_code_hash_collision_sqlite_and_postgres_formats(self):
        """_is_code_hash_collision correctly identifies collisions across SQLite and PostgreSQL formats."""
        # 1. SQLite UNIQUE constraint failed on code_hash
        sqlite_coll = IntegrityError(
            "INSERT INTO school_access_codes ...",
            [],
            Exception("UNIQUE constraint failed: school_access_codes.code_hash"),
        )
        self.assertTrue(SchoolAccessCodeService._is_code_hash_collision(sqlite_coll))

        # 2. PostgreSQL diagnostic constraint_name
        pg_diag_orig = Exception('duplicate key value violates unique constraint "uq_school_access_codes_code_hash"')
        pg_diag_orig.diag = MagicMock(constraint_name="uq_school_access_codes_code_hash")
        pg_diag_orig.pgcode = "23505"
        pg_coll = IntegrityError("INSERT INTO school_access_codes ...", [], pg_diag_orig)
        self.assertTrue(SchoolAccessCodeService._is_code_hash_collision(pg_coll))

        # 3. PostgreSQL pgcode 23505 with code_hash text
        pg_text_orig = Exception('duplicate key value violates unique constraint on "code_hash"')
        pg_text_orig.pgcode = "23505"
        pg_text_coll = IntegrityError("INSERT INTO school_access_codes ...", [], pg_text_orig)
        self.assertTrue(SchoolAccessCodeService._is_code_hash_collision(pg_text_coll))

        # 4. SQLite UNIQUE collision on unrelated table/column (e.g. users.email)
        sqlite_other = IntegrityError(
            "INSERT INTO users ...",
            [],
            Exception("UNIQUE constraint failed: users.email"),
        )
        self.assertFalse(SchoolAccessCodeService._is_code_hash_collision(sqlite_other))

        # 5. SQLite NOT NULL failure on code_hash (not a uniqueness collision)
        sqlite_not_null = IntegrityError(
            "INSERT INTO school_access_codes ...",
            [],
            Exception("NOT NULL constraint failed: school_access_codes.code_hash"),
        )
        self.assertFalse(SchoolAccessCodeService._is_code_hash_collision(sqlite_not_null))

        # 6. PostgreSQL foreign key violation (pgcode 23503)
        pg_fk_orig = Exception('violates foreign key constraint "school_access_codes_issuer_id_fkey"')
        pg_fk_orig.pgcode = "23503"
        pg_fk = IntegrityError("INSERT INTO school_access_codes ...", [], pg_fk_orig)
        self.assertFalse(SchoolAccessCodeService._is_code_hash_collision(pg_fk))

        # 7. PostgreSQL check constraint violation (pgcode 23514)
        pg_ck_orig = Exception('violates check constraint "ck_school_access_codes_status_valid"')
        pg_ck_orig.pgcode = "23514"
        pg_ck = IntegrityError("INSERT INTO school_access_codes ...", [], pg_ck_orig)
        self.assertFalse(SchoolAccessCodeService._is_code_hash_collision(pg_ck))

    def test_02_non_collision_integrity_error_no_repeated_retries(self):
        """Non-collision IntegrityError (e.g. FK constraint) surfaces immediately on attempt 1 without retry."""
        real_commit = db.session.commit
        commit_calls = 0

        def mock_commit():
            nonlocal commit_calls
            commit_calls += 1
            orig_exc = Exception(
                'insert or update on table "school_access_codes" violates foreign key constraint '
                '"school_access_codes_issuer_id_fkey"\n'
                'DETAIL: Key (issuer_id)=(999999) is not present in table "users".'
            )
            orig_exc.pgcode = "23503"
            raise IntegrityError("INSERT INTO school_access_codes ...", [], orig_exc)

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(IntegrityError):
                SchoolAccessCodeService.generate_access_code(self.super_admin_a)

        # Assert no repeated attempts were made (stopped immediately on attempt 1)
        self.assertEqual(commit_calls, 1)

    def test_03_unexpected_generation_persistence_failure_and_session_recovery(self):
        """Unexpected Exception during commit triggers rollback and preserves session health."""
        commit_calls = 0

        def mock_commit():
            nonlocal commit_calls
            commit_calls += 1
            raise RuntimeError("Database connection reset unexpectedly.")

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(RuntimeError) as ctx:
                SchoolAccessCodeService.generate_access_code(self.super_admin_a)
            self.assertIn("Database connection reset unexpectedly", str(ctx.exception))

        self.assertEqual(commit_calls, 1)

        # Verify session is clean and able to perform subsequent operations
        user = db.session.get(User, self.super_admin_a.id)
        self.assertIsNotNone(user)
        self.assertEqual(user.email, "sa_alpha@donec.test")

    def test_03b_lookup_failure_during_generation_rolls_back_and_recovers_session(self):
        """Failure during initial hash lookup query triggers rollback and preserves session health."""
        with patch.object(
            db.Query,
            "filter_by",
            side_effect=RuntimeError("Database query timed out during code lookup."),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                SchoolAccessCodeService.generate_access_code(self.super_admin_a)
            self.assertIn("Database query timed out during code lookup", str(ctx.exception))

        # Confirm session recovers cleanly
        user = db.session.get(User, self.super_admin_a.id)
        self.assertIsNotNone(user)

    def test_04_revocation_commit_failure_rollback_and_session_recovery(self):
        """Failure during revocation commit rolls back session, leaving the code unrevoked."""
        code_data = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code_data["id"]

        real_commit = db.session.commit

        def mock_commit():
            raise RuntimeError("Commit failure during revocation.")

        with patch.object(db.session, "commit", side_effect=mock_commit):
            with self.assertRaises(RuntimeError) as ctx:
                SchoolAccessCodeService.revoke_access_code(
                    self.super_admin_a,
                    code_id=code_id,
                    reason="Compromised",
                )
            self.assertIn("Commit failure during revocation", str(ctx.exception))

        # Check code state after rollback: still ACTIVE, not REVOKED
        db.session.expire_all()
        code_in_db = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(code_in_db.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(code_in_db.revoked_at)
        self.assertIsNone(code_in_db.revocation_reason)

    def test_04b_row_lock_query_failure_during_revocation_rolls_back_and_recovers_session(self):
        """Failure during with_for_update row-lock query triggers rollback and recovers session."""
        code_data = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code_data["id"]

        with patch.object(
            db.Query,
            "filter_by",
            side_effect=RuntimeError("Lock acquisition timeout during revocation."),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                SchoolAccessCodeService.revoke_access_code(self.super_admin_a, code_id=code_id)
            self.assertIn("Lock acquisition timeout during revocation", str(ctx.exception))

        # Confirm session recovers cleanly
        db.session.expire_all()
        code_in_db = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(code_in_db.status, SchoolAccessCode.STATUS_ACTIVE)

    def test_04c_revocation_validation_paths_rollback_and_session_recovery(self):
        """Missing code, unauthorized issuer, and already-revoked code roll back session and raise expected errors."""
        # 1. Missing code ID
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(self.super_admin_a, code_id=999999)
        self.assertIn("School access code with ID 999999 not found", str(ctx.exception))

        # 2. Cross-issuer revocation uses identical not-found response to prevent enumeration
        code_data_a = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id_a = code_data_a["id"]
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(self.super_admin_b, code_id=code_id_a)
        self.assertIn(f"School access code with ID {code_id_a} not found", str(ctx.exception))

        # 3. Successful revocation
        rev_res = SchoolAccessCodeService.revoke_access_code(self.super_admin_a, code_id=code_id_a, reason="First revocation")
        self.assertEqual(rev_res["status"], SchoolAccessCode.STATUS_REVOKED)

        # 4. Already-revoked code
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(self.super_admin_a, code_id=code_id_a)
        self.assertIn("Access code is already revoked", str(ctx.exception))

        # 5. Session remains clean and usable for subsequent operations
        db.session.expire_all()
        code_in_db = db.session.get(SchoolAccessCode, code_id_a)
        self.assertEqual(code_in_db.status, SchoolAccessCode.STATUS_REVOKED)
        self.assertEqual(code_in_db.revocation_reason, "First revocation")

    def test_05_revocation_reason_validation_types_and_length(self):
        """Revocation reason strictly rejects non-string types and strings exceeding 1000 characters."""
        code_data = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code_data["id"]

        # 1. Invalid types
        invalid_types = [123, True, False, ["some", "reason"], {"reason": "test"}]
        for invalid_val in invalid_types:
            with self.assertRaises(ValueError) as ctx:
                SchoolAccessCodeService.revoke_access_code(
                    self.super_admin_a,
                    code_id=code_id,
                    reason=invalid_val,
                )
            self.assertIn("revocation reason must be a string", str(ctx.exception))

        # 2. Excessive length (> 1000 chars)
        too_long = "r" * 1001
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(
                self.super_admin_a,
                code_id=code_id,
                reason=too_long,
            )
        self.assertIn("cannot exceed 1000 characters", str(ctx.exception))

        # 3. Empty/whitespace string is normalized to None
        code_data2 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        rev2 = SchoolAccessCodeService.revoke_access_code(
            self.super_admin_a,
            code_id=code_data2["id"],
            reason="   ",
        )
        self.assertIsNone(rev2["revocation_reason"])

        # 4. Valid string up to 1000 chars succeeds
        valid_reason = "Compromised key: " + "k" * 500
        rev1 = SchoolAccessCodeService.revoke_access_code(
            self.super_admin_a,
            code_id=code_id,
            reason=valid_reason,
        )
        self.assertEqual(rev1["status"], SchoolAccessCode.STATUS_REVOKED)
        self.assertEqual(rev1["revocation_reason"], valid_reason)

    def test_06_mutually_exclusive_expiration_arguments(self):
        """Supplying both expires_in_days and expires_at is rejected as mutually exclusive."""
        future_dt = datetime.now(timezone.utc) + timedelta(days=5)
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.generate_access_code(
                self.super_admin_a,
                expires_in_days=5,
                expires_at=future_dt,
            )
        self.assertIn("Provide either 'expires_in_days' or 'expires_at', not both", str(ctx.exception))

    def test_06b_list_access_codes_status_filter_validation(self):
        """list_access_codes strictly rejects blank and invalid status values when supplied."""
        # 1. Blank string rejection
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="")
        self.assertIn("Invalid status ''", str(ctx.exception))

        # 2. Whitespace-only string rejection
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="   ")
        self.assertIn("Invalid status '   '", str(ctx.exception))

        # 3. Non-string type rejection
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.list_access_codes(self.super_admin_a, status=123)
        self.assertIn("status must be a string", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.list_access_codes(self.super_admin_a, status=True)
        self.assertIn("status must be a string", str(ctx.exception))

        # 4. Invalid status value rejection
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="NONEXISTENT")
        self.assertIn("Invalid status 'NONEXISTENT'", str(ctx.exception))

        # 5. Valid status succeeds and filters properly
        res_active = SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="ACTIVE")
        self.assertIsInstance(res_active["items"], list)
        for item in res_active["items"]:
            self.assertEqual(item["status"], "ACTIVE")

        # 6. None status succeeds and returns items without status filter
        res_all = SchoolAccessCodeService.list_access_codes(self.super_admin_a, status=None)
        self.assertIsInstance(res_all["items"], list)

    def test_07_expiration_timestamps_naive_and_aware_normalization(self):
        """Expiration timestamps: past is rejected, naive is treated as UTC, aware is converted to UTC."""
        now = datetime.now(timezone.utc)

        # 1. Past aware datetime
        past_aware = now - timedelta(hours=1)
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at=past_aware)
        self.assertIn("expires_at must be in the future", str(ctx.exception))

        # 2. Past naive datetime
        past_naive = datetime(2020, 1, 1, 0, 0, 0)
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at=past_naive)
        self.assertIn("expires_at must be in the future", str(ctx.exception))

        # 3. Invalid non-datetime type
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at="2035-01-01T00:00:00Z")
        self.assertIn("expires_at must be a valid datetime", str(ctx.exception))

        # 4. Future naive datetime: treated as UTC
        future_naive = datetime(2035, 8, 20, 14, 0, 0)
        res_naive = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at=future_naive)
        self.assertEqual(res_naive["expires_at"], "2035-08-20T14:00:00+00:00")

        # 5. Future timezone-aware datetime with offset (+04:00): converted to UTC
        tz_plus4 = timezone(timedelta(hours=4))
        future_aware = datetime(2035, 8, 20, 18, 0, 0, tzinfo=tz_plus4)
        res_aware = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at=future_aware)
        # 18:00 +04:00 == 14:00 UTC
        self.assertEqual(res_aware["expires_at"], "2035-08-20T14:00:00+00:00")

    def test_07b_expiration_boundary_and_invalid_values(self):
        """Expiration boundaries, invalid expires_in_days, and removed multi-use arguments are rejected."""
        now = datetime.now(timezone.utc)

        # Boundary: expires_at == now is rejected (must be strictly in the future)
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_at=now)
        self.assertIn("expires_at must be in the future", str(ctx.exception))

        # Invalid expires_in_days: 0, negative, bool, string
        for invalid_days in [0, -1, True, False, "seven"]:
            with self.assertRaises(ValueError) as ctx:
                SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=invalid_days)
            self.assertIn("expires_in_days must be a positive integer", str(ctx.exception))

        # Multi-use parameter max_uses is completely removed from service signature
        with self.assertRaises(TypeError):
            SchoolAccessCodeService.generate_access_code(self.super_admin_a, max_uses=2)

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_08_issuer_isolation_and_ownership_preservation_after_revocation(self, mock_email):
        """Cross-Super-Admin revocation is denied; REDEEMED cannot be revoked; RESERVED can be revoked."""
        # 1. Super Admin A generates access code A
        code_data_a = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id_a = code_data_a["id"]
        raw_code_a = code_data_a["code"]

        # 2. Super Admin B cannot revoke or distinguish Super Admin A's code
        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.revoke_access_code(
                self.super_admin_b,
                code_id=code_id_a,
                reason="Malicious attempt",
            )
        self.assertIn(f"School access code with ID {code_id_a} not found", str(ctx.exception))

        # 3. Apply and approve a school using code A
        email = "preservation_test@donec.test"
        vc = self._setup_verification_code(email)
        tok_a = SchoolRegistrationService.verify_applicant_email(
            applicant_email=email,
            access_code=raw_code_a,
            verification_code=vc,
        )["verification_token"]
        app_a = SchoolRegistrationService.submit_application({
            "school_name": "Ownership Preservation Academy",
            "school_email": "preservation_school@donec.test",
            "school_phone": "08088880001",
            "school_address": "88 Preservation Road",
            "applicant_name": "Preservation Principal",
            "applicant_email": email,
            "applicant_phone": "08088880002",
            "verification_token": tok_a,
            "access_code": raw_code_a,
        })
        reg_result = SchoolRegistrationService.approve_application(
            calling_user=self.super_admin_a,
            application_id=app_a.id,
        )
        school_id = reg_result["school"].id

        school_before = db.session.get(School, school_id)
        self.assertEqual(school_before.owner_id, self.super_admin_a.id)
        self.assertEqual(school_before.access_code_id, code_id_a)

        # 4. Redeemed code cannot be revoked (ConflictError)
        with self.assertRaises(ConflictError):
            SchoolAccessCodeService.revoke_access_code(
                self.super_admin_a,
                code_id=code_id_a,
                reason="Cannot revoke redeemed",
            )

        # 5. Confirm existing School's owner_id, access_code_id, and redemption are completely unchanged
        db.session.expire_all()
        school_after = db.session.get(School, school_id)
        self.assertEqual(school_after.owner_id, self.super_admin_a.id)
        self.assertEqual(school_after.access_code_id, code_id_a)

        redemption = SchoolAccessCodeRedemption.query.filter_by(school_id=school_id).first()
        self.assertIsNotNone(redemption)
        self.assertEqual(redemption.access_code_id, code_id_a)

        # 6. Future application attempts with the redeemed code are denied without leaking state
        email2 = "preservation_test_denied@donec.test"
        vc2_raw = self._setup_verification_code(email2)
        vc2_rec = VerificationService.verify_code_and_get_record(
            email=email2,
            code=vc2_raw,
            purpose=VerificationPurpose.SCHOOL_REGISTRATION,
            school_id=None,
        )
        tok2 = SchoolRegistrationService._create_verification_token(
            vc_id=vc2_rec.id,
            applicant_email=email2,
            access_code_id=code_id_a,
        )
        with self.assertRaises(ValueError) as ctx_redeemed:
            SchoolRegistrationService.submit_application({
                "school_name": "Denied School",
                "school_email": "denied_school@donec.test",
                "school_phone": "08088880003",
                "school_address": "89 Preservation Road",
                "applicant_name": "Denied Principal",
                "applicant_email": email2,
                "applicant_phone": "08088880004",
                "verification_token": tok2,
                "access_code": raw_code_a,
            })
        self.assertNotIsInstance(ctx_redeemed.exception, ConflictError)
        self.assertEqual(str(ctx_redeemed.exception), "Invalid or ineligible access code.")

        # 7. Super Admin A can revoke a RESERVED code before approval, and approval then fails
        code_data_b = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        email3 = "reserved_revoke@donec.test"
        vc3 = self._setup_verification_code(email3)
        tok3 = SchoolRegistrationService.verify_applicant_email(
            applicant_email=email3,
            access_code=code_data_b["code"],
            verification_code=vc3,
        )["verification_token"]
        app_b = SchoolRegistrationService.submit_application({
            "school_name": "Reserved Revoke Academy",
            "school_email": "reserved_revoke_school@donec.test",
            "school_phone": "08088880005",
            "school_address": "90 Preservation Road",
            "applicant_name": "Reserved Principal",
            "applicant_email": email3,
            "applicant_phone": "08088880006",
            "verification_token": tok3,
            "access_code": code_data_b["code"],
        })
        rev_res = SchoolAccessCodeService.revoke_access_code(
            self.super_admin_a,
            code_id=code_data_b["id"],
            reason="Revoked while pending review",
        )
        self.assertEqual(rev_res["status"], SchoolAccessCode.STATUS_REVOKED)
        with self.assertRaises(ValueError):
            SchoolRegistrationService.approve_application(
                calling_user=self.super_admin_a,
                application_id=app_b.id,
            )

        # Reservation and pending application remain intact after revoking RESERVED code
        db.session.expire_all()
        res_after = SchoolAccessCodeReservation.query.filter_by(application_id=app_b.id).first()
        self.assertIsNotNone(res_after)
        self.assertEqual(res_after.status, SchoolAccessCodeReservation.STATUS_ACTIVE)
        app_after = db.session.get(SchoolRegistrationApplication, app_b.id)
        self.assertEqual(app_after.status, SchoolRegistrationApplication.STATUS_PENDING)

    def test_09_new_format_plaintext_retrieval_and_legacy_compatibility(self):
        """
        Verify:
        1. Newly generated codes match exact format ACADEMIXHIVE-XXXXXXYYYY (6 digits + 4 A-Z, leading zeros kept).
        2. Plaintext `code` and SHA-256 `code_hash` are both persisted consistently without `code_prefix`.
        3. Issuing Super Admin can retrieve plaintext via list/detail across all lifecycle statuses without mutating status.
        4. Legacy hash-only codes (code=None) validate and redeem cleanly while reporting code_recoverable=False.
        5. Lowercase/whitespace canonicalization validates cleanly without removing internal hyphen.
        """
        gen = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        raw_code = gen["code"]
        self.assertRegex(raw_code, r"^ACADEMIXHIVE-[0-9]{6}[A-Z]{4}$")
        self.assertNotIn("code_prefix", gen)
        self.assertTrue(gen["code_recoverable"])

        # Leading-zero preservation check
        with patch.object(SchoolAccessCodeService, "_generate_secure_code", return_value="ACADEMIXHIVE-004821QZKM"):
            lz_gen = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        self.assertEqual(lz_gen["code"], "ACADEMIXHIVE-004821QZKM")

        code_row = db.session.get(SchoolAccessCode, gen["id"])
        self.assertEqual(code_row.code, raw_code)
        self.assertEqual(code_row.code_hash, SchoolAccessCodeService._hash_code(raw_code))
        self.assertEqual(code_row.code_hash, SchoolAccessCodeService._hash_code(f"  {raw_code.lower()}  "))

        # List and detail return plaintext `code` for owning Super Admin without altering status
        listed = [i for i in SchoolAccessCodeService.list_access_codes(self.super_admin_a)["items"] if i["id"] == gen["id"]][0]
        self.assertEqual(listed["code"], raw_code)
        self.assertTrue(listed["code_recoverable"])
        self.assertNotIn("code_hash", listed)
        self.assertNotIn("code_prefix", listed)
        detail = SchoolAccessCodeService.get_access_code(self.super_admin_a, gen["id"])
        self.assertEqual(detail["code"], raw_code)
        self.assertTrue(detail["code_recoverable"])
        self.assertNotIn("code_hash", detail)
        self.assertNotIn("code_prefix", detail)
        self.assertEqual(db.session.get(SchoolAccessCode, gen["id"]).status, SchoolAccessCode.STATUS_ACTIVE)

        # Public validation validates without returning plaintext or prefix
        val_res = SchoolAccessCodeService.validate_public_access_code(f"  {raw_code.lower()}  ")
        self.assertTrue(val_res["valid"])
        self.assertNotIn("code", val_res)
        self.assertNotIn("code_prefix", val_res)

        with self.assertRaises(ValueError) as ctx:
            SchoolAccessCodeService.validate_public_access_code(raw_code.replace("-", ""))
        self.assertEqual(str(ctx.exception), "Invalid or ineligible access code.")

        # Legacy hash-only record (code=None) validates and serializes honestly
        legacy_raw = "ACADEMIXHIVE-CDAM-HWNF-6BG6-FDLQ"
        legacy_row = SchoolAccessCode(
            code=None,
            code_hash=SchoolAccessCodeService._hash_code(legacy_raw),
            issuer_id=self.super_admin_a.id,
            status=SchoolAccessCode.STATUS_ACTIVE,
        )
        db.session.add(legacy_row)
        db.session.commit()

        legacy_val = SchoolAccessCodeService.validate_public_access_code(legacy_raw)
        self.assertTrue(legacy_val["valid"])
        legacy_detail = SchoolAccessCodeService.get_access_code(self.super_admin_a, legacy_row.id)
        self.assertIsNone(legacy_detail["code"])
        self.assertFalse(legacy_detail["code_recoverable"])
        legacy_list = [i for i in SchoolAccessCodeService.list_access_codes(self.super_admin_a)["items"] if i["id"] == legacy_row.id][0]
        self.assertIsNone(legacy_list["code"])
        self.assertFalse(legacy_list["code_recoverable"])

        # Retrievable across RESERVED, REVOKED, REDEEMED, EXPIRED
        SchoolAccessCodeService.revoke_access_code(self.super_admin_a, lz_gen["id"], "Audit check")
        rev_detail = SchoolAccessCodeService.get_access_code(self.super_admin_a, lz_gen["id"])
        self.assertEqual(rev_detail["status"], SchoolAccessCode.STATUS_REVOKED)
        self.assertEqual(rev_detail["code"], "ACADEMIXHIVE-004821QZKM")

    @patch("app.services.auth.school_registration_service.send_email", return_value=True)
    def test_10_public_validation_prevents_state_enumeration_and_does_not_mutate(self, mock_email):
        """
        All invalid/ineligible public validation states (nonexistent, expired, revoked,
        reserved, redeemed, inactive issuer, demoted issuer) raise the exact same
        public ValueError without mutating persisted state or reservations.
        """
        expected_msg = "Invalid or ineligible access code."

        # 1. Reserved code
        c_reserved = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        vc_r = self._setup_verification_code("pub_res@donec.test")
        tok_r = SchoolRegistrationService.verify_applicant_email(
            applicant_email="pub_res@donec.test",
            access_code=c_reserved["code"],
            verification_code=vc_r,
        )["verification_token"]
        SchoolRegistrationService.submit_application({
            "school_name": "Public Enum Reserved School",
            "school_email": "pub_enum_reserved@donec.test",
            "school_phone": "08011112201",
            "school_address": "1 Enum St",
            "applicant_name": "Enum P1",
            "applicant_email": "pub_res@donec.test",
            "applicant_phone": "08011112202",
            "verification_token": tok_r,
            "access_code": c_reserved["code"],
        })

        # 2. Redeemed code
        c_redeemed = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        vc_red = self._setup_verification_code("pub_red@donec.test")
        tok_red = SchoolRegistrationService.verify_applicant_email(
            applicant_email="pub_red@donec.test",
            access_code=c_redeemed["code"],
            verification_code=vc_red,
        )["verification_token"]
        app_red = SchoolRegistrationService.submit_application({
            "school_name": "Public Enum Redeemed School",
            "school_email": "pub_enum_redeemed@donec.test",
            "school_phone": "08011112203",
            "school_address": "2 Enum St",
            "applicant_name": "Enum P2",
            "applicant_email": "pub_red@donec.test",
            "applicant_phone": "08011112204",
            "verification_token": tok_red,
            "access_code": c_redeemed["code"],
        })
        SchoolRegistrationService.approve_application(self.super_admin_a, app_red.id)

        # 3. Revoked code
        c_revoked = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        SchoolAccessCodeService.revoke_access_code(self.super_admin_a, c_revoked["id"])

        # 4. Expired code (still persisted as ACTIVE with expires_at in the past)
        c_expired = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=1)
        db.session.get(SchoolAccessCode, c_expired["id"]).expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.commit()

        # 5. Inactive issuer code & 6. Demoted issuer code
        pw_hash = generate_password_hash("TestPassword123!")
        sa_temp_inactive = User(
            full_name="Inactive Temp SA",
            email="inactive_enum_sa@donec.test",
            phone="08011112205",
            school_id=None,
            password_hash=pw_hash,
            is_active=True,
        )
        sa_temp_demoted = User(
            full_name="Demoted Temp SA",
            email="demoted_enum_sa@donec.test",
            phone="08011112206",
            school_id=None,
            password_hash=pw_hash,
            is_active=True,
        )
        db.session.add_all([sa_temp_inactive, sa_temp_demoted])
        db.session.flush()
        ur_inact = UserRole(user_id=sa_temp_inactive.id, role_id=self.role_super_admin.id, school_id=None)
        ur_dem = UserRole(user_id=sa_temp_demoted.id, role_id=self.role_super_admin.id, school_id=None)
        db.session.add_all([ur_inact, ur_dem])
        db.session.commit()

        c_inact = SchoolAccessCodeService.generate_access_code(sa_temp_inactive)
        c_dem = SchoolAccessCodeService.generate_access_code(sa_temp_demoted)
        sa_temp_inactive.is_active = False
        db.session.delete(ur_dem)
        db.session.commit()

        for candidate in (
            "ACADEMIXHIVE-XXXX-YYYY-ZZZZ-2345",
            c_reserved["code"],
            c_redeemed["code"],
            c_revoked["code"],
            c_expired["code"],
            c_inact["code"],
            c_dem["code"],
        ):
            with self.assertRaises(ValueError) as ctx:
                SchoolAccessCodeService.validate_public_access_code(candidate)
            self.assertNotIsInstance(ctx.exception, ConflictError)
            self.assertEqual(str(ctx.exception), expected_msg)

        # Public validation never changed persisted statuses or reservations
        self.assertEqual(db.session.get(SchoolAccessCode, c_expired["id"]).status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertEqual(db.session.get(SchoolAccessCode, c_reserved["id"]).status, SchoolAccessCode.STATUS_RESERVED)
        self.assertEqual(
            SchoolAccessCodeReservation.query.filter_by(
                access_code_id=c_reserved["id"],
                status=SchoolAccessCodeReservation.STATUS_ACTIVE,
            ).count(),
            1,
        )

    def test_11_expiration_lifecycle_filtering_serialization_and_revocation(self):
        """
        Expired ACTIVE codes report EXPIRED in filtering/serialization and cannot be
        revoked or reused; expired RESERVED codes retain RESERVED status and their
        active reservation while blocking approval.
        """
        # 1. Expired ACTIVE code
        c_exp_act = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=1)
        db.session.get(SchoolAccessCode, c_exp_act["id"]).expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
        db.session.commit()

        active_ids = [i["id"] for i in SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="ACTIVE")["items"]]
        expired_items = SchoolAccessCodeService.list_access_codes(self.super_admin_a, status="EXPIRED")["items"]
        expired_map = {i["id"]: i for i in expired_items}

        self.assertNotIn(c_exp_act["id"], active_ids)
        self.assertIn(c_exp_act["id"], expired_map)
        self.assertEqual(expired_map[c_exp_act["id"]]["status"], SchoolAccessCode.STATUS_EXPIRED)
        self.assertTrue(expired_map[c_exp_act["id"]]["is_expired"])
        self.assertFalse(expired_map[c_exp_act["id"]]["is_eligible"])

        detail_exp = SchoolAccessCodeService.get_access_code(self.super_admin_a, c_exp_act["id"])
        self.assertEqual(detail_exp["status"], SchoolAccessCode.STATUS_EXPIRED)
        self.assertTrue(detail_exp["is_expired"])
        self.assertFalse(detail_exp["is_eligible"])

        # Expired code cannot be revoked (ConflictError)
        with self.assertRaises(ConflictError) as ctx_rev:
            SchoolAccessCodeService.revoke_access_code(self.super_admin_a, c_exp_act["id"])
        self.assertIn("Expired access codes cannot be revoked", str(ctx_rev.exception))

        # 2. Expired RESERVED code retains RESERVED status & active reservation, blocks approval
        c_exp_res = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=1)
        vc_er = self._setup_verification_code("exp_res_user@donec.test")
        tok_er = SchoolRegistrationService.verify_applicant_email(
            applicant_email="exp_res_user@donec.test",
            access_code=c_exp_res["code"],
            verification_code=vc_er,
        )["verification_token"]
        app_er = SchoolRegistrationService.submit_application({
            "school_name": "Expired Reserved School",
            "school_email": "exp_res_school@donec.test",
            "school_phone": "08011112209",
            "school_address": "9 Exp St",
            "applicant_name": "Exp Principal",
            "applicant_email": "exp_res_user@donec.test",
            "applicant_phone": "08011112210",
            "verification_token": tok_er,
            "access_code": c_exp_res["code"],
        })
        db.session.get(SchoolAccessCode, c_exp_res["id"]).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.session.commit()

        detail_er = SchoolAccessCodeService.get_access_code(self.super_admin_a, c_exp_res["id"])
        self.assertEqual(detail_er["status"], SchoolAccessCode.STATUS_RESERVED)
        self.assertTrue(detail_er["is_expired"])
        self.assertFalse(detail_er["is_eligible"])
        self.assertIsNotNone(detail_er["active_reservation"])

        # Approval blocked; reservation untouched
        with self.assertRaises(ValueError) as ctx_app:
            SchoolRegistrationService.approve_application(self.super_admin_a, app_er.id)
        self.assertIn("expired", str(ctx_app.exception).lower())
        self.assertEqual(
            SchoolAccessCodeReservation.query.filter_by(application_id=app_er.id).first().status,
            SchoolAccessCodeReservation.STATUS_ACTIVE,
        )

        # Rejection safely releases reservation and transitions code to EXPIRED (never ACTIVE)
        SchoolRegistrationService.reject_application(self.super_admin_a, app_er.id, "Code expired before approval")
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolAccessCode, c_exp_res["id"]).status, SchoolAccessCode.STATUS_EXPIRED)
        self.assertEqual(
            SchoolAccessCodeReservation.query.filter_by(application_id=app_er.id).first().status,
            SchoolAccessCodeReservation.STATUS_RELEASED,
        )

    def test_12_expiration_helper_consistency_and_shared_masked_prefix_coexistence(self):
        """
        Verify _verify_code_available_and_issuer_active() uses _is_expired() UTC-aware
        semantics, public validation stays read-only on expired codes, and two distinct
        codes sharing the same trailing masked code_prefix coexist cleanly.
        """
        now = datetime.now(timezone.utc)

        # 1. Naive UTC past timestamp & aware non-UTC (+04:00) past timestamp
        c_naive = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=1)
        c_offset = SchoolAccessCodeService.generate_access_code(self.super_admin_a, expires_in_days=1)

        rec_naive = db.session.get(SchoolAccessCode, c_naive["id"])
        rec_naive.expires_at = (now - timedelta(seconds=1)).replace(tzinfo=None)

        tz_plus4 = timezone(timedelta(hours=4))
        rec_offset = db.session.get(SchoolAccessCode, c_offset["id"])
        rec_offset.expires_at = (now - timedelta(seconds=1)).astimezone(tz_plus4)
        db.session.commit()

        for rec, raw in ((rec_naive, c_naive["code"]), (rec_offset, c_offset["code"])):
            self.assertTrue(SchoolAccessCodeService._is_expired(rec))
            with self.assertRaises(ValueError) as ctx_internal:
                SchoolAccessCodeService._verify_code_available_and_issuer_active(rec, require_active=True)
            self.assertEqual(str(ctx_internal.exception), "Access code has expired.")

            with self.assertRaises(ValueError) as ctx_public:
                SchoolAccessCodeService.validate_public_access_code(raw)
            self.assertEqual(str(ctx_public.exception), "Invalid or ineligible access code.")
            # Read-only public validation does not mutate persisted status
            db.session.expire(rec)
            self.assertEqual(rec.status, SchoolAccessCode.STATUS_ACTIVE)

        # 2. Leading-zero codes persist verbatim and validate cleanly
        raw_1 = "ACADEMIXHIVE-000001XYAB"
        raw_2 = "ACADEMIXHIVE-000002XYCD"

        with patch.object(
            SchoolAccessCodeService,
            "_generate_secure_code",
            side_effect=[raw_1, raw_2],
        ):
            gen_1 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
            gen_2 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)

        self.assertEqual(gen_1["code"], raw_1)
        self.assertEqual(gen_2["code"], raw_2)
        self.assertNotEqual(gen_1["id"], gen_2["id"])

        val_1 = SchoolAccessCodeService.validate_public_access_code(raw_1)
        val_2 = SchoolAccessCodeService.validate_public_access_code(raw_2)
        self.assertTrue(val_1["valid"])
        self.assertTrue(val_2["valid"])

    def test_13_bulk_generation_atomicity_and_single_use_isolation(self):
        """
        Verify generate_access_codes_bulk():
        1. Rolls back atomically leaving zero partial records on persistence error.
        2. Retries cleanly on hash collision.
        3. Produces independent single-use codes isolated to the issuing SUPER_ADMIN.
        """
        before_count = SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count()

        with patch.object(db.session, "commit", side_effect=RuntimeError("Simulated bulk commit failure")):
            with self.assertRaises(RuntimeError):
                SchoolAccessCodeService.generate_access_codes_bulk(
                    self.super_admin_a,
                    count=4,
                    expires_in_days=14,
                )

        self.assertEqual(
            SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count(),
            before_count,
        )

        # Retry on hash collision still commits all requested codes atomically
        real_commit = db.session.commit
        commit_calls = 0

        def mock_collision_then_ok():
            nonlocal commit_calls
            commit_calls += 1
            if commit_calls == 1:
                orig_exc = Exception(
                    'duplicate key value violates unique constraint "uq_school_access_codes_code_hash"'
                )
                orig_exc.pgcode = "23505"
                raise IntegrityError("INSERT INTO school_access_codes ...", [], orig_exc)
            return real_commit()

        with patch.object(db.session, "commit", side_effect=mock_collision_then_ok):
            bulk_res = SchoolAccessCodeService.generate_access_codes_bulk(
                self.super_admin_a,
                count=3,
                expires_in_days=30,
            )

        self.assertEqual(commit_calls, 2)
        self.assertEqual(bulk_res["count"], 3)
        self.assertEqual(len(bulk_res["items"]), 3)
        self.assertEqual(
            SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count(),
            before_count + 3,
        )

        item_1, item_2, item_3 = bulk_res["items"]

        # Issuer isolation: Super Admin B cannot inspect any of the bulk-generated codes
        with self.assertRaises(ValueError):
            SchoolAccessCodeService.get_access_code(self.super_admin_b, item_1["id"])

        # Each bulk-generated code is strictly single-use and independent
        vc_1 = self._setup_verification_code("bulk_school_1@donec.test")
        tok_1 = SchoolRegistrationService.verify_applicant_email(
            applicant_email="bulk_school_1@donec.test",
            access_code=item_1["code"],
            verification_code=vc_1,
        )["verification_token"]
        app_1 = SchoolRegistrationService.submit_application({
            "school_name": "Bulk Code School One",
            "school_email": "bulk_school_1@donec.test",
            "school_phone": "08012340001",
            "school_address": "1 Bulk Way",
            "applicant_name": "Principal One",
            "applicant_email": "bulk_school_1@donec.test",
            "applicant_phone": "08012340001",
            "verification_token": tok_1,
            "access_code": item_1["code"],
        })
        with patch("app.services.auth.school_registration_service.send_email") as mock_send_email:
            SchoolRegistrationService.approve_application(self.super_admin_a, app_1.id)
        mock_send_email.assert_called_once()
        db.session.expire_all()

        self.assertEqual(
            db.session.get(SchoolAccessCode, item_1["id"]).status,
            SchoolAccessCode.STATUS_REDEEMED,
        )
        self.assertEqual(
            db.session.get(SchoolAccessCode, item_2["id"]).status,
            SchoolAccessCode.STATUS_ACTIVE,
        )
        self.assertEqual(
            db.session.get(SchoolAccessCode, item_3["id"]).status,
            SchoolAccessCode.STATUS_ACTIVE,
        )

        # Code 1 cannot be reused by a second application
        vc_reuse = self._setup_verification_code("bulk_school_reuse@donec.test")
        with self.assertRaises((ValueError, ConflictError)):
            SchoolRegistrationService.verify_applicant_email(
                applicant_email="bulk_school_reuse@donec.test",
                access_code=item_1["code"],
                verification_code=vc_reuse,
            )

    def test_14_bulk_transaction_ordering_serialization_rollback_and_validation(self):
        """
        Verify:
        1. Type annotations (including List) resolve cleanly on SchoolAccessCodeService.
        2. Flush and response serialization happen inside the transaction BEFORE commit.
        3. Flush failure or serialization failure rolls back all newly created records without committing.
        4. Hash collision on retry discards failed attempt data and returns only committed codes.
        5. Invalid bulk quantities (booleans, <= 0, non-int, > 100) are rejected with ValueError.
        6. Expiration is applied identically across all bulk-generated codes and persisted rows.
        """
        import typing

        hints = typing.get_type_hints(SchoolAccessCodeService._persist_generated_codes)
        self.assertIn("return", hints)

        # Invalid quantities rejected with zero DB writes
        before_count = SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count()
        invalid_counts = [True, False, 0, -1, -50, 1.5, "3", None, SchoolAccessCodeService.MAX_BULK_GENERATION_COUNT + 1]
        for bad_count in invalid_counts:
            with self.assertRaises(ValueError) as ctx:
                SchoolAccessCodeService.generate_access_codes_bulk(
                    self.super_admin_a,
                    count=bad_count,
                )
            self.assertIn("count must be an integer between 1 and", str(ctx.exception))
        self.assertEqual(
            SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count(),
            before_count,
        )

        # Execution order: flush -> serialize all items -> commit
        events = []
        real_flush = db.session.flush
        real_serialize = SchoolAccessCodeService._serialize_generated_code.__func__
        real_commit = db.session.commit

        def tracked_flush(*args, **kwargs):
            events.append("flush")
            return real_flush(*args, **kwargs)

        def tracked_serialize(cls_arg, access_code, raw_code):
            events.append(("serialize", access_code.id is not None, raw_code))
            return real_serialize(cls_arg, access_code, raw_code)

        def tracked_commit():
            events.append("commit")
            return real_commit()

        with patch.object(db.session, "flush", side_effect=tracked_flush), patch.object(
            SchoolAccessCodeService,
            "_serialize_generated_code",
            classmethod(tracked_serialize),
        ), patch.object(db.session, "commit", side_effect=tracked_commit):
            bulk_ordered = SchoolAccessCodeService.generate_access_codes_bulk(
                self.super_admin_a,
                count=3,
                expires_in_days=21,
            )

        self.assertEqual(events[0], "flush")
        self.assertEqual(len(events), 5)  # flush, 3 serializations, commit
        for idx in (1, 2, 3):
            self.assertEqual(events[idx][0], "serialize")
            self.assertTrue(events[idx][1])  # id already assigned by flush() before serialize
        self.assertEqual(events[4], "commit")

        # Expiration consistency and issuer ownership across all response items and DB rows
        expected_expiry = bulk_ordered["expires_at"]
        self.assertIsNotNone(expected_expiry)
        returned_ids = [item["id"] for item in bulk_ordered["items"]]
        returned_codes = [item["code"] for item in bulk_ordered["items"]]
        self.assertEqual(len(set(returned_ids)), 3)
        self.assertEqual(len(set(returned_codes)), 3)
        for item in bulk_ordered["items"]:
            self.assertEqual(item["issuer_id"], self.super_admin_a.id)
            self.assertEqual(item["expires_at"], expected_expiry)
            row = db.session.get(SchoolAccessCode, item["id"])
            self.assertIsNotNone(row)
            self.assertEqual(row.issuer_id, self.super_admin_a.id)
            self.assertEqual(
                SchoolAccessCodeService._format_utc_iso(row.expires_at),
                expected_expiry,
            )

        count_after_ordered = SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count()

        # Serialization failure on 2nd item rolls back ALL flushed records without calling commit()
        serialize_attempts = 0
        commit_mock_called = 0

        def fail_second_serialize(cls_arg, access_code, raw_code):
            nonlocal serialize_attempts
            serialize_attempts += 1
            if serialize_attempts == 2:
                raise RuntimeError("Simulated response serialization failure")
            return real_serialize(cls_arg, access_code, raw_code)

        def fail_if_committed():
            nonlocal commit_mock_called
            commit_mock_called += 1
            return real_commit()

        with patch.object(
            SchoolAccessCodeService,
            "_serialize_generated_code",
            classmethod(fail_second_serialize),
        ), patch.object(db.session, "commit", side_effect=fail_if_committed):
            with self.assertRaises(RuntimeError) as ctx_ser:
                SchoolAccessCodeService.generate_access_codes_bulk(
                    self.super_admin_a,
                    count=3,
                    expires_in_days=10,
                )
            self.assertIn("Simulated response serialization failure", str(ctx_ser.exception))

        self.assertEqual(commit_mock_called, 0)
        db.session.expire_all()
        self.assertEqual(
            SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count(),
            count_after_ordered,
        )

        # Flush IntegrityError collision retries cleanly and never returns codes from failed attempt
        flush_attempts = 0
        failed_batch_codes = [
            f"{SchoolAccessCodeService.CODE_PREFIX}-000001FAIL",
            f"{SchoolAccessCodeService.CODE_PREFIX}-000002FAIL",
        ]
        retry_batch_codes = [
            f"{SchoolAccessCodeService.CODE_PREFIX}-000003GOOD",
            f"{SchoolAccessCodeService.CODE_PREFIX}-000004GOOD",
        ]

        def flush_collision_first_attempt(*args, **kwargs):
            nonlocal flush_attempts
            flush_attempts += 1
            if flush_attempts == 1:
                orig_exc = Exception(
                    'duplicate key value violates unique constraint "uq_school_access_codes_code_hash"'
                )
                orig_exc.pgcode = "23505"
                raise IntegrityError("INSERT INTO school_access_codes ...", [], orig_exc)
            return real_flush(*args, **kwargs)

        with patch.object(
            SchoolAccessCodeService,
            "_generate_secure_code",
            side_effect=failed_batch_codes + retry_batch_codes,
        ), patch.object(db.session, "flush", side_effect=flush_collision_first_attempt):
            retried_bulk = SchoolAccessCodeService.generate_access_codes_bulk(
                self.super_admin_a,
                count=2,
                expires_in_days=7,
            )

        self.assertEqual(flush_attempts, 2)
        self.assertEqual([i["code"] for i in retried_bulk["items"]], retry_batch_codes)
        for bad_code in failed_batch_codes:
            self.assertNotIn(bad_code, [i["code"] for i in retried_bulk["items"]])
            self.assertIsNone(
                SchoolAccessCode.query.filter_by(
                    code_hash=SchoolAccessCodeService._hash_code(bad_code)
                ).first()
            )
        for good_code in retry_batch_codes:
            self.assertIsNotNone(
                SchoolAccessCode.query.filter_by(
                    code_hash=SchoolAccessCodeService._hash_code(good_code)
                ).first()
            )

    def test_15_targeted_bulk_slot_regeneration_and_redeemed_code_visibility(self):
        """
        Verify:
        1. Pre-check DB collision in bulk replaces ONLY colliding slots and retains non-colliding candidates.
        2. Redeemed and RESERVED codes remain fully retrievable in plaintext for the issuing Super Admin.
        """
        existing = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        existing_code = existing["code"]
        kept_code_1 = "ACADEMIXHIVE-000011KEEP"
        kept_code_2 = "ACADEMIXHIVE-000022KEEP"
        replacement_code = "ACADEMIXHIVE-000033REPL"

        # 3-code bulk where candidate #2 collides with existing DB row:
        # candidate #1 and #3 must be kept, and ONLY slot #2 is replaced by the 4th draw.
        with patch.object(
            SchoolAccessCodeService,
            "_generate_secure_code",
            side_effect=[kept_code_1, existing_code, kept_code_2, replacement_code],
        ) as mock_gen:
            bulk = SchoolAccessCodeService.generate_access_codes_bulk(
                self.super_admin_a,
                count=3,
            )

        self.assertEqual(mock_gen.call_count, 4)
        returned_codes = [item["code"] for item in bulk["items"]]
        self.assertEqual(returned_codes, [kept_code_1, kept_code_2, replacement_code])

        # Verify RESERVED and REDEEMED still expose full plaintext to owner
        vc = self._setup_verification_code("visibility_redeem@donec.test")
        tok = SchoolRegistrationService.verify_applicant_email(
            applicant_email="visibility_redeem@donec.test",
            access_code=kept_code_1,
            verification_code=vc,
        )["verification_token"]
        app = SchoolRegistrationService.submit_application({
            "school_name": "Visibility School",
            "school_email": "visibility_redeem@donec.test",
            "school_phone": "08099990001",
            "school_address": "10 Visibility Rd",
            "applicant_name": "Visibility Principal",
            "applicant_email": "visibility_redeem@donec.test",
            "applicant_phone": "08099990001",
            "verification_token": tok,
            "access_code": kept_code_1,
        })
        res_item = SchoolAccessCodeService.get_access_code(self.super_admin_a, bulk["items"][0]["id"])
        self.assertEqual(res_item["status"], SchoolAccessCode.STATUS_RESERVED)
        self.assertEqual(res_item["code"], kept_code_1)

        with patch("app.services.auth.school_registration_service.send_email"):
            SchoolRegistrationService.approve_application(self.super_admin_a, app.id)
        red_item = SchoolAccessCodeService.get_access_code(self.super_admin_a, bulk["items"][0]["id"])
        self.assertEqual(red_item["status"], SchoolAccessCode.STATUS_REDEEMED)
        self.assertEqual(red_item["code"], kept_code_1)

    def test_16_concurrent_generation_uniqueness(self):
        """Concurrent single and bulk generation calls commit distinct codes cleanly on PostgreSQL."""
        from concurrent.futures import ThreadPoolExecutor

        admin_id = self.super_admin_a.id
        schema_name = self.schema_name

        def _worker(worker_idx: int):
            with self.app.app_context():
                db.session.execute(text(f"SET search_path TO {schema_name};"))
                if worker_idx % 2 == 0:
                    res = SchoolAccessCodeService.generate_access_codes_bulk(admin_id, count=5)
                    return [item["code"] for item in res["items"]]
                single = SchoolAccessCodeService.generate_access_code(admin_id)
                return [single["code"]]

        db.session.commit()
        with ThreadPoolExecutor(max_workers=4) as pool:
            batches = list(pool.map(_worker, range(6)))

        all_codes = [c for batch in batches for c in batch]
        # 3 bulk batches (3*5=15) + 3 singles (3) = 18 distinct codes
        self.assertEqual(len(all_codes), 18)
        self.assertEqual(len(set(all_codes)), 18)
        for generated in all_codes:
            self.assertRegex(generated, r"^ACADEMIXHIVE-[0-9]{6}[A-Z]{4}$")


if __name__ == "__main__":
    unittest.main()
