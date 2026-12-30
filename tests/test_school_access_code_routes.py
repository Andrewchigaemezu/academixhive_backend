from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import secrets
import time
import unittest
from unittest.mock import patch

import psycopg
from sqlalchemy import event, text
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
from app.services.auth.auth_service import AuthService
from app.services.auth.school_access_code_service import SchoolAccessCodeService

logger = logging.getLogger(__name__)


class TestSchoolAccessCodeRoutes(unittest.TestCase):
    """
    Focused API Route Tests for School Access Code endpoints:
    1. Request JSON validation (absent, empty, malformed, non-object, invalid UTF-8, duplicate top & nested, unexpected).
    2. Content-Type behavior (application/json required on non-empty, optional on absent/empty).
    3. Expiration API contract (relative expires_in_days only, absolute expires_at rejected).
    4. Revocation contract (aliases 'reason' and 'revocation_reason', conflicting aliases, non-strings, lengths).
    5. GET body handling (absent/empty/{} accepted, non-empty with fields rejected, malformed/non-object rejected).
    6. Query parameters and pagination bounds (allowlist, repeated parameters rejected, invalid bounds rejected).
    7. Error handling and security (auth, RBAC, per-issuer isolation, no plaintext/hashes in list/detail).
    8. Unexpected service exceptions and safe HTTP 500 responses.
    9. No database mutation on invalid requests.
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

        cls.schema_name = f"test_ac_routes_{int(time.time())}_{secrets.token_hex(4)}"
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

        cls.test_password = "TestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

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
        cls.perm_objs = {}
        for p_name, p_desc in perms.items():
            p = Permission(name=p_name, description=p_desc)
            db.session.add(p)
            cls.perm_objs[p_name] = p
        db.session.flush()

        for p_name in perms:
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=cls.perm_objs[p_name].id))
        db.session.flush()

        cls.super_admin_a = User(
            full_name="Super Admin Alpha",
            email="super_admin_a@donec.test",
            phone="08011112222",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
            must_change_password=False,
        )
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
            code_hash=hashlib.sha256(b"ROUTE_DUMMY_CODE").hexdigest(),
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(cls.dummy_code)
        db.session.flush()

        cls.dummy_school = School(
            name="Route Test School",
            email="route_school@donec.test",
            phone="08055556666",
            address="100 Route Way",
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

    def _headers(self, token: str, content_type: str = "application/json"):
        headers = {"Authorization": f"Bearer {token}"}
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    # =========================================================================
    # 1. Access Code Generation Endpoint Tests
    # =========================================================================

    def test_01_generate_absent_and_empty_body_uses_defaults(self):
        """Generation with absent or empty body defaults to single-use and expires_at=None."""
        initial_count = SchoolAccessCode.query.count()

        # 1. Truly absent body
        resp_absent = self.client.post(
            "/api/admin/school-access-codes",
            headers={"Authorization": f"Bearer {self.token_super_admin_a}"},
        )
        self.assertEqual(resp_absent.status_code, 201)
        data_absent = resp_absent.get_json()
        self.assertIn("code", data_absent)
        self.assertNotIn("max_uses", data_absent)
        self.assertNotIn("times_redeemed", data_absent)
        self.assertIsNone(data_absent["expires_at"])
        self.assertEqual(data_absent["status"], "ACTIVE")

        # 2. Empty string body
        resp_empty_str = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="",
        )
        self.assertEqual(resp_empty_str.status_code, 201)
        data_empty_str = resp_empty_str.get_json()
        self.assertNotIn("max_uses", data_empty_str)
        self.assertIsNone(data_empty_str["expires_at"])

        # 3. Whitespace-only body
        resp_ws = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="   \r\n\t  ",
        )
        self.assertEqual(resp_ws.status_code, 201)
        data_ws = resp_ws.get_json()
        self.assertNotIn("max_uses", data_ws)
        self.assertIsNone(data_ws["expires_at"])

        # 4. Valid empty JSON object
        resp_obj = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="{}",
        )
        self.assertEqual(resp_obj.status_code, 201)
        data_obj = resp_obj.get_json()
        self.assertNotIn("max_uses", data_obj)
        self.assertIsNone(data_obj["expires_at"])

        self.assertEqual(SchoolAccessCode.query.count(), initial_count + 4)

    def test_02_generate_malformed_json_and_invalid_utf8_returns_400_no_db_mutation(self):
        """Malformed JSON and invalid UTF-8 bytes return HTTP 400 and create no access code."""
        initial_count = SchoolAccessCode.query.count()

        malformed_payloads = [
            b"{",
            b'{"expires_in_days": 2,',
            b"not a json at all",
            b'{"expires_in_days": }',
            b"\xff\xfe\xfd",  # Invalid UTF-8 byte sequence
        ]

        for payload in malformed_payloads:
            resp = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                data=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(
                resp.get_json(),
                {"error": "Request body must be a valid JSON object."},
            )
            self.assertEqual(
                SchoolAccessCode.query.count(),
                initial_count,
                f"Payload '{payload}' mutated database despite malformed JSON/encoding!",
            )

    def test_03_generate_non_object_json_returns_400_no_db_mutation(self):
        """Valid JSON values that are not objects (e.g. integer, bool, array, string) return 400."""
        initial_count = SchoolAccessCode.query.count()

        non_object_payloads = [
            "123",
            "true",
            "false",
            "null",
            '"just a string"',
            '["expires_in_days", 1]',
        ]

        for payload in non_object_payloads:
            resp = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                data=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(
                resp.get_json(),
                {"error": "Request body must be a valid JSON object."},
            )
            self.assertEqual(
                SchoolAccessCode.query.count(),
                initial_count,
                f"Payload '{payload}' mutated database despite non-object JSON!",
            )

    def test_04_generate_unexpected_fields_and_absolute_expiration_rejected(self):
        """Disallowed fields including max_uses and absolute expiration ('expires_at') are rejected with 400."""
        initial_count = SchoolAccessCode.query.count()

        # Route contract supports relative expiration only; max_uses and expires_at must be rejected
        disallowed_cases = [
            ({"expires_at": "2030-01-01T00:00:00Z"}, "Fields not allowed: expires_at"),
            ({"max_uses": 1}, "Fields not allowed: max_uses"),
            ({"max_uses": 5, "expires_in_days": 14}, "Fields not allowed: max_uses"),
            ({"unexpected": 123}, "Fields not allowed: unexpected"),
            ({"code": "DONEC-FORGED"}, "Fields not allowed: code"),
            ({"issuer_id": 9999}, "Fields not allowed: issuer_id"),
            ({"extra_a": 1, "extra_b": 2}, "Fields not allowed: extra_a, extra_b"),
        ]

        for payload, expected_err in disallowed_cases:
            resp = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                json=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(resp.get_json(), {"error": expected_err})
            self.assertEqual(
                SchoolAccessCode.query.count(),
                initial_count,
                f"Payload {payload} mutated database despite disallowed fields!",
            )

    def test_05_generate_duplicate_fields_top_and_nested_rejected_no_db_mutation(self):
        """Duplicate keys in top-level and nested JSON objects are strictly rejected with HTTP 400."""
        initial_count = SchoolAccessCode.query.count()

        # Top-level duplicate key
        payload_top = b'{"expires_in_days": 7, "expires_in_days": 14}'
        resp_top = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data=payload_top,
        )
        self.assertEqual(resp_top.status_code, 400)
        self.assertIn("Duplicate field: 'expires_in_days'", resp_top.get_json()["error"])
        self.assertEqual(SchoolAccessCode.query.count(), initial_count)

        # Nested duplicate key
        payload_nested = b'{"unexpected": {"nested_key": 1, "nested_key": 2}}'
        resp_nested = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data=payload_nested,
        )
        self.assertEqual(resp_nested.status_code, 400)
        self.assertIn("Duplicate field: 'nested_key'", resp_nested.get_json()["error"])
        self.assertEqual(SchoolAccessCode.query.count(), initial_count)

    def test_06_generate_invalid_values_rejected_no_db_mutation(self):
        """Invalid types or boundary values for expires_in_days (and disallowed max_uses) return 400."""
        initial_count = SchoolAccessCode.query.count()

        invalid_cases = [
            ({"max_uses": 1}, "Fields not allowed: max_uses"),
            ({"max_uses": 2}, "Fields not allowed: max_uses"),
            ({"expires_in_days": 0}, "expires_in_days must be a positive integer."),
            ({"expires_in_days": -10}, "expires_in_days must be a positive integer."),
            ({"expires_in_days": "ten"}, "expires_in_days must be a positive integer."),
            ({"expires_in_days": False}, "expires_in_days must be a positive integer."),
        ]

        for payload, expected_err in invalid_cases:
            resp = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                json=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn(expected_err, resp.get_json()["error"])
            self.assertEqual(
                SchoolAccessCode.query.count(),
                initial_count,
                f"Payload {payload} mutated database despite invalid value!",
            )

    def test_07_generate_valid_request_with_relative_expiration(self):
        """Valid generation with expires_in_days succeeds; returns single-use plaintext code once."""
        resp = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            json={"expires_in_days": 14},
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertIn("code", data)
        self.assertNotIn("code_hash", data)
        self.assertNotIn("max_uses", data)
        self.assertNotIn("times_redeemed", data)
        self.assertIsNotNone(data["expires_at"])
        self.assertEqual(data["issuer_id"], self.super_admin_a.id)

    def test_08_generate_query_parameters_and_auth_checks(self):
        """Query parameters are rejected; unauthenticated or non-admin callers are denied."""
        # 1. Query parameters
        resp_qp = self.client.post(
            "/api/admin/school-access-codes?extra=value",
            headers=self._headers(self.token_super_admin_a),
            json={"expires_in_days": 7},
        )
        self.assertEqual(resp_qp.status_code, 400)
        self.assertIn("Invalid query parameters", resp_qp.get_json()["error"])

        # 2. No token
        resp_unauth = self.client.post(
            "/api/admin/school-access-codes",
            json={"expires_in_days": 7},
        )
        self.assertEqual(resp_unauth.status_code, 401)

        # 3. Non-super-admin user (Teacher)
        resp_forbidden = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_teacher),
            json={"expires_in_days": 7},
        )
        self.assertEqual(resp_forbidden.status_code, 403)

    # =========================================================================
    # 2. Access Code Revocation Endpoint Tests
    # =========================================================================

    def test_09_revoke_absent_and_empty_body_revokes_without_reason(self):
        """Revocation with absent or empty body successfully revokes with revocation_reason=None."""
        # 1. Absent body
        code_1 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_absent = self.client.post(
            f"/api/admin/school-access-codes/{code_1['id']}/revoke",
            headers={"Authorization": f"Bearer {self.token_super_admin_a}"},
        )
        self.assertEqual(resp_absent.status_code, 200)
        data_absent = resp_absent.get_json()
        self.assertEqual(data_absent["status"], "REVOKED")
        self.assertIsNone(data_absent["revocation_reason"])

        # 2. Empty string body
        code_2 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_empty = self.client.post(
            f"/api/admin/school-access-codes/{code_2['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            data="",
        )
        self.assertEqual(resp_empty.status_code, 200)
        self.assertIsNone(resp_empty.get_json()["revocation_reason"])

        # 3. Whitespace body
        code_3 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_ws = self.client.post(
            f"/api/admin/school-access-codes/{code_3['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            data="   \n\t ",
        )
        self.assertEqual(resp_ws.status_code, 200)
        self.assertIsNone(resp_ws.get_json()["revocation_reason"])

        # 4. Valid empty JSON object
        code_4 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_obj = self.client.post(
            f"/api/admin/school-access-codes/{code_4['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            data="{}",
        )
        self.assertEqual(resp_obj.status_code, 200)
        self.assertIsNone(resp_obj.get_json()["revocation_reason"])

    def test_10_revoke_malformed_json_and_invalid_utf8_returns_400_no_db_mutation(self):
        """Malformed JSON and invalid UTF-8 bytes on revocation return 400 and leave the code ACTIVE."""
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code["id"]

        malformed_payloads = [b"{", b'{"reason": ', b"invalid text", b'{"revocation_reason":}', b"\xff\xfe\xfd"]
        for payload in malformed_payloads:
            resp = self.client.post(
                f"/api/admin/school-access-codes/{code_id}/revoke",
                headers=self._headers(self.token_super_admin_a),
                data=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(
                resp.get_json(),
                {"error": "Request body must be a valid JSON object."},
            )

            record = db.session.get(SchoolAccessCode, code_id)
            self.assertEqual(
                record.status,
                SchoolAccessCode.STATUS_ACTIVE,
                f"Code {code_id} was mutated by malformed payload '{payload}'!",
            )
            self.assertIsNone(record.revoked_at)

    def test_11_revoke_non_object_json_returns_400_no_db_mutation(self):
        """Non-object JSON values on revocation return 400 and leave code ACTIVE."""
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code["id"]

        non_object_payloads = ["123", "false", "true", "null", '"plain string"', '["reason"]']
        for payload in non_object_payloads:
            resp = self.client.post(
                f"/api/admin/school-access-codes/{code_id}/revoke",
                headers=self._headers(self.token_super_admin_a),
                data=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(
                resp.get_json(),
                {"error": "Request body must be a valid JSON object."},
            )

            record = db.session.get(SchoolAccessCode, code_id)
            self.assertEqual(
                record.status,
                SchoolAccessCode.STATUS_ACTIVE,
                f"Code {code_id} was mutated by non-object payload '{payload}'!",
            )
            self.assertIsNone(record.revoked_at)

    def test_12_revoke_unexpected_and_duplicate_fields_rejected_no_db_mutation(self):
        """Unexpected fields and duplicate JSON keys on revocation return 400 and do not mutate."""
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code["id"]

        # 1. Unexpected field
        resp_unexp = self.client.post(
            f"/api/admin/school-access-codes/{code_id}/revoke",
            headers=self._headers(self.token_super_admin_a),
            json={"reason": "Valid reason", "unauthorized_flag": True},
        )
        self.assertEqual(resp_unexp.status_code, 400)
        self.assertIn("Fields not allowed: unauthorized_flag", resp_unexp.get_json()["error"])

        # 2. Top-level duplicate field
        payload_dup = b'{"reason": "First", "reason": "Second"}'
        resp_dup = self.client.post(
            f"/api/admin/school-access-codes/{code_id}/revoke",
            headers=self._headers(self.token_super_admin_a),
            data=payload_dup,
        )
        self.assertEqual(resp_dup.status_code, 400)
        self.assertIn("Duplicate field: 'reason'", resp_dup.get_json()["error"])

        # 3. Nested duplicate field
        payload_nested_dup = b'{"reason": "test", "extra": {"k": 1, "k": 2}}'
        resp_nested_dup = self.client.post(
            f"/api/admin/school-access-codes/{code_id}/revoke",
            headers=self._headers(self.token_super_admin_a),
            data=payload_nested_dup,
        )
        self.assertEqual(resp_nested_dup.status_code, 400)
        self.assertIn("Duplicate field: 'k'", resp_nested_dup.get_json()["error"])

        record = db.session.get(SchoolAccessCode, code_id)
        self.assertEqual(record.status, SchoolAccessCode.STATUS_ACTIVE)
        self.assertIsNone(record.revoked_at)

    def test_13_revoke_conflicting_reason_aliases_rejected_no_db_mutation(self):
        """Supplying both 'reason' and 'revocation_reason' is rejected with 400; does not mutate."""
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code["id"]

        conflicting_payloads = [
            {"reason": "Reason A", "revocation_reason": "Reason B"},
            {"reason": "Identical", "revocation_reason": "Identical"},
            {"reason": "", "revocation_reason": "Non-empty"},
            {"reason": "Non-empty", "revocation_reason": None},
        ]

        for payload in conflicting_payloads:
            resp = self.client.post(
                f"/api/admin/school-access-codes/{code_id}/revoke",
                headers=self._headers(self.token_super_admin_a),
                json=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertEqual(
                resp.get_json(),
                {"error": "Provide either 'reason' or 'revocation_reason', not both."},
            )

            record = db.session.get(SchoolAccessCode, code_id)
            self.assertEqual(
                record.status,
                SchoolAccessCode.STATUS_ACTIVE,
                f"Conflicting payload {payload} revoked the code!",
            )
            self.assertIsNone(record.revoked_at)

    def test_14_revoke_non_string_reasons_rejected_no_db_mutation(self):
        """Non-string reason values (false, 0, numbers, arrays, dicts) are rejected by service validation."""
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code["id"]

        invalid_reasons = [
            {"reason": False},
            {"reason": True},
            {"reason": 0},
            {"reason": 123},
            {"reason": [1, 2, 3]},
            {"reason": {"nested": "value"}},
            {"revocation_reason": False},
            {"revocation_reason": 0},
            {"revocation_reason": []},
            {"revocation_reason": {}},
        ]

        for payload in invalid_reasons:
            resp = self.client.post(
                f"/api/admin/school-access-codes/{code_id}/revoke",
                headers=self._headers(self.token_super_admin_a),
                json=payload,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn(
                "revocation reason must be a string if provided.",
                resp.get_json()["error"],
            )

            record = db.session.get(SchoolAccessCode, code_id)
            self.assertEqual(
                record.status,
                SchoolAccessCode.STATUS_ACTIVE,
                f"Payload {payload} mutated database despite non-string reason!",
            )
            self.assertIsNone(record.revoked_at)

    def test_15_revoke_length_boundaries_and_blank_handling(self):
        """Max 1,000 chars is enforced; blank strings normalize to None; valid aliases succeed."""
        # 1. Exceeds 1,000 characters
        code_1 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        long_reason = "X" * 1001
        resp_long = self.client.post(
            f"/api/admin/school-access-codes/{code_1['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            json={"reason": long_reason},
        )
        self.assertEqual(resp_long.status_code, 400)
        self.assertIn("revocation reason cannot exceed 1000 characters", resp_long.get_json()["error"])
        rec_1 = db.session.get(SchoolAccessCode, code_1["id"])
        self.assertEqual(rec_1.status, SchoolAccessCode.STATUS_ACTIVE)

        # 2. Blank string normalizes to None
        code_2 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_blank = self.client.post(
            f"/api/admin/school-access-codes/{code_2['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            json={"reason": "    \t  "},
        )
        self.assertEqual(resp_blank.status_code, 200)
        self.assertIsNone(resp_blank.get_json()["revocation_reason"])
        rec_2 = db.session.get(SchoolAccessCode, code_2["id"])
        self.assertIsNone(rec_2.revocation_reason)

        # 3. Valid reason using 'reason'
        code_3 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_alias_1 = self.client.post(
            f"/api/admin/school-access-codes/{code_3['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            json={"reason": "Compromised credential during audit"},
        )
        self.assertEqual(resp_alias_1.status_code, 200)
        self.assertEqual(
            resp_alias_1.get_json()["revocation_reason"],
            "Compromised credential during audit",
        )

        # 4. Valid reason using 'revocation_reason'
        code_4 = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_alias_2 = self.client.post(
            f"/api/admin/school-access-codes/{code_4['id']}/revoke",
            headers=self._headers(self.token_super_admin_a),
            json={"revocation_reason": "Superseded by batch 2"},
        )
        self.assertEqual(resp_alias_2.status_code, 200)
        self.assertEqual(
            resp_alias_2.get_json()["revocation_reason"],
            "Superseded by batch 2",
        )

    def test_16_revoke_auth_and_isolation_safeguards(self):
        """Cross-admin revocation cannot enumerate other issuers' IDs; unauthenticated returns 401."""
        code_a = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_a_id = code_a["id"]

        # 1. Non-existent code ID and another Super Admin's code ID return identical responses
        resp_missing = self.client.post(
            "/api/admin/school-access-codes/999999/revoke",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_missing.status_code, 400)
        self.assertIn("not found", resp_missing.get_json()["error"])

        resp_cross = self.client.post(
            f"/api/admin/school-access-codes/{code_a_id}/revoke",
            headers=self._headers(self.token_super_admin_b),
            json={"reason": "Cross admin revocation attempt"},
        )
        self.assertEqual(resp_cross.status_code, 400)
        self.assertIn("not found", resp_cross.get_json()["error"])
        rec_a = db.session.get(SchoolAccessCode, code_a_id)
        self.assertEqual(rec_a.status, SchoolAccessCode.STATUS_ACTIVE)

        # 2. Teacher user cannot revoke
        resp_teacher = self.client.post(
            f"/api/admin/school-access-codes/{code_a_id}/revoke",
            headers=self._headers(self.token_teacher),
        )
        self.assertEqual(resp_teacher.status_code, 403)

        # 3. No token returns 401
        resp_no_token = self.client.post(f"/api/admin/school-access-codes/{code_a_id}/revoke")
        self.assertEqual(resp_no_token.status_code, 401)

        # 4. Query parameters return 400
        resp_qp = self.client.post(
            f"/api/admin/school-access-codes/{code_a_id}/revoke?force=true",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_qp.status_code, 400)
        self.assertIn("Invalid query parameters", resp_qp.get_json()["error"])

        # 5. Already revoked code returns 400
        SchoolAccessCodeService.revoke_access_code(self.super_admin_a, code_a_id)
        resp_already = self.client.post(
            f"/api/admin/school-access-codes/{code_a_id}/revoke",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_already.status_code, 400)
        self.assertIn("already revoked", resp_already.get_json()["error"])

    # =========================================================================
    # 3. Content-Type Behavior Tests
    # =========================================================================

    def test_17_content_type_enforcement_on_generation_and_revocation(self):
        """Non-empty bodies require Content-Type: application/json; empty bodies do not."""
        initial_count = SchoolAccessCode.query.count()

        # 1. Non-empty body with Content-Type: text/plain on generation -> 400
        resp_gen_plain = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a, content_type="text/plain"),
            data='{"expires_in_days": 7}',
        )
        self.assertEqual(resp_gen_plain.status_code, 400)
        self.assertIn("Content-Type must be application/json", resp_gen_plain.get_json()["error"])
        self.assertEqual(SchoolAccessCode.query.count(), initial_count)

        # 2. Non-empty body without Content-Type header on generation -> 400
        resp_gen_no_ct = self.client.post(
            "/api/admin/school-access-codes",
            headers={"Authorization": f"Bearer {self.token_super_admin_a}"},
            data='{"expires_in_days": 7}',
        )
        self.assertEqual(resp_gen_no_ct.status_code, 400)
        self.assertIn("Content-Type must be application/json", resp_gen_no_ct.get_json()["error"])
        self.assertEqual(SchoolAccessCode.query.count(), initial_count)

        # 3. Empty body with Content-Type: text/plain -> 201 (empty body requires no content type)
        resp_empty_plain = self.client.post(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a, content_type="text/plain"),
            data="",
        )
        self.assertEqual(resp_empty_plain.status_code, 201)

        # 4. Empty body without Content-Type -> 201
        resp_empty_no_ct = self.client.post(
            "/api/admin/school-access-codes",
            headers={"Authorization": f"Bearer {self.token_super_admin_a}"},
            data="",
        )
        self.assertEqual(resp_empty_no_ct.status_code, 201)

        # 5. Revocation with non-empty body and Content-Type: text/plain -> 400
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        resp_rev_plain = self.client.post(
            f"/api/admin/school-access-codes/{code['id']}/revoke",
            headers=self._headers(self.token_super_admin_a, content_type="text/plain"),
            data='{"reason": "test"}',
        )
        self.assertEqual(resp_rev_plain.status_code, 400)
        self.assertIn("Content-Type must be application/json", resp_rev_plain.get_json()["error"])
        rec = db.session.get(SchoolAccessCode, code["id"])
        self.assertEqual(rec.status, SchoolAccessCode.STATUS_ACTIVE)

        # 6. Revocation with empty body and text/plain -> 200
        resp_rev_empty_plain = self.client.post(
            f"/api/admin/school-access-codes/{code['id']}/revoke",
            headers=self._headers(self.token_super_admin_a, content_type="text/plain"),
            data="",
        )
        self.assertEqual(resp_rev_empty_plain.status_code, 200)

    # =========================================================================
    # 4. List and Get Detail Endpoints Tests & GET Body Handling
    # =========================================================================

    def test_18_list_access_codes_security_and_query_validation(self):
        """List endpoint strictly isolates per-issuer, prevents hash/code exposure, and validates params."""
        code_a = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_b = SchoolAccessCodeService.generate_access_code(self.super_admin_b)

        # 1. Super Admin A sees code_a, not code_b
        resp_a = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_a.status_code, 200)
        data_a = resp_a.get_json()
        item_ids_a = [item["id"] for item in data_a["items"]]
        self.assertIn(code_a["id"], item_ids_a)
        self.assertNotIn(code_b["id"], item_ids_a)

        # Stored plaintext code is returned to owning Super Admin, hash is NEVER exposed, code_prefix removed
        self.assertIn("no-store", resp_a.headers.get("Cache-Control", ""))
        for item in data_a["items"]:
            self.assertIn("code", item)
            self.assertIn("code_recoverable", item)
            self.assertNotIn("code_hash", item)
            self.assertNotIn("code_prefix", item)
        matched_a = [item for item in data_a["items"] if item["id"] == code_a["id"]][0]
        self.assertEqual(matched_a["code"], code_a["code"])
        self.assertTrue(matched_a["code_recoverable"])
        self.assertRegex(matched_a["code"], r"^ACADEMIXHIVE-[0-9]{6}[A-Z]{4}$")

        # 2. Super Admin B sees code_b, not code_a
        resp_b = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_b),
        )
        self.assertEqual(resp_b.status_code, 200)
        data_b = resp_b.get_json()
        item_ids_b = [item["id"] for item in data_b["items"]]
        self.assertIn(code_b["id"], item_ids_b)
        self.assertNotIn(code_a["id"], item_ids_b)

        # 3. Invalid query parameter returns 400
        resp_inv_param = self.client.get(
            "/api/admin/school-access-codes?unsupported=1",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_inv_param.status_code, 400)
        self.assertIn("Invalid query parameters", resp_inv_param.get_json()["error"])

        # 4. Repeated query parameters return 400
        for rep_param in ["page=1&page=2", "per_page=10&per_page=20", "status=ACTIVE&status=REVOKED"]:
            resp_rep = self.client.get(
                f"/api/admin/school-access-codes?{rep_param}",
                headers=self._headers(self.token_super_admin_a),
            )
            self.assertEqual(resp_rep.status_code, 400)
            self.assertIn("Repeated query parameters", resp_rep.get_json()["error"])

        # 5. Invalid pagination bounds
        for inv_page in ["page=0", "page=-1", "page=abc"]:
            resp_p = self.client.get(
                f"/api/admin/school-access-codes?{inv_page}",
                headers=self._headers(self.token_super_admin_a),
            )
            self.assertEqual(resp_p.status_code, 400)
            self.assertIn("Expected a positive integer", resp_p.get_json()["error"])

        for inv_per_page in ["per_page=0", "per_page=-5", "per_page=101", "per_page=abc"]:
            resp_pp = self.client.get(
                f"/api/admin/school-access-codes?{inv_per_page}",
                headers=self._headers(self.token_super_admin_a),
            )
            self.assertEqual(resp_pp.status_code, 400)

        # 6. Invalid status filter value returns 400
        resp_stat = self.client.get(
            "/api/admin/school-access-codes?status=NONEXISTENT_STATUS",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_stat.status_code, 400)
        self.assertIn("Invalid status", resp_stat.get_json()["error"])

    def test_19_get_endpoints_body_handling(self):
        """GET endpoints allow absent/empty/{} bodies, but reject non-empty bodies with fields or invalid types."""
        # 1. Normal GET with no body -> 200
        resp_no_body = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_no_body.status_code, 200)

        # 2. GET with empty string body -> 200
        resp_empty_str = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="",
        )
        self.assertEqual(resp_empty_str.status_code, 200)

        # 3. GET with whitespace-only body -> 200
        resp_ws = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="   \n\t ",
        )
        self.assertEqual(resp_ws.status_code, 200)

        # 4. GET with valid empty object {} -> 200
        resp_empty_obj = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="{}",
        )
        self.assertEqual(resp_empty_obj.status_code, 200)

        # 5. GET with non-empty JSON body containing fields -> 400
        resp_fields = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            json={"filter": "active"},
        )
        self.assertEqual(resp_fields.status_code, 400)
        self.assertIn("Fields not allowed: filter", resp_fields.get_json()["error"])

        # 6. GET with malformed JSON body -> 400
        resp_malformed = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="{invalid_json",
        )
        self.assertEqual(resp_malformed.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", resp_malformed.get_json()["error"])

        # 7. GET with non-object JSON body -> 400
        resp_non_obj = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data="123",
        )
        self.assertEqual(resp_non_obj.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", resp_non_obj.get_json()["error"])

        # 8. GET with invalid UTF-8 bytes -> 400
        resp_utf8 = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a),
            data=b"\xff\xfe\xfd",
        )
        self.assertEqual(resp_utf8.status_code, 400)
        self.assertIn("Request body must be a valid JSON object", resp_utf8.get_json()["error"])

        # 9. GET with non-empty body and Content-Type: text/plain -> 400
        resp_plain = self.client.get(
            "/api/admin/school-access-codes",
            headers=self._headers(self.token_super_admin_a, content_type="text/plain"),
            data="unexpected text",
        )
        self.assertEqual(resp_plain.status_code, 400)
        self.assertIn("Content-Type must be application/json", resp_plain.get_json()["error"])

    def test_20_get_access_code_detail_security_and_isolation(self):
        """Detail endpoint strictly enforces issuer isolation, returns owner's plaintext code, and hides hashes."""
        code_a = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        code_id = code_a["id"]

        # 1. Super Admin A retrieves their own code detail including recoverable plaintext
        resp = self.client.get(
            f"/api/admin/school-access-codes/{code_id}",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        data = resp.get_json()
        self.assertEqual(data["id"], code_id)
        self.assertEqual(data["code"], code_a["code"])
        self.assertTrue(data["code_recoverable"])
        self.assertNotIn("code_hash", data)
        self.assertNotIn("code_prefix", data)
        self.assertIn("redemption", data)
        self.assertIn("reservations", data)

        # 2. Super Admin B cannot distinguish Super Admin A's code ID from a non-existent ID
        resp_cross = self.client.get(
            f"/api/admin/school-access-codes/{code_id}",
            headers=self._headers(self.token_super_admin_b),
        )
        self.assertEqual(resp_cross.status_code, 400)
        self.assertIn("not found", resp_cross.get_json()["error"])

        # 3. Non-existent code returns 400 with matching message
        resp_missing = self.client.get(
            "/api/admin/school-access-codes/999999",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_missing.status_code, 400)
        self.assertIn("not found", resp_missing.get_json()["error"])

        # 4. Query parameters to detail return 400
        resp_qp = self.client.get(
            f"/api/admin/school-access-codes/{code_id}?include=all",
            headers=self._headers(self.token_super_admin_a),
        )
        self.assertEqual(resp_qp.status_code, 400)

        # 5. Non-empty request body to detail returns 400
        resp_body = self.client.get(
            f"/api/admin/school-access-codes/{code_id}",
            headers=self._headers(self.token_super_admin_a),
            json={"unexpected": "payload"},
        )
        self.assertEqual(resp_body.status_code, 400)

    # =========================================================================
    # 5. Unexpected Service Exceptions and Safe Error Handling
    # =========================================================================

    def test_21_unexpected_service_exceptions_and_safe_500_responses(self):
        """Unexpected service exceptions return safe HTTP 500 without leaking stack traces or SQL."""
        # 1. RuntimeError on generation (e.g. collision retry exhaustion)
        with patch.object(
            SchoolAccessCodeService,
            "generate_access_code",
            side_effect=RuntimeError("Exhausted retries"),
        ):
            resp_gen_re = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                json={"expires_in_days": 7},
            )
            self.assertEqual(resp_gen_re.status_code, 500)
            self.assertEqual(
                resp_gen_re.get_json(),
                {"error": "Unable to generate a unique access code. Please try again."},
            )

        # 2. Unexpected database exception during generation handled by global error handler
        with patch.object(
            SchoolAccessCodeService,
            "generate_access_code",
            side_effect=Exception("Database connection terminated abnormally; SELECT * FROM credentials;"),
        ):
            resp_gen_db = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                json={"expires_in_days": 7},
            )
            self.assertEqual(resp_gen_db.status_code, 500)
            data_db = resp_gen_db.get_json()
            # Diagnostic check: Never expose raw SQL or internal exception details
            self.assertNotIn("credentials", str(data_db))
            self.assertNotIn("SELECT", str(data_db))

        # 3. Unexpected database exception during revocation handled safely
        code = SchoolAccessCodeService.generate_access_code(self.super_admin_a)
        with patch.object(
            SchoolAccessCodeService,
            "revoke_access_code",
            side_effect=Exception("Database lock error on row 12345; sensitive internal trace"),
        ):
            resp_rev_db = self.client.post(
                f"/api/admin/school-access-codes/{code['id']}/revoke",
                headers=self._headers(self.token_super_admin_a),
            )
            self.assertEqual(resp_rev_db.status_code, 500)
            data_rev = resp_rev_db.get_json()
            self.assertNotIn("sensitive internal trace", str(data_rev))
            self.assertNotIn("12345", str(data_rev))

    # =========================================================================
    # 6. Bulk Single-Use Access Code Generation Endpoint Tests
    # =========================================================================

    def test_22_bulk_generate_success_with_and_without_expiration(self):
        """POST /api/admin/school-access-codes/bulk creates independent single-use codes atomically."""
        initial_count = SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count()

        resp_no_exp = self.client.post(
            "/api/admin/school-access-codes/bulk",
            headers=self._headers(self.token_super_admin_a),
            json={"count": 3},
        )
        self.assertEqual(resp_no_exp.status_code, 201)
        data_no_exp = resp_no_exp.get_json()
        self.assertEqual(data_no_exp["count"], 3)
        self.assertEqual(data_no_exp["issuer_id"], self.super_admin_a.id)
        self.assertIsNone(data_no_exp["expires_at"])
        self.assertIn("security_notice", data_no_exp)
        self.assertEqual(len(data_no_exp["items"]), 3)

        codes_1 = [item["code"] for item in data_no_exp["items"]]
        self.assertEqual(len(set(codes_1)), 3)
        for item in data_no_exp["items"]:
            self.assertEqual(item["status"], "ACTIVE")
            self.assertEqual(item["issuer_id"], self.super_admin_a.id)
            self.assertIsNone(item["expires_at"])
            self.assertNotIn("max_uses", item)
            self.assertNotIn("times_redeemed", item)

        resp_exp = self.client.post(
            "/api/admin/school-access-codes/bulk",
            headers=self._headers(self.token_super_admin_a),
            json={"count": 2, "expires_in_days": 14},
        )
        self.assertEqual(resp_exp.status_code, 201)
        data_exp = resp_exp.get_json()
        self.assertEqual(data_exp["count"], 2)
        self.assertIsNotNone(data_exp["expires_at"])
        self.assertEqual(len(data_exp["items"]), 2)
        for item in data_exp["items"]:
            self.assertIsNotNone(item["expires_at"])

        resp_null_exp = self.client.post(
            "/api/admin/school-access-codes/bulk",
            headers=self._headers(self.token_super_admin_a),
            json={"count": 1, "expires_in_days": None},
        )
        self.assertEqual(resp_null_exp.status_code, 201)
        self.assertIsNone(resp_null_exp.get_json()["expires_at"])

        self.assertEqual(
            SchoolAccessCode.query.filter_by(issuer_id=self.super_admin_a.id).count(),
            initial_count + 6,
        )

    def test_23_bulk_generate_validation_and_security(self):
        """Bulk generation rejects unauthorized users, invalid counts, max_uses, bad JSON, and query params."""
        initial_total = SchoolAccessCode.query.count()

        # Auth and RBAC
        resp_unauth = self.client.post("/api/admin/school-access-codes/bulk", json={"count": 2})
        self.assertEqual(resp_unauth.status_code, 401)

        resp_teacher = self.client.post(
            "/api/admin/school-access-codes/bulk",
            headers=self._headers(self.token_teacher),
            json={"count": 2},
        )
        self.assertEqual(resp_teacher.status_code, 403)

        # Query parameters disallowed
        resp_qp = self.client.post(
            "/api/admin/school-access-codes/bulk?count=2",
            headers=self._headers(self.token_super_admin_a),
            json={"count": 2},
        )
        self.assertEqual(resp_qp.status_code, 400)

        # Invalid Content-Type with body
        resp_ct = self.client.post(
            "/api/admin/school-access-codes/bulk",
            headers={"Authorization": f"Bearer {self.token_super_admin_a}", "Content-Type": "text/plain"},
            data='{"count": 2}',
        )
        self.assertEqual(resp_ct.status_code, 400)

        # Missing count fails explicitly with clear 400 validation error
        for missing_payload in ({}, {"expires_in_days": 7}):
            resp_missing = self.client.post(
                "/api/admin/school-access-codes/bulk",
                headers=self._headers(self.token_super_admin_a),
                json=missing_payload,
            )
            self.assertEqual(resp_missing.status_code, 400)
            self.assertEqual(resp_missing.get_json(), {"error": "count is required."})

        # Invalid payloads
        invalid_payloads = [
            {"count": 0},
            {"count": -5},
            {"count": True},
            {"count": False},
            {"count": "5"},
            {"count": SchoolAccessCodeService.MAX_BULK_GENERATION_COUNT + 1},
            {"count": 2, "expires_in_days": 0},
            {"count": 2, "expires_in_days": False},
            {"count": 2, "max_uses": 5},
            {"count": 2, "expires_at": "2030-01-01T00:00:00Z"},
            {"count": 2, "unexpected": "x"},
        ]
        for payload in invalid_payloads:
            resp = self.client.post(
                "/api/admin/school-access-codes/bulk",
                headers=self._headers(self.token_super_admin_a),
                json=payload,
            )
            self.assertEqual(resp.status_code, 400, f"Expected 400 for payload {payload}")

        # Malformed / invalid UTF-8 / duplicate keys / absent body
        for raw_body in (None, b"", b"{", b"\xff\xfe\xfd", b'{"count": 2, "count": 3}'):
            resp = self.client.post(
                "/api/admin/school-access-codes/bulk",
                headers=self._headers(self.token_super_admin_a),
                data=raw_body,
            )
            self.assertEqual(resp.status_code, 400)

        self.assertEqual(SchoolAccessCode.query.count(), initial_total)

        with patch.object(
            SchoolAccessCodeService,
            "generate_access_codes_bulk",
            side_effect=RuntimeError("Retry exhaustion"),
        ):
            resp_err = self.client.post(
                "/api/admin/school-access-codes/bulk",
                headers=self._headers(self.token_super_admin_a),
                json={"count": 2},
            )
            self.assertEqual(resp_err.status_code, 500)
            self.assertEqual(
                resp_err.get_json(),
                {"error": "Unable to generate unique access codes. Please try again."},
            )

    def test_24_unexpected_json_processing_exception_propagates_to_central_handler(self):
        """Unexpected programming/runtime errors during JSON decoding must not return misleading HTTP 400."""
        initial_total = SchoolAccessCode.query.count()
        real_json_loads = json.loads

        def fail_on_route_parse_type_error(*args, **kwargs):
            if "object_pairs_hook" in kwargs:
                raise TypeError("Unexpected internal parser bug")
            return real_json_loads(*args, **kwargs)

        def fail_on_route_parse_runtime_error(*args, **kwargs):
            if "object_pairs_hook" in kwargs:
                raise RuntimeError("Unexpected decoder runtime fault")
            return real_json_loads(*args, **kwargs)

        with patch(
            "app.routes.school_access_code_routes.json.loads",
            side_effect=fail_on_route_parse_type_error,
        ):
            resp_single = self.client.post(
                "/api/admin/school-access-codes",
                headers=self._headers(self.token_super_admin_a),
                json={"expires_in_days": 7},
            )
            self.assertEqual(resp_single.status_code, 500)
            self.assertNotIn("Unexpected internal parser bug", str(resp_single.get_json()))

        with patch(
            "app.routes.school_access_code_routes.json.loads",
            side_effect=fail_on_route_parse_runtime_error,
        ):
            resp_bulk = self.client.post(
                "/api/admin/school-access-codes/bulk",
                headers=self._headers(self.token_super_admin_a),
                json={"count": 3, "expires_in_days": 14},
            )
            self.assertEqual(resp_bulk.status_code, 500)
            self.assertNotIn("Unexpected decoder runtime fault", str(resp_bulk.get_json()))

        self.assertEqual(SchoolAccessCode.query.count(), initial_total)


if __name__ == "__main__":
    unittest.main()
