import math
import unittest
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from flask import g, jsonify
from flask_jwt_extended import create_access_token, decode_token

from app import create_app
from app.models.user import User
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.decorators import auth_required, permission_required
from app.services.result.report_card_token_service import ReportCardTokenService


class TestReportCardTokenService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        self.valid_args = {
            "school_id": 1,
            "student_id": 2,
            "school_class_id": 7,
            "academic_session_id": 3,
            "academic_term_id": 4,
            "student_term_result_id": 5,
            "scratch_card_id": 6,
        }

    # =========================================================================
    # Token Creation Tests
    # =========================================================================

    def test_create_download_token_success(self):
        token = ReportCardTokenService.create_download_token(**self.valid_args)
        self.assertIsInstance(token, str)
        self.assertTrue(len(token) > 0)

        verified = ReportCardTokenService.verify_download_token(token)
        self.assertEqual(verified["token_type"], "report_card_download")
        self.assertEqual(verified["school_id"], 1)
        self.assertEqual(verified["student_id"], 2)
        self.assertEqual(verified["school_class_id"], 7)
        self.assertEqual(verified["academic_session_id"], 3)
        self.assertEqual(verified["academic_term_id"], 4)
        self.assertEqual(verified["student_term_result_id"], 5)
        self.assertEqual(verified["scratch_card_id"], 6)
        self.assertEqual(verified["sub"], "report_card_download:6:5")
        self.assertEqual(verified["identity"], "report_card_download:6:5")
        self.assertIn("jti", verified)
        self.assertIn("exp", verified)
        self.assertIn("iat", verified)

    def test_create_download_token_invalid_identifiers(self):
        invalid_values = [None, True, False, 0, -1, -99, 3.14, "1", [], {}]
        for field in self.valid_args:
            for bad_val in invalid_values:
                with self.subTest(field=field, bad_val=bad_val):
                    args = dict(self.valid_args)
                    args[field] = bad_val
                    with self.assertRaises(ValueError):
                        ReportCardTokenService.create_download_token(**args)

    def test_create_download_token_custom_expiry(self):
        custom_expiry = timedelta(minutes=5)
        token = ReportCardTokenService.create_download_token(
            **self.valid_args, expires_delta=custom_expiry
        )
        verified = ReportCardTokenService.verify_download_token(token)
        # Expiry timestamp should be roughly iat + 300
        self.assertAlmostEqual(verified["exp"] - verified["iat"], 300, delta=5)

    def test_create_download_token_invalid_expiry(self):
        invalid_expiries = [True, False, 10, "10m", timedelta(seconds=-1), timedelta(0)]
        for bad_exp in invalid_expiries:
            with self.subTest(bad_exp=bad_exp):
                with self.assertRaises(ValueError):
                    ReportCardTokenService.create_download_token(
                        **self.valid_args, expires_delta=bad_exp
                    )

    # =========================================================================
    # Token Verification Tests
    # =========================================================================

    def test_verify_download_token_empty_or_malformed(self):
        invalid_tokens = [None, True, False, "", "   ", 123, "not-a-valid-jwt", "abc.def.ghi"]
        for bad_tok in invalid_tokens:
            with self.subTest(bad_tok=bad_tok):
                with self.assertRaises(ValueError):
                    ReportCardTokenService.verify_download_token(bad_tok)

    def test_verify_download_token_expired(self):
        expired_token = create_access_token(
            identity="report_card_download:6:5",
            expires_delta=timedelta(seconds=-10),
            additional_claims={
                "token_type": "report_card_download",
                "school_id": 1,
                "student_id": 2,
                "school_class_id": 7,
                "academic_session_id": 3,
                "academic_term_id": 4,
                "student_term_result_id": 5,
                "scratch_card_id": 6,
            },
        )
        with self.assertRaises(ValueError) as ctx:
            ReportCardTokenService.verify_download_token(expired_token)
        self.assertIn("Invalid or expired download token", str(ctx.exception))

    def test_verify_download_token_wrong_purpose(self):
        # Create a JWT with missing or wrong token_type
        wrong_purpose_token = create_access_token(
            identity="report_card_download:6:5",
            additional_claims={
                "token_type": "access",
                "school_id": 1,
                "student_id": 2,
                "school_class_id": 7,
                "academic_session_id": 3,
                "academic_term_id": 4,
                "student_term_result_id": 5,
                "scratch_card_id": 6,
            },
        )
        with self.assertRaises(ValueError) as ctx:
            ReportCardTokenService.verify_download_token(wrong_purpose_token)
        self.assertIn("Token purpose is invalid", str(ctx.exception))

    def test_verify_download_token_missing_claim(self):
        for missing_field in self.valid_args:
            with self.subTest(missing_field=missing_field):
                claims = {
                    "token_type": "report_card_download",
                    "school_id": 1,
                    "student_id": 2,
                    "school_class_id": 7,
                    "academic_session_id": 3,
                    "academic_term_id": 4,
                    "student_term_result_id": 5,
                    "scratch_card_id": 6,
                }
                del claims[missing_field]
                bad_token = create_access_token(
                    identity="report_card_download:6:5",
                    additional_claims=claims,
                )
                with self.assertRaises(ValueError):
                    ReportCardTokenService.verify_download_token(bad_token)

    def test_verify_download_token_identity_mismatch(self):
        # sub is set to mismatched scratch_card_id / student_term_result_id
        claims = {
            "token_type": "report_card_download",
            "school_id": 1,
            "student_id": 2,
            "school_class_id": 7,
            "academic_session_id": 3,
            "academic_term_id": 4,
            "student_term_result_id": 5,
            "scratch_card_id": 6,
        }
        bad_token = create_access_token(
            identity="report_card_download:99:99",
            additional_claims=claims,
        )
        with self.assertRaises(ValueError) as ctx:
            ReportCardTokenService.verify_download_token(bad_token)
        self.assertIn("mismatched 'sub'", str(ctx.exception))

    def test_verify_download_token_rejects_ordinary_user_token(self):
        # Ordinary user token has identity="42" and no report_card_download claims
        user = User(id=42, email="teacher@test.com", full_name="Teacher", password_hash="hash")
        user_token = AuthService.create_access_token(user)

        with self.assertRaises(ValueError):
            ReportCardTokenService.verify_download_token(user_token)

    def test_verify_download_token_rejects_tampered_signature_and_payload(self):
        token = ReportCardTokenService.create_download_token(**self.valid_args)
        header, payload, signature = token.split(".")

        # Tamper signature
        flipped_sig = ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaises(ValueError):
            ReportCardTokenService.verify_download_token(f"{header}.{payload}.{flipped_sig}")

        # Tamper payload (alter a domain claim without re-signing)
        import base64
        import json

        padded = payload + "=" * (-len(payload) % 4)
        decoded_claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        decoded_claims["student_id"] = 999999
        tampered_payload = (
            base64.urlsafe_b64encode(json.dumps(decoded_claims).encode("utf-8"))
            .decode("ascii")
            .rstrip("=")
        )
        with self.assertRaises(ValueError):
            ReportCardTokenService.verify_download_token(f"{header}.{tampered_payload}.{signature}")

    # =========================================================================
    # Standard Auth Token-Purpose Isolation Tests (Non-DB)
    # =========================================================================

    def _invoke_decorated_endpoint(self, decorator_fn, token: str):
        @decorator_fn
        def _handler():
            return jsonify({"user_id": g.current_user.id}), 200

        with self.app.test_request_context(
            "/api/test-isolation",
            headers={"Authorization": f"Bearer {token}"},
        ):
            result = _handler()
            if isinstance(result, tuple):
                resp, status_code = result
                return status_code, resp.get_json()
            return result.status_code, result.get_json()

    def test_auth_service_issues_user_access_token_type_claim(self):
        user = User(id=42, email="teacher@test.com", full_name="Teacher", password_hash="hash")
        user_token = AuthService.create_access_token(user)
        decoded = decode_token(user_token)
        self.assertEqual(decoded.get("sub"), "42")
        self.assertEqual(decoded.get("token_type"), "user_access")

    def test_standard_user_token_rejected_by_download_verification(self):
        user = User(id=42, email="teacher@test.com", full_name="Teacher", password_hash="hash")
        user_token = AuthService.create_access_token(user)
        with self.assertRaises(ValueError) as ctx:
            ReportCardTokenService.verify_download_token(user_token)
        self.assertIn("Token purpose is invalid", str(ctx.exception))

    def test_auth_and_permission_decorators_reject_report_card_download_tokens(self):
        download_token = ReportCardTokenService.create_download_token(**self.valid_args)

        # Crafted report_card_download token with a numeric user-like subject ("42"):
        # proves rejection is enforced by token_type purpose, not just int(identity) failure.
        numeric_sub_download_token = create_access_token(
            identity="42",
            additional_claims={
                "token_type": ReportCardTokenService.TOKEN_TYPE,
                "school_id": 1,
                "student_id": 2,
                "school_class_id": 7,
                "academic_session_id": 3,
                "academic_term_id": 4,
                "student_term_result_id": 5,
                "scratch_card_id": 6,
            },
        )

        unknown_purpose_token = create_access_token(
            identity="42",
            additional_claims={"token_type": "password_reset"},
        )
        null_purpose_token = create_access_token(
            identity="42",
            additional_claims={"token_type": None},
        )

        for tok in (
            download_token,
            numeric_sub_download_token,
            unknown_purpose_token,
            null_purpose_token,
        ):
            with self.subTest(sub=decode_token(tok).get("sub"), token_type=decode_token(tok).get("token_type")):
                with patch("app.services.auth.decorators.db") as mock_db:
                    status_auth, body_auth = self._invoke_decorated_endpoint(auth_required, tok)
                    self.assertEqual(status_auth, 401)
                    self.assertEqual(body_auth["error"], "Invalid token purpose.")

                    status_perm, body_perm = self._invoke_decorated_endpoint(
                        permission_required("manage_classes"), tok
                    )
                    self.assertEqual(status_perm, 401)
                    self.assertEqual(body_perm["error"], "Invalid token purpose.")
                    mock_db.session.get.assert_not_called()

    def test_standard_and_legacy_user_tokens_authenticate_through_decorators(self):
        fake_user = SimpleNamespace(
            id=42,
            is_active=True,
            must_change_password=False,
            school_id=None,
            school=None,
        )
        standard_token = AuthService.create_access_token(42)
        legacy_token_without_purpose = create_access_token(identity="42")

        for tok in (standard_token, legacy_token_without_purpose):
            with patch("app.services.auth.decorators.db") as mock_db, \
                 patch.object(AuthorizationService, "is_super_admin", return_value=True), \
                 patch.object(AuthorizationService, "has_permission", return_value=True):
                mock_db.session.get.return_value = fake_user

                status_auth, body_auth = self._invoke_decorated_endpoint(auth_required, tok)
                self.assertEqual(status_auth, 200)
                self.assertEqual(body_auth["user_id"], 42)

                status_perm, body_perm = self._invoke_decorated_endpoint(
                    permission_required("manage_classes"), tok
                )
                self.assertEqual(status_perm, 200)
                self.assertEqual(body_perm["user_id"], 42)


if __name__ == "__main__":
    unittest.main()
