import math
import unittest
from datetime import timedelta
from flask_jwt_extended import create_access_token

from app import create_app
from app.models.user import User
from app.services.auth.auth_service import AuthService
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


if __name__ == "__main__":
    unittest.main()
