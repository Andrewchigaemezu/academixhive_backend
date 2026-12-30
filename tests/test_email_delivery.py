import concurrent.futures
import logging
import os
import unittest
from unittest.mock import MagicMock, patch

import resend
import resend.exceptions

from app import create_app
from app.config import Config
from app.integrations.ses import (
    EmailConfigurationError,
    EmailDeliveryError,
    ResendConfig,
    _format_sender,
    _load_resend_config,
    _send_via_resend,
    _validate_email_address,
    _validate_sender_name,
    _validate_subject,
    _validate_timeout,
    send_email,
)


class TestEmailDelivery(unittest.TestCase):
    """
    Automated test suite for AcademixHive email integration.
    Validates Resend API delivery, configuration loading, fallback and precedence rules,
    header-injection defense, personal-data redaction, error classification,
    timeout and reply-to handling, caller compatibility, and thread-safe concurrency.
    Guarantees no real network requests are dispatched.
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        self.valid_resend_config = {
            "RESEND_API_KEY": "re_test_api_key_1234567890abcdef",
            "RESEND_FROM_EMAIL": "noreply@donec.org",
            "RESEND_FROM_NAME": "DONEC Platform",
        }
        self.valid_config = dict(self.valid_resend_config)

        self.config_keys = [
            "RESEND_API_KEY",
            "RESEND_FROM_EMAIL",
            "RESEND_FROM_NAME",
            "RESEND_REPLY_TO",
            "RESEND_TIMEOUT",
        ]
        self._saved_app_config = {k: self.app.config.get(k) for k in self.config_keys}
        self._saved_class_config = {k: getattr(Config, k, None) for k in self.config_keys}
        self._saved_env = {k: os.environ.get(k) for k in self.config_keys}
        for k in self.config_keys:
            self.app.config.pop(k, None)
            setattr(Config, k, None)
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._saved_app_config.items():
            if v is not None:
                self.app.config[k] = v
            else:
                self.app.config.pop(k, None)
        for k, v in self._saved_class_config.items():
            setattr(Config, k, v)
        for k, v in self._saved_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)

    # =========================================================================
    # 1. Resend Configuration Loading, Shared Helpers & Formatting
    # =========================================================================

    def test_00_module_import_and_shared_helpers(self):
        """Verify ses module imports cleanly and reuses shared validators from app.config."""
        import app.config as cfg_mod
        import app.integrations.ses as ses_mod

        self.assertIs(ses_mod.has_crlf_or_control_chars, cfg_mod.has_crlf_or_control_chars)
        self.assertIs(ses_mod.is_valid_email_syntax, cfg_mod.is_valid_email_syntax)
        self.assertIs(ses_mod.validate_sender_display_name, cfg_mod.validate_sender_display_name)
        self.assertFalse(hasattr(ses_mod, "EMAIL_REGEX"))
        self.assertTrue(cfg_mod.has_crlf_or_control_chars("line\r\nbreak"))
        self.assertFalse(cfg_mod.has_crlf_or_control_chars("Clean Header Value"))

    def test_01_resend_configuration_loading(self):
        """Verify Resend configuration is parsed and loaded correctly with expected types."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            config = _load_resend_config()
            self.assertEqual(config.api_key, "re_test_api_key_1234567890abcdef")
            self.assertEqual(config.from_email, "noreply@donec.org")
            self.assertEqual(config.from_name, "DONEC Platform")
            self.assertEqual(config.timeout, 10.0)
            self.assertEqual(_format_sender(config), '"DONEC Platform" <noreply@donec.org>')

    def test_02_legacy_email_from_ignored_when_resend_unset(self):
        """Verify legacy EMAIL_FROM and EMAIL_FROM_NAME are no longer used as fallbacks."""
        legacy_only = {
            "RESEND_API_KEY": "re_test_key_abc",
            "EMAIL_FROM": "legacy_sender@donec.org",
            "EMAIL_FROM_NAME": "Legacy Name",
        }
        with patch.dict(os.environ, legacy_only, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_resend_config()
            self.assertIn("Sender email (RESEND_FROM_EMAIL) is required", str(ctx.exception))

        config_with_resend_sender = {
            "RESEND_API_KEY": "re_test_key_abc",
            "RESEND_FROM_EMAIL": "noreply@academixhive.example",
            "EMAIL_FROM_NAME": "Legacy Name",
        }
        with patch.dict(os.environ, config_with_resend_sender, clear=False):
            cfg = _load_resend_config()
            self.assertIsNone(cfg.from_name)
            self.assertEqual(_format_sender(cfg), "noreply@academixhive.example")

    def test_03_runtime_validation_and_strict_type_rejection(self):
        """Verify runtime validation rejects non-strings, invalid display names, and bad html_body in all envs."""
        for bad_name in ("Name\r\n", "\r\n", "Name\x00", "Admin <evil@test.com>", '""', 123, True):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(EmailConfigurationError):
                    _validate_sender_name(bad_name)

        with self.app.app_context():
            self.app.config["RESEND_FROM_NAME"] = 999
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                with self.assertRaises(EmailConfigurationError):
                    _load_resend_config()
            self.app.config.pop("RESEND_FROM_NAME", None)

        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            for bad_html in (123, True, ["<p>hi</p>"], "<p>hi\x00</p>"):
                with self.assertRaises(EmailConfigurationError):
                    send_email("user@school.edu", "Subj", "Body", html_body=bad_html)
            for bad_type in (123, True):
                with self.assertRaises(EmailConfigurationError):
                    send_email(to_email=bad_type, subject="Subj", text_body="Body")
                with self.assertRaises(EmailConfigurationError):
                    send_email(to_email="user@school.edu", subject=bad_type, text_body="Body")
                with self.assertRaises(EmailConfigurationError):
                    send_email(to_email="user@school.edu", subject="Subj", text_body=bad_type)

    def test_04_from_header_without_display_name(self):
        """Verify sender formats to bare email address when display name is omitted."""
        custom_config = dict(self.valid_resend_config)
        custom_config["RESEND_FROM_NAME"] = ""

        with patch.dict(os.environ, custom_config, clear=False):
            config = _load_resend_config()
            self.assertIsNone(config.from_name)
            self.assertEqual(_format_sender(config), "noreply@donec.org")

    def test_04b_format_sender_quoted_and_bare_variants(self):
        """Verify _format_sender handles pre-quoted names, escaped quotes, and bare emails for Resend."""
        re_cfg = ResendConfig(api_key="k", from_email="noreply@donec.org", from_name="DONEC PORTAL")
        self.assertEqual(_format_sender(re_cfg), '"DONEC PORTAL" <noreply@donec.org>')

        re_pre = ResendConfig(api_key="k", from_email="noreply@donec.org", from_name='"DONEC PORTAL"')
        self.assertEqual(_format_sender(re_pre), '"DONEC PORTAL" <noreply@donec.org>')

        re_internal_quote = ResendConfig(
            api_key="k",
            from_email="noreply@donec.org",
            from_name='DONEC "PORTAL" SYSTEM',
        )
        self.assertEqual(_format_sender(re_internal_quote), '"DONEC \\"PORTAL\\" SYSTEM" <noreply@donec.org>')

        re_bare = ResendConfig(api_key="k", from_email="noreply@donec.org", from_name=None)
        self.assertEqual(_format_sender(re_bare), "noreply@donec.org")
        re_empty = ResendConfig(api_key="k", from_email="noreply@donec.org", from_name="   ")
        self.assertEqual(_format_sender(re_empty), "noreply@donec.org")

    def test_04c_timeout_validation_edge_cases(self):
        """Verify RESEND_TIMEOUT validation accepts positive finite values capped at 60s and rejects invalid values."""
        self.assertEqual(_validate_timeout(None), 10.0)
        self.assertEqual(_validate_timeout(15), 15.0)
        self.assertEqual(_validate_timeout("5.5"), 5.5)
        self.assertEqual(_validate_timeout(60.0), 60.0)
        for bad in (True, False, -1, 0, "invalid_timeout", float("inf"), float("nan")):
            with self.assertRaises(EmailConfigurationError):
                _validate_timeout(bad)
        with self.assertRaises(EmailConfigurationError) as ctx_cap:
            _validate_timeout(65.0)
        self.assertIn("cannot exceed 60.0 seconds", str(ctx_cap.exception))

    def test_05_configuration_precedence_flask_app_over_environ(self):
        """Verify current_app.config takes precedence over os.environ."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            self.app.config["RESEND_FROM_EMAIL"] = "app_config_sender@donec.org"
            try:
                config = _load_resend_config()
                self.assertEqual(config.from_email, "app_config_sender@donec.org")
            finally:
                self.app.config.pop("RESEND_FROM_EMAIL", None)

    def test_05b_missing_api_key_raises_configuration_error(self):
        """Verify missing RESEND_API_KEY raises EmailConfigurationError."""
        config_no_key = {
            "RESEND_FROM_EMAIL": "noreply@donec.org",
            "RESEND_FROM_NAME": "DONEC",
        }
        with patch.dict(os.environ, config_no_key, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_resend_config()
            self.assertIn("RESEND_API_KEY configuration is required", str(ctx.exception))

    def test_05c_missing_sender_email_raises_configuration_error(self):
        """Verify missing RESEND_FROM_EMAIL raises EmailConfigurationError."""
        config_no_sender = {
            "RESEND_API_KEY": "re_valid_api_key_test_12345",
        }
        with patch.dict(os.environ, config_no_sender, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_resend_config()
            self.assertIn("Sender email (RESEND_FROM_EMAIL) is required", str(ctx.exception))

    # =========================================================================
    # 2. Header-Injection & Address Validation
    # =========================================================================

    def test_06_cr_lf_injection_rejected_in_recipient(self):
        """Verify CR and LF in recipient address are strictly rejected."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user\r\ninjected@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user\ninjected@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_07_cr_lf_injection_rejected_in_subject(self):
        """Verify CR and LF in subject are strictly rejected."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject\r\nBcc: evil@test.com", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject\nBcc: evil@test.com", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_08_cr_lf_injection_rejected_in_sender_name(self):
        """Verify CR and LF in sender display name are strictly rejected."""
        custom_config = dict(self.valid_resend_config)
        custom_config["RESEND_FROM_NAME"] = "DONEC Platform\r\nBcc: evil@test.com"

        with patch.dict(os.environ, custom_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_09_cr_lf_injection_rejected_in_sender_email(self):
        """Verify CR and LF in sender email are strictly rejected."""
        custom_config = dict(self.valid_resend_config)
        custom_config["RESEND_FROM_EMAIL"] = "sender\r\n@donec.org"

        with patch.dict(os.environ, custom_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_10_internationalized_email_addresses_supported(self):
        """Verify legitimate internationalized email addresses pass validation."""
        valid_i18n = "üñîçødé@example.com"
        result = _validate_email_address(valid_i18n, "Recipient email")
        self.assertEqual(result, valid_i18n)

    def test_11_recipient_address_never_echoed_in_validation_error(self):
        """Verify user-supplied invalid address is not echoed back in exception messages."""
        sensitive_attempt = "sensitive_username_attempt@invalid"
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email=sensitive_attempt, subject="Subject", text_body="Body")
            self.assertNotIn(sensitive_attempt, str(ctx.exception))
            self.assertEqual(str(ctx.exception), "A valid recipient email (to_email) is required.")

    # =========================================================================
    # 3. Caller Compatibility, Argument Validation & Resend Payloads
    # =========================================================================

    @patch("resend.Emails.send")
    def test_12_positional_arguments_and_html_payload_supported(self, mock_send):
        """Verify send_email supports positional arguments and forwards expected Resend params."""
        mock_send.return_value = {"id": "msg_pos_123"}
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            result = send_email("student@domain.org", "Term Grades", "Your results are ready.", "<p>Results ready</p>")
            self.assertTrue(result)
            params = mock_send.call_args[0][0]
            self.assertEqual(params["from"], '"DONEC Platform" <noreply@donec.org>')
            self.assertEqual(params["to"], ["student@domain.org"])
            self.assertEqual(params["subject"], "Term Grades")
            self.assertEqual(params["text"], "Your results are ready.")
            self.assertEqual(params["html"], "<p>Results ready</p>")

    @patch("resend.Emails.send")
    def test_12b_text_only_omits_html_from_resend_payload(self, mock_send):
        """Verify plain-text emails and blank html strings omit the html field in Resend params."""
        mock_send.return_value = {"id": "msg_txt_only_124"}
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            self.assertTrue(
                send_email(
                    to_email="user@school.edu",
                    subject="Plain Text Notice",
                    text_body="This is plain text only.",
                    html_body="   ",
                )
            )
            params = mock_send.call_args[0][0]
            self.assertNotIn("html", params)

    @patch("resend.Emails.send")
    def test_13_recipient_keyword_argument_supported(self, mock_send):
        """Verify recipient= keyword argument works identically for callers like school_registration_service."""
        mock_send.return_value = {"id": "msg_kw_456"}
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            result = send_email(
                recipient="applicant@school.com",
                subject="Principal Account Provisioned",
                text_body="Your temporary credentials are ready.",
            )
            self.assertTrue(result)
            params = mock_send.call_args[0][0]
            self.assertEqual(params["to"], ["applicant@school.com"])

    def test_14_conflicting_recipient_arguments_rejected(self):
        """Verify supplying conflicting to_email and recipient raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(
                    to_email="user1@donec.org",
                    recipient="user2@donec.org",
                    subject="Conflict Test",
                    text_body="Test body",
                )
            self.assertIn("Conflicting recipient arguments", str(ctx.exception))

    def test_15_unsupported_keyword_arguments_rejected(self):
        """Verify passing unrecognized keyword arguments raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(
                    to_email="user@test.com",
                    subject="Subject",
                    text_body="Body",
                    unsupported_field="evil_payload",
                )
            self.assertIn("Unsupported keyword argument(s): unsupported_field", str(ctx.exception))

    def test_15b_missing_recipient_raises_configuration_error(self):
        """Verify calling send_email without to_email or recipient raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email=None, recipient=None, subject="Subject", text_body="Body")
            self.assertIn("Recipient email (to_email) is required", str(ctx.exception))

    def test_15c_missing_subject_raises_configuration_error(self):
        """Verify calling send_email with empty subject raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@test.com", subject="", text_body="Body")
            self.assertIn("Email subject is required", str(ctx.exception))

    def test_15d_missing_text_body_raises_configuration_error(self):
        """Verify calling send_email with empty text_body raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@test.com", subject="Subject", text_body="")
            self.assertIn("Email plain-text body (text_body) is required", str(ctx.exception))

    # =========================================================================
    # 4. Resend API Dispatch, Security & Concurrency
    # =========================================================================

    @patch("resend.Emails.send")
    def test_16_resend_dict_response_with_id_succeeds(self, mock_send):
        """Verify standard dictionary response with valid 'id' returns True under Resend."""
        mock_send.return_value = {"id": "msg_resend_dict_001"}
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            result = send_email(to_email="user@example.com", subject="Test", text_body="Body")
            self.assertTrue(result)

    @patch("resend.Emails.send")
    def test_17_resend_object_response_with_id_succeeds(self, mock_send):
        """Verify object-based response with .id attribute returns True under Resend."""
        mock_obj = MagicMock()
        mock_obj.id = "msg_resend_obj_002"
        mock_send.return_value = mock_obj

        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            result = send_email(to_email="user@example.com", subject="Test", text_body="Body")
            self.assertTrue(result)

    @patch("resend.Emails.send")
    def test_18_resend_malformed_response_missing_id_raises_delivery_error(self, mock_send):
        """Verify Resend response missing an ID raises EmailDeliveryError."""
        mock_send.return_value = {"status": "ok"}
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="user@test.com", subject="No ID", text_body="Body")
            self.assertIn("provider did not return a valid message ID", str(ctx.exception))

    @patch("resend.Emails.send")
    def test_19_resend_provider_error_mapped_to_delivery_error(self, mock_send):
        """Verify ResendError is cleanly translated into EmailDeliveryError without leaking secrets."""
        secret_key = self.valid_resend_config["RESEND_API_KEY"]
        mock_send.side_effect = resend.exceptions.ResendError(
            code=403,
            message=f"Access denied with key {secret_key}",
            suggested_action="Verify permissions",
            error_type="Forbidden",
        )

        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="user@test.com", subject="Subject", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery failed: sender authorization rejected.")
            self.assertNotIn(secret_key, str(ctx.exception))

    def test_20_resend_timeout_and_reply_to_configuration(self):
        """Verify RESEND_TIMEOUT and RESEND_REPLY_TO are parsed, validated, and passed cleanly."""
        cfg_env = dict(
            self.valid_resend_config,
            RESEND_TIMEOUT="7.5",
            RESEND_REPLY_TO="support@academixhive.example",
        )
        with patch.dict(os.environ, cfg_env, clear=False):
            cfg = _load_resend_config()
            self.assertEqual(cfg.timeout, 7.5)
            self.assertEqual(cfg.reply_to, "support@academixhive.example")

        with patch.dict(os.environ, dict(self.valid_resend_config, RESEND_TIMEOUT="0"), clear=False):
            with self.assertRaises(EmailConfigurationError):
                _load_resend_config()

        with patch.dict(os.environ, dict(self.valid_resend_config, RESEND_REPLY_TO="not-an-email"), clear=False):
            with self.assertRaises(EmailConfigurationError):
                _load_resend_config()

    def test_21_resend_sandbox_sender_rejected_in_production_runtime(self):
        """Verify authoritative runtime environment detection inside and outside Flask app context."""
        prod_sandbox_env = {
            "RESEND_API_KEY": "re_live_key_123456",
            "RESEND_FROM_EMAIL": "onboarding@resend.dev",
        }

        # 1. Inside app context: current_app.config["ACADEMIXHIVE_ENV"] is authoritative over conflicting env vars
        saved_app_env = self.app.config.get("ACADEMIXHIVE_ENV")
        try:
            self.app.config["ACADEMIXHIVE_ENV"] = "production"
            with patch.dict(
                os.environ,
                dict(
                    prod_sandbox_env,
                    ACADEMIXHIVE_ENV="testing",
                    FLASK_ENV="development",
                    ENV="development",
                ),
                clear=False,
            ):
                with self.assertRaises(EmailConfigurationError) as ctx:
                    _load_resend_config()
                self.assertIn("sandbox sender address", str(ctx.exception))

            self.app.config["ACADEMIXHIVE_ENV"] = "testing"
            with patch.dict(
                os.environ,
                dict(
                    prod_sandbox_env,
                    ACADEMIXHIVE_ENV="production",
                    FLASK_ENV="production",
                    ENV="production",
                ),
                clear=False,
            ):
                cfg = _load_resend_config()
                self.assertEqual(cfg.from_email, "onboarding@resend.dev")
        finally:
            if saved_app_env is not None:
                self.app.config["ACADEMIXHIVE_ENV"] = saved_app_env
            else:
                self.app.config.pop("ACADEMIXHIVE_ENV", None)

        # 2. Outside app context (fresh thread): uses ACADEMIXHIVE_ENV and ignores conflicting FLASK_ENV / ENV
        def run_without_app_context(env_overrides):
            with patch.dict(os.environ, env_overrides, clear=False):
                return _load_resend_config()

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            # ACADEMIXHIVE_ENV=production enforces production check
            fut_prod = pool.submit(
                run_without_app_context,
                dict(prod_sandbox_env, ACADEMIXHIVE_ENV="production", FLASK_ENV="development", ENV="development"),
            )
            with self.assertRaises(EmailConfigurationError) as ctx_out:
                fut_prod.result(timeout=5)
            self.assertIn("sandbox sender address", str(ctx_out.exception))

            # Conflicting FLASK_ENV/ENV cannot override ACADEMIXHIVE_ENV=testing
            fut_nonprod = pool.submit(
                run_without_app_context,
                dict(prod_sandbox_env, ACADEMIXHIVE_ENV="testing", FLASK_ENV="production", ENV="production"),
            )
            self.assertEqual(fut_nonprod.result(timeout=5).from_email, "onboarding@resend.dev")

    @patch("resend.Emails.send")
    def test_22_resend_reply_to_included_and_overridable_in_payload(self, mock_send):
        """Verify configured RESEND_REPLY_TO inheritance, override, explicit empty suppression, and rejection."""
        mock_send.return_value = {"id": "msg_reply_001"}
        env_with_rt = dict(
            self.valid_resend_config,
            RESEND_REPLY_TO="support@academixhive.example",
        )
        with patch.dict(os.environ, env_with_rt, clear=False):
            # Omitted / None inherits configured RESEND_REPLY_TO
            self.assertTrue(send_email(to_email="user@school.edu", subject="Hello", text_body="Hi"))
            self.assertEqual(mock_send.call_args[0][0]["reply_to"], "support@academixhive.example")

            # Explicit address overrides configured RESEND_REPLY_TO
            mock_send.reset_mock()
            self.assertTrue(
                send_email(
                    to_email="user@school.edu",
                    subject="Hello",
                    text_body="Hi",
                    reply_to="admissions@school.edu",
                )
            )
            self.assertEqual(mock_send.call_args[0][0]["reply_to"], "admissions@school.edu")

            # Explicit empty / blank string suppresses configured RESEND_REPLY_TO
            mock_send.reset_mock()
            self.assertTrue(
                send_email(
                    to_email="user@school.edu",
                    subject="Hello",
                    text_body="Hi",
                    reply_to="",
                )
            )
            self.assertNotIn("reply_to", mock_send.call_args[0][0])

            mock_send.reset_mock()
            self.assertTrue(
                send_email(
                    to_email="user@school.edu",
                    subject="Hello",
                    text_body="Hi",
                    reply_to="   ",
                )
            )
            self.assertNotIn("reply_to", mock_send.call_args[0][0])

            # CR/LF, invalid syntax, and non-strings are strictly rejected
            for bad_rt in ("\r\n", "reply@school.edu\r\n", "invalid-reply", 123):
                with self.assertRaises(EmailConfigurationError):
                    send_email(to_email="user@school.edu", subject="Hello", text_body="Hi", reply_to=bad_rt)

    @patch("resend.http_client_requests.requests.request")
    def test_23_resend_timeout_applied_to_requests_client_and_concurrent_nonblocking(self, mock_requests_req):
        """
        Verify Resend dispatch configures timeout and thread-local credentials on
        RequestsClient without mutating global resend.api_key or holding _sdk_lock across I/O.
        """
        import time

        entered_barrier = __import__("threading").Barrier(2, timeout=5)
        captured_calls = []

        def fake_requests_call(method, url, headers=None, json=None, files=None, data=None, timeout=None):
            # Both threads must enter fake network I/O concurrently (proving _sdk_lock is NOT held!)
            entered_barrier.wait()
            time.sleep(0.05)
            captured_calls.append({
                "url": url,
                "auth": (headers or {}).get("Authorization"),
                "timeout": timeout,
                "to": (json or {}).get("to"),
            })
            resp = MagicMock()
            resp.content = __import__("json").dumps({"id": "msg_conc_ok"}).encode("utf-8")
            resp.status_code = 200
            resp.headers = {"content-type": "application/json"}
            return resp

        mock_requests_req.side_effect = fake_requests_call
        prev_global_key = resend.api_key
        resend.api_key = "re_untouched_global_key"

        try:
            def worker(idx, api_key, timeout_val):
                cfg = ResendConfig(
                    api_key=api_key,
                    from_email="noreply@mail.academixhive.example",
                    from_name="AcademixHive",
                    timeout=timeout_val,
                )
                return _send_via_resend(
                    to_email=f"user{idx}@school.edu",
                    subject=f"Notice {idx}",
                    text_body="Concurrent check.",
                    html_body=None,
                    config=cfg,
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(worker, 1, "re_worker_key_alpha", 4.5)
                f2 = pool.submit(worker, 2, "re_worker_key_beta", 12.0)
                self.assertTrue(f1.result(timeout=5))
                self.assertTrue(f2.result(timeout=5))

            self.assertEqual(resend.api_key, "re_untouched_global_key")
        finally:
            resend.api_key = prev_global_key

        self.assertEqual(len(captured_calls), 2)
        calls_by_to = {c["to"][0]: c for c in captured_calls}
        self.assertEqual(calls_by_to["user1@school.edu"]["auth"], "Bearer re_worker_key_alpha")
        self.assertEqual(calls_by_to["user1@school.edu"]["timeout"], 4.5)
        self.assertEqual(calls_by_to["user2@school.edu"]["auth"], "Bearer re_worker_key_beta")
        self.assertEqual(calls_by_to["user2@school.edu"]["timeout"], 12.0)

    @patch("resend.http_client_requests.requests.request")
    def test_23b_concurrent_failure_and_exception_isolation_and_cleanup(self, mock_requests_req):
        """Verify per-thread isolation of last_transport_exception, auth headers, and cleanup across mixed success/failures."""
        import threading
        import requests
        from app.integrations.ses import _resend_ctx

        barrier = threading.Barrier(3, timeout=5)
        captured_auth = {}
        cleanup_snapshots = {}

        def fake_req(method, url, headers=None, json=None, files=None, data=None, timeout=None):
            barrier.wait()
            target = (json or {}).get("to", [""])[0]
            captured_auth[target] = ((headers or {}).get("Authorization"), timeout)
            if target == "conn@school.edu":
                raise requests.exceptions.ConnectionError("broken pipe secret_payload")
            if target == "read@school.edu":
                raise requests.exceptions.ReadTimeout("opaque read hang")
            resp = MagicMock()
            resp.content = b'{"id": "msg_ok_thread"}'
            resp.status_code = 200
            resp.headers = {"content-type": "application/json"}
            return resp

        mock_requests_req.side_effect = fake_req

        def run_worker(to_addr, api_key, timeout_val):
            cfg = ResendConfig(
                api_key=api_key,
                from_email="noreply@mail.academixhive.example",
                from_name="AcademixHive",
                timeout=timeout_val,
            )
            try:
                res = _send_via_resend(
                    to_email=to_addr,
                    subject="Isolation Test",
                    text_body="Thread test.",
                    html_body=None,
                    config=cfg,
                )
                return ("ok", res)
            except EmailDeliveryError as exc:
                return ("err", str(exc))
            finally:
                cleanup_snapshots[to_addr] = (
                    getattr(_resend_ctx, "api_key", None),
                    getattr(_resend_ctx, "timeout", None),
                    getattr(_resend_ctx, "last_transport_exception", None),
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_conn = pool.submit(run_worker, "conn@school.edu", "re_key_conn_1", 3.0)
            f_read = pool.submit(run_worker, "read@school.edu", "re_key_read_2", 9.0)
            f_ok = pool.submit(run_worker, "ok@school.edu", "re_key_ok_3", 6.5)

            self.assertEqual(f_conn.result(timeout=5), ("err", "Email delivery failed at transport level."))
            self.assertEqual(f_read.result(timeout=5), ("err", "Email delivery timed out."))
            self.assertEqual(f_ok.result(timeout=5), ("ok", True))

        self.assertEqual(captured_auth["conn@school.edu"], ("Bearer re_key_conn_1", 3.0))
        self.assertEqual(captured_auth["read@school.edu"], ("Bearer re_key_read_2", 9.0))
        self.assertEqual(captured_auth["ok@school.edu"], ("Bearer re_key_ok_3", 6.5))
        for addr in ("conn@school.edu", "read@school.edu", "ok@school.edu"):
            self.assertEqual(cleanup_snapshots[addr], (None, None, None))

    @patch("resend.http_client_requests.requests.request")
    def test_26_connect_and_read_timeouts_translated_consistently(self, mock_requests_req):
        """Verify requests ConnectTimeout, ReadTimeout, Timeout, ConnectionError, and RuntimeError-wrapped exceptions translate cleanly."""
        import requests

        cfg = dict(self.valid_resend_config, RESEND_TIMEOUT="5.0")
        for exc_cls, msg, expected_msg in (
            (requests.exceptions.ConnectTimeout, "Connection to api.resend.com timed out.", "Email delivery timed out."),
            (requests.exceptions.ReadTimeout, "HTTPSConnectionPool: Read timed out.", "Email delivery timed out."),
            (requests.exceptions.Timeout, "Generic requests timeout.", "Email delivery timed out."),
            (requests.exceptions.ConnectTimeout, "opaque connect failure without keyword", "Email delivery timed out."),
            (requests.exceptions.ReadTimeout, "opaque socket failure without keyword", "Email delivery timed out."),
            (requests.exceptions.ConnectionError, "Connection refused to host", "Email delivery failed at transport level."),
        ):
            mock_requests_req.side_effect = exc_cls(msg)
            with patch.dict(os.environ, cfg, clear=False):
                with self.assertRaises(EmailDeliveryError) as ctx:
                    send_email(to_email="u@school.edu", subject="Subj", text_body="Body")
                self.assertEqual(str(ctx.exception), expected_msg)

        # Verify direct RuntimeError wrapping requests Timeout/ConnectionError also translates cleanly
        with patch("resend.Emails.send") as mock_send:
            for cause_exc, expected_msg in (
                (requests.exceptions.ConnectTimeout("opaque connect"), "Email delivery timed out."),
                (requests.exceptions.ConnectionError("tcp reset"), "Email delivery failed at transport level."),
            ):
                wrapper = RuntimeError("Request failed")
                wrapper.__cause__ = cause_exc
                mock_send.side_effect = wrapper
                with patch.dict(os.environ, cfg, clear=False):
                    with self.assertRaises(EmailDeliveryError) as ctx_rt:
                        send_email(to_email="u@school.edu", subject="Subj", text_body="Body")
                    self.assertEqual(str(ctx_rt.exception), expected_msg)

    @patch("resend.http_client_requests.requests.request")
    def test_27_sdk_default_http_client_installation_and_unsupported_client_rejected(self, mock_requests_req):
        """Verify default RequestsClient/None installs thread-scoped client idempotently and unsupported clients fail safely."""
        from app.integrations.ses import _ensure_thread_scoped_resend_client, _thread_scoped_resend_client

        resp = MagicMock()
        resp.content = b'{"id": "msg_client_install_001"}'
        resp.status_code = 200
        resp.headers = {"content-type": "application/json"}
        mock_requests_req.return_value = resp

        class CustomUnsupportedClient(resend.HTTPClient):
            def __init__(self):
                self.called = False

            def request(self, method, url, headers, json=None, files=None, data=None):
                self.called = True
                return b'{"id": "should_not_run"}', 200, {"content-type": "application/json"}

        prev_client = resend.default_http_client
        try:
            # 1. Fresh default RequestsClient is replaced safely with _thread_scoped_resend_client
            resend.default_http_client = resend.RequestsClient()
            with patch.dict(os.environ, dict(self.valid_resend_config, RESEND_TIMEOUT="7.5"), clear=False):
                self.assertTrue(send_email(to_email="u@school.edu", subject="Subj", text_body="Body"))
            self.assertIs(resend.default_http_client, _thread_scoped_resend_client)
            self.assertEqual(
                mock_requests_req.call_args.kwargs["headers"]["Authorization"],
                f"Bearer {self.valid_resend_config['RESEND_API_KEY']}",
            )
            self.assertEqual(mock_requests_req.call_args.kwargs["timeout"], 7.5)

            # 2. Idempotent repeated installation keeps exact same client instance
            _ensure_thread_scoped_resend_client()
            _ensure_thread_scoped_resend_client()
            self.assertIs(resend.default_http_client, _thread_scoped_resend_client)

            # 3. None default client is also repaired to _thread_scoped_resend_client
            resend.default_http_client = None
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                self.assertTrue(send_email(to_email="u@school.edu", subject="Subj", text_body="Body"))
            self.assertIs(resend.default_http_client, _thread_scoped_resend_client)

            # 4. Unsupported preconfigured client is never silently bypassed and raises EmailConfigurationError
            unsupported = CustomUnsupportedClient()
            resend.default_http_client = unsupported
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                with self.assertRaises(EmailConfigurationError) as ctx:
                    send_email(to_email="u@school.edu", subject="Subj", text_body="Body")
                self.assertIn("Unsupported Resend HTTP client configuration", str(ctx.exception))
            self.assertFalse(unsupported.called)
        finally:
            resend.default_http_client = prev_client

    @patch("resend.Emails.send")
    def test_24_resend_error_classification_401_403_429_timeout_network_5xx(self, mock_send):
        """Verify Resend 401, 403, 429, timeout, network, and 5xx errors map safely without leaking secrets."""
        secret_key = self.valid_resend_config["RESEND_API_KEY"]

        # 401 Unauthorized
        mock_send.side_effect = resend.exceptions.MissingApiKeyError(
            message=f"Bad key {secret_key}", error_type="missing_api_key", code=401
        )
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx_401:
                send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertIn("authentication rejected", str(ctx_401.exception))
            self.assertNotIn(secret_key, str(ctx_401.exception))

        # 403 Authorization / unverified domain
        mock_send.side_effect = resend.exceptions.InvalidApiKeyError(
            message="Domain unverified", error_type="invalid_api_key", code=403
        )
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx_403:
                send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertIn("sender authorization rejected", str(ctx_403.exception))

        # 429 Rate Limit with Retry-After log
        mock_send.side_effect = resend.exceptions.RateLimitError(
            message="Too many requests",
            error_type="rate_limit_exceeded",
            code=429,
            headers={"Retry-After": "30"},
        )
        with self.assertLogs("app.integrations.ses", level="ERROR") as log_429:
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                with self.assertRaises(EmailDeliveryError) as ctx_429:
                    send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertEqual(str(ctx_429.exception), "Email delivery rate limit exceeded.")
            self.assertTrue(any("Retry-After: 30" in line for line in log_429.output))

        # Timeout wrapped by Resend SDK HttpClientError
        mock_send.side_effect = resend.exceptions.ResendError(
            code=500,
            message="Request failed: HTTPSConnectionPool(...): Read timed out.",
            error_type="HttpClientError",
            suggested_action="Retry",
        )
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx_to:
                send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertEqual(str(ctx_to.exception), "Email delivery timed out.")

        # Transport / connection failure wrapped by Resend SDK HttpClientError
        mock_send.side_effect = resend.exceptions.ResendError(
            code=500,
            message="Request failed: Connection aborted.",
            error_type="HttpClientError",
            suggested_action="Retry",
        )
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx_net:
                send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertEqual(str(ctx_net.exception), "Email delivery failed at transport level.")

        # Provider 5xx ApplicationError
        mock_send.side_effect = resend.exceptions.ApplicationError(
            message="Upstream failure", error_type="application_error", code=502
        )
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx_5xx:
                send_email(to_email="u@school.edu", subject="S", text_body="B")
            self.assertEqual(str(ctx_5xx.exception), "Email delivery failed.")

    @patch("resend.Emails.send")
    def test_25_resend_sensitive_data_never_logged(self, mock_send):
        """Verify Resend success and error logs never emit recipient email, OTP/body, subject, or API key."""
        secret_key = self.valid_resend_config["RESEND_API_KEY"]
        target_email = "secret_principal@school.edu"
        target_subject = "SECRET_RESET_SUBJECT"
        target_body = "OTP_IS_774411"

        mock_send.return_value = {"id": "msg_redact_01"}
        with self.assertLogs("app.integrations.ses", level="INFO") as ok_logs:
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                send_email(to_email=target_email, subject=target_subject, text_body=target_body)
        joined_ok = " ".join(ok_logs.output)
        for sensitive in (secret_key, target_email, target_subject, target_body):
            self.assertNotIn(sensitive, joined_ok)

        mock_send.side_effect = resend.exceptions.ResendError(
            code=401, message=f"Key {secret_key} bad for {target_email}", error_type="missing_api_key", suggested_action=""
        )
        with self.assertLogs("app.integrations.ses", level="ERROR") as err_logs:
            with patch.dict(os.environ, self.valid_resend_config, clear=False):
                with self.assertRaises(EmailDeliveryError):
                    send_email(to_email=target_email, subject=target_subject, text_body=target_body)
        joined_err = " ".join(err_logs.output)
        for sensitive in (secret_key, target_email, target_subject, target_body):
            self.assertNotIn(sensitive, joined_err)


if __name__ == "__main__":
    unittest.main()
