import concurrent.futures
import json
import logging
import os
import unittest
from unittest.mock import MagicMock, patch

import resend
import resend.exceptions
import urllib3
import urllib3.exceptions

from app import create_app
from app.config import Config
from app.integrations.ses import (
    EmailConfigurationError,
    EmailDeliveryError,
    ResendConfig,
    SendlibertyConfig,
    _format_sender,
    _load_resend_config,
    _load_sendliberty_config,
    _resolve_email_provider,
    _send_via_resend,
    _send_via_sendliberty,
    _validate_email_address,
    _validate_sender_name,
    _validate_sendliberty_url,
    _validate_subject,
    _validate_timeout,
    send_email,
)
from app.models.school import School
from app.models.user import User
from app.models.verification_code import VerificationPurpose
from app.services.auth.password_reset_service import PasswordResetService
from app.services.auth.verification_service import VerificationService


class MockHTTPResponse:
    """Mock urllib3 response for simulating Sendliberty API HTTP responses."""

    def __init__(self, status=200, data=None, headers=None):
        self.status = status
        if isinstance(data, bytes):
            self.data = data
        elif data is not None:
            self.data = json.dumps(data).encode("utf-8")
        else:
            self.data = b""
        self.headers = headers or {}


class TestEmailDelivery(unittest.TestCase):
    """
    Automated test suite for AcademixHive email integration.
    Validates Sendliberty REST API delivery, Resend API delivery, configuration loading,
    precedence rules, provider selection, header-injection defense, personal-data redaction,
    HTTP status and network error handling, rate limits, caller compatibility, and concurrency.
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
        self.valid_sendliberty_config = {
            "EMAIL_PROVIDER": "sendliberty",
            "SENDLIBERTY_API_KEY": "sl_test_key_abc123xyz789",
            "SENDLIBERTY_FROM_EMAIL": "andre081049@gmail.com",
            "SENDLIBERTY_FROM_NAME": "DONEC Platform",
            "SENDLIBERTY_API_URL": "https://sendliberty.com/api/send",
            "SENDLIBERTY_TIMEOUT": "10",
        }
        self.valid_resend_config = {
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_test_api_key_1234567890abcdef",
            "RESEND_FROM_EMAIL": "noreply@donec.org",
            "RESEND_FROM_NAME": "DONEC Platform",
        }
        self.valid_config = dict(self.valid_resend_config)

        self.config_keys = [
            "EMAIL_PROVIDER",
            "SENDLIBERTY_API_KEY",
            "SENDLIBERTY_FROM_EMAIL",
            "SENDLIBERTY_FROM_NAME",
            "SENDLIBERTY_API_URL",
            "SENDLIBERTY_TIMEOUT",
            "RESEND_API_KEY",
            "RESEND_FROM_EMAIL",
            "RESEND_FROM_NAME",
            "EMAIL_FROM",
            "EMAIL_FROM_NAME",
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
    # 1. Sendliberty Configuration Loading, Fallbacks & Precedence
    # =========================================================================

    def test_sl_01_configuration_loading(self):
        """Verify Sendliberty configuration is parsed and loaded correctly with expected types."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            config = _load_sendliberty_config()
            self.assertEqual(config.api_key, "sl_test_key_abc123xyz789")
            self.assertEqual(config.from_email, "andre081049@gmail.com")
            self.assertEqual(config.from_name, "DONEC Platform")
            self.assertEqual(config.api_url, "https://sendliberty.com/api/send")
            self.assertEqual(config.timeout, 10.0)
            self.assertEqual(_format_sender(config), '"DONEC Platform" <andre081049@gmail.com>')

    def test_sl_02_legacy_email_from_fallback(self):
        """Verify EMAIL_FROM and EMAIL_FROM_NAME are used when SENDLIBERTY_FROM_* are absent."""
        fallback_config = {
            "EMAIL_PROVIDER": "sendliberty",
            "SENDLIBERTY_API_KEY": "sl_test_key_abc",
            "SENDLIBERTY_FROM_EMAIL": "",
            "SENDLIBERTY_FROM_NAME": "",
            "EMAIL_FROM": "andre081049@gmail.com",
            "EMAIL_FROM_NAME": "DONEC Academic Systems",
        }
        with patch.dict(os.environ, fallback_config, clear=False):
            config = _load_sendliberty_config()
            self.assertEqual(config.from_email, "andre081049@gmail.com")
            self.assertEqual(config.from_name, "DONEC Academic Systems")
            self.assertEqual(_format_sender(config), '"DONEC Academic Systems" <andre081049@gmail.com>')

    def test_sl_03_empty_sendliberty_from_does_not_shadow_email_from(self):
        """Verify an empty or whitespace SENDLIBERTY_FROM_EMAIL does not shadow valid EMAIL_FROM."""
        mixed_config = {
            "EMAIL_PROVIDER": "sendliberty",
            "SENDLIBERTY_API_KEY": "sl_test_key_abc",
            "SENDLIBERTY_FROM_EMAIL": "   ",
            "EMAIL_FROM": "fallback@donec.org",
        }
        with patch.dict(os.environ, mixed_config, clear=False):
            config = _load_sendliberty_config()
            self.assertEqual(config.from_email, "fallback@donec.org")

    def test_sl_04_from_header_without_display_name(self):
        """Verify sender formats to bare email address when display name is omitted."""
        custom_config = dict(self.valid_sendliberty_config)
        custom_config["SENDLIBERTY_FROM_NAME"] = ""
        custom_config["EMAIL_FROM_NAME"] = ""

        with patch.dict(os.environ, custom_config, clear=False):
            config = _load_sendliberty_config()
            self.assertIsNone(config.from_name)
            self.assertEqual(_format_sender(config), "andre081049@gmail.com")

    def test_sl_04b_format_sender_quoted_and_bare_variants(self):
        """Verify _format_sender handles quotes, special characters, and bare formats for both providers."""
        # 1. Standard name wraps in quotes (DONEC PORTAL -> "DONEC PORTAL" <andre081049@gmail.com>)
        sl_cfg = SendlibertyConfig(api_key="k", from_email="andre081049@gmail.com", from_name="DONEC PORTAL")
        self.assertEqual(_format_sender(sl_cfg), '"DONEC PORTAL" <andre081049@gmail.com>')

        # 2. Pre-quoted name is not double-wrapped
        sl_pre = SendlibertyConfig(api_key="k", from_email="andre081049@gmail.com", from_name='"DONEC PORTAL"')
        self.assertEqual(_format_sender(sl_pre), '"DONEC PORTAL" <andre081049@gmail.com>')

        # 3. Internal quotation marks are safely escaped
        sl_internal_quote = SendlibertyConfig(
            api_key="k",
            from_email="andre081049@gmail.com",
            from_name='DONEC "PORTAL" SYSTEM',
        )
        self.assertEqual(_format_sender(sl_internal_quote), '"DONEC \\"PORTAL\\" SYSTEM" <andre081049@gmail.com>')

        # 4. None or blank string preserves bare email
        sl_bare = SendlibertyConfig(api_key="k", from_email="andre081049@gmail.com", from_name=None)
        self.assertEqual(_format_sender(sl_bare), "andre081049@gmail.com")
        sl_empty = SendlibertyConfig(api_key="k", from_email="andre081049@gmail.com", from_name="   ")
        self.assertEqual(_format_sender(sl_empty), "andre081049@gmail.com")

        # 5. Resend compatibility with both quoted display name, escaped quotes, and bare email
        re_cfg = ResendConfig(api_key="k", from_email="onboarding@resend.dev", from_name="DONEC Systems")
        self.assertEqual(_format_sender(re_cfg), '"DONEC Systems" <onboarding@resend.dev>')
        re_bare = ResendConfig(api_key="k", from_email="onboarding@resend.dev", from_name=None)
        self.assertEqual(_format_sender(re_bare), "onboarding@resend.dev")
        re_quoted = ResendConfig(api_key="k", from_email="onboarding@resend.dev", from_name='DONEC "Official"')
        self.assertEqual(_format_sender(re_quoted), '"DONEC \\"Official\\"" <onboarding@resend.dev>')

    def test_sl_05_missing_api_key_raises_configuration_error(self):
        """Verify missing SENDLIBERTY_API_KEY raises EmailConfigurationError without secret leaks."""
        config_no_key = {
            "EMAIL_PROVIDER": "sendliberty",
            "SENDLIBERTY_FROM_EMAIL": "andre081049@gmail.com",
        }
        with patch.dict(os.environ, config_no_key, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_sendliberty_config()
            self.assertIn("SENDLIBERTY_API_KEY configuration is required", str(ctx.exception))

    def test_sl_06_missing_sender_email_raises_configuration_error(self):
        """Verify missing SENDLIBERTY_FROM_EMAIL and EMAIL_FROM raises EmailConfigurationError."""
        config_no_sender = {
            "EMAIL_PROVIDER": "sendliberty",
            "SENDLIBERTY_API_KEY": "sl_valid_key_12345",
        }
        with patch.dict(os.environ, config_no_sender, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_sendliberty_config()
            self.assertIn("Sender email (SENDLIBERTY_FROM_EMAIL or EMAIL_FROM) is required", str(ctx.exception))

    def test_sl_07_invalid_api_url_rejected(self):
        """Verify invalid schemes, injected CRLF, embedded credentials, non-standard ports, and untrusted hosts are rejected."""
        with self.assertRaises(EmailConfigurationError):
            _validate_sendliberty_url("ftp://sendliberty.com/api/send")

        with self.assertRaises(EmailConfigurationError):
            _validate_sendliberty_url("https://sendliberty.com/api/send\r\nInjected: true")

        # Control characters are strictly rejected
        with self.assertRaises(EmailConfigurationError) as ctx_ctrl:
            _validate_sendliberty_url("https://sendliberty.com/api/send\x00")
        self.assertIn("control characters", str(ctx_ctrl.exception))

        # Embedded credentials (user:pass@host) are strictly rejected
        with self.assertRaises(EmailConfigurationError) as ctx_cred:
            _validate_sendliberty_url("https://admin:secret@sendliberty.com/api/send")
        self.assertIn("embedded user credentials", str(ctx_cred.exception))

        # Untrusted hosts are strictly rejected
        with self.assertRaises(EmailConfigurationError) as ctx:
            _validate_sendliberty_url("https://evil-untrusted-host.com/api/send")
        self.assertIn("not a trusted Sendliberty API host", str(ctx.exception))

        # Malformed ports and port parsing ValueErrors are strictly caught
        with self.assertRaises(EmailConfigurationError) as ctx_mal_port:
            _validate_sendliberty_url("https://sendliberty.com:invalid_port/api/send")
        self.assertIn("malformed port or URL structure", str(ctx_mal_port.exception))

        with self.assertRaises(EmailConfigurationError) as ctx_oob_port:
            _validate_sendliberty_url("https://sendliberty.com:999999/api/send")
        self.assertIn("malformed port or URL structure", str(ctx_oob_port.exception))

        # Plain HTTP and non-standard ports are rejected when in production environment (ACADEMIXHIVE_ENV)
        with patch.dict(os.environ, {"ENV": "production", "FLASK_ENV": "production", "ACADEMIXHIVE_ENV": "production"}), \
             patch.dict(self.app.config, {"ACADEMIXHIVE_ENV": "production", "TESTING": False, "DEBUG": False}):
            with self.assertRaises(EmailConfigurationError) as ctx_prod:
                _validate_sendliberty_url("http://sendliberty.com/api/send")
            self.assertIn("must use https scheme in production", str(ctx_prod.exception))

            with self.assertRaises(EmailConfigurationError) as ctx_port:
                _validate_sendliberty_url("https://sendliberty.com:8443/api/send")
            self.assertIn("non-standard ports in production", str(ctx_port.exception))

        # Unknown environments (e.g. 'staging', 'custom') strictly default to production-safe HTTPS validation
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "staging", "ENV": "", "FLASK_ENV": ""}), \
             patch.dict(self.app.config, {"ACADEMIXHIVE_ENV": "staging", "TESTING": False, "DEBUG": False}):
            with self.assertRaises(EmailConfigurationError) as ctx_unk:
                _validate_sendliberty_url("http://sendliberty.com/api/send")
            self.assertIn("must use https scheme in production", str(ctx_unk.exception))

        # Completely unset environment strictly defaults to production-safe HTTPS validation
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "", "ENV": "", "FLASK_ENV": ""}), \
             patch.dict(self.app.config, {"ACADEMIXHIVE_ENV": None, "TESTING": False, "DEBUG": False}):
            with self.assertRaises(EmailConfigurationError) as ctx_unset:
                _validate_sendliberty_url("http://sendliberty.com/api/send")
            self.assertIn("must use https scheme in production", str(ctx_unset.exception))

        # Explicit development and testing environments permit HTTP for approved local test hosts
        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "development"}), \
             patch.dict(self.app.config, {"ACADEMIXHIVE_ENV": "development", "TESTING": False, "DEBUG": True}):
            self.assertEqual(
                _validate_sendliberty_url("http://localhost:8000/api/send"),
                "http://localhost:8000/api/send",
            )
            self.assertEqual(
                _validate_sendliberty_url("http://127.0.0.1:5000/api/send"),
                "http://127.0.0.1:5000/api/send",
            )

        with patch.dict(os.environ, {"ACADEMIXHIVE_ENV": "testing"}), \
             patch.dict(self.app.config, {"ACADEMIXHIVE_ENV": "testing", "TESTING": True, "DEBUG": False}):
            self.assertEqual(
                _validate_sendliberty_url("http://localhost:8000/api/send"),
                "http://localhost:8000/api/send",
            )

        # Defaults safely to official https endpoint when unset
        self.assertEqual(_validate_sendliberty_url(None), "https://sendliberty.com/api/send")
        self.assertEqual(_validate_sendliberty_url(""), "https://sendliberty.com/api/send")
        self.assertEqual(_validate_sendliberty_url("   "), "https://sendliberty.com/api/send")

    def test_sl_08_timeout_validation(self):
        """Verify timeout values are strictly validated, positive, finite, and capped at 60s."""
        self.assertEqual(_validate_timeout(None), 10.0)
        self.assertEqual(_validate_timeout(15), 15.0)
        self.assertEqual(_validate_timeout("5.5"), 5.5)
        self.assertEqual(_validate_timeout(60.0), 60.0)
        with self.assertRaises(EmailConfigurationError):
            _validate_timeout(-1)
        with self.assertRaises(EmailConfigurationError):
            _validate_timeout(0)
        with self.assertRaises(EmailConfigurationError):
            _validate_timeout("invalid_timeout")
        with self.assertRaises(EmailConfigurationError) as ctx_cap:
            _validate_timeout(65.0)
        self.assertIn("cannot exceed 60.0 seconds", str(ctx_cap.exception))
        with self.assertRaises(EmailConfigurationError):
            _validate_timeout(float("inf"))
        with self.assertRaises(EmailConfigurationError):
            _validate_timeout(float("nan"))

    # =========================================================================
    # 2. Provider Selection & Stale Credential Protection
    # =========================================================================

    def test_provider_01_explicit_sendliberty_selection(self):
        """Verify EMAIL_PROVIDER=sendliberty selects sendliberty provider."""
        with patch.dict(os.environ, {"EMAIL_PROVIDER": "sendliberty"}, clear=False):
            self.assertEqual(_resolve_email_provider(), "sendliberty")

    def test_provider_02_explicit_resend_selection(self):
        """Verify EMAIL_PROVIDER=resend selects resend provider."""
        with patch.dict(os.environ, {"EMAIL_PROVIDER": "resend"}, clear=False):
            self.assertEqual(_resolve_email_provider(), "resend")

    def test_provider_03_stale_resend_credentials_do_not_override_sendliberty(self):
        """Verify stale RESEND_API_KEY does not override EMAIL_PROVIDER=sendliberty."""
        stale_config = {
            "EMAIL_PROVIDER": "sendliberty",
            "RESEND_API_KEY": "re_stale_key_99999",
            # SENDLIBERTY_API_KEY omitted
        }
        with patch.dict(os.environ, stale_config, clear=False):
            provider = _resolve_email_provider()
            self.assertEqual(provider, "sendliberty")
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="test@domain.com", subject="Sub", text_body="Body")
            self.assertIn("SENDLIBERTY_API_KEY configuration is required", str(ctx.exception))

    def test_provider_04_unsupported_provider_raises_configuration_error(self):
        """Verify unsupported EMAIL_PROVIDER raises EmailConfigurationError."""
        with patch.dict(os.environ, {"EMAIL_PROVIDER": "unsupported_mailer"}, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _resolve_email_provider()
            self.assertIn("Unsupported EMAIL_PROVIDER 'unsupported_mailer'", str(ctx.exception))

    def test_provider_05_auto_detection_when_provider_unset(self):
        """Verify auto-detection selects sendliberty when SENDLIBERTY_API_KEY is present."""
        with patch.dict(os.environ, {"SENDLIBERTY_API_KEY": "sl_key_1"}, clear=False):
            self.assertEqual(_resolve_email_provider(), "sendliberty")

        with patch.dict(os.environ, {"RESEND_API_KEY": "re_key_1"}, clear=False):
            # When only RESEND_API_KEY is set and SENDLIBERTY_API_KEY is absent
            os.environ.pop("SENDLIBERTY_API_KEY", None)
            self.assertEqual(_resolve_email_provider(), "resend")

    # =========================================================================
    # 3. Sendliberty REST API Dispatch & Mocked HTTP Client
    # =========================================================================

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_09_successful_send_with_html_and_text(self, mock_request):
        """Verify successful Sendliberty POST request constructs correct URL, headers, and payload."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "sl_msg_98765", "success": True})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            result = send_email(
                to_email="recipient@example.com",
                subject="Welcome to DONEC",
                text_body="Welcome to the academic platform.",
                html_body="<h2>Welcome to DONEC</h2><p>Welcome to the academic platform.</p>",
            )
            self.assertTrue(result)

            mock_request.assert_called_once()
            call_args, call_kwargs = mock_request.call_args
            method, url = call_args[0], call_args[1]
            self.assertEqual(method, "POST")
            self.assertEqual(url, "https://sendliberty.com/api/send")

            # Validate headers: Authorization Bearer header, Content-Type, Accept
            headers = call_kwargs["headers"]
            self.assertEqual(headers["Authorization"], "Bearer sl_test_key_abc123xyz789")
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(headers["Accept"], "application/json")

            # Validate payload JSON
            body = json.loads(call_kwargs["body"].decode("utf-8"))
            self.assertEqual(body["from"], '"DONEC Platform" <andre081049@gmail.com>')
            self.assertEqual(body["to"], "recipient@example.com")
            self.assertEqual(body["subject"], "Welcome to DONEC")
            self.assertEqual(body["text"], "Welcome to the academic platform.")
            self.assertEqual(body["html"], "<h2>Welcome to DONEC</h2><p>Welcome to the academic platform.</p>")

            # Critical requirement: retries must be disabled to avoid duplicate verification emails
            self.assertFalse(call_kwargs.get("retries", True))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_09b_sendliberty_payload_uses_exact_quoted_sender_format(self, mock_request):
        """Confirm outgoing Sendliberty JSON payload strictly uses quoted sender format without leaking credentials."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "sl_msg_test_001"})

        # 1. Configured with 'DONEC PORTAL' -> payload['from'] is '"DONEC PORTAL" <andre081049@gmail.com>'
        config_with_portal = dict(self.valid_sendliberty_config)
        config_with_portal["SENDLIBERTY_FROM_NAME"] = "DONEC PORTAL"
        with patch.dict(os.environ, config_with_portal, clear=False):
            send_email(
                to_email="recipient@example.com",
                subject="Test Subject",
                text_body="Test Body",
            )
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertEqual(body["from"], '"DONEC PORTAL" <andre081049@gmail.com>')

        # 2. Configured without display name -> payload['from'] is 'andre081049@gmail.com'
        mock_request.reset_mock()
        config_bare = dict(self.valid_sendliberty_config)
        config_bare["SENDLIBERTY_FROM_NAME"] = ""
        config_bare["EMAIL_FROM_NAME"] = ""
        with patch.dict(os.environ, config_bare, clear=False):
            send_email(
                to_email="recipient@example.com",
                subject="Test Subject",
                text_body="Test Body",
            )
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertEqual(body["from"], "andre081049@gmail.com")

        # 3. Configured with internal quotes in display name -> properly escaped in JSON payload
        mock_request.reset_mock()
        config_quotes = dict(self.valid_sendliberty_config)
        config_quotes["SENDLIBERTY_FROM_NAME"] = 'DONEC "PORTAL"'
        with patch.dict(os.environ, config_quotes, clear=False):
            send_email(
                to_email="recipient@example.com",
                subject="Test Subject",
                text_body="Test Body",
            )
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertEqual(body["from"], '"DONEC \\"PORTAL\\"" <andre081049@gmail.com>')

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_10_successful_send_text_only(self, mock_request):
        """Verify plain-text only email does not include html field in Sendliberty payload."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "sl_txt_001"})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            result = send_email(
                to_email="user@school.edu",
                subject="Plain Text Notice",
                text_body="This is plain text only.",
            )
            self.assertTrue(result)
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertNotIn("html", body)

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_11_success_confirmed_via_message_id_variants(self, mock_request):
        """Verify provider acceptance works across standard message ID variants and 2xx responses."""
        variants = [
            {"id": "msg_001"},
            {"messageId": "msg_002"},
            {"message_id": "msg_003"},
            {"batchId": "batch_004"},
            {"success": True},
            {"message": "Email accepted by Gmail"},
            {"status": "sent"},
            {},  # Empty JSON object accepted with HTTP 200
        ]
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            for var in variants:
                mock_request.return_value = MockHTTPResponse(status=200, data=var)
                self.assertTrue(send_email(to_email="u@test.org", subject="S", text_body="B"))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_12_http_401_unauthorized_error(self, mock_request):
        """Verify HTTP 401 raises EmailDeliveryError with authentication failure logging without leaking secrets."""
        mock_request.return_value = MockHTTPResponse(status=401, data={"error": "Invalid API key"})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertIn("authentication rejected", str(ctx.exception))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_13_http_403_forbidden_error(self, mock_request):
        """Verify HTTP 403 raises EmailDeliveryError for unauthorized sender."""
        mock_request.return_value = MockHTTPResponse(status=403, data={"error": "Sender not authorized"})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertIn("sender authorization rejected", str(ctx.exception))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_14_http_429_rate_limit_with_retry_after(self, mock_request):
        """Verify HTTP 429 raises EmailDeliveryError and logs Retry-After header."""
        mock_request.return_value = MockHTTPResponse(
            status=429,
            data={"error": "Rate limit exceeded"},
            headers={"Retry-After": "60"},
        )

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery rate limit exceeded.")

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_15_http_500_server_error(self, mock_request):
        """Verify HTTP 5xx raises EmailDeliveryError."""
        mock_request.return_value = MockHTTPResponse(status=502, data={"error": "Bad Gateway"})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery failed.")

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_16_network_timeout_error(self, mock_request):
        """Verify network timeout raises EmailDeliveryError."""
        mock_request.side_effect = urllib3.exceptions.TimeoutError("Socket read timeout")

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery timed out.")

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_17_network_transport_error(self, mock_request):
        """Verify network connection errors raise EmailDeliveryError."""
        mock_request.side_effect = urllib3.exceptions.ProtocolError("Connection reset by peer")

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery failed at transport level.")

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_18_malformed_non_json_response_raises_error(self, mock_request):
        """Verify non-JSON response raises EmailDeliveryError."""
        mock_request.return_value = MockHTTPResponse(status=200, data=b"<html><body>502 Bad Gateway</body></html>")

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertIn("provider response was malformed", str(ctx.exception))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_19_missing_id_and_success_false_raises_error(self, mock_request):
        """Verify response without message ID or with success: false raises EmailDeliveryError."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"success": False, "error": "Internal rejection"})

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertEqual(str(ctx.exception), "Email delivery failed.")

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_19b_empty_response_body_raises_error(self, mock_request):
        """Verify empty response body is rejected because Sendliberty requires a JSON response."""
        mock_request.return_value = MockHTTPResponse(status=200, data=b"")

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailDeliveryError) as ctx:
                send_email(to_email="u@test.org", subject="Sub", text_body="Body")
            self.assertIn("provider returned an empty response", str(ctx.exception))

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_19c_non_dictionary_json_response_raises_error(self, mock_request):
        """Verify non-dictionary JSON responses (including empty/non-empty arrays, strings, ints, booleans, null) are rejected."""
        invalid_bodies = [
            [],                   # Empty array
            ["message_1", "ok"],  # Array of strings
            "success_string",     # Bare string
            12345,                # Integer
            True,                 # Boolean
            b"null",              # JSON null
        ]
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            for body in invalid_bodies:
                mock_request.return_value = MockHTTPResponse(status=200, data=body)
                with self.assertRaises(EmailDeliveryError) as ctx:
                    send_email(to_email="u@test.org", subject="Sub", text_body="Body")
                self.assertIn("unexpected response format", str(ctx.exception))

    # =========================================================================
    # 4. Sensitive Data Redaction & Security Logging
    # =========================================================================

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_20_sensitive_data_not_logged_on_success_or_failure(self, mock_request):
        """Verify recipient, subject, body, OTP code, and API key are never written to logs."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "msg_sl_audit_01"})
        target_email = "confidential_principal@school.edu"
        target_subject = "CONFIDENTIAL_REGISTRATION_CODE_987"
        target_body = "YOUR_VERIFICATION_CODE_IS_938472"
        secret_api_key = self.valid_sendliberty_config["SENDLIBERTY_API_KEY"]

        with self.assertLogs("app.integrations.ses", level="INFO") as captured:
            with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
                send_email(to_email=target_email, subject=target_subject, text_body=target_body)

            all_logs = " ".join(captured.output)
            self.assertNotIn(target_email, all_logs)
            self.assertNotIn(target_subject, all_logs)
            self.assertNotIn(target_body, all_logs)
            self.assertNotIn(secret_api_key, all_logs)
            self.assertIn("Email accepted for delivery by Sendliberty provider.", all_logs)

        # Failure logging must also protect secrets
        mock_request.return_value = MockHTTPResponse(status=401, data={"error": f"Bad key: {secret_api_key}"})
        with self.assertLogs("app.integrations.ses", level="ERROR") as captured_err:
            with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
                with self.assertRaises(EmailDeliveryError):
                    send_email(to_email=target_email, subject=target_subject, text_body=target_body)

            err_logs = " ".join(captured_err.output)
            self.assertNotIn(target_email, err_logs)
            self.assertNotIn(target_subject, err_logs)
            self.assertNotIn(target_body, err_logs)
            self.assertNotIn(secret_api_key, err_logs)

    # =========================================================================
    # 5. Concurrency & Caller Compatibility
    # =========================================================================

    @patch("app.integrations.ses._http_pool.request")
    def test_sl_21_concurrent_dispatches_thread_safe(self, mock_request):
        """Verify multiple threads calling send_email concurrently operate safely."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "msg_conc_sl_ok"})

        def dispatch_worker(idx):
            with self.app.app_context():
                return send_email(
                    to_email=f"worker_{idx}@donec.org",
                    subject="Concurrent Test",
                    text_body="Concurrent thread content.",
                )

        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                futures = [executor.submit(dispatch_worker, i) for i in range(10)]
                results = [f.result(timeout=5) for f in futures]

        self.assertEqual(len(results), 10)
        self.assertTrue(all(results))
        self.assertEqual(mock_request.call_count, 10)

    # =========================================================================
    # 6. Preserved Resend Tests (Legacy/Switch-Back Provider)
    # =========================================================================

    def test_01_resend_configuration_loading(self):
        """Verify Resend configuration is parsed and loaded correctly with expected types."""
        with patch.dict(os.environ, self.valid_resend_config, clear=False):
            config = _load_resend_config()
            self.assertEqual(config.api_key, "re_test_api_key_1234567890abcdef")
            self.assertEqual(config.from_email, "noreply@donec.org")
            self.assertEqual(config.from_name, "DONEC Platform")
            self.assertEqual(_format_sender(config), '"DONEC Platform" <noreply@donec.org>')

    def test_02_legacy_email_from_fallback(self):
        """Verify EMAIL_FROM and EMAIL_FROM_NAME are used when RESEND_FROM_* are absent."""
        legacy_config = {
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_test_key_abc",
            "RESEND_FROM_EMAIL": "",
            "RESEND_FROM_NAME": "",
            "EMAIL_FROM": "legacy_sender@donec.org",
            "EMAIL_FROM_NAME": "Legacy Name",
        }
        with patch.dict(os.environ, legacy_config, clear=False):
            config = _load_resend_config()
            self.assertEqual(config.from_email, "legacy_sender@donec.org")
            self.assertEqual(config.from_name, "Legacy Name")
            self.assertEqual(_format_sender(config), '"Legacy Name" <legacy_sender@donec.org>')

    def test_03_empty_resend_from_does_not_shadow_legacy_email_from(self):
        """Verify an empty or whitespace RESEND_FROM_EMAIL does not shadow valid EMAIL_FROM."""
        mixed_config = {
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_test_key_abc",
            "RESEND_FROM_EMAIL": "   ",
            "EMAIL_FROM": "fallback@donec.org",
        }
        with patch.dict(os.environ, mixed_config, clear=False):
            config = _load_resend_config()
            self.assertEqual(config.from_email, "fallback@donec.org")

    def test_04_from_header_without_display_name(self):
        """Verify sender formats to bare email address when display name is omitted."""
        custom_config = dict(self.valid_resend_config)
        custom_config["RESEND_FROM_NAME"] = ""
        custom_config["EMAIL_FROM_NAME"] = ""

        with patch.dict(os.environ, custom_config, clear=False):
            config = _load_resend_config()
            self.assertIsNone(config.from_name)
            self.assertEqual(_format_sender(config), "noreply@donec.org")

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
            "EMAIL_PROVIDER": "resend",
            "RESEND_FROM_EMAIL": "noreply@donec.org",
            "RESEND_FROM_NAME": "DONEC",
        }
        with patch.dict(os.environ, config_no_key, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_resend_config()
            self.assertIn("RESEND_API_KEY configuration is required", str(ctx.exception))

    def test_05c_missing_sender_email_raises_configuration_error(self):
        """Verify missing RESEND_FROM_EMAIL and EMAIL_FROM raises EmailConfigurationError."""
        config_no_sender = {
            "EMAIL_PROVIDER": "resend",
            "RESEND_API_KEY": "re_valid_api_key_test_12345",
        }
        with patch.dict(os.environ, config_no_sender, clear=True):
            with self.assertRaises(EmailConfigurationError) as ctx:
                _load_resend_config()
            self.assertIn("Sender email (RESEND_FROM_EMAIL or EMAIL_FROM) is required", str(ctx.exception))

    # =========================================================================
    # 7. Common Header-Injection & Address Validation
    # =========================================================================

    def test_06_cr_lf_injection_rejected_in_recipient(self):
        """Verify CR and LF in recipient address are strictly rejected."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user\r\ninjected@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user\ninjected@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_07_cr_lf_injection_rejected_in_subject(self):
        """Verify CR and LF in subject are strictly rejected."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject\r\nBcc: evil@test.com", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject\nBcc: evil@test.com", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_08_cr_lf_injection_rejected_in_sender_name(self):
        """Verify CR and LF in sender display name are strictly rejected."""
        custom_config = dict(self.valid_sendliberty_config)
        custom_config["SENDLIBERTY_FROM_NAME"] = "DONEC Platform\r\nBcc: evil@test.com"

        with patch.dict(os.environ, custom_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@example.com", subject="Subject", text_body="Body")
            self.assertIn("newline or carriage return", str(ctx.exception))

    def test_09_cr_lf_injection_rejected_in_sender_email(self):
        """Verify CR and LF in sender email are strictly rejected."""
        custom_config = dict(self.valid_sendliberty_config)
        custom_config["SENDLIBERTY_FROM_EMAIL"] = "sender\r\n@donec.org"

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
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email=sensitive_attempt, subject="Subject", text_body="Body")
            self.assertNotIn(sensitive_attempt, str(ctx.exception))
            self.assertEqual(str(ctx.exception), "A valid recipient email (to_email) is required.")

    # =========================================================================
    # 8. Caller Compatibility & Argument Validation
    # =========================================================================

    @patch("app.integrations.ses._http_pool.request")
    def test_12_positional_arguments_supported(self, mock_request):
        """Verify send_email supports standard positional arguments."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "msg_pos_123"})
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            result = send_email("student@domain.org", "Term Grades", "Your results are ready.", "<p>Results ready</p>")
            self.assertTrue(result)
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertEqual(body["to"], "student@domain.org")
            self.assertEqual(body["subject"], "Term Grades")
            self.assertEqual(body["text"], "Your results are ready.")
            self.assertEqual(body["html"], "<p>Results ready</p>")

    @patch("app.integrations.ses._http_pool.request")
    def test_13_recipient_keyword_argument_supported(self, mock_request):
        """Verify recipient= keyword argument works identically for callers like school_registration_service."""
        mock_request.return_value = MockHTTPResponse(status=200, data={"id": "msg_kw_456"})
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            result = send_email(
                recipient="applicant@school.com",
                subject="Principal Account Provisioned",
                text_body="Your temporary credentials are ready.",
            )
            self.assertTrue(result)
            body = json.loads(mock_request.call_args[1]["body"].decode("utf-8"))
            self.assertEqual(body["to"], "applicant@school.com")

    def test_14_conflicting_recipient_arguments_rejected(self):
        """Verify supplying conflicting to_email and recipient raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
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
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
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
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email=None, recipient=None, subject="Subject", text_body="Body")
            self.assertIn("Recipient email (to_email) is required", str(ctx.exception))

    def test_15c_missing_subject_raises_configuration_error(self):
        """Verify calling send_email with empty subject raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@test.com", subject="", text_body="Body")
            self.assertIn("Email subject is required", str(ctx.exception))

    def test_15d_missing_text_body_raises_configuration_error(self):
        """Verify calling send_email with empty text_body raises EmailConfigurationError."""
        with patch.dict(os.environ, self.valid_sendliberty_config, clear=False):
            with self.assertRaises(EmailConfigurationError) as ctx:
                send_email(to_email="user@test.com", subject="Subject", text_body="")
            self.assertIn("Email plain-text body (text_body) is required", str(ctx.exception))

    # =========================================================================
    # 9. Legacy Resend API Tests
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
            self.assertEqual(str(ctx.exception), "Email delivery failed.")


if __name__ == "__main__":
    unittest.main()
