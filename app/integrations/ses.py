"""
AcademixHive Email Integration Module.

Provides a provider-neutral public interface for sending transactional emails
across the application. Supports Sendliberty's REST API delivery (default) and
Resend's API delivery, configured via EMAIL_PROVIDER ('sendliberty' or 'resend').

Architectural Design:
Callers throughout the application interact exclusively with the public `send_email`
function and associated exceptions (`EmailDeliveryError`, `EmailConfigurationError`).
The underlying transport (Sendliberty REST API or Resend API) remains encapsulated
within this module so calling services, routes, and authentication workflows never
depend on provider-specific details.

Security Guarantees:
- Never logs API keys, authorization headers, email bodies, subject lines, OTPs, or recipients.
- Never echoes user-supplied email addresses in validation error messages.
- Rejects header-injection attempts (CR/LF in addresses, sender name, or subject).
- Safe timeout handling and no automatic duplicate resends (retries=False).
"""

import json
import logging
import math
import os
import re
import threading
from dataclasses import dataclass
from typing import Any, Dict, Optional, Union
from urllib.parse import urlparse

from flask import current_app, has_app_context
import resend
import resend.exceptions
import urllib3
import urllib3.exceptions

from app.config import Config

logger = logging.getLogger(__name__)

# Module-level lock for thread-safe Resend SDK credential application and dispatch
_sdk_lock = threading.Lock()

# Standard project email validation regex (compatible with verification_service and staff_provisioning_service)
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Shared HTTP connection pool for REST API integrations with retries disabled
# to prevent duplicate transactional email dispatches.
_http_pool = urllib3.PoolManager(
    timeout=urllib3.Timeout(connect=5.0, read=10.0),
    retries=False,
)


class EmailDeliveryError(Exception):
    """
    Application-level exception raised when email transmission fails at the transport level.
    Ensures provider-specific details, raw exceptions, and credentials never leak to callers.
    """
    pass


class EmailConfigurationError(EmailDeliveryError, ValueError):
    """
    Raised when required email configuration is missing or invalid, or when
    message parameters are missing, conflicting, or malformed.
    Inherits from both EmailDeliveryError and ValueError for maximum caller compatibility.
    """
    pass


@dataclass(frozen=True)
class SendlibertyConfig:
    """Encapsulates validated Sendliberty configuration values."""
    api_key: str
    from_email: str
    from_name: Optional[str]
    api_url: str = "https://sendliberty.com/api/send"
    timeout: float = 10.0


@dataclass(frozen=True)
class ResendConfig:
    """Encapsulates validated Resend configuration values."""
    api_key: str
    from_email: str
    from_name: Optional[str]


def _get_config_value(key: str, default: Any = None) -> Any:
    """
    Retrieves configuration values with the following precedence:
    1. Flask application config (current_app.config) if inside an active application context
    2. Environment variable (os.environ)
    3. Project Config class attributes (app.config.Config)
    4. Fallback default
    Empty strings or whitespace-only strings are treated as unset.
    """
    if has_app_context():
        try:
            val = current_app.config.get(key)
            if val is not None and str(val).strip() != "":
                return val
        except Exception:
            pass

    env_val = os.getenv(key)
    if env_val is not None and str(env_val).strip() != "":
        return env_val

    attr_val = getattr(Config, key, None)
    if attr_val is not None and str(attr_val).strip() != "":
        return attr_val

    return default


def _validate_email_address(address: Any, field_name: str) -> str:
    """
    Validates an email address against structural and security constraints:
    - Rejects None, non-string, or empty/whitespace values.
    - Rejects CR and LF characters to prevent header injection.
    - Validates format via EMAIL_REGEX (preserving valid internationalized addresses).
    - Enforces max length of 255 characters.
    - Never echoes user-supplied address in the exception message to prevent enumeration or log leaks.
    """
    if not address or not isinstance(address, str) or not address.strip():
        raise EmailConfigurationError(f"{field_name} is required.")

    clean_addr = address.strip()

    if "\r" in clean_addr or "\n" in clean_addr:
        raise EmailConfigurationError(f"{field_name} must not contain newline or carriage return characters.")

    if not EMAIL_REGEX.match(clean_addr) or len(clean_addr) > 255:
        raise EmailConfigurationError(f"A valid {field_name.lower()} is required.")

    return clean_addr


def _validate_subject(subject: Any) -> str:
    """
    Validates an email subject:
    - Rejects None, non-string, or whitespace-only strings.
    - Rejects CR and LF characters to prevent header injection.
    """
    if not subject or not isinstance(subject, str) or not subject.strip():
        raise EmailConfigurationError("Email subject is required.")
    clean_subj = subject.strip()
    if "\r" in clean_subj or "\n" in clean_subj:
        raise EmailConfigurationError("Email subject must not contain newline or carriage return characters.")
    return clean_subj


def _validate_sender_name(name: Any) -> Optional[str]:
    """
    Validates a sender display name:
    - Rejects CR and LF characters to prevent header injection.
    - Returns None if unset or whitespace-only.
    """
    if name is None:
        return None
    clean_name = str(name).strip()
    if not clean_name:
        return None
    if "\r" in clean_name or "\n" in clean_name:
        raise EmailConfigurationError("Sender display name must not contain newline or carriage return characters.")
    return clean_name


def _validate_sendliberty_url(url: Any) -> str:
    """
    Validates the Sendliberty endpoint destination URL:
    - Rejects control characters, whitespace, and newline characters to prevent injection.
    - Catches malformed URLs, non-integer or out-of-range ports, and syntax errors during parsing.
    - Rejects embedded user credentials (user:pass@host).
    - Requires https scheme (http is permitted only when development or testing is explicitly established).
    - An unset or unknown environment strictly defaults to production-safe HTTPS validation.
    - Rejects unexpected/non-standard ports in production.
    - Restricts host to sendliberty.com (or subdomains), localhost, 127.0.0.1, or testserver.
    - Defaults to 'https://sendliberty.com/api/send' when unset.
    """
    if not url or not isinstance(url, str) or not url.strip():
        return "https://sendliberty.com/api/send"
    clean_url = url.strip()
    if any(ord(c) < 32 or ord(c) == 127 for c in clean_url):
        raise EmailConfigurationError("SENDLIBERTY_API_URL must not contain control characters or newline characters.")

    try:
        parsed = urlparse(clean_url)
        port = parsed.port
        scheme = (parsed.scheme or "").lower()
        netloc = (parsed.netloc or "").lower()
        host = (parsed.hostname or "").lower()
    except ValueError:
        raise EmailConfigurationError("SENDLIBERTY_API_URL contains a malformed port or URL structure.") from None

    if not scheme or not netloc or not host:
        raise EmailConfigurationError("SENDLIBERTY_API_URL must be a valid URL with scheme and host.")

    if parsed.username or parsed.password:
        raise EmailConfigurationError("SENDLIBERTY_API_URL must not contain embedded user credentials.")

    # Determine whether development or testing is explicitly established via ACADEMIXHIVE_ENV
    # (with Flask standard FLASK_ENV / ENV fallback).
    # An unset, empty, or unknown environment strictly defaults to production-safe HTTPS validation.
    env_var = None
    for key in ("ACADEMIXHIVE_ENV", "FLASK_ENV", "ENV"):
        candidate = os.getenv(key)
        if candidate is not None and str(candidate).strip() != "":
            env_var = candidate
            break
    clean_env_var = str(env_var).strip().lower() if env_var is not None else None

    # Check explicit app configuration if running inside an active app context
    app_env = None
    is_testing_app = False
    if has_app_context():
        try:
            app_env_raw = current_app.config.get("ACADEMIXHIVE_ENV")
            if app_env_raw is not None and str(app_env_raw).strip() != "":
                app_env = str(app_env_raw).strip().lower()
            is_testing_app = bool(current_app.config.get("TESTING"))
        except Exception:
            pass

    # Explicit production setting always takes precedence
    if clean_env_var in ("production", "prod") or app_env in ("production", "prod"):
        is_non_prod = False
    elif clean_env_var in ("development", "dev", "testing", "test"):
        # Explicitly established development/testing via environment variable
        is_non_prod = True
    elif is_testing_app:
        # Explicitly established via Flask testing flag
        is_non_prod = True
    else:
        # Unset, empty, or unknown environment (e.g. 'staging', 'custom', or missing ACADEMIXHIVE_ENV)
        # Strictly defaults to production-safe HTTPS validation.
        is_non_prod = False

    if scheme not in ("https", "http"):
        raise EmailConfigurationError("SENDLIBERTY_API_URL must use https (or http in local testing).")

    if scheme == "http" and not is_non_prod:
        raise EmailConfigurationError("SENDLIBERTY_API_URL must use https scheme in production.")

    if not is_non_prod and port not in (None, 443):
        raise EmailConfigurationError("SENDLIBERTY_API_URL must not specify non-standard ports in production.")

    allowed_hosts = {"sendliberty.com", "www.sendliberty.com"}
    if is_non_prod:
        allowed_hosts.update({"localhost", "127.0.0.1", "testserver"})

    if host not in allowed_hosts and not host.endswith(".sendliberty.com"):
        raise EmailConfigurationError(
            f"SENDLIBERTY_API_URL host '{host}' is not a trusted Sendliberty API host."
        )

    return clean_url


def _validate_timeout(raw_timeout: Any) -> float:
    """
    Validates the request timeout:
    - Accepts positive, finite floats/integers.
    - Enforces a sensible maximum (60.0 seconds) to prevent hung requests.
    - Defaults to 10.0 seconds if unset.
    """
    if raw_timeout is None:
        return 10.0
    try:
        val = float(raw_timeout)
    except (ValueError, TypeError):
        raise EmailConfigurationError("SENDLIBERTY_TIMEOUT must be a positive, finite number.")

    if val <= 0 or not math.isfinite(val):
        raise EmailConfigurationError("SENDLIBERTY_TIMEOUT must be a positive, finite number.")
    if val > 60.0:
        raise EmailConfigurationError("SENDLIBERTY_TIMEOUT cannot exceed 60.0 seconds.")
    return val


def _resolve_email_provider() -> str:
    """
    Resolves the active email provider based on configuration:
    1. If EMAIL_PROVIDER is explicitly set, validates and normalizes it ('sendliberty' or 'resend').
       Unsupported values raise EmailConfigurationError.
    2. If EMAIL_PROVIDER is unset:
       - If SENDLIBERTY_API_KEY is present, selects 'sendliberty'.
       - Else if RESEND_API_KEY is present, selects 'resend'.
       - Defaults to 'sendliberty'.
    """
    raw_provider = _get_config_value("EMAIL_PROVIDER")
    if raw_provider is not None and str(raw_provider).strip() != "":
        clean = str(raw_provider).strip().lower()
        if clean not in ("sendliberty", "resend"):
            raise EmailConfigurationError(
                f"Unsupported EMAIL_PROVIDER '{clean}'. Supported providers are: 'sendliberty', 'resend'."
            )
        return clean

    # Fallback to key-based auto-detection if EMAIL_PROVIDER is not set
    if _get_config_value("SENDLIBERTY_API_KEY"):
        return "sendliberty"
    if _get_config_value("RESEND_API_KEY"):
        return "resend"

    return "sendliberty"


def _load_sendliberty_config() -> SendlibertyConfig:
    """
    Loads, sanitizes, and strictly validates all required Sendliberty settings from
    application configuration or environment variables.
    Precedence for sender settings:
    - SENDLIBERTY_FROM_EMAIL takes precedence over legacy EMAIL_FROM.
    - SENDLIBERTY_FROM_NAME takes precedence over legacy EMAIL_FROM_NAME.
    An empty new setting does not shadow a valid legacy setting.
    """
    api_key = _get_config_value("SENDLIBERTY_API_KEY")
    if not api_key or not str(api_key).strip():
        raise EmailConfigurationError("SENDLIBERTY_API_KEY configuration is required.")
    api_key = str(api_key).strip()

    # Sender email: SENDLIBERTY_FROM_EMAIL fallback to legacy EMAIL_FROM
    raw_from_email = _get_config_value("SENDLIBERTY_FROM_EMAIL") or _get_config_value("EMAIL_FROM")
    from_email = _validate_email_address(raw_from_email, "Sender email (SENDLIBERTY_FROM_EMAIL or EMAIL_FROM)")

    # Sender name: SENDLIBERTY_FROM_NAME fallback to legacy EMAIL_FROM_NAME
    raw_from_name = _get_config_value("SENDLIBERTY_FROM_NAME") or _get_config_value("EMAIL_FROM_NAME")
    from_name = _validate_sender_name(raw_from_name)

    raw_url = _get_config_value("SENDLIBERTY_API_URL", "https://sendliberty.com/api/send")
    api_url = _validate_sendliberty_url(raw_url)

    raw_timeout = _get_config_value("SENDLIBERTY_TIMEOUT", 10.0)
    timeout = _validate_timeout(raw_timeout)

    return SendlibertyConfig(
        api_key=api_key,
        from_email=from_email,
        from_name=from_name,
        api_url=api_url,
        timeout=timeout,
    )


def _load_resend_config() -> ResendConfig:
    """
    Loads, sanitizes, and strictly validates all required Resend settings from
    application configuration or environment variables.
    Precedence for sender settings:
    - RESEND_FROM_EMAIL takes precedence over legacy EMAIL_FROM.
    - RESEND_FROM_NAME takes precedence over legacy EMAIL_FROM_NAME.
    An empty new setting does not shadow a valid legacy setting.
    """
    api_key = _get_config_value("RESEND_API_KEY")
    if not api_key or not str(api_key).strip():
        raise EmailConfigurationError("RESEND_API_KEY configuration is required.")
    api_key = str(api_key).strip()

    # Sender email: RESEND_FROM_EMAIL fallback to legacy EMAIL_FROM
    raw_from_email = _get_config_value("RESEND_FROM_EMAIL") or _get_config_value("EMAIL_FROM")
    from_email = _validate_email_address(raw_from_email, "Sender email (RESEND_FROM_EMAIL or EMAIL_FROM)")

    # Sender name: RESEND_FROM_NAME fallback to legacy EMAIL_FROM_NAME
    raw_from_name = _get_config_value("RESEND_FROM_NAME") or _get_config_value("EMAIL_FROM_NAME")
    from_name = _validate_sender_name(raw_from_name)

    return ResendConfig(
        api_key=api_key,
        from_email=from_email,
        from_name=from_name,
    )


def _format_sender(config: Union[SendlibertyConfig, ResendConfig]) -> str:
    """
    Formats the sender address with a quoted display name if configured
    (e.g. '"AcademixHive" <sender@example.com>'), adhering to Sendliberty's
    documented Basic Send contract and RFC 5322 quoted-string syntax.
    Preserves the bare email address format when display name is omitted.
    """
    if config.from_name:
        clean_name = str(config.from_name).strip()
        if clean_name:
            if clean_name.startswith('"') and clean_name.endswith('"') and len(clean_name) >= 2:
                inner_name = clean_name[1:-1]
            else:
                inner_name = clean_name
            escaped_name = inner_name.replace("\\", "\\\\").replace('"', '\\"')
            return f'"{escaped_name}" <{config.from_email}>'
    return config.from_email


def _extract_resend_message_id(resp: Any) -> Optional[str]:
    """
    Safely extracts and validates the message identifier from the Resend SDK response.
    Supports dictionary mappings and object attribute interfaces.
    Returns the string ID if valid, or None if missing or malformed.
    """
    msg_id = None
    if isinstance(resp, dict):
        msg_id = resp.get("id")
    elif hasattr(resp, "id"):
        msg_id = getattr(resp, "id", None)

    if msg_id and isinstance(msg_id, str) and msg_id.strip():
        return msg_id.strip()
    return None


def _send_via_sendliberty(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str],
    config: SendlibertyConfig,
    http_client: Optional[Any] = None,
) -> bool:
    """
    Internal transport handler executing transactional email dispatch via Sendliberty REST API:
    1. Prepares parameters (from, to, subject, text, optional html).
    2. Builds headers (Authorization: Bearer <SENDLIBERTY_API_KEY>, Content-Type, Accept).
    3. Dispatches via HTTP POST using urllib3 PoolManager with retries disabled.
    4. Validates that the provider accepted the email (HTTP 200/201 and message identifier / success confirmation).
    5. Translates HTTP and network failures into EmailDeliveryError without leaking credentials or sensitive data.
    """
    logger.info("Dispatching email via Sendliberty provider.")

    payload: Dict[str, Any] = {
        "from": _format_sender(config),
        "to": to_email,
        "subject": subject,
        "text": text_body,
    }
    if html_body:
        payload["html"] = html_body

    headers = {
        "Authorization": f"Bearer {config.api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "AcademixHive-Academic-Portal/1.0",
    }

    client = http_client if http_client is not None else _http_pool
    encoded_body = json.dumps(payload).encode("utf-8")

    try:
        response = client.request(
            "POST",
            config.api_url,
            body=encoded_body,
            headers=headers,
            timeout=config.timeout,
            retries=False,
        )
    except (urllib3.exceptions.TimeoutError, TimeoutError):
        logger.error("Sendliberty request timed out after %.1f seconds.", config.timeout)
        raise EmailDeliveryError("Email delivery timed out.") from None
    except (urllib3.exceptions.HTTPError, OSError) as e:
        logger.error("Sendliberty network/transport error: %s", type(e).__name__)
        raise EmailDeliveryError("Email delivery failed at transport level.") from None
    except Exception as e:
        logger.error("Unexpected error during Sendliberty dispatch: %s", type(e).__name__)
        raise EmailDeliveryError("Email delivery failed.") from None

    status = getattr(response, "status", None)
    if status is None and hasattr(response, "status_code"):
        status = response.status_code

    if status == 401:
        logger.error("Sendliberty authentication failed: API key rejected (HTTP 401).")
        raise EmailDeliveryError("Email delivery failed: authentication rejected.")

    if status == 403:
        logger.error("Sendliberty authorization failed: sender not authorized or forbidden (HTTP 403).")
        raise EmailDeliveryError("Email delivery failed: sender authorization rejected.")

    if status == 429:
        retry_after = None
        if hasattr(response, "headers") and response.headers:
            retry_after = response.headers.get("Retry-After")
        logger.error("Sendliberty rate limit exceeded (HTTP 429). Retry-After: %s", retry_after)
        raise EmailDeliveryError("Email delivery rate limit exceeded.")

    if status and 400 <= status < 500:
        logger.error("Sendliberty client error: HTTP %d", status)
        raise EmailDeliveryError("Email delivery failed.")

    if status and status >= 500:
        logger.error("Sendliberty service/upstream error: HTTP %d", status)
        raise EmailDeliveryError("Email delivery failed.")

    if not (status and 200 <= status < 300):
        logger.error("Sendliberty returned unexpected HTTP status: %s", status)
        raise EmailDeliveryError("Email delivery failed: unexpected provider status.")

    raw_data = getattr(response, "data", b"")
    if isinstance(raw_data, (bytes, bytearray)):
        raw_text = raw_data.decode("utf-8", errors="replace")
    else:
        raw_text = str(raw_data)

    if not raw_text.strip():
        logger.error("Sendliberty returned an empty response body.")
        raise EmailDeliveryError("Email delivery failed: provider returned an empty response.")

    try:
        data = json.loads(raw_text)
    except Exception:
        logger.error("Sendliberty response was not valid JSON.")
        raise EmailDeliveryError("Email delivery failed: provider response was malformed.")

    if not isinstance(data, dict):
        logger.error("Sendliberty returned non-dictionary JSON response: %s", type(data).__name__)
        raise EmailDeliveryError("Email delivery failed: unexpected response format.")

    if (
        data.get("success") is False
        or data.get("error")
        or data.get("errors")
        or data.get("status") in ("error", "failed")
    ):
        err_field = data.get("error") or data.get("errors")
        logger.error(
            "Sendliberty reported failure in response body: %s",
            type(err_field).__name__ if err_field else "success=False",
        )
        raise EmailDeliveryError("Email delivery failed.")

    # A 2xx status with a valid JSON dictionary from Sendliberty indicates acceptance.
    # While some responses include an 'id', 'messageId', or 'batchId',
    # Sendliberty documentation does not require a message ID in the response.
    msg_id = (
        data.get("id")
        or data.get("messageId")
        or data.get("message_id")
        or data.get("batchId")
    )

    if msg_id and isinstance(msg_id, str) and msg_id.strip():
        logger.info("Email accepted for delivery by Sendliberty provider.")
    else:
        logger.info("Email accepted for delivery by Sendliberty provider.")

    return True


def _send_via_resend(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str],
    config: ResendConfig,
) -> bool:
    """
    Internal transport handler executing email dispatch via Resend API:
    1. Prepares parameters (from, to, subject, text, optional html).
    2. Synchronizes SDK credential setup and API dispatch with _sdk_lock.
    3. Validates that the provider accepted the email and returned a valid message ID.
    4. Translates SDK failures into EmailDeliveryError without leaking credentials or sensitive data.
    """
    logger.info("Dispatching email via Resend provider.")

    params: Dict[str, Any] = {
        "from": _format_sender(config),
        "to": [to_email],
        "subject": subject,
        "text": text_body,
    }
    if html_body:
        params["html"] = html_body

    try:
        with _sdk_lock:
            resend.api_key = config.api_key
            resp = resend.Emails.send(params)

        msg_id = _extract_resend_message_id(resp)
        if not msg_id:
            logger.error("Resend API response omitted expected message identifier.")
            raise EmailDeliveryError("Email delivery failed: provider did not return a valid message ID.")

        logger.info("Email accepted for delivery by Resend provider.")
        return True

    except EmailDeliveryError:
        raise
    except resend.exceptions.ResendError as e:
        err_type = getattr(e, "error_type", None) or type(e).__name__
        code = getattr(e, "code", None)
        logger.error("Resend delivery failed with provider error: type=%s, code=%s", err_type, code)
        raise EmailDeliveryError("Email delivery failed.") from None
    except Exception as e:
        logger.error("Resend delivery failed with transport error: %s", type(e).__name__)
        raise EmailDeliveryError("Email delivery failed.") from None


def send_email(
    to_email: Optional[str] = None,
    subject: str = "",
    text_body: str = "",
    html_body: Optional[str] = None,
    *,
    recipient: Optional[str] = None,
    **kwargs: Any,
) -> bool:
    """
    Public, provider-neutral email sending interface for AcademixHive.

    Dispatches an email to the specified recipient using the configured provider
    (Sendliberty REST API by default, or Resend API if configured).

    Security Guarantees:
    - Never logs recipient addresses, subject lines, bodies, OTPs, or API keys.
    - Never echoes user-supplied email addresses in validation error messages.
    - Rejects header-injection attempts (CR/LF in addresses, sender name, or subject).
    - Protects against credential leakage in raised exceptions and logs.

    Compatibility Guarantees:
    - Supports positional calls: send_email(to_email, subject, text_body, html_body)
    - Supports keyword calls: send_email(to_email=..., subject=..., text_body=...)
    - Supports legacy/alternative keyword argument: send_email(recipient=..., subject=..., text_body=...)
    - Rejects conflicting recipient arguments.
    - Rejects unexpected keyword arguments.

    :param to_email: Recipient email address
    :param subject: Email subject line
    :param text_body: Plain-text email body (always required)
    :param html_body: Optional HTML email body
    :param recipient: Keyword-only recipient email alias (for caller compatibility)
    :return: True if accepted by the provider for delivery
    :raises EmailConfigurationError: If required configuration or parameters are missing/invalid
    :raises EmailDeliveryError: If transmission fails at the transport level
    """
    # Reject unsupported keyword arguments immediately
    if kwargs:
        unexpected = ", ".join(sorted(kwargs.keys()))
        raise EmailConfigurationError(f"Unsupported keyword argument(s): {unexpected}")

    # Recipient argument resolution and conflict detection
    if to_email is not None and recipient is not None:
        clean_to = str(to_email).strip().lower()
        clean_rec = str(recipient).strip().lower()
        if clean_to != clean_rec:
            raise EmailConfigurationError("Conflicting recipient arguments provided (to_email and recipient).")

    target_email = to_email if to_email is not None else recipient
    clean_to_email = _validate_email_address(target_email, "Recipient email (to_email)")

    # Subject validation
    clean_subject = _validate_subject(subject)

    # Plain-text body validation
    if not text_body or not isinstance(text_body, str) or not text_body.strip():
        raise EmailConfigurationError("Email plain-text body (text_body) is required.")
    clean_text_body = text_body.strip()

    # HTML body normalization
    clean_html_body = html_body.strip() if html_body and isinstance(html_body, str) and html_body.strip() else None

    # Configuration loading and provider selection
    provider = _resolve_email_provider()

    if provider == "sendliberty":
        sl_config = _load_sendliberty_config()
        return _send_via_sendliberty(
            to_email=clean_to_email,
            subject=clean_subject,
            text_body=clean_text_body,
            html_body=clean_html_body,
            config=sl_config,
        )
    elif provider == "resend":
        resend_config = _load_resend_config()
        return _send_via_resend(
            to_email=clean_to_email,
            subject=clean_subject,
            text_body=clean_text_body,
            html_body=clean_html_body,
            config=resend_config,
        )
    else:
        raise EmailConfigurationError(f"Unsupported email provider: {provider}")
