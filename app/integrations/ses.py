"""
AcademixHive Email Integration Module.

Provides the public transactional email interface for AcademixHive, standardized
exclusively on Resend API delivery (`resend==2.50.0`).

Configuration:
- RESEND_API_KEY (required)
- RESEND_FROM_EMAIL (required; sandbox domains blocked in production)
- RESEND_FROM_NAME (optional sender display name)
- RESEND_REPLY_TO (optional default reply-to address)
- RESEND_TIMEOUT (optional positive timeout in seconds, max 60.0, default 10.0)

Architectural Design:
Callers throughout the application interact exclusively with `send_email` and
associated exceptions (`EmailDeliveryError`, `EmailConfigurationError`).
The underlying Resend transport remains encapsulated within this module.

Security Guarantees:
- Never logs API keys, authorization headers, email bodies, subject lines, OTPs,
  recipients, or raw provider responses.
- Never echoes user-supplied email addresses or invalid values in validation errors.
- Rejects header-injection attempts (CR/LF and control characters) in all environments.
- Thread-scoped Resend credentials and timeouts without global `resend.api_key` mutation.
"""

import logging
import os
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from flask import current_app, has_app_context
import requests
import resend
import resend.exceptions

from app.config import (
    ConfigurationError,
    DEFAULT_EMAIL_TIMEOUT_SECONDS,
    has_crlf_or_control_chars,
    is_resend_sandbox_sender,
    is_valid_email_syntax,
    parse_timeout_setting,
    resolve_environment,
    validate_sender_display_name,
)

logger = logging.getLogger(__name__)

# Module-level lock protecting one-time HTTP client installation only (never held across I/O)
_sdk_lock = threading.Lock()
# Thread-local credential/timeout context so concurrent Resend calls never cross-contaminate
_resend_ctx = threading.local()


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
class ResendConfig:
    """Encapsulates validated Resend configuration values."""
    api_key: str
    from_email: str
    from_name: Optional[str]
    reply_to: Optional[str] = None
    timeout: float = DEFAULT_EMAIL_TIMEOUT_SECONDS


class _ThreadScopedResendClient(resend.RequestsClient):
    """
    Resend SDK HTTPClient overriding authorization credentials and timeout per
    calling thread without holding a global lock during network I/O.
    """

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        json: Optional[Union[Dict[str, object], List[object]]] = None,
        files: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, str]] = None,
    ) -> Tuple[bytes, int, Mapping[str, str]]:
        thread_api_key = getattr(_resend_ctx, "api_key", None)
        thread_timeout = getattr(_resend_ctx, "timeout", None)
        effective_headers = {
            k: v
            for k, v in (dict(headers) if headers is not None else {}).items()
            if not (isinstance(k, str) and k.lower() == "authorization")
        }
        if thread_api_key:
            effective_headers["Authorization"] = f"Bearer {thread_api_key}"
        elif headers is not None:
            for k, v in dict(headers).items():
                if isinstance(k, str) and k.lower() == "authorization":
                    effective_headers[k] = v
        effective_timeout = (
            thread_timeout if thread_timeout is not None else self._timeout
        )
        _resend_ctx.last_transport_exception = None
        # resend.RequestsClient only stores `self._timeout` and delegates to
        # stateless `requests.request(...)`, so per-call instances need no teardown.
        try:
            return resend.RequestsClient(timeout=effective_timeout).request(
                method=method,
                url=url,
                headers=effective_headers,
                json=json,
                files=files,
                data=data,
            )
        except RuntimeError as exc:
            # RequestsClient wraps requests.RequestException into RuntimeError(...) from e;
            # resend.Request then wraps that into ResendError without __cause__, so preserve it here.
            if isinstance(exc.__cause__, (requests.exceptions.RequestException, TimeoutError)):
                _resend_ctx.last_transport_exception = exc.__cause__
            raise
        except (requests.exceptions.RequestException, TimeoutError) as exc:
            _resend_ctx.last_transport_exception = exc
            raise


_thread_scoped_resend_client = _ThreadScopedResendClient(
    timeout=DEFAULT_EMAIL_TIMEOUT_SECONDS
)


def _ensure_thread_scoped_resend_client() -> None:
    """
    Ensures the Resend SDK uses `_thread_scoped_resend_client` so thread-local
    API keys and timeouts cannot be silently bypassed.

    Installs `_thread_scoped_resend_client` when `resend.default_http_client` is
    unset or is the default `resend.RequestsClient`. Raises `EmailConfigurationError`
    if an unsupported preconfigured client would bypass thread-scoped credentials
    or timeout handling.
    """
    with _sdk_lock:
        current_client = resend.default_http_client
        if isinstance(current_client, _ThreadScopedResendClient):
            return
        if current_client is None or type(current_client) is resend.RequestsClient:
            resend.default_http_client = _thread_scoped_resend_client
            return
        logger.error(
            "Unsupported Resend HTTP client configured: %s",
            type(current_client).__name__,
        )
        raise EmailConfigurationError("Unsupported Resend HTTP client configuration.")


def _is_unset_config_value(val: Any) -> bool:
    """Returns True only for None or plain blank whitespace (never hides CR/LF or non-strings)."""
    if val is None:
        return True
    if isinstance(val, str):
        return not has_crlf_or_control_chars(val) and val.strip() == ""
    return False


def _get_config_value(key: str, default: Any = None) -> Any:
    """
    Retrieves configuration values with the following precedence:
    1. Flask application config (current_app.config) if inside an active application context
    2. Environment variable (os.environ)
    3. Fallback default
    Plain whitespace-only strings are treated as unset, while non-strings and strings
    containing CR/LF or control characters are returned so callers reject them cleanly.
    """
    if has_app_context():
        try:
            val = current_app.config.get(key)
            if not _is_unset_config_value(val):
                return val
        except Exception:
            pass

    env_val = os.getenv(key)
    if not _is_unset_config_value(env_val):
        return env_val

    return default


def _validate_email_address(address: Any, field_name: str) -> str:
    """
    Validates an email address against shared structural and security constraints:
    - Rejects None, non-string types, and empty/whitespace values.
    - Rejects CR/LF and control characters anywhere in the raw value (all environments).
    - Reuses `is_valid_email_syntax()` from `app.config`.
    - Never echoes user-supplied address in the exception message.
    """
    if address is None:
        raise EmailConfigurationError(f"{field_name} is required.")
    if not isinstance(address, str):
        raise EmailConfigurationError(f"A valid {field_name.lower()} is required.")
    if has_crlf_or_control_chars(address):
        raise EmailConfigurationError(
            f"{field_name} must not contain newline or carriage return characters."
            if ("\r" in address or "\n" in address)
            else f"{field_name} must not contain control characters."
        )

    clean_addr = address.strip()
    if not clean_addr:
        raise EmailConfigurationError(f"{field_name} is required.")

    if not is_valid_email_syntax(clean_addr):
        raise EmailConfigurationError(f"A valid {field_name.lower()} is required.")

    return clean_addr


def _validate_subject(subject: Any) -> str:
    """
    Validates an email subject:
    - Rejects None, non-string, or whitespace-only strings.
    - Rejects CR/LF and control characters anywhere in the raw subject.
    """
    if subject is None or not isinstance(subject, str):
        raise EmailConfigurationError("Email subject is required.")
    if has_crlf_or_control_chars(subject):
        raise EmailConfigurationError(
            "Email subject must not contain newline or carriage return characters."
            if ("\r" in subject or "\n" in subject)
            else "Email subject must not contain control characters."
        )
    clean_subj = subject.strip()
    if not clean_subj:
        raise EmailConfigurationError("Email subject is required.")
    return clean_subj


def _validate_sender_name(name: Any) -> Optional[str]:
    """
    Validates a sender display name using the shared `validate_sender_display_name()`
    helper in `app.config`, translating ConfigurationError to EmailConfigurationError.
    """
    try:
        return validate_sender_display_name(name, var_name="Sender display name (RESEND_FROM_NAME)")
    except ConfigurationError as ce:
        msg = str(ce)
        if "CR/LF" in msg:
            raise EmailConfigurationError(
                "Sender display name must not contain newline or carriage return characters."
            ) from None
        raise EmailConfigurationError(msg) from None


def _validate_timeout(raw_timeout: Any, var_name: str = "RESEND_TIMEOUT") -> float:
    """
    Validates the request timeout:
    - Accepts positive, finite floats/integers.
    - Enforces a sensible maximum (60.0 seconds) to prevent hung requests.
    - Defaults to 10.0 seconds if unset.
    """
    try:
        return parse_timeout_setting(
            var_name,
            raw_timeout,
            default=DEFAULT_EMAIL_TIMEOUT_SECONDS,
        )
    except ConfigurationError as ce:
        raise EmailConfigurationError(str(ce)) from None


def _is_production_runtime() -> bool:
    """
    Determines whether the runtime environment is production:
    1. When a Flask application context exists, normalized
       `current_app.config["ACADEMIXHIVE_ENV"]` is authoritative.
       If unset/blank in app config while `TESTING is True`, returns False.
    2. Outside an app context (or if unset on app config), uses
       `resolve_environment()` (`ACADEMIXHIVE_ENV` only; conflicting
       `FLASK_ENV` / `ENV` cannot override the resolved environment).
    """
    if has_app_context():
        try:
            raw_app_env = current_app.config.get("ACADEMIXHIVE_ENV")
            if raw_app_env is not None and str(raw_app_env).strip() != "":
                try:
                    return resolve_environment(str(raw_app_env)) == "production"
                except ConfigurationError as ce:
                    raise EmailConfigurationError(str(ce)) from None
            if current_app.config.get("TESTING") is True:
                return False
        except EmailConfigurationError:
            raise
        except Exception:
            pass

    try:
        return resolve_environment() == "production"
    except ConfigurationError as ce:
        raise EmailConfigurationError(str(ce)) from None


def _load_resend_config() -> ResendConfig:
    """
    Loads, sanitizes, and strictly validates all required Resend settings from
    application configuration or environment variables using RESEND_* settings.
    """
    raw_api_key = _get_config_value("RESEND_API_KEY")
    if raw_api_key is None:
        raise EmailConfigurationError("RESEND_API_KEY configuration is required.")
    if not isinstance(raw_api_key, str) or has_crlf_or_control_chars(raw_api_key) or not raw_api_key.strip():
        raise EmailConfigurationError("RESEND_API_KEY configuration is required.")
    api_key = raw_api_key.strip()

    raw_from_email = _get_config_value("RESEND_FROM_EMAIL")
    from_email = _validate_email_address(raw_from_email, "Sender email (RESEND_FROM_EMAIL)")
    if _is_production_runtime() and is_resend_sandbox_sender(from_email):
        raise EmailConfigurationError(
            "Resend sandbox sender address is not permitted in production. Configure a verified sending domain."
        )

    raw_from_name = _get_config_value("RESEND_FROM_NAME")
    from_name = _validate_sender_name(raw_from_name)

    raw_reply_to = _get_config_value("RESEND_REPLY_TO")
    reply_to = (
        _validate_email_address(raw_reply_to, "Reply-to email (RESEND_REPLY_TO)")
        if raw_reply_to is not None
        else None
    )

    raw_timeout = _get_config_value("RESEND_TIMEOUT", DEFAULT_EMAIL_TIMEOUT_SECONDS)
    timeout = _validate_timeout(raw_timeout, "RESEND_TIMEOUT")

    return ResendConfig(
        api_key=api_key,
        from_email=from_email,
        from_name=from_name,
        reply_to=reply_to,
        timeout=timeout,
    )


def _format_sender(config: ResendConfig) -> str:
    """
    Formats the sender address with a quoted display name if configured
    (e.g. '"AcademixHive" <sender@example.com>'), adhering to RFC 5322 quoted-string syntax.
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


def _parse_resend_status_code(error: Any) -> Optional[int]:
    raw_code = getattr(error, "code", None)
    if raw_code is None or isinstance(raw_code, bool):
        return None
    try:
        return int(str(raw_code).strip())
    except (ValueError, TypeError):
        return None


def _extract_retry_after(error: Any) -> Optional[str]:
    headers = getattr(error, "headers", None)
    if not isinstance(headers, dict):
        return None
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == "retry-after":
            return str(v)
    return None


def _send_via_resend(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str],
    config: ResendConfig,
    reply_to: Optional[str] = None,
) -> bool:
    """
    Internal transport handler executing email dispatch via Resend API:
    1. Prepares parameters (from, to, subject, text, optional html, optional reply_to).
    2. Sets brief thread-scoped HTTP client & credentials without holding any global
       lock across network I/O, preventing cross-thread credential/timeout leakage.
    3. Validates that the provider accepted the email and returned a valid message ID.
    4. Translates SDK failures (401/403/429/timeout/network/provider) into
       EmailDeliveryError without leaking credentials or sensitive data.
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
    # reply_to=None inherits config.reply_to; reply_to="" explicitly suppresses it.
    if reply_to is None:
        effective_reply_to = config.reply_to
    elif reply_to == "":
        effective_reply_to = None
    else:
        effective_reply_to = reply_to
    if effective_reply_to:
        params["reply_to"] = effective_reply_to

    try:
        _ensure_thread_scoped_resend_client()
        _resend_ctx.api_key = config.api_key
        _resend_ctx.timeout = config.timeout
        _resend_ctx.last_transport_exception = None

        resp = resend.Emails.send(params)

        msg_id = _extract_resend_message_id(resp)
        if not msg_id:
            logger.error("Resend API response omitted expected message identifier.")
            raise EmailDeliveryError("Email delivery failed: provider did not return a valid message ID.")

        logger.info("Email accepted for delivery by Resend provider.")
        return True

    except (EmailConfigurationError, EmailDeliveryError):
        raise
    except (TimeoutError, requests.exceptions.Timeout):
        logger.error("Resend request timed out after %.1f seconds.", config.timeout)
        raise EmailDeliveryError("Email delivery timed out.") from None
    except resend.exceptions.ResendError as e:
        err_type = getattr(e, "error_type", None) or type(e).__name__
        status_code = _parse_resend_status_code(e)

        if status_code == 401:
            logger.error("Resend authentication failed: API key rejected (HTTP 401, type=%s).", err_type)
            raise EmailDeliveryError("Email delivery failed: authentication rejected.") from None

        if status_code == 403:
            logger.error("Resend authorization failed: sender or API key forbidden (HTTP 403, type=%s).", err_type)
            raise EmailDeliveryError("Email delivery failed: sender authorization rejected.") from None

        if status_code == 429 or isinstance(e, resend.exceptions.RateLimitError):
            retry_after = _extract_retry_after(e)
            logger.error(
                "Resend rate limit exceeded (HTTP 429, type=%s). Retry-After: %s",
                err_type,
                retry_after,
            )
            raise EmailDeliveryError("Email delivery rate limit exceeded.") from None

        if err_type == "HttpClientError":
            last_exc = getattr(_resend_ctx, "last_transport_exception", None)
            if isinstance(last_exc, (requests.exceptions.Timeout, TimeoutError)):
                logger.error("Resend request timed out after %.1f seconds.", config.timeout)
                raise EmailDeliveryError("Email delivery timed out.") from None
            if isinstance(last_exc, requests.exceptions.RequestException):
                logger.error(
                    "Resend network/transport error (type=%s, cause=%s).",
                    err_type,
                    type(last_exc).__name__,
                )
                raise EmailDeliveryError("Email delivery failed at transport level.") from None
            raw_msg = str(getattr(e, "message", "") or e).lower()
            if any(token in raw_msg for token in ("timeout", "timed out", "time out", "connecttimeout", "readtimeout")):
                logger.error("Resend request timed out after %.1f seconds.", config.timeout)
                raise EmailDeliveryError("Email delivery timed out.") from None
            logger.error("Resend network/transport error (type=%s).", err_type)
            raise EmailDeliveryError("Email delivery failed at transport level.") from None

        if status_code is not None and 400 <= status_code < 500:
            logger.error("Resend client error: HTTP %d, type=%s", status_code, err_type)
            raise EmailDeliveryError("Email delivery failed.") from None

        if status_code is not None and status_code >= 500:
            logger.error("Resend service/upstream error: HTTP %d, type=%s", status_code, err_type)
            raise EmailDeliveryError("Email delivery failed.") from None

        logger.error("Resend delivery failed with provider error: type=%s, code=%s", err_type, status_code)
        raise EmailDeliveryError("Email delivery failed.") from None
    except OSError as e:
        logger.error("Resend network/transport error: %s", type(e).__name__)
        raise EmailDeliveryError("Email delivery failed at transport level.") from None
    except Exception as e:
        cause = getattr(e, "__cause__", None)
        if isinstance(cause, (TimeoutError, requests.exceptions.Timeout)):
            logger.error("Resend request timed out after %.1f seconds.", config.timeout)
            raise EmailDeliveryError("Email delivery timed out.") from None
        if isinstance(cause, (requests.exceptions.RequestException, OSError)):
            logger.error("Resend network/transport error (cause=%s).", type(cause).__name__)
            raise EmailDeliveryError("Email delivery failed at transport level.") from None
        logger.error("Resend delivery failed with unexpected transport error: %s", type(e).__name__)
        raise EmailDeliveryError("Email delivery failed.") from None
    finally:
        _resend_ctx.api_key = None
        _resend_ctx.timeout = None
        _resend_ctx.last_transport_exception = None


def send_email(
    to_email: Optional[str] = None,
    subject: str = "",
    text_body: str = "",
    html_body: Optional[str] = None,
    *,
    recipient: Optional[str] = None,
    reply_to: Optional[str] = None,
    **kwargs: Any,
) -> bool:
    """
    Public transactional email sending interface for AcademixHive.

    Dispatches an email to the specified recipient via the Resend API.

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
    :param html_body: Optional HTML email body (must be None or str)
    :param recipient: Keyword-only recipient email alias (for caller compatibility)
    :param reply_to: Optional per-message reply-to override (`None` inherits `RESEND_REPLY_TO`,
        empty/blank string explicitly suppresses configured `RESEND_REPLY_TO`)
    :return: True if accepted by the provider for delivery
    :raises EmailConfigurationError: If required configuration or parameters are missing/invalid
    :raises EmailDeliveryError: If transmission fails at the transport level
    """
    # Reject unsupported keyword arguments immediately
    if kwargs:
        unexpected = ", ".join(sorted(kwargs.keys()))
        raise EmailConfigurationError(f"Unsupported keyword argument(s): {unexpected}")

    # Recipient argument resolution and conflict detection (validate types before comparison)
    clean_to_input = (
        _validate_email_address(to_email, "Recipient email (to_email)")
        if to_email is not None
        else None
    )
    clean_recipient_input = (
        _validate_email_address(recipient, "Recipient email (to_email)")
        if recipient is not None
        else None
    )
    if clean_to_input is not None and clean_recipient_input is not None:
        if clean_to_input.lower() != clean_recipient_input.lower():
            raise EmailConfigurationError("Conflicting recipient arguments provided (to_email and recipient).")

    clean_to_email = (
        clean_to_input
        if clean_to_input is not None
        else _validate_email_address(clean_recipient_input, "Recipient email (to_email)")
    )

    # Subject validation
    clean_subject = _validate_subject(subject)

    # Plain-text body validation
    if text_body is None or not isinstance(text_body, str) or "\x00" in text_body or not text_body.strip():
        raise EmailConfigurationError("Email plain-text body (text_body) is required.")
    clean_text_body = text_body.strip()

    # HTML body validation (must be None or str; blank strings omit HTML cleanly)
    if html_body is None:
        clean_html_body = None
    elif not isinstance(html_body, str):
        raise EmailConfigurationError("Email HTML body (html_body) must be a string.")
    elif "\x00" in html_body:
        raise EmailConfigurationError("Email HTML body (html_body) must not contain NUL bytes.")
    else:
        clean_html_body = html_body.strip() or None

    # Reply-to validation:
    # - None -> inherit RESEND_REPLY_TO
    # - "" / whitespace (no CR/LF/control chars) -> explicitly suppress RESEND_REPLY_TO
    # - non-empty string -> validate & override
    if reply_to is None:
        clean_reply_to: Optional[str] = None
    elif not isinstance(reply_to, str):
        raise EmailConfigurationError("Reply-to email (reply_to) must be a string.")
    elif has_crlf_or_control_chars(reply_to):
        raise EmailConfigurationError(
            "Reply-to email (reply_to) must not contain newline or carriage return characters."
            if ("\r" in reply_to or "\n" in reply_to)
            else "Reply-to email (reply_to) must not contain control characters."
        )
    elif reply_to.strip() == "":
        clean_reply_to = ""
    else:
        clean_reply_to = _validate_email_address(reply_to, "Reply-to email (reply_to)")

    # Configuration loading and Resend dispatch
    resend_config = _load_resend_config()
    return _send_via_resend(
        to_email=clean_to_email,
        subject=clean_subject,
        text_body=clean_text_body,
        html_body=clean_html_body,
        config=resend_config,
        reply_to=clean_reply_to,
    )
