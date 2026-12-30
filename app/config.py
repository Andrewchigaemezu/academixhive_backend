import ipaddress
import math
import os
import re
import unicodedata
from datetime import timedelta
from typing import Any, Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv()

DNS_LABEL_PATTERN = re.compile(
    r"^[a-zA-Z0-9\u0080-\uffff]([a-zA-Z0-9\u0080-\uffff\-]{0,61}[a-zA-Z0-9\u0080-\uffff])?$"
)
EMAIL_SYNTAX_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_EMAIL_TIMEOUT_SECONDS = 60.0
DEFAULT_EMAIL_TIMEOUT_SECONDS = 10.0


class ConfigurationError(RuntimeError):
    """Raised when application configuration or environment variables are invalid."""
    pass


VALID_ENVIRONMENTS = {
    "development": "development",
    "dev": "development",
    "testing": "testing",
    "test": "testing",
    "production": "production",
    "prod": "production",
}


DEFAULT_DEV_CORS_ORIGINS = "http://localhost:5173"
DEFAULT_PROD_CORS_ORIGINS = ""


def get_default_cors_origins(env: str) -> str:
    """Returns the default CORS origin allowlist for the given normalized environment."""
    if env == "production":
        return DEFAULT_PROD_CORS_ORIGINS
    return DEFAULT_DEV_CORS_ORIGINS


def resolve_cors_origins_setting(env: str, explicit_val: Any = None) -> Any:
    """
    Resolves the raw CORS_ORIGINS setting:
    - Preserves explicit_val if provided and not None.
    - Otherwise preserves os.environ.get("CORS_ORIGINS") if present.
    - Otherwise returns the environment-appropriate default.
    """
    if explicit_val is not None:
        return explicit_val
    env_val = os.getenv("CORS_ORIGINS")
    if env_val is not None:
        return env_val
    return get_default_cors_origins(env)


def resolve_environment(raw_env: Optional[str] = None) -> str:
    """
    Resolves and normalizes the ACADEMIXHIVE_ENV environment selector:
    - If raw_env is None, inspects os.environ.get('ACADEMIXHIVE_ENV').
    - If absent or blank (whitespace only), defaults to 'development'.
    - Normalizes by trimming whitespace and converting to lowercase.
    - Supports canonical names ('development', 'testing', 'production')
      and documented aliases ('dev', 'test', 'prod').
    - Rejects unsupported non-empty values with ConfigurationError.
    """
    if raw_env is None:
        raw_env = os.getenv("ACADEMIXHIVE_ENV")

    if raw_env is None:
        return "development"

    cleaned = str(raw_env).strip()
    if not cleaned:
        return "development"

    normalized = cleaned.lower()
    if normalized in VALID_ENVIRONMENTS:
        return VALID_ENVIRONMENTS[normalized]

    raise ConfigurationError(
        f"Invalid ACADEMIXHIVE_ENV '{cleaned}'. Supported environments are: "
        f"'development' (alias 'dev'), 'testing' (alias 'test'), "
        f"'production' (alias 'prod')."
    )


def parse_verification_int(
    var_name: str,
    raw_val: Any,
    default: int,
    min_value: int = 1,
) -> int:
    """
    Parses and validates a verification integer setting:
    - Returns default if raw_val is None or empty/whitespace string.
    - Rejects booleans.
    - Rejects fractional numbers (floats) and fractional strings (containing decimals).
    - Accepts genuine integers and valid integer strings.
    - Rejects malformed values and values less than min_value with ConfigurationError.
    - Does not impose arbitrary upper bounds.
    """
    if raw_val is None:
        return default

    if isinstance(raw_val, bool):
        raise ConfigurationError(
            f"{var_name} must be a positive integer, received boolean {raw_val!r}."
        )

    if isinstance(raw_val, float):
        raise ConfigurationError(
            f"{var_name} must be an integer, received fractional float {raw_val!r}."
        )

    if isinstance(raw_val, int):
        if raw_val < min_value:
            raise ConfigurationError(
                f"{var_name} must be at least {min_value}, received {raw_val}."
            )
        return raw_val

    if isinstance(raw_val, str):
        clean_str = raw_val.strip()
        if not clean_str:
            return default
        if "." in clean_str:
            raise ConfigurationError(
                f"{var_name} must be an integer, received fractional value '{clean_str}'."
            )
        try:
            val = int(clean_str)
        except (ValueError, TypeError):
            raise ConfigurationError(
                f"{var_name} must be a valid integer, received '{clean_str}'."
            )
        if val < min_value:
            raise ConfigurationError(
                f"{var_name} must be at least {min_value}, received {val}."
            )
        return val

    raise ConfigurationError(
        f"{var_name} must be a valid integer or integer string, received {type(raw_val).__name__}."
    )


def parse_timeout_setting(
    var_name: str,
    raw_val: Any,
    default: float = DEFAULT_EMAIL_TIMEOUT_SECONDS,
    max_value: float = MAX_EMAIL_TIMEOUT_SECONDS,
) -> float:
    """
    Parses and validates a positive, finite network timeout setting (in seconds).
    Rejects booleans, non-numeric strings, non-positive values, NaN/Inf, and values
    exceeding `max_value` with ConfigurationError.
    """
    if raw_val is None:
        return float(default)

    if isinstance(raw_val, bool):
        raise ConfigurationError(
            f"{var_name} must be a positive finite number, received boolean {raw_val!r}."
        )

    if isinstance(raw_val, str):
        cleaned = raw_val.strip()
        if not cleaned:
            return float(default)
        raw_val = cleaned

    try:
        val = float(raw_val)
    except (ValueError, TypeError):
        raise ConfigurationError(
            f"{var_name} must be a positive, finite number."
        ) from None

    if val <= 0 or not math.isfinite(val):
        raise ConfigurationError(
            f"{var_name} must be a positive, finite number."
        )

    if val > max_value:
        raise ConfigurationError(
            f"{var_name} cannot exceed {max_value:.1f} seconds."
        )

    return val


def has_crlf_or_control_chars(value: str) -> bool:
    """Returns True if value contains CR/LF, ASCII/Unicode control chars, or line separators."""
    return (
        "\r" in value
        or "\n" in value
        or any(
            ord(ch) < 32
            or ord(ch) == 127
            or ch in ("\u2028", "\u2029")
            or unicodedata.category(ch) == "Cc"
            for ch in value
        )
    )


def is_valid_email_syntax(address: Any) -> bool:
    """
    Validates basic email format cleanly while rejecting CR/LF, control characters,
    and header delimiter characters anywhere in the input string.
    """
    if not address or not isinstance(address, str):
        return False
    if has_crlf_or_control_chars(address):
        return False
    clean_addr = address.strip()
    if not clean_addr or len(clean_addr) > 255:
        return False
    if any(ch in clean_addr for ch in ("<", ">", ",", ";", "\\", '"')):
        return False
    if not EMAIL_SYNTAX_REGEX.match(clean_addr):
        return False
    local_part, domain = clean_addr.rsplit("@", 1)
    if (
        not local_part
        or not domain
        or local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        return False
    return True


def validate_sender_display_name(
    name: Any,
    var_name: str = "RESEND_FROM_NAME",
    max_length: int = 255,
) -> Optional[str]:
    """
    Validates an optional email sender display name:
    - Returns None when unset or plain whitespace.
    - Rejects non-string values.
    - Rejects CR/LF characters anywhere in the string to prevent header injection.
    - Rejects ASCII/Unicode control characters, line/paragraph separators, and bidi overrides.
    - Rejects angle brackets ('<' and '>') and empty quote pairs.
    - Preserves legitimate display names including accents, punctuation, and intentional quotes.
    """
    if name is None:
        return None
    if not isinstance(name, str):
        raise ConfigurationError(f"{var_name} must be a string.")
    if "\r" in name or "\n" in name:
        raise ConfigurationError(
            f"{var_name} must not contain CR/LF characters."
        )
    if has_crlf_or_control_chars(name) or any(
        ("\u202a" <= ch <= "\u202e") or ("\u2066" <= ch <= "\u2069")
        for ch in name
    ):
        raise ConfigurationError(
            f"{var_name} contains unsafe control characters."
        )
    cleaned = name.strip()
    if not cleaned:
        return None
    if "<" in cleaned or ">" in cleaned:
        raise ConfigurationError(
            f"{var_name} must not contain angle brackets ('<' or '>')."
        )
    if len(cleaned) > max_length:
        raise ConfigurationError(
            f"{var_name} cannot exceed {max_length} characters."
        )
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        if not cleaned[1:-1].strip():
            raise ConfigurationError(f"{var_name} must not be empty quotes.")
    return cleaned


def is_resend_sandbox_sender(address: str) -> bool:
    """Returns True if `address` uses Resend's sandbox testing domain (e.g., onboarding@resend.dev)."""
    if not isinstance(address, str) or "@" not in address:
        return False
    domain = address.strip().rsplit("@", 1)[1].lower()
    return domain == "resend.dev" or domain.endswith(".resend.dev")


def _parse_int_setting(
    var_name: str,
    default: int,
    min_value: int = 1,
) -> int:
    """
    Parses and validates an integer setting from environment variables.
    - Preserves default if absent or blank.
    - Rejects booleans, floats, fractional values, malformed values, and values < min_value with ConfigurationError.
    - Does not impose arbitrary upper bounds.
    """
    raw_val = os.getenv(var_name)
    return parse_verification_int(var_name, raw_val, default, min_value=min_value)


def validate_verification_config(config: Any) -> None:
    """
    Validates verification settings against the loaded application configuration.
    Ensures settings accept genuine integers or valid integer strings,
    rejects booleans, malformed values, fractional values, zero, and negatives,
    and preserves defaults of 15 minutes and 5 attempts when settings are absent.
    Stores the normalized integer back to the configuration.
    Does not impose arbitrary upper bounds.
    """
    def _get(key: str) -> Any:
        if hasattr(config, "get"):
            return config.get(key)
        return getattr(config, key, None)

    for key, default_val in [
        ("VERIFICATION_CODE_EXPIRES_MINUTES", 15),
        ("VERIFICATION_CODE_MAX_ATTEMPTS", 5),
    ]:
        val = _get(key)
        parsed = parse_verification_int(key, val, default_val)
        if hasattr(config, "__setitem__"):
            config[key] = parsed
        elif hasattr(config, key):
            setattr(config, key, parsed)


def parse_cors_origins(raw_cors: Any) -> list[str]:
    """
    Parses raw CORS_ORIGINS configuration into a clean list of origin strings.
    Supports:
    - Comma-separated strings: "http://localhost:5173,https://frontend.example.com"
    - Iterables (list, tuple, set): ["http://localhost:5173", "https://frontend.example.com"]
    - Strips whitespace from each entry and ignores empty tokens.
    - If raw_cors is None, returns [].
    - Rejects unsupported types (e.g. int, bool, dict) with ConfigurationError.
    """
    if raw_cors is None:
        return []

    if isinstance(raw_cors, (list, tuple, set)):
        origins = []
        for item in raw_cors:
            if not isinstance(item, str):
                raise ConfigurationError(
                    f"CORS_ORIGINS elements must be strings, received {type(item).__name__}."
                )
            cleaned = item.strip()
            if cleaned:
                origins.append(cleaned)
        return origins

    if isinstance(raw_cors, str):
        return [
            part.strip()
            for part in raw_cors.split(",")
            if part.strip()
        ]

    raise ConfigurationError(
        f"CORS_ORIGINS must be a comma-separated string or list/tuple/set, received {type(raw_cors).__name__}."
    )


def validate_cors_origin(origin: str, is_production: bool = False) -> None:
    """
    Validates a single CORS origin string according to RFC 6454 and AcademixHive security policies.
    - Must be a non-empty string.
    - Must specify scheme ('http' or 'https') and host/domain.
    - Must NOT contain internal whitespace.
    - Must NOT contain empty or non-empty query parameters or URL fragments ('?' or '#').
    - Must NOT contain a URL path or user credentials.
    - Optional TCP port must be an integer between 1 and 65535.
    - Hostname must be a valid DNS hostname or a correctly bracketed IPv6 address.
    - In production:
      * Wildcard '*' is strictly forbidden.
      * Localhost and development-only hosts (127.0.0.1, 0.0.0.0, ::1, *.local, *.test, *.localhost) are strictly forbidden.
      * Wildcards within the host are strictly forbidden.
    Raises ConfigurationError with a useful, non-sensitive message if invalid.
    """
    if not isinstance(origin, str):
        raise ConfigurationError(
            f"Invalid CORS origin: expected string, received {type(origin).__name__}."
        )

    cleaned = origin.strip()
    if not cleaned:
        raise ConfigurationError("Invalid CORS origin: origin cannot be blank.")

    if any(ch.isspace() for ch in cleaned):
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': origin cannot contain whitespace."
        )

    if cleaned == "*":
        if is_production:
            raise ConfigurationError("Wildcard CORS origin '*' is not allowed in production.")
        return

    # Check for wildcards in production
    if is_production and "*" in cleaned:
        raise ConfigurationError(
            f"Wildcard CORS origin '{cleaned}' is not permitted in production."
        )

    # User credentials must not be present and should never be exposed in error messages
    if "@" in cleaned:
        raise ConfigurationError(
            "Invalid CORS origin: user credentials are not permitted in origin."
        )

    # Reject empty or non-empty query and fragment delimiters
    if "?" in cleaned:
        raise ConfigurationError(
            "Invalid CORS origin: origins must not include query parameters."
        )

    if "#" in cleaned:
        raise ConfigurationError(
            "Invalid CORS origin: origins must not include a URL fragment."
        )

    try:
        parsed = urlparse(cleaned)
    except ValueError as ve:
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': {ve}."
        ) from ve
    except Exception as e:
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': malformed URL structure."
        ) from e

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': scheme must be 'http' or 'https'."
        )

    if not parsed.netloc or not parsed.hostname:
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': missing host or domain."
        )

    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ConfigurationError(
            "Invalid CORS origin: user credentials are not permitted in origin."
        )

    if parsed.netloc.endswith(":") or parsed.netloc.startswith(":"):
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': malformed host authority."
        )

    hostname = parsed.hostname

    # Validate IPv6 authority vs standard DNS hostname
    if parsed.netloc.startswith("["):
        if not ("]" in parsed.netloc and (parsed.netloc.endswith("]") or "]:" in parsed.netloc)):
            raise ConfigurationError(
                f"Invalid CORS origin '{cleaned}': malformed bracketed IPv6 authority."
            )
        try:
            ip = ipaddress.ip_address(hostname)
            if not isinstance(ip, ipaddress.IPv6Address):
                raise ValueError("Not an IPv6 address")
        except ValueError:
            raise ConfigurationError(
                f"Invalid CORS origin '{cleaned}': invalid bracketed IPv6 address."
            )
    else:
        if "[" in parsed.netloc or "]" in parsed.netloc:
            raise ConfigurationError(
                f"Invalid CORS origin '{cleaned}': malformed bracketed IPv6 authority."
            )
        labels = hostname.split(".")
        if labels[-1].isdigit():
            try:
                ipaddress.IPv4Address(hostname)
            except ValueError:
                raise ConfigurationError(
                    f"Invalid CORS origin '{cleaned}': invalid IPv4 address or hostname syntax."
                )
        for label in labels:
            if not DNS_LABEL_PATTERN.match(label):
                raise ConfigurationError(
                    f"Invalid CORS origin '{cleaned}': invalid hostname syntax."
                )

    # Validate port using the standard URL parser's port property, handling ValueError safely
    try:
        port = parsed.port
    except ValueError as ve:
        err_msg = str(ve).lower()
        if "out of range" in err_msg:
            raise ConfigurationError(
                f"Invalid CORS origin '{cleaned}': port out of range (must be 1-65535)."
            ) from ve
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': port must be a valid integer."
        ) from ve

    if port is not None and not (1 <= port <= 65535):
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': port out of range (must be 1-65535)."
        )

    if parsed.path and parsed.path != "":
        raise ConfigurationError(
            f"Invalid CORS origin '{cleaned}': origins must not include a URL path."
        )

    if is_production:
        hostname_lower = hostname.lower()
        dev_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
        is_loopback_ip = False
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if ip_obj.is_loopback or ip_obj.is_unspecified:
                is_loopback_ip = True
        except ValueError:
            pass

        if (
            hostname_lower in dev_hosts
            or is_loopback_ip
            or hostname_lower.endswith(".local")
            or hostname_lower.endswith(".test")
            or hostname_lower.endswith(".localhost")
        ):
            raise ConfigurationError(
                f"CORS origin '{cleaned}' is not permitted in production."
            )


def validate_production_config(config: Any) -> None:
    """
    Validates essential production settings after configuration is loaded.
    Raises ConfigurationError naming each missing or invalid setting.
    Never exposes or logs secret values.
    """
    def _get(key: str) -> Any:
        if hasattr(config, "get"):
            return config.get(key)
        return getattr(config, key, None)

    errors = []

    # 1. Flask SECRET_KEY: nonblank and >= 32 bytes
    secret_key = _get("SECRET_KEY") or _get("FLASK_SECRET_KEY")
    if not secret_key or len(str(secret_key).encode("utf-8")) < 32:
        errors.append("SECRET_KEY (or FLASK_SECRET_KEY) must be set and at least 32 bytes in production.")

    # 2. JWT_SECRET_KEY: nonblank and >= 32 bytes
    jwt_secret = _get("JWT_SECRET_KEY")
    if not jwt_secret or len(str(jwt_secret).encode("utf-8")) < 32:
        errors.append("JWT_SECRET_KEY must be set and at least 32 bytes in production.")

    # 3. SCRATCH_CARD_HMAC_SECRET: nonblank and >= 32 bytes
    scratch_secret = _get("SCRATCH_CARD_HMAC_SECRET")
    if not scratch_secret or len(str(scratch_secret).encode("utf-8")) < 32:
        errors.append("SCRATCH_CARD_HMAC_SECRET must be set and at least 32 bytes in production.")

    # 4. SQLALCHEMY_DATABASE_URI: nonblank and supported PostgreSQL URL
    db_uri = _get("SQLALCHEMY_DATABASE_URI") or _get("DATABASE_URL")
    if not db_uri or not isinstance(db_uri, str) or not db_uri.strip():
        errors.append("SQLALCHEMY_DATABASE_URI (DATABASE_URL) must be set in production.")
    else:
        try:
            parsed = urlparse(db_uri.strip())
            scheme = parsed.scheme.lower()
            is_pg = scheme in ("postgresql", "postgres") or scheme.startswith("postgresql+")
            if not is_pg:
                errors.append(
                    f"SQLALCHEMY_DATABASE_URI must be a supported PostgreSQL URL in production "
                    f"(scheme was '{scheme}')."
                )
        except Exception:
            errors.append("SQLALCHEMY_DATABASE_URI is not a valid URL.")

    # 5. DEBUG must strictly be False
    debug_val = _get("DEBUG")
    if debug_val is not False:
        errors.append("DEBUG must be strictly False in production.")

    # 6. EXPOSE_ERROR_DETAILS must strictly be False
    expose_details = _get("EXPOSE_ERROR_DETAILS")
    if expose_details is not False:
        errors.append("EXPOSE_ERROR_DETAILS must be strictly False in production.")

    # 7. CORS_ORIGINS must be configured, non-empty, and contain only valid production origins
    raw_cors = _get("CORS_ORIGINS")
    if raw_cors is None:
        errors.append("CORS_ORIGINS must be set in production.")
    else:
        try:
            origins = parse_cors_origins(raw_cors)
            if not origins:
                errors.append("CORS_ORIGINS must be non-empty in production.")
            else:
                for origin in origins:
                    validate_cors_origin(origin, is_production=True)
        except ConfigurationError as ce:
            errors.append(str(ce))

    # 8. Resend email delivery credentials, verified sender, display name, reply-to, and timeout validation
    resend_key = _get("RESEND_API_KEY")
    if not resend_key or not isinstance(resend_key, str) or not resend_key.strip():
        errors.append("RESEND_API_KEY must be set in production.")

    raw_sender = _get("RESEND_FROM_EMAIL")
    if raw_sender is None or (isinstance(raw_sender, str) and not has_crlf_or_control_chars(raw_sender) and not raw_sender.strip()):
        errors.append("RESEND_FROM_EMAIL must be set in production.")
    elif not is_valid_email_syntax(raw_sender):
        errors.append("RESEND_FROM_EMAIL must be a valid email address without CR/LF characters.")
    elif is_resend_sandbox_sender(raw_sender):
        errors.append(
            "Resend sandbox sender address (resend.dev, e.g. onboarding@resend.dev) "
            "is not permitted in production. Configure a verified sending domain."
        )

    raw_from_name = _get("RESEND_FROM_NAME")
    if raw_from_name is not None:
        try:
            validate_sender_display_name(raw_from_name, "RESEND_FROM_NAME")
        except ConfigurationError as ce:
            errors.append(str(ce))

    raw_reply_to = _get("RESEND_REPLY_TO")
    if raw_reply_to is not None:
        if not isinstance(raw_reply_to, str) or has_crlf_or_control_chars(raw_reply_to):
            errors.append("RESEND_REPLY_TO must be a valid email address without CR/LF characters.")
        elif raw_reply_to.strip() and not is_valid_email_syntax(raw_reply_to):
            errors.append("RESEND_REPLY_TO must be a valid email address without CR/LF characters.")

    try:
        parse_timeout_setting("RESEND_TIMEOUT", _get("RESEND_TIMEOUT"))
    except ConfigurationError as ce:
        errors.append(str(ce))

    if errors:
        raise ConfigurationError(
            "Production configuration validation failed:\n  - "
            + "\n  - ".join(errors)
        )


def _build_email_config_attributes() -> dict[str, Any]:
    """
    Resolves Resend email settings from the environment.
    Shared by both Config and _build_config_attributes() to keep email config consistent.
    """
    resend_timeout = parse_timeout_setting(
        "RESEND_TIMEOUT",
        os.getenv("RESEND_TIMEOUT"),
        default=DEFAULT_EMAIL_TIMEOUT_SECONDS,
        max_value=MAX_EMAIL_TIMEOUT_SECONDS,
    )
    return {
        "RESEND_API_KEY": os.getenv("RESEND_API_KEY"),
        "RESEND_FROM_EMAIL": os.getenv("RESEND_FROM_EMAIL"),
        "RESEND_FROM_NAME": os.getenv("RESEND_FROM_NAME"),
        "RESEND_REPLY_TO": os.getenv("RESEND_REPLY_TO"),
        "RESEND_TIMEOUT": resend_timeout,
    }


def _build_config_attributes(env_override: Optional[str] = None) -> dict[str, Any]:
    """
    Builds the dictionary of configuration attributes resolved from the environment.
    Avoids duplicated configuration-building logic between Config and get_config_for_env().
    """
    current_env = resolve_environment(env_override)
    is_testing = (current_env == "testing")
    is_dev = (current_env == "development")

    flask_secret = os.getenv("FLASK_SECRET_KEY") or os.getenv("SECRET_KEY")
    db_uri = os.getenv("DATABASE_URL") or os.getenv("SQLALCHEMY_DATABASE_URI")

    verification_expires = _parse_int_setting(
        "VERIFICATION_CODE_EXPIRES_MINUTES",
        default=15,
        min_value=1,
    )
    verification_attempts = _parse_int_setting(
        "VERIFICATION_CODE_MAX_ATTEMPTS",
        default=5,
        min_value=1,
    )

    cors_val = resolve_cors_origins_setting(current_env)

    attrs: dict[str, Any] = {
        "ACADEMIXHIVE_ENV": current_env,
        "DEBUG": is_dev,
        "TESTING": is_testing,
        "EXPOSE_ERROR_DETAILS": os.getenv("EXPOSE_ERROR_DETAILS", "").strip().lower() in ("true", "1"),
        "SECRET_KEY": flask_secret,
        "SQLALCHEMY_DATABASE_URI": db_uri,
        "JWT_SECRET_KEY": os.getenv("JWT_SECRET_KEY"),
        "JWT_ACCESS_TOKEN_EXPIRES": timedelta(hours=2),
        "REPORT_CARD_DOWNLOAD_TOKEN_EXPIRES": timedelta(minutes=15),
        "VERIFICATION_CODE_EXPIRES_MINUTES": verification_expires,
        "VERIFICATION_CODE_MAX_ATTEMPTS": verification_attempts,
        "SCRATCH_CARD_HMAC_SECRET": os.getenv("SCRATCH_CARD_HMAC_SECRET"),
        "CORS_ORIGINS": cors_val,
    }
    attrs.update(_build_email_config_attributes())
    return attrs


class Config:
    """
    Default application configuration class.
    Attributes reflect the active environment and environment variables.
    Direct consumers cannot silently see development settings when the environment is production.
    """
    ACADEMIXHIVE_ENV = resolve_environment()
    DEBUG = (ACADEMIXHIVE_ENV == "development")
    TESTING = (ACADEMIXHIVE_ENV == "testing")
    EXPOSE_ERROR_DETAILS = os.getenv("EXPOSE_ERROR_DETAILS", "").strip().lower() in ("true", "1")

    SECRET_KEY = os.getenv("FLASK_SECRET_KEY") or os.getenv("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL") or os.getenv("SQLALCHEMY_DATABASE_URI")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=2)
    REPORT_CARD_DOWNLOAD_TOKEN_EXPIRES = timedelta(minutes=15)

    VERIFICATION_CODE_EXPIRES_MINUTES = _parse_int_setting(
        "VERIFICATION_CODE_EXPIRES_MINUTES",
        default=15,
        min_value=1,
    )
    VERIFICATION_CODE_MAX_ATTEMPTS = _parse_int_setting(
        "VERIFICATION_CODE_MAX_ATTEMPTS",
        default=5,
        min_value=1,
    )
    SCRATCH_CARD_HMAC_SECRET = os.getenv("SCRATCH_CARD_HMAC_SECRET")

    DEFAULT_CORS_ORIGINS = get_default_cors_origins(ACADEMIXHIVE_ENV)
    CORS_ORIGINS = resolve_cors_origins_setting(ACADEMIXHIVE_ENV)

    # Resolved using the same helper as get_config_for_env() so Config and
    # dynamically built configurations stay consistent at startup.
    _email_defaults = _build_email_config_attributes()
    RESEND_API_KEY = _email_defaults["RESEND_API_KEY"]
    RESEND_FROM_EMAIL = _email_defaults["RESEND_FROM_EMAIL"]
    RESEND_FROM_NAME = _email_defaults["RESEND_FROM_NAME"]
    RESEND_REPLY_TO = _email_defaults["RESEND_REPLY_TO"]
    RESEND_TIMEOUT = _email_defaults["RESEND_TIMEOUT"]
    del _email_defaults


def get_config_for_env(env_override: Optional[str] = None) -> type:
    """
    Dynamically creates and returns a Config class for the current or overridden ACADEMIXHIVE_ENV.
    Ensures fresh environment variable reads and validated settings when called.
    """
    attrs = _build_config_attributes(env_override)
    return type("ResolvedConfig", (Config,), attrs)
