"""
One-time CLI bootstrap script for initializing the single platform-level
SUPER_ADMIN account in the local development PostgreSQL database ('academix_db').

Safety & Policy:
    1. Strictly requires ACADEMIXHIVE_ENV=development (no implicit fallback).
    2. Strictly requires a PostgreSQL URL pointing to localhost/127.0.0.1/::1
       and database name 'academix_db', verified before create_app() and
       re-verified against runtime Flask/PostgreSQL state before any write.
    3. Verifies Alembic revision head matches 'c5d6e7f8a9b0'.
    4. Enforces initial-only bootstrap: refuses to run if any platform-level
       SUPER_ADMIN already exists, or if any SUPER_ADMIN scope/duplicate
       anomaly is present, serializing concurrent runs via pg_advisory_xact_lock.
    5. Prompts interactively for passwords via getpass without CLI password flags
       and never logs connection strings, passwords, or password hashes.

Usage:
    Interactive mode:
        python scripts/bootstrap_super_admin.py

    With non-sensitive metadata flags (password is always prompted securely):
        python scripts/bootstrap_super_admin.py --full-name "Platform Admin" --email "superadmin@example.com"
        python scripts/bootstrap_super_admin.py --full-name "Platform Admin" --email "superadmin@example.com" --phone "+2348000000000"
"""

import argparse
import getpass
import ipaddress
import os
import re
import sys
from typing import Dict, Optional, Tuple

from dotenv import load_dotenv
from flask import current_app
from sqlalchemy import func, text
from sqlalchemy.engine import make_url
from werkzeug.security import generate_password_hash

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.auth.authorization_service import AuthorizationService


EXPECTED_ENV = "development"
EXPECTED_DB_NAME = "academix_db"
EXPECTED_ALEMBIC_REVISION = "c5d6e7f8a9b0"
ALLOWED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SUPER_ADMIN_BOOTSTRAP_LOCK_KEY = 918273645


class BootstrapAbortError(RuntimeError):
    """Raised when environment, database target, or bootstrap policy checks fail."""


class BootstrapValidationError(ValueError):
    """Raised when operator input fails validation."""


def is_postgresql_driver(drivername: str) -> bool:
    """Returns True if the SQLAlchemy drivername represents PostgreSQL."""
    normalized = (drivername or "").strip().lower()
    return normalized in {"postgresql", "postgres"} or normalized.startswith("postgresql+")


def verify_environment_setting(raw_env: Optional[str]) -> str:
    """
    Requires ACADEMIXHIVE_ENV to be explicitly set to 'development'.
    Refuses missing, blank, legacy, or non-development values.
    """
    if raw_env is None or not str(raw_env).strip():
        raise BootstrapAbortError(
            "Safety Error: ACADEMIXHIVE_ENV is not set. "
            f"It must be explicitly set to '{EXPECTED_ENV}'."
        )

    cleaned = str(raw_env).strip().lower()
    if cleaned != EXPECTED_ENV:
        raise BootstrapAbortError(
            f"Safety Error: ACADEMIXHIVE_ENV is '{cleaned}'. "
            f"Refusing to run outside explicit '{EXPECTED_ENV}' mode."
        )

    return cleaned


def verify_database_url(db_uri: Optional[str]) -> Dict[str, str]:
    """
    Validates that the configured database URL points to PostgreSQL on a
    strictly local host with database name 'academix_db'.
    Never exposes credentials or raw connection strings in exceptions.
    """
    if not db_uri or not isinstance(db_uri, str) or not db_uri.strip():
        raise BootstrapAbortError(
            "Safety Error: Database URL is not configured "
            "(set DATABASE_URL or SQLALCHEMY_DATABASE_URI)."
        )

    try:
        parsed = make_url(db_uri.strip())
    except Exception as exc:
        raise BootstrapAbortError(
            f"Safety Error: Database URL could not be parsed ({type(exc).__name__})."
        ) from None

    driver = (parsed.drivername or "").strip()
    if not is_postgresql_driver(driver):
        raise BootstrapAbortError(
            f"Safety Error: Unsupported database driver '{driver}'. "
            "PostgreSQL is required."
        )

    host = (parsed.host or "").strip().strip("[]").lower()
    if not host or host not in ALLOWED_LOCAL_HOSTS:
        raise BootstrapAbortError(
            f"Safety Error: Refusing non-local database host '{host or '<empty>'}'. "
            "Only localhost, 127.0.0.1, or ::1 is permitted."
        )

    db_name = (parsed.database or "").strip()
    if db_name != EXPECTED_DB_NAME:
        raise BootstrapAbortError(
            f"Safety Error: Target database is '{db_name or '<empty>'}'. "
            f"Expected '{EXPECTED_DB_NAME}'."
        )

    return {
        "driver": driver,
        "host": host,
        "database": db_name,
    }


def verify_preflight_configuration() -> Dict[str, str]:
    """
    Loads local .env (without printing secrets) and validates environment and
    database URL before calling create_app() or prompting for passwords.
    """
    load_dotenv(os.path.join(PROJECT_ROOT, ".env"), override=False)

    env_name = verify_environment_setting(os.environ.get("ACADEMIXHIVE_ENV"))
    db_uri = os.environ.get("DATABASE_URL") or os.environ.get("SQLALCHEMY_DATABASE_URI")
    target = verify_database_url(db_uri)
    return {"env": env_name, **target}


def verify_runtime_configuration(flask_app) -> None:
    """
    Re-verifies effective Flask runtime configuration and live PostgreSQL
    connection identity after create_app() initializes.
    """
    runtime_env = flask_app.config.get("ACADEMIXHIVE_ENV")
    if runtime_env != EXPECTED_ENV:
        raise BootstrapAbortError(
            f"Safety Error: Runtime ACADEMIXHIVE_ENV is '{runtime_env}', "
            f"expected '{EXPECTED_ENV}'."
        )

    runtime_uri = flask_app.config.get("SQLALCHEMY_DATABASE_URI")
    verify_database_url(runtime_uri)

    dialect_name = (db.engine.dialect.name or "").strip().lower()
    if dialect_name != "postgresql":
        raise BootstrapAbortError(
            f"Safety Error: Connected SQLAlchemy dialect is '{dialect_name}', expected 'postgresql'."
        )

    row = db.session.execute(
        text("SELECT current_database(), inet_server_addr(), inet_server_port()")
    ).fetchone()
    if not row:
        raise BootstrapAbortError(
            "Safety Error: Failed to verify live PostgreSQL connection identity."
        )

    current_db, server_addr, _server_port = row[0], row[1], row[2]
    if current_db != EXPECTED_DB_NAME:
        raise BootstrapAbortError(
            f"Safety Error: Live database identity is '{current_db}', expected '{EXPECTED_DB_NAME}'."
        )

    if server_addr is None:
        raise BootstrapAbortError(
            "Safety Error: PostgreSQL inet_server_addr() returned NULL."
        )

    addr_text = str(server_addr).split("/", 1)[0].strip()
    try:
        server_ip = ipaddress.ip_address(addr_text)
    except ValueError:
        raise BootstrapAbortError(
            "Safety Error: PostgreSQL inet_server_addr() returned an invalid IP address."
        ) from None

    if not server_ip.is_loopback:
        raise BootstrapAbortError(
            f"Safety Error: PostgreSQL server address '{server_ip}' is not a loopback address."
        )


def verify_alembic_head() -> str:
    """Ensures the database schema matches the expected Alembic revision."""
    revisions = [
        row[0]
        for row in db.session.execute(text("SELECT version_num FROM alembic_version")).fetchall()
    ]
    if not revisions:
        raise BootstrapAbortError(
            "Safety Error: alembic_version table is empty. Run database migrations first."
        )
    if len(revisions) != 1:
        raise BootstrapAbortError(
            f"Safety Error: Expected 1 Alembic head revision, found {len(revisions)}."
        )
    if revisions[0] != EXPECTED_ALEMBIC_REVISION:
        raise BootstrapAbortError(
            f"Safety Error: Database Alembic revision is '{revisions[0]}', "
            f"expected '{EXPECTED_ALEMBIC_REVISION}'."
        )
    return revisions[0]


def validate_profile_inputs(
    full_name: str,
    email: str,
    phone: Optional[str] = None,
) -> Tuple[str, str, Optional[str]]:
    """Validates and normalizes full name, email, and optional phone."""
    if not isinstance(full_name, str) or not full_name.strip():
        raise BootstrapValidationError("Full name is required.")
    clean_name = full_name.strip()
    if len(clean_name) > 255:
        raise BootstrapValidationError("Full name must not exceed 255 characters.")

    if not isinstance(email, str) or not email.strip():
        raise BootstrapValidationError("Email address is required.")
    normalized_email = email.strip().lower()
    if len(normalized_email) > 255 or not EMAIL_REGEX.match(normalized_email):
        raise BootstrapValidationError("A valid email address is required.")

    clean_phone: Optional[str] = None
    if phone is not None:
        if not isinstance(phone, str):
            raise BootstrapValidationError("Phone number must be a string.")
        stripped_phone = phone.strip()
        if stripped_phone:
            if len(stripped_phone) > 30:
                raise BootstrapValidationError("Phone number must not exceed 30 characters.")
            clean_phone = stripped_phone

    return clean_name, normalized_email, clean_phone


def validate_password(password: str, confirm_password: Optional[str] = None) -> str:
    """
    Validates raw password against AuthService length and whitespace rules
    without stripping or altering the password value itself.
    """
    if not isinstance(password, str) or not password or not password.strip():
        raise BootstrapValidationError("Password is required and cannot be blank or whitespace only.")

    if len(password) < AuthService.MIN_PASSWORD_LENGTH:
        raise BootstrapValidationError(
            f"Password must be at least {AuthService.MIN_PASSWORD_LENGTH} characters long."
        )

    if confirm_password is not None and password != confirm_password:
        raise BootstrapValidationError("Passwords do not match.")

    return password


def resolve_super_admin_role() -> Role:
    """Resolves the seeded SUPER_ADMIN role without creating or mutating roles."""
    roles = Role.query.filter_by(name=AuthorizationService.SUPER_ADMIN_ROLE).all()
    if len(roles) == 0:
        raise BootstrapAbortError(
            f"Refused: System role '{AuthorizationService.SUPER_ADMIN_ROLE}' does not exist. "
            "Ensure seed migrations have been applied."
        )
    if len(roles) > 1:
        raise BootstrapAbortError(
            f"Anomaly Error: Expected 1 '{AuthorizationService.SUPER_ADMIN_ROLE}' role record, "
            f"found {len(roles)}."
        )
    return roles[0]


def ensure_no_existing_super_admin(super_admin_role: Role) -> None:
    """
    Verifies database preconditions for initial platform SUPER_ADMIN bootstrap:
    - Rejects any school-scoped SUPER_ADMIN role assignments.
    - Rejects duplicate platform-level SUPER_ADMIN UserRole rows.
    - Rejects any SUPER_ADMIN user with non-NULL school_id or inactive status.
    - Refuses bootstrap if one or more platform-level SUPER_ADMIN accounts exist.
    """
    all_assignments = (
        UserRole.query.filter(UserRole.role_id == super_admin_role.id)
        .order_by(UserRole.id.asc())
        .all()
    )

    if not all_assignments:
        return

    scoped_assignments = [ur for ur in all_assignments if ur.school_id is not None]
    if scoped_assignments:
        raise BootstrapAbortError(
            f"Administrative Data Anomaly: Found {len(scoped_assignments)} school-scoped "
            "SUPER_ADMIN role assignment(s) (UserRole.school_id IS NOT NULL). "
            "Aborting without changes."
        )

    seen_user_ids = set()
    duplicate_user_ids = set()
    for ur in all_assignments:
        if ur.user_id in seen_user_ids:
            duplicate_user_ids.add(ur.user_id)
        seen_user_ids.add(ur.user_id)

    if duplicate_user_ids:
        dup_list = ", ".join(str(uid) for uid in sorted(duplicate_user_ids))
        raise BootstrapAbortError(
            "Administrative Data Anomaly: Duplicate platform-level SUPER_ADMIN "
            f"role assignments exist for user ID(s): {dup_list}. Aborting without changes."
        )

    mismatched_scope_ids = []
    inactive_admin_ids = []
    active_platform_admin_ids = []

    for ur in all_assignments:
        user = db.session.get(User, ur.user_id)
        if not user:
            raise BootstrapAbortError(
                f"Administrative Data Anomaly: Orphaned SUPER_ADMIN UserRole (id={ur.id}) "
                "references a missing user. Aborting without changes."
            )
        if user.school_id is not None:
            mismatched_scope_ids.append(user.id)
            continue
        if user.is_active:
            active_platform_admin_ids.append(user.id)
        else:
            inactive_admin_ids.append(user.id)

    if mismatched_scope_ids:
        id_list = ", ".join(str(uid) for uid in sorted(mismatched_scope_ids))
        raise BootstrapAbortError(
            "Administrative Data Anomaly: SUPER_ADMIN UserRole has school_id IS NULL, "
            f"but User.school_id IS NOT NULL for user ID(s): {id_list}. Aborting without changes."
        )

    if inactive_admin_ids:
        id_list = ", ".join(str(uid) for uid in sorted(inactive_admin_ids))
        raise BootstrapAbortError(
            f"Refused: Found inactive platform-level SUPER_ADMIN user ID(s): {id_list}. "
            "Resolve existing administrator status manually instead of bootstrapping another."
        )

    if len(active_platform_admin_ids) == 1:
        raise BootstrapAbortError(
            "Refused: A platform-level SUPER_ADMIN account already exists "
            f"(User ID: {active_platform_admin_ids[0]}). Initial bootstrap skipped without changes."
        )

    if len(active_platform_admin_ids) > 1:
        id_list = ", ".join(str(uid) for uid in sorted(active_platform_admin_ids))
        raise BootstrapAbortError(
            f"Administrative Data Anomaly: Found {len(active_platform_admin_ids)} active "
            f"platform-level SUPER_ADMIN accounts (User IDs: {id_list}). "
            "Aborting without changes."
        )


def acquire_bootstrap_lock() -> None:
    """
    Starts a fresh READ COMMITTED transaction on PostgreSQL and acquires
    a transaction-scoped advisory lock before any existence checks execute.
    Fails closed on any non-PostgreSQL dialect.
    """
    dialect_name = (db.engine.dialect.name or "").strip().lower()
    if dialect_name != "postgresql":
        raise BootstrapAbortError(
            f"Safety Error: Advisory locking requires PostgreSQL, found dialect '{dialect_name or '<empty>'}'."
        )

    db.session.rollback()
    db.session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
    db.session.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": SUPER_ADMIN_BOOTSTRAP_LOCK_KEY},
    )


def bootstrap_super_admin(
    full_name: str,
    email: str,
    password: str,
    phone: Optional[str] = None,
) -> Dict[str, object]:
    """
    Creates the initial platform-level SUPER_ADMIN User and UserRole
    atomically inside a serialized database transaction.

    Raises BootstrapValidationError on invalid inputs, BootstrapAbortError on
    policy/schema/safety failures, or sanitized RuntimeError on DB errors.
    """
    clean_name, normalized_email, clean_phone = validate_profile_inputs(
        full_name=full_name,
        email=email,
        phone=phone,
    )
    validated_password = validate_password(password)

    try:
        acquire_bootstrap_lock()

        verify_runtime_configuration(current_app)
        verify_alembic_head()
        super_admin_role = resolve_super_admin_role()
        ensure_no_existing_super_admin(super_admin_role)

        existing_user = User.query.filter(
            func.lower(func.trim(User.email)) == normalized_email
        ).first()
        if existing_user:
            raise BootstrapAbortError(
                f"Refused: A user account with email '{normalized_email}' already exists "
                f"(User ID: {existing_user.id}). Existing accounts are never modified or elevated."
            )

        password_hash = generate_password_hash(validated_password)

        user = User(
            school_id=None,
            full_name=clean_name,
            email=normalized_email,
            phone=clean_phone,
            password_hash=password_hash,
            is_active=True,
            must_change_password=False,
        )
        db.session.add(user)
        db.session.flush()

        user_role = UserRole(
            user_id=user.id,
            role_id=super_admin_role.id,
            school_id=None,
        )
        db.session.add(user_role)
        db.session.commit()

        return {
            "user_id": user.id,
            "email": user.email,
            "role": super_admin_role.name,
            "school_id": user.school_id,
            "role_school_id": user_role.school_id,
            "is_active": user.is_active,
            "must_change_password": user.must_change_password,
        }
    except (BootstrapValidationError, BootstrapAbortError):
        db.session.rollback()
        raise
    except Exception as exc:
        db.session.rollback()
        raise RuntimeError(
            f"Database Error: Failed to bootstrap platform SUPER_ADMIN ({type(exc).__name__})."
        ) from None


def cleanup_database_resources() -> None:
    """Safely rolls back, closes, removes sessions, and disposes engine pools."""
    cleanup_errors = []
    for label, fn in (
        ("db.session.rollback()", db.session.rollback),
        ("db.session.close()", db.session.close),
        ("db.session.remove()", db.session.remove),
        ("db.engine.dispose()", db.engine.dispose),
    ):
        try:
            fn()
        except Exception as exc:
            cleanup_errors.append(f"{label} failed ({type(exc).__name__})")

    if cleanup_errors:
        print(
            "Warning: Database cleanup issues: " + "; ".join(cleanup_errors),
            file=sys.stderr,
        )


def prompt_missing_inputs(args: argparse.Namespace) -> Tuple[str, str, Optional[str], str]:
    """Prompts interactively for missing metadata and always prompts password via getpass."""
    full_name = args.full_name
    email = args.email
    phone = args.phone

    if not full_name:
        full_name = input("Enter full name: ")

    if not email:
        email = input("Enter email: ")

    if phone is None and sys.stdin.isatty():
        entered_phone = input("Enter phone number (optional, press Enter to skip): ")
        phone = entered_phone if entered_phone.strip() else None

    clean_name, normalized_email, clean_phone = validate_profile_inputs(
        full_name=full_name,
        email=email,
        phone=phone,
    )

    password = getpass.getpass("Enter password (min 6 characters): ")
    validate_password(password)
    confirm = getpass.getpass("Confirm password: ")
    validate_password(password, confirm)

    return clean_name, normalized_email, clean_phone, password


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Bootstrap initial platform-level SUPER_ADMIN account in local academix_db.",
    )
    parser.add_argument(
        "--full-name",
        type=str,
        help="Full name of the platform super administrator.",
    )
    parser.add_argument(
        "--email",
        type=str,
        help="Email address of the platform super administrator.",
    )
    parser.add_argument(
        "--phone",
        type=str,
        default=None,
        help="Optional contact phone number.",
    )

    args = parser.parse_args()

    try:
        preflight = verify_preflight_configuration()
    except BootstrapAbortError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    try:
        app = create_app()
    except Exception as exc:
        print(
            f"Error: Failed to initialize AcademixHive application ({type(exc).__name__}).",
            file=sys.stderr,
        )
        return 1

    with app.app_context():
        try:
            verify_runtime_configuration(app)
            verify_alembic_head()
            role = resolve_super_admin_role()
            ensure_no_existing_super_admin(role)
            db.session.rollback()
        except BootstrapAbortError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            cleanup_database_resources()
            return 1
        except Exception as exc:
            print(
                f"Error: Runtime verification failed ({type(exc).__name__}).",
                file=sys.stderr,
            )
            cleanup_database_resources()
            return 1

        try:
            clean_name, normalized_email, clean_phone, password = prompt_missing_inputs(args)
        except (KeyboardInterrupt, EOFError):
            print("\nOperation cancelled.", file=sys.stderr)
            cleanup_database_resources()
            return 1
        except BootstrapValidationError as exc:
            print(f"Validation Error: {exc}", file=sys.stderr)
            cleanup_database_resources()
            return 1

        try:
            result = bootstrap_super_admin(
                full_name=clean_name,
                email=normalized_email,
                password=password,
                phone=clean_phone,
            )
        except BootstrapValidationError as exc:
            print(f"Validation Error: {exc}", file=sys.stderr)
            return 1
        except BootstrapAbortError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        finally:
            cleanup_database_resources()

    print("\n" + "=" * 60)
    print("SUCCESS: Platform-Level SUPER_ADMIN Account Created")
    print("=" * 60)
    print(f"Target Environment : {preflight['env']}")
    print(f"Target Database    : {preflight['database']} ({preflight['host']})")
    print(f"User ID            : {result['user_id']}")
    print(f"Email              : {result['email']}")
    print(f"Role               : {result['role']} (Platform Level)")
    print(f"User School ID     : {result['school_id']} (NULL)")
    print(f"Role School ID     : {result['role_school_id']} (NULL)")
    print(f"Active             : {result['is_active']}")
    print(f"Must Change Pass   : {result['must_change_password']}")
    print("=" * 60 + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
