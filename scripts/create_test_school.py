"""
CLI script for creating the single dedicated test school in the canonical
local PostgreSQL development database ('academix_db') owned by the verified
platform-level SUPER_ADMIN (User ID: 1).

Safety & Policy:
    1. Strictly requires ACADEMIXHIVE_ENV=development (no implicit fallback).
    2. Strictly requires PostgreSQL targeting localhost/127.0.0.1/::1 and
       database name 'academix_db', verified before create_app() and re-verified
       at runtime via current_database() and loopback inet_server_addr().
    3. Verifies Alembic revision head equals 'c5d6e7f8a9b0'.
    4. Verifies strictly one platform-level SUPER_ADMIN exists with User.id=1,
       email='elechiandrewchigaemezu@gmail.com', is_active=True,
       User.school_id=NULL, and one SUPER_ADMIN UserRole with school_id=NULL.
    5. Fails closed under READ COMMITTED + PostgreSQL pg_advisory_xact_lock.
    6. Enforces strict non-mutating idempotency without silent ownership transfer.
"""

import ipaddress
import os
import sys
from typing import Any, Dict, Optional, Tuple

from dotenv import load_dotenv
from flask import current_app
from sqlalchemy import func, text
from sqlalchemy.engine import make_url

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService


EXPECTED_ENV = "development"
EXPECTED_DB_NAME = "academix_db"
EXPECTED_ALEMBIC_REVISION = "c5d6e7f8a9b0"
DEFAULT_POSTGRES_PORT = 5432
ALLOWED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
TEST_SCHOOL_LOCK_KEY = 918273646

EXPECTED_SUPER_ADMIN_ID = 1
EXPECTED_SUPER_ADMIN_EMAIL = "elechiandrewchigaemezu@gmail.com"

TEST_SCHOOL_NAME = "AcademixHive Feature Test School"
TEST_SCHOOL_EMAIL = "feature-test-school@academixhive.test"
TEST_SCHOOL_PHONE = "+2348000000001"
TEST_SCHOOL_ADDRESS = "12 Innovation Drive, Tech Hub, Lagos"


class TestSchoolAbortError(RuntimeError):
    """Raised when safety, precondition, ownership, or ambiguity checks fail."""


def is_postgresql_driver(drivername: str) -> bool:
    """Returns True if the SQLAlchemy drivername represents PostgreSQL."""
    normalized = (drivername or "").strip().lower()
    return normalized in {"postgresql", "postgres"} or normalized.startswith("postgresql+")


def verify_environment_setting(raw_env: Optional[str]) -> str:
    """Requires ACADEMIXHIVE_ENV to be explicitly set to 'development'."""
    if raw_env is None or not str(raw_env).strip():
        raise TestSchoolAbortError(
            "Safety Error: ACADEMIXHIVE_ENV is not set. "
            f"It must be explicitly set to '{EXPECTED_ENV}'."
        )

    cleaned = str(raw_env).strip().lower()
    if cleaned != EXPECTED_ENV:
        raise TestSchoolAbortError(
            f"Safety Error: ACADEMIXHIVE_ENV is '{cleaned}'. "
            f"Refusing to run outside explicit '{EXPECTED_ENV}' mode."
        )

    return cleaned


def verify_database_url(db_uri: Optional[str]) -> Dict[str, Any]:
    """
    Validates that the configured database URL points to PostgreSQL on a
    strictly local loopback host with database name 'academix_db', and
    resolves the effective TCP port (defaulting to 5432 when omitted).
    Never leaks URLs or credentials in error messages.
    """
    if not db_uri or not isinstance(db_uri, str) or not db_uri.strip():
        raise TestSchoolAbortError(
            "Safety Error: Database URL is not configured "
            "(set DATABASE_URL or SQLALCHEMY_DATABASE_URI)."
        )

    try:
        parsed = make_url(db_uri.strip())
    except Exception as exc:
        raise TestSchoolAbortError(
            f"Safety Error: Database URL could not be parsed ({type(exc).__name__})."
        ) from None

    driver = (parsed.drivername or "").strip()
    if not is_postgresql_driver(driver):
        raise TestSchoolAbortError(
            f"Safety Error: Unsupported database driver '{driver}'. PostgreSQL is required."
        )

    host = (parsed.host or "").strip().strip("[]").lower()
    if not host or host not in ALLOWED_LOCAL_HOSTS:
        raise TestSchoolAbortError(
            f"Safety Error: Refusing non-local database host '{host or '<empty>'}'. "
            "Only localhost, 127.0.0.1, or ::1 is permitted."
        )

    effective_port = parsed.port if parsed.port is not None else DEFAULT_POSTGRES_PORT
    if (
        isinstance(effective_port, bool)
        or not isinstance(effective_port, int)
        or not (1 <= effective_port <= 65535)
    ):
        raise TestSchoolAbortError(
            f"Safety Error: Invalid database port '{effective_port}'."
        )

    db_name = (parsed.database or "").strip()
    if db_name != EXPECTED_DB_NAME:
        raise TestSchoolAbortError(
            f"Safety Error: Target database is '{db_name or '<empty>'}'. "
            f"Expected '{EXPECTED_DB_NAME}'."
        )

    return {
        "driver": driver,
        "host": host,
        "port": effective_port,
        "database": db_name,
    }


def verify_preflight_configuration() -> Dict[str, Any]:
    """Loads local .env without exposing secrets and validates environment and DB target."""
    load_dotenv(os.path.join(PROJECT_ROOT, ".env"), override=False)

    env_name = verify_environment_setting(os.environ.get("ACADEMIXHIVE_ENV"))
    db_uri = os.environ.get("DATABASE_URL") or os.environ.get("SQLALCHEMY_DATABASE_URI")
    target = verify_database_url(db_uri)
    return {"env": env_name, **target}


def verify_runtime_configuration(
    flask_app,
    preflight: Optional[Dict[str, Any]] = None,
) -> None:
    """Re-verifies effective Flask runtime config and live PostgreSQL server identity."""
    runtime_env = flask_app.config.get("ACADEMIXHIVE_ENV")
    if runtime_env != EXPECTED_ENV:
        raise TestSchoolAbortError(
            f"Safety Error: Runtime ACADEMIXHIVE_ENV is '{runtime_env}', "
            f"expected '{EXPECTED_ENV}'."
        )

    runtime_target = verify_database_url(flask_app.config.get("SQLALCHEMY_DATABASE_URI"))

    if preflight is not None:
        if runtime_env != preflight.get("env"):
            raise TestSchoolAbortError(
                "Safety Error: Runtime environment does not match preflight environment."
            )
        for field in ("driver", "host", "port", "database"):
            if runtime_target.get(field) != preflight.get(field):
                raise TestSchoolAbortError(
                    f"Safety Error: Runtime database {field} '{runtime_target.get(field)}' "
                    f"does not match preflight target '{preflight.get(field)}'."
                )

    dialect_name = (db.engine.dialect.name or "").strip().lower()
    if dialect_name != "postgresql":
        raise TestSchoolAbortError(
            f"Safety Error: Connected SQLAlchemy dialect is '{dialect_name}', expected 'postgresql'."
        )

    row = db.session.execute(
        text("SELECT current_database(), inet_server_addr(), inet_server_port()")
    ).fetchone()
    if not row:
        raise TestSchoolAbortError(
            "Safety Error: Failed to verify live PostgreSQL connection identity."
        )

    current_db, server_addr, server_port = row[0], row[1], row[2]
    if current_db != EXPECTED_DB_NAME:
        raise TestSchoolAbortError(
            f"Safety Error: Live database identity is '{current_db}', expected '{EXPECTED_DB_NAME}'."
        )

    if server_addr is None:
        raise TestSchoolAbortError(
            "Safety Error: PostgreSQL inet_server_addr() returned NULL."
        )

    addr_text = str(server_addr).split("/", 1)[0].strip()
    try:
        server_ip = ipaddress.ip_address(addr_text)
    except ValueError:
        raise TestSchoolAbortError(
            "Safety Error: PostgreSQL inet_server_addr() returned an invalid IP address."
        ) from None

    if not server_ip.is_loopback:
        raise TestSchoolAbortError(
            f"Safety Error: PostgreSQL server address '{server_ip}' is not a loopback address."
        )

    if server_port is None:
        raise TestSchoolAbortError(
            "Safety Error: PostgreSQL inet_server_port() returned NULL."
        )

    try:
        live_port = int(server_port)
    except (TypeError, ValueError):
        raise TestSchoolAbortError(
            "Safety Error: PostgreSQL inet_server_port() returned a non-integer port."
        ) from None

    if live_port != runtime_target["port"]:
        raise TestSchoolAbortError(
            f"Safety Error: Live PostgreSQL server port {live_port} does not match "
            f"expected configured port {runtime_target['port']}."
        )


def verify_alembic_head() -> str:
    """Ensures the database schema is at expected Alembic head revision."""
    revisions = [
        row[0]
        for row in db.session.execute(text("SELECT version_num FROM alembic_version")).fetchall()
    ]
    if not revisions:
        raise TestSchoolAbortError(
            "Safety Error: alembic_version table is empty. Run database migrations first."
        )
    if len(revisions) != 1:
        raise TestSchoolAbortError(
            f"Safety Error: Expected 1 Alembic head revision, found {len(revisions)}."
        )
    if revisions[0] != EXPECTED_ALEMBIC_REVISION:
        raise TestSchoolAbortError(
            f"Safety Error: Database Alembic revision is '{revisions[0]}', "
            f"expected '{EXPECTED_ALEMBIC_REVISION}'."
        )
    return revisions[0]


def acquire_test_school_lock() -> None:
    """
    Starts a fresh READ COMMITTED transaction on PostgreSQL and acquires
    a transaction-scoped advisory lock before performing checks or writes.
    Fails closed on any non-PostgreSQL dialect.
    """
    dialect_name = (db.engine.dialect.name or "").strip().lower()
    if dialect_name != "postgresql":
        raise TestSchoolAbortError(
            f"Safety Error: Advisory locking requires PostgreSQL, found dialect '{dialect_name or '<empty>'}'."
        )

    db.session.rollback()
    db.session.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
    db.session.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": TEST_SCHOOL_LOCK_KEY},
    )


def resolve_verified_super_admin() -> User:
    """
    Verifies and returns the single expected platform-level SUPER_ADMIN account.
    Never creates, modifies, or falls back to school-scoped or arbitrary accounts.
    """
    roles = Role.query.filter_by(name=AuthorizationService.SUPER_ADMIN_ROLE).all()
    if len(roles) == 0:
        raise TestSchoolAbortError(
            f"Precondition Error: System role '{AuthorizationService.SUPER_ADMIN_ROLE}' not found."
        )
    if len(roles) > 1:
        raise TestSchoolAbortError(
            f"Anomaly Error: Expected 1 '{AuthorizationService.SUPER_ADMIN_ROLE}' role record, "
            f"found {len(roles)}."
        )
    super_admin_role = roles[0]

    sa_assignments = (
        UserRole.query.filter(UserRole.role_id == super_admin_role.id)
        .order_by(UserRole.id.asc())
        .all()
    )
    if not sa_assignments:
        raise TestSchoolAbortError(
            "Precondition Error: No SUPER_ADMIN role assignment exists in the database."
        )

    scoped = [ur for ur in sa_assignments if ur.school_id is not None]
    if scoped:
        raise TestSchoolAbortError(
            f"Anomaly Error: Found {len(scoped)} school-scoped SUPER_ADMIN role assignment(s) "
            "(UserRole.school_id IS NOT NULL)."
        )

    if len(sa_assignments) != 1:
        raise TestSchoolAbortError(
            f"Anomaly Error: Expected exactly 1 SUPER_ADMIN role assignment, found {len(sa_assignments)}."
        )

    sa_assignment = sa_assignments[0]
    user = db.session.get(User, sa_assignment.user_id)
    if not user:
        raise TestSchoolAbortError(
            f"Anomaly Error: SUPER_ADMIN UserRole (id={sa_assignment.id}) references a missing user."
        )

    if user.id != EXPECTED_SUPER_ADMIN_ID:
        raise TestSchoolAbortError(
            f"Precondition Error: Expected SUPER_ADMIN User ID {EXPECTED_SUPER_ADMIN_ID}, "
            f"found User ID {user.id}."
        )

    normalized_email = (user.email or "").strip().lower()
    if normalized_email != EXPECTED_SUPER_ADMIN_EMAIL:
        raise TestSchoolAbortError(
            "Precondition Error: Platform SUPER_ADMIN email does not match expected administrator."
        )

    if not user.is_active:
        raise TestSchoolAbortError(
            f"Precondition Error: SUPER_ADMIN user (id={user.id}) is not active."
        )

    if user.school_id is not None:
        raise TestSchoolAbortError(
            f"Anomaly Error: SUPER_ADMIN user (id={user.id}) has non-NULL school_id ({user.school_id})."
        )

    all_user_roles = (
        UserRole.query.filter(UserRole.user_id == user.id)
        .order_by(UserRole.id.asc())
        .all()
    )
    if len(all_user_roles) != 1 or all_user_roles[0].id != sa_assignment.id:
        raise TestSchoolAbortError(
            f"Anomaly Error: Expected exactly 1 role assignment for SUPER_ADMIN user (id={user.id}), "
            f"found {len(all_user_roles)}."
        )

    return user


def resolve_or_create_test_school(super_admin: User) -> Tuple[School, str]:
    """
    Executes strict idempotent lookup or creation for the dedicated test school:
      - Case A: Neither email nor name matches -> create School owned by super_admin.
      - Case B: Both email and name match the same School with owner_id == super_admin.id -> return existing (no updates).
      - Case C: Matching School has a different owner_id -> abort.
      - Case D: Email and name match two different School records -> abort.
      - Case E: Only one of email/name matches an existing School -> abort.
    """
    target_email = TEST_SCHOOL_EMAIL.strip().lower()
    target_name_ci = TEST_SCHOOL_NAME.strip().lower()

    email_matches = (
        School.query.filter(func.lower(func.trim(School.email)) == target_email)
        .order_by(School.id.asc())
        .all()
    )
    name_matches = (
        School.query.filter(func.lower(func.trim(School.name)) == target_name_ci)
        .order_by(School.id.asc())
        .all()
    )

    if len(email_matches) > 1:
        ids = ", ".join(str(s.id) for s in email_matches)
        raise TestSchoolAbortError(
            f"Anomaly Error: Multiple School records matched target email (IDs: {ids})."
        )

    if len(name_matches) > 1:
        ids = ", ".join(str(s.id) for s in name_matches)
        raise TestSchoolAbortError(
            f"Anomaly Error: Multiple School records matched target name (IDs: {ids})."
        )

    email_match = email_matches[0] if email_matches else None
    name_match = name_matches[0] if name_matches else None

    if email_match is None and name_match is None:
        # Case A: Clean creation
        school = School(
            name=TEST_SCHOOL_NAME,
            email=target_email,
            phone=TEST_SCHOOL_PHONE,
            address=TEST_SCHOOL_ADDRESS,
            is_active=True,
            owner_id=super_admin.id,
            access_code_id=None,
        )
        db.session.add(school)
        db.session.commit()
        return school, "Created new"

    if email_match is not None and name_match is not None and email_match.id != name_match.id:
        # Case D: Email and name point to different records
        raise TestSchoolAbortError(
            f"Conflict Error: Target email matches School ID {email_match.id}, "
            f"while target name matches School ID {name_match.id}. Aborting without changes."
        )

    if (email_match is not None) != (name_match is not None):
        # Case E: Only one identifier matched
        matched = email_match or name_match
        matched_by = "email" if email_match is not None else "name"
        raise TestSchoolAbortError(
            f"Conflict Error: Only target {matched_by} matched existing School ID {matched.id}. "
            "Refusing to adopt or overwrite existing record."
        )

    # Same single School matched both email and name
    existing = email_match
    if existing.owner_id != super_admin.id:
        # Case C: Ownership mismatch
        raise TestSchoolAbortError(
            f"Ownership Error: Matching School ID {existing.id} belongs to owner_id={existing.owner_id}, "
            f"expected owner_id={super_admin.id}. Automatic ownership transfer is forbidden."
        )

    # Case B: Exact match with verified owner — return untouched under held advisory lock
    return existing, "Found existing"


def run_create_test_school(
    preflight: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Runs runtime checks, SUPER_ADMIN verification, and idempotent test school
    creation within a serialized PostgreSQL transaction.
    """
    try:
        acquire_test_school_lock()
        verify_runtime_configuration(current_app, preflight=preflight)
        verify_alembic_head()

        super_admin = resolve_verified_super_admin()
        school, action = resolve_or_create_test_school(super_admin)

        return {
            "action": action,
            "school_id": school.id,
            "name": school.name,
            "email": school.email,
            "phone": school.phone,
            "address": school.address,
            "is_active": school.is_active,
            "owner_id": school.owner_id,
            "access_code_id": school.access_code_id,
            "owner_school_id": super_admin.school_id,
        }
    except TestSchoolAbortError:
        db.session.rollback()
        raise
    except Exception as exc:
        db.session.rollback()
        raise RuntimeError(
            f"Database Error: Failed during test school operation ({type(exc).__name__})."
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


def main() -> int:
    try:
        preflight = verify_preflight_configuration()
    except TestSchoolAbortError as exc:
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
            result = run_create_test_school(preflight=preflight)
        except TestSchoolAbortError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        finally:
            cleanup_database_resources()

    print("\n" + "=" * 60)
    print(f"SUCCESS: {result['action']} Test School")
    print("=" * 60)
    print(f"Target Environment : {preflight['env']}")
    print(f"Target Database    : {preflight['database']} ({preflight['host']})")
    print(f"School ID          : {result['school_id']}")
    print(f"Name               : {result['name']}")
    print(f"Email              : {result['email']}")
    print(f"Phone              : {result['phone']}")
    print(f"Address            : {result['address']}")
    print(f"Is Active          : {result['is_active']}")
    print(f"Owner ID           : {result['owner_id']}")
    print(f"Owner School ID    : {result['owner_school_id']} (NULL)")
    print(f"Access Code ID     : {result['access_code_id']}")
    print("=" * 60 + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
