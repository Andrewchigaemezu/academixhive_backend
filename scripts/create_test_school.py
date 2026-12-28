"""
CLI script for creating exactly one dedicated test school in the local PostgreSQL
development database (donec_dev) associated with the current active SUPER_ADMIN.

Ensures:
1. Database target is verified as local 'donec_dev'.
2. Uses the existing SUPER_ADMIN account without mutating role or setting school_id.
3. Associates the school via the authoritative School.owner_id relationship.
4. Strictly creates only the School record.
5. Idempotent: re-running finds and returns the existing test school.
"""

import os
import sys
from urllib.parse import urlparse

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import func
from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService


TEST_SCHOOL_NAME = "AcademixHive Feature Test School"
TEST_SCHOOL_EMAIL = "feature-test-school@academixhive.test"
TEST_SCHOOL_PHONE = "+2348000000001"
TEST_SCHOOL_ADDRESS = "12 Innovation Drive, Tech Hub, Lagos"


def verify_database_target(db_uri: str) -> None:
    """Refuses execution if target is not the local development database."""
    if not db_uri:
        raise RuntimeError("Safety Error: SQLALCHEMY_DATABASE_URI is not set.")

    parsed = urlparse(db_uri)
    db_name = parsed.path.lstrip("/")
    hostname = parsed.hostname or ""

    if db_name != "donec_dev":
        raise RuntimeError(
            f"Safety Error: Refusing to run on database '{db_name}'. Expected 'donec_dev'."
        )

    allowed_dev_hosts = {"localhost", "127.0.0.1", "::1"}
    if hostname.lower() not in allowed_dev_hosts:
        raise RuntimeError(
            f"Safety Error: Refusing to run on non-local host '{hostname}'. Expected local host."
        )


def resolve_current_super_admin() -> User:
    """Finds the current active SUPER_ADMIN account in donec_dev."""
    super_admin_role = Role.query.filter_by(
        name=AuthorizationService.SUPER_ADMIN_ROLE
    ).first()
    if not super_admin_role:
        raise RuntimeError(
            f"System role '{AuthorizationService.SUPER_ADMIN_ROLE}' not found in database."
        )

    # Find UserRole entries for SUPER_ADMIN with school_id IS NULL
    super_admin_user_roles = (
        UserRole.query.filter(
            UserRole.role_id == super_admin_role.id,
            UserRole.school_id.is_(None),
        )
        .all()
    )

    if not super_admin_user_roles:
        # Fallback to any user having the role
        super_admin_user_roles = UserRole.query.filter_by(role_id=super_admin_role.id).all()

    if not super_admin_user_roles:
        raise RuntimeError("No SUPER_ADMIN user found in the database.")

    # Find the active user
    active_super_admins = []
    for ur in super_admin_user_roles:
        user = db.session.get(User, ur.user_id)
        if user and user.is_active:
            active_super_admins.append(user)

    if not active_super_admins:
        raise RuntimeError("No active SUPER_ADMIN user account found.")

    return active_super_admins[0]


def main():
    app = create_app()
    with app.app_context():
        try:
            db_uri = app.config.get("SQLALCHEMY_DATABASE_URI") or ""
            verify_database_target(db_uri)

            super_admin = resolve_current_super_admin()

            # Idempotency check: look up existing school by email or name
            existing_school = School.query.filter(
                (func.lower(func.trim(School.email)) == TEST_SCHOOL_EMAIL.lower())
                | (School.name == TEST_SCHOOL_NAME)
            ).first()

            if existing_school:
                if existing_school.owner_id != super_admin.id:
                    existing_school.owner_id = super_admin.id
                    db.session.commit()
                school = existing_school
                action = "Found existing"
            else:
                school = School(
                    name=TEST_SCHOOL_NAME,
                    email=TEST_SCHOOL_EMAIL,
                    phone=TEST_SCHOOL_PHONE,
                    address=TEST_SCHOOL_ADDRESS,
                    is_active=True,
                    owner_id=super_admin.id,
                    access_code_id=None,
                )
                db.session.add(school)
                db.session.commit()
                action = "Created new"

            print(f"SUCCESS: {action} test school.")
            print(f"School ID: {school.id}")
            print(f"Name: {school.name}")
            print(f"Email: {school.email}")
            print(f"Phone: {school.phone}")
            print(f"Address: {school.address}")
            print(f"Is Active: {school.is_active}")
            print(f"Owner ID (SUPER_ADMIN): {school.owner_id}")
            if school.owner:
                print(f"Owner Name: {school.owner.full_name}")
                print(f"Owner Email: {school.owner.email}")
                print(f"Owner School ID: {school.owner.school_id}")
        except Exception as e:
            db.session.rollback()
            print(f"ERROR: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
