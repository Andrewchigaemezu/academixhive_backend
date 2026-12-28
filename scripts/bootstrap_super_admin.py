"""
One-time CLI bootstrap script for initializing a platform-level SUPER_ADMIN account.

Usage:
    Interactive mode:
        python scripts/bootstrap_super_admin.py

    With command-line options for name/email (password is always prompted securely):
        python scripts/bootstrap_super_admin.py --full-name "Platform Admin" --email "superadmin@example.com"

    With optional phone:
        python scripts/bootstrap_super_admin.py --full-name "Platform Admin" --email "superadmin@example.com" --phone "+2348000000000"
"""

import argparse
import getpass
import os
import sys
from typing import Optional

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import func
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.authorization_service import AuthorizationService


def bootstrap_super_admin(
    full_name: str,
    email: str,
    password: str,
    phone: Optional[str] = None,
) -> bool:
    """
    Creates the initial platform-level SUPER_ADMIN user and assigns the
    SUPER_ADMIN role with school_id = NULL in a single atomic transaction.

    :param full_name: Full name of the super administrator.
    :param email: Unique email address.
    :param password: Plaintext password (will be hashed using Werkzeug).
    :param phone: Optional contact phone number.
    :return: True on success, False on failure.
    """
    if not full_name or not full_name.strip():
        print("Error: Full name is required.")
        return False

    clean_name = full_name.strip()
    if len(clean_name) > 255:
        print("Error: Full name must not exceed 255 characters.")
        return False

    if not email or not email.strip():
        print("Error: Email is required.")
        return False

    normalized_email = email.strip().lower()
    if "@" not in normalized_email or len(normalized_email) > 255:
        print("Error: Valid email address is required.")
        return False

    if not password or not password.strip():
        print("Error: Password is required.")
        return False

    clean_phone = phone.strip() if phone and phone.strip() else None
    if clean_phone and len(clean_phone) > 30:
        print("Error: Phone number must not exceed 30 characters.")
        return False

    # 1. Enforce uniqueness: refuse duplicate account creation for existing email
    existing_user = User.query.filter(
        func.lower(User.email) == normalized_email
    ).first()
    if existing_user:
        print(f"Error: A user account with email '{normalized_email}' already exists.")
        return False

    # 2. Look up the existing SUPER_ADMIN role (do not create a duplicate)
    super_admin_role = Role.query.filter_by(
        name=AuthorizationService.SUPER_ADMIN_ROLE
    ).first()
    if not super_admin_role:
        print(
            f"Error: System role '{AuthorizationService.SUPER_ADMIN_ROLE}' not found in database. "
            "Please ensure database seed migrations have been applied."
        )
        return False

    # 3. Hash password using the same mechanism as AuthService/RegistrationService
    password_hash = generate_password_hash(password)

    # 4. Atomically create User and UserRole
    try:
        user = User(
            school_id=None,  # Platform-level user has no tenant school
            full_name=clean_name,
            email=normalized_email,
            phone=clean_phone,
            password_hash=password_hash,
            is_active=True,
        )
        db.session.add(user)
        db.session.flush()  # Populates user.id for relationship reference

        user_role = UserRole(
            user_id=user.id,
            role_id=super_admin_role.id,
            school_id=None,  # Platform-level role assignment has school_id = NULL
        )
        db.session.add(user_role)
        db.session.commit()

        print("\n" + "=" * 60)
        print("SUCCESS: Platform SUPER_ADMIN Account Created")
        print("=" * 60)
        print(f"User ID:    {user.id}")
        print(f"Full Name:  {user.full_name}")
        print(f"Email:      {user.email}")
        print(f"Role:       {super_admin_role.name}")
        print(f"School ID:  NULL (Platform Level)")
        print(f"Active:     {user.is_active}")
        print("=" * 60 + "\n")
        return True

    except Exception as exc:
        db.session.rollback()
        print(f"Error: Failed to create SUPER_ADMIN account due to database error: {exc}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Bootstrap initial platform-level SUPER_ADMIN account for AcademixHive.",
    )
    parser.add_argument(
        "--full-name",
        type=str,
        help="Full name of the super administrator.",
    )
    parser.add_argument(
        "--email",
        type=str,
        help="Email address of the super administrator.",
    )
    parser.add_argument(
        "--phone",
        type=str,
        default=None,
        help="Optional phone number.",
    )

    args = parser.parse_args()

    full_name = args.full_name
    email = args.email
    phone = args.phone

    if not full_name:
        try:
            full_name = input("Enter full name: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nOperation cancelled.")
            sys.exit(1)

    if not email:
        try:
            email = input("Enter email: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nOperation cancelled.")
            sys.exit(1)

    # Password is always prompted securely
    try:
        password = getpass.getpass("Enter password: ")
        if not password or not password.strip():
            print("Error: Password cannot be empty.")
            sys.exit(1)
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print("\nOperation cancelled.")
        sys.exit(1)

    app = create_app()
    with app.app_context():
        success = bootstrap_super_admin(
            full_name=full_name,
            email=email,
            password=password,
            phone=phone,
        )
        if not success:
            sys.exit(1)



if __name__ == "__main__":
    main()
