"""
Temporary local development script for creating a school-bound ICT_ADMIN test account.

Target School ID: 2
Role: ICT_ADMIN

Usage:
    python scripts/bootstrap_school2_ict_admin.py
"""

import getpass
import os
import sys

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from sqlalchemy import func
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.role import Role
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole

TARGET_SCHOOL_ID = 2
ROLE_NAME = "ICT_ADMIN"
FULL_NAME = "School 2 ICT Admin"
EMAIL = "ictadmin_school2@example.com"
PHONE = "+2348000000002"


def main():
    print("=" * 60)
    print("Provisioning School 2 ICT_ADMIN Test Account")
    print(f"Target School ID : {TARGET_SCHOOL_ID}")
    print(f"Role             : {ROLE_NAME}")
    print(f"Full Name        : {FULL_NAME}")
    print(f"Email            : {EMAIL}")
    print(f"Phone            : {PHONE}")
    print("=" * 60)

    # Prompt for password interactively using getpass
    try:
        password = getpass.getpass("Enter password for School 2 ICT Admin: ")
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
        # 1. Verify that School id=2 exists before creating the account
        school = db.session.get(School, TARGET_SCHOOL_ID)
        if not school:
            print(f"Error: School with ID {TARGET_SCHOOL_ID} does not exist in the database.")
            sys.exit(1)

        # 2. Look up the existing Role with name="ICT_ADMIN"; do not create a role
        ict_role = Role.query.filter_by(name=ROLE_NAME).first()
        if not ict_role:
            print(
                f"Error: System role '{ROLE_NAME}' not found in the database. "
                "Ensure database seed migrations have been applied."
            )
            sys.exit(1)

        # 3. Refuse creation if the email already exists
        normalized_email = EMAIL.strip().lower()
        existing_user = User.query.filter(
            func.lower(User.email) == normalized_email
        ).first()
        if existing_user:
            print(
                f"Error: A user account with email '{normalized_email}' already exists "
                f"(User ID: {existing_user.id})."
            )
            sys.exit(1)

        # 4. Hash the password with werkzeug.security.generate_password_hash()
        password_hash = generate_password_hash(password)

        # 5. Create User and UserRole in a single transaction with flush/commit and rollback on failure
        try:
            user = User(
                school_id=TARGET_SCHOOL_ID,
                full_name=FULL_NAME,
                email=normalized_email,
                phone=PHONE,
                password_hash=password_hash,
                is_active=True,
            )
            db.session.add(user)
            db.session.flush()

            user_role = UserRole(
                user_id=user.id,
                role_id=ict_role.id,
                school_id=TARGET_SCHOOL_ID,
            )
            db.session.add(user_role)
            db.session.commit()

            print("\n" + "=" * 60)
            print("SUCCESS: School 2 ICT_ADMIN Account Created")
            print("=" * 60)
            print(f"User ID:    {user.id}")
            print(f"Email:      {user.email}")
            print(f"Full Name:  {user.full_name}")
            print(f"Role:       {ict_role.name}")
            print(f"School ID:  {user.school_id} ({school.name})")
            print(f"Active:     {user.is_active}")
            print("=" * 60 + "\n")

        except Exception as exc:
            db.session.rollback()
            print(f"Error: Failed to create ICT_ADMIN account due to database error: {exc}")
            sys.exit(1)


if __name__ == "__main__":
    main()
