from datetime import datetime, timezone
import logging
import sqlalchemy as sa
from werkzeug.security import generate_password_hash

from app.config import has_crlf_or_control_chars, is_valid_email_syntax
from app.extensions import db
from app.integrations.ses import EmailConfigurationError, EmailDeliveryError, send_email
from app.models.user import User
from app.models.verification_code import VerificationCode, VerificationPurpose
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.verification_service import VerificationService

logger = logging.getLogger(__name__)


class PasswordResetService:
    """
    Dedicated service for handling password reset and recovery workflows:
    - Generates PASSWORD_RESET verification codes for active accounts.
    - Dispatches verification codes securely via the email integration.
    - Invalidates generated codes if email delivery fails.
    - Validates verification codes and updates user passwords atomically.
    - Prevents account enumeration by returning False for nonexistent or inactive accounts.
    """

    MIN_PASSWORD_LENGTH = 6
    EMAIL_SUBJECT = "AcademixHive Password Reset"

    @classmethod
    def _normalize_email(cls, email: str) -> str:
        """Validates and normalizes an email address using shared configuration helpers."""
        if email is None or not isinstance(email, str):
            raise ValueError("Email is required.")
        if has_crlf_or_control_chars(email):
            raise ValueError(
                "Email must not contain newline, carriage return, or control characters."
            )
        normalized = email.strip().lower()
        if not normalized:
            raise ValueError("Email is required.")
        if not is_valid_email_syntax(normalized):
            raise ValueError("Valid email address is required.")
        return normalized

    @classmethod
    def request_password_reset(cls, email: str) -> bool:
        """
        Initiates a password reset request:
        - Normalizes the email address (matching AuthService convention).
        - Looks up the user record.
        - If user does not exist or is inactive, returns False without exposing account existence.
        - For an active user, invalidates previous codes and generates a secure PASSWORD_RESET code.
        - Sends the plaintext verification code through send_email().
        - If email transmission fails, invalidates the newly generated code and re-raises EmailDeliveryError.
        - Returns True on success; does NOT return the plaintext verification code.
        """
        try:
            normalized_email = cls._normalize_email(email)
        except ValueError:
            return False

        user = User.query.filter_by(email=normalized_email).first()
        if not user or not user.is_active:
            return False

        if user.school_id is not None:
            try:
                ScoreEntryControlLockService.lock_school_shared(user.school_id)
            except ValueError:
                db.session.rollback()
                return False

        expiry_minutes = VerificationService._resolve_expiration_minutes()
        expiry_unit = "minute" if expiry_minutes == 1 else "minutes"

        try:
            code, verification_code_id = VerificationService.generate_code(
                email=normalized_email,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=user.school_id,
                user_id=user.id,
                expires_in_minutes=expiry_minutes,
            )
        except Exception:
            db.session.rollback()
            raise

        subject = cls.EMAIL_SUBJECT
        text_body = (
            "Hello,\n\n"
            f"Your AcademixHive password reset verification code is: {code}\n\n"
            f"This code expires in {expiry_minutes} {expiry_unit}.\n\n"
            "If you did not request a password reset, you can safely ignore this email.\n"
        )
        html_body = (
            "<h2>AcademixHive Password Reset</h2>\n"
            "<p>Hello,</p>\n"
            f"<p>Your AcademixHive password reset verification code is: <strong>{code}</strong></p>\n"
            f"<p>This code expires in {expiry_minutes} {expiry_unit}.</p>\n"
            "<p>If you did not request a password reset, you can safely ignore this email.</p>\n"
        )

        try:
            send_email(
                to_email=user.email,
                subject=subject,
                text_body=text_body,
                html_body=html_body,
            )
            return True
        except EmailDeliveryError as exc:
            if isinstance(exc, EmailConfigurationError):
                logger.error(
                    "Password reset email configuration error (user_id=%s, purpose=%s, error_category=%s).",
                    user.id,
                    VerificationPurpose.PASSWORD_RESET.value,
                    type(exc).__name__,
                )
            else:
                logger.warning(
                    "Password reset email delivery failed (user_id=%s, purpose=%s, error_category=%s).",
                    user.id,
                    VerificationPurpose.PASSWORD_RESET.value,
                    type(exc).__name__,
                )
            now = datetime.now(timezone.utc)
            try:
                verification_record = db.session.get(
                    VerificationCode,
                    verification_code_id,
                    populate_existing=True,
                )

                if verification_record is not None and verification_record.used_at is None:
                    verification_record.used_at = now
                    db.session.commit()
            except Exception:
                db.session.rollback()
                logger.exception(
                    "Failed to invalidate generated password reset code for user_id=%s "
                    "after email delivery failure.",
                    user.id,
                )
                try:
                    stmt = (
                        sa.update(VerificationCode)
                        .where(
                            VerificationCode.id == verification_code_id,
                            VerificationCode.used_at.is_(None),
                        )
                        .values(used_at=now)
                    )
                    with db.engine.begin() as out_conn:
                        out_conn.execute(stmt)
                except Exception as fallback_exc:
                    logger.error(
                        "Out-of-band password reset code invalidation fallback failed for user_id=%s "
                        "(record_id=%s, error_category=%s).",
                        user.id,
                        verification_code_id,
                        type(fallback_exc).__name__,
                    )

            raise

    @classmethod
    def reset_password(
        cls,
        email: str,
        code: str,
        new_password: str,
    ) -> bool:
        """
        Completes the password reset workflow:
        - Normalizes email address.
        - Validates existence and active status of user.
        - Validates the new password format and minimum length.
        - Verifies the recovery code using VerificationService (commit=False).
        - Hashes the new password via Werkzeug.
        - Updates user.password_hash and commits the transaction atomically.
        - Returns True on success; raises ValueError on validation/verification failure.
        """
        normalized_email = cls._normalize_email(email)

        if not code or not isinstance(code, str) or not str(code).strip():
            raise ValueError("Verification code is required.")
        clean_code = str(code).strip()

        if not new_password or not isinstance(new_password, str):
            raise ValueError("New password is required.")

        if len(new_password) < cls.MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"Password must be at least {cls.MIN_PASSWORD_LENGTH} characters long."
            )

        user = User.query.filter_by(email=normalized_email).first()
        if not user or not user.is_active:
            raise ValueError("Invalid or expired verification code.")

        if user.school_id is not None:
            try:
                ScoreEntryControlLockService.lock_school_shared(user.school_id)
            except ValueError:
                db.session.rollback()
                raise ValueError("Invalid or expired verification code.")

        try:
            # Verify code without immediate commit to bundle with password update
            is_valid = VerificationService.verify_code(
                email=normalized_email,
                code=clean_code,
                purpose=VerificationPurpose.PASSWORD_RESET,
                school_id=user.school_id,
                commit=False,
            )

            if not is_valid:
                raise ValueError("Invalid or expired verification code.")

            user = (
                db.session.query(User)
                .filter(User.id == user.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not user or not user.is_active:
                raise ValueError("Invalid or expired verification code.")

            password_hash = generate_password_hash(new_password)
            user.password_hash = password_hash
            user.must_change_password = False
            db.session.commit()
            return True
        except Exception:
            db.session.rollback()
            raise
