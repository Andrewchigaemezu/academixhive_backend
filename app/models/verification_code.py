import enum
from datetime import datetime, timezone
from app.extensions import db


class VerificationPurpose(str, enum.Enum):
    REGISTRATION = "registration"
    PASSWORD_RESET = "password_reset"
    SCHOOL_REGISTRATION = "school_registration"


class VerificationCode(db.Model):
    __tablename__ = "verification_codes"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=True)
    email = db.Column(db.String(255), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    code_hash = db.Column(db.String(255), nullable=False)
    purpose = db.Column(db.String(64), nullable=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)
    max_attempts = db.Column(db.Integer, default=5, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.CheckConstraint(
            "(purpose != 'registration') OR (school_id IS NOT NULL)",
            name="ck_verification_codes_registration_school_id",
        ),
        db.CheckConstraint(
            "attempts >= 0",
            name="ck_verification_codes_attempts_non_negative",
        ),
        db.CheckConstraint(
            "max_attempts > 0",
            name="ck_verification_codes_max_attempts_positive",
        ),
        db.CheckConstraint(
            "attempts <= max_attempts",
            name="ck_verification_codes_attempts_lte_max_attempts",
        ),
        db.Index(
            "ix_verification_codes_lookup",
            "email",
            "purpose",
            "used_at",
        ),
    )

    school = db.relationship("School", back_populates="verification_codes")
    user = db.relationship("User", back_populates="verification_codes")


