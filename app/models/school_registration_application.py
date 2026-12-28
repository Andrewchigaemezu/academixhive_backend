from datetime import datetime, timezone
from sqlalchemy import func, text
from app.extensions import db


class SchoolRegistrationApplication(db.Model):
    __tablename__ = "school_registration_applications"

    STATUS_PENDING = "PENDING"
    STATUS_APPROVED = "APPROVED"
    STATUS_REJECTED = "REJECTED"

    VALID_STATUSES = {
        STATUS_PENDING,
        STATUS_APPROVED,
        STATUS_REJECTED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # Application and school details
    school_name = db.Column(db.String(255), nullable=False)
    school_email = db.Column(db.String(255), nullable=False)
    school_phone = db.Column(db.String(30), nullable=False)
    school_address = db.Column(db.String(255), nullable=False)

    applicant_name = db.Column(db.String(255), nullable=False)
    applicant_email = db.Column(db.String(255), nullable=False)
    applicant_phone = db.Column(db.String(30), nullable=False)

    # Workflow and review state
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False)
    rejection_reason = db.Column(db.Text, nullable=True)
    reviewed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reviewed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Entity references provisioned upon approval
    created_school_id = db.Column(
        db.Integer,
        db.ForeignKey("schools.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_principal_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey("school_access_codes.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    access_code = db.relationship("SchoolAccessCode", backref=db.backref("registration_applications", lazy="dynamic"))
    created_school = db.relationship("School", foreign_keys=[created_school_id])
    created_principal = db.relationship("User", foreign_keys=[created_principal_id])

    # Credential delivery tracking
    credential_email_sent = db.Column(db.Boolean, default=False, nullable=False)
    credential_email_error = db.Column(db.Text, nullable=True)
    credential_email_sent_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Timestamps
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED')",
            name="ck_school_registration_applications_status_valid",
        ),
        db.Index(
            "ix_school_registration_applications_status_created_at",
            "status",
            "created_at",
        ),
        db.Index(
            "ix_school_registration_applications_school_email",
            "school_email",
        ),
        db.Index(
            "ix_school_registration_applications_applicant_email",
            "applicant_email",
        ),
        db.Index(
            "uq_school_registration_applications_pending_email",
            text("lower(TRIM(BOTH FROM school_email))"),
            unique=True,
            postgresql_where=text("status = 'PENDING'"),
        ),
    )
