from datetime import datetime, timezone
from sqlalchemy import text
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

    # Verification & single-use access code bindings (mandatory for every application)
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "school_access_codes.id",
            name="fk_school_registration_applications_access_code_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    verification_code_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "verification_codes.id",
            name="fk_school_reg_apps_verification_code_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    principal_email_verified = db.Column(db.Boolean, nullable=False)
    principal_email_verified_at = db.Column(db.DateTime(timezone=True), nullable=False)

    # Workflow and review state
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False)
    rejection_reason = db.Column(db.Text, nullable=True)
    reviewed_by_user_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "users.id",
            name="fk_school_reg_apps_reviewed_by_user_id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )
    reviewed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    # Entity references provisioned upon approval
    created_school_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "schools.id",
            name="fk_school_reg_apps_created_school_id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )
    created_principal_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "users.id",
            name="fk_school_reg_apps_created_principal_id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )

    access_code = db.relationship(
        "SchoolAccessCode",
        backref=db.backref("registration_applications", lazy="dynamic"),
    )
    verification_code = db.relationship(
        "VerificationCode",
        foreign_keys=[verification_code_id],
    )
    created_school = db.relationship("School", foreign_keys=[created_school_id])
    created_principal = db.relationship("User", foreign_keys=[created_principal_id])
    reviewed_by = db.relationship("User", foreign_keys=[reviewed_by_user_id])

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
        db.UniqueConstraint(
            "id",
            "access_code_id",
            name="uq_school_reg_apps_id_access_code",
        ),
        db.UniqueConstraint(
            "verification_code_id",
            name="uq_school_registration_applications_verification_code_id",
        ),
        db.UniqueConstraint(
            "created_school_id",
            name="uq_school_registration_applications_created_school_id",
        ),
        db.UniqueConstraint(
            "created_principal_id",
            name="uq_school_registration_applications_created_principal_id",
        ),
        db.CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED')",
            name="ck_school_registration_applications_status_valid",
        ),
        db.CheckConstraint(
            "principal_email_verified = true",
            name="ck_school_reg_apps_principal_email_verified",
        ),
        db.CheckConstraint(
            "status = 'APPROVED' OR (created_school_id IS NULL AND created_principal_id IS NULL)",
            name="ck_school_reg_apps_provisioned_refs_approved_only",
        ),
        db.CheckConstraint(
            "status != 'APPROVED' OR "
            "(created_school_id IS NOT NULL AND created_principal_id IS NOT NULL)",
            name="ck_school_reg_apps_approved_has_provisioned_refs",
        ),
        db.CheckConstraint(
            "status = 'REJECTED' OR rejection_reason IS NULL",
            name="ck_school_reg_apps_rejection_reason_rejected_only",
        ),
        db.CheckConstraint(
            "status != 'REJECTED' OR "
            "(rejection_reason IS NOT NULL AND length(trim(rejection_reason)) > 0)",
            name="ck_school_reg_apps_rejected_has_reason",
        ),
        db.CheckConstraint(
            "status != 'PENDING' OR (reviewed_by_user_id IS NULL AND reviewed_at IS NULL)",
            name="ck_school_reg_apps_pending_unreviewed",
        ),
        db.CheckConstraint(
            "status = 'PENDING' OR "
            "(reviewed_by_user_id IS NOT NULL AND reviewed_at IS NOT NULL)",
            name="ck_school_reg_apps_terminal_has_review_metadata",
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
