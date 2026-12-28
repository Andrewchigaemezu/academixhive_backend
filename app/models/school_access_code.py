from datetime import datetime, timezone
from app.extensions import db


class SchoolAccessCode(db.Model):
    __tablename__ = "school_access_codes"

    STATUS_ACTIVE = "ACTIVE"
    STATUS_EXHAUSTED = "EXHAUSTED"
    STATUS_REVOKED = "REVOKED"
    STATUS_EXPIRED = "EXPIRED"

    VALID_STATUSES = {
        STATUS_ACTIVE,
        STATUS_EXHAUSTED,
        STATUS_REVOKED,
        STATUS_EXPIRED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    # Standalone index=True removed; uq_school_access_codes_code_hash unique constraint
    # provides the required lookup index without a duplicate standalone index.
    code_hash = db.Column(db.String(64), nullable=False)
    code_prefix = db.Column(db.String(32), nullable=False)
    issuer_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status = db.Column(db.String(20), default=STATUS_ACTIVE, nullable=False)
    max_uses = db.Column(db.Integer, default=1, nullable=False)
    times_redeemed = db.Column(db.Integer, default=0, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    revocation_reason = db.Column(db.Text, nullable=True)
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
    last_redeemed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint("code_hash", name="uq_school_access_codes_code_hash"),
        db.CheckConstraint(
            "status IN ('ACTIVE', 'EXHAUSTED', 'REVOKED', 'EXPIRED')",
            name="ck_school_access_codes_status_valid",
        ),
        db.CheckConstraint(
            "max_uses > 0",
            name="ck_school_access_codes_max_uses_positive",
        ),
        db.CheckConstraint(
            "times_redeemed >= 0",
            name="ck_school_access_codes_times_redeemed_non_negative",
        ),
        db.CheckConstraint(
            "times_redeemed <= max_uses",
            name="ck_school_access_codes_times_redeemed_lte_max_uses",
        ),
        db.Index(
            "ix_school_access_codes_issuer_status",
            "issuer_id",
            "status",
        ),
    )

    issuer = db.relationship("User", foreign_keys=[issuer_id], backref=db.backref("issued_access_codes", lazy="dynamic"))
    revoked_by = db.relationship("User", foreign_keys=[revoked_by_id])
    redemptions = db.relationship(
        "SchoolAccessCodeRedemption",
        back_populates="access_code",
        passive_deletes="all",
        order_by="SchoolAccessCodeRedemption.redeemed_at.desc()",
    )

    @property
    def is_expired(self) -> bool:
        """
        Evaluates whether the access code has expired.
        Safely normalizes both timezone-naive and timezone-aware datetimes to UTC
        to prevent comparison TypeErrors across database dialects (PostgreSQL, SQLite).
        """
        if self.expires_at is None:
            return False
        expires_at = self.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = expires_at.astimezone(timezone.utc)
        return datetime.now(timezone.utc) >= expires_at

    @property
    def is_eligible(self) -> bool:
        """
        Convenience property reflecting passive code eligibility based on current attributes.

        IMPORTANT:
        This model property alone does NOT enforce caller authorization or concurrency control.
        Authorization (verifying the caller is an active Super Admin or authorized applicant)
        and race-condition prevention (acquiring row-level database locks via SELECT ... FOR UPDATE)
        must strictly be enforced by the service layer (e.g. SchoolRegistrationService and
        SchoolAccessCodeService) within an atomic database transaction.
        """
        if self.status != self.STATUS_ACTIVE:
            return False
        if self.revoked_at is not None:
            return False
        if self.is_expired:
            return False
        if self.times_redeemed >= self.max_uses:
            return False
        return True


class SchoolAccessCodeRedemption(db.Model):
    __tablename__ = "school_access_code_redemptions"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey("school_access_codes.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    school_id = db.Column(
        db.Integer,
        db.ForeignKey("schools.id", ondelete="CASCADE"),
        nullable=False,
    )
    # Standalone index=True removed; uq_school_access_code_redemptions_application_id
    # provides the required lookup index without a duplicate standalone index.
    application_id = db.Column(
        db.Integer,
        db.ForeignKey("school_registration_applications.id", ondelete="SET NULL"),
        nullable=True,
    )
    redeemed_by_applicant_email = db.Column(db.String(255), nullable=False)
    redeemed_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint("school_id", name="uq_school_access_code_redemptions_school_id"),
        db.UniqueConstraint("application_id", name="uq_school_access_code_redemptions_application_id"),
        db.Index(
            "ix_school_access_code_redemptions_code_redeemed_at",
            "access_code_id",
            "redeemed_at",
        ),
    )

    access_code = db.relationship(
        "SchoolAccessCode",
        back_populates="redemptions",
        passive_deletes="all",
    )
    school = db.relationship(
        "School",
        backref=db.backref(
            "redemption",
            uselist=False,
            passive_deletes="all",
        ),
        passive_deletes="all",
    )
    application = db.relationship(
        "SchoolRegistrationApplication",
        backref=db.backref("redemption", uselist=False, passive_deletes=True),
        passive_deletes=True,
    )
