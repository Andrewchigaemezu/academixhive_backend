from datetime import datetime, timezone
from app.extensions import db


class SchoolAccessCode(db.Model):
    __tablename__ = "school_access_codes"

    STATUS_ACTIVE = "ACTIVE"
    STATUS_RESERVED = "RESERVED"
    STATUS_REDEEMED = "REDEEMED"
    STATUS_REVOKED = "REVOKED"
    STATUS_EXPIRED = "EXPIRED"

    VALID_STATUSES = {
        STATUS_ACTIVE,
        STATUS_RESERVED,
        STATUS_REDEEMED,
        STATUS_REVOKED,
        STATUS_EXPIRED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    code = db.Column(db.String(32), nullable=True)
    code_hash = db.Column(db.String(64), nullable=False)
    issuer_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", name="fk_school_access_codes_issuer_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status = db.Column(db.String(20), default=STATUS_ACTIVE, nullable=False)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    reserved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    redeemed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_by_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", name="fk_school_access_codes_revoked_by_id", ondelete="SET NULL"),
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

    __table_args__ = (
        db.UniqueConstraint("code", name="uq_school_access_codes_code"),
        db.UniqueConstraint("code_hash", name="uq_school_access_codes_code_hash"),
        db.UniqueConstraint("id", "issuer_id", name="uq_school_access_codes_id_issuer"),
        db.CheckConstraint(
            "status IN ('ACTIVE', 'RESERVED', 'REDEEMED', 'REVOKED', 'EXPIRED')",
            name="ck_school_access_codes_status_valid",
        ),
        db.Index(
            "ix_school_access_codes_issuer_status",
            "issuer_id",
            "status",
        ),
    )

    issuer = db.relationship(
        "User",
        foreign_keys=[issuer_id],
        backref=db.backref("issued_access_codes", lazy="dynamic"),
    )
    revoked_by = db.relationship("User", foreign_keys=[revoked_by_id])
    reservations = db.relationship(
        "SchoolAccessCodeReservation",
        back_populates="access_code",
        passive_deletes="all",
        order_by="SchoolAccessCodeReservation.reserved_at.desc()",
    )
    redemption = db.relationship(
        "SchoolAccessCodeRedemption",
        back_populates="access_code",
        uselist=False,
        passive_deletes="all",
    )

    @property
    def is_expired(self) -> bool:
        """
        Evaluates whether the access code has expired.
        Safely normalizes both timezone-naive and timezone-aware datetimes to UTC.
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
        Passive check indicating whether this single-use access code is currently
        available to validate and authorize a new school registration application.
        Service-layer row locking (SELECT ... FOR UPDATE) enforces exclusivity.
        """
        if self.status != self.STATUS_ACTIVE:
            return False
        if self.revoked_at is not None:
            return False
        if self.is_expired:
            return False
        return True


class SchoolAccessCodeReservation(db.Model):
    """
    Explicit pending reservation linking one single-use SchoolAccessCode
    to one PENDING SchoolRegistrationApplication prior to approval.
    """

    __tablename__ = "school_access_code_reservations"

    STATUS_ACTIVE = "ACTIVE"
    STATUS_CONVERTED = "CONVERTED"
    STATUS_RELEASED = "RELEASED"

    VALID_STATUSES = {
        STATUS_ACTIVE,
        STATUS_CONVERTED,
        STATUS_RELEASED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "school_access_codes.id",
            name="fk_school_access_code_reservations_access_code_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    application_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "school_registration_applications.id",
            name="fk_school_access_code_reservations_application_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    applicant_email = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(20), default=STATUS_ACTIVE, nullable=False)
    reserved_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    released_at = db.Column(db.DateTime(timezone=True), nullable=True)
    converted_at = db.Column(db.DateTime(timezone=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "application_id",
            name="uq_school_access_code_reservations_application_id",
        ),
        db.ForeignKeyConstraint(
            ["application_id", "access_code_id"],
            [
                "school_registration_applications.id",
                "school_registration_applications.access_code_id",
            ],
            name="fk_school_access_code_reservations_app_code_match",
            ondelete="RESTRICT",
        ),
        db.CheckConstraint(
            "status IN ('ACTIVE', 'CONVERTED', 'RELEASED')",
            name="ck_school_access_code_reservations_status_valid",
        ),
        db.CheckConstraint(
            "released_at IS NULL OR status = 'RELEASED'",
            name="ck_school_access_code_reservations_released_status",
        ),
        db.CheckConstraint(
            "status != 'RELEASED' OR released_at IS NOT NULL",
            name="ck_school_access_code_reservations_released_has_timestamp",
        ),
        db.CheckConstraint(
            "converted_at IS NULL OR status = 'CONVERTED'",
            name="ck_school_access_code_reservations_converted_status",
        ),
        db.CheckConstraint(
            "status != 'CONVERTED' OR converted_at IS NOT NULL",
            name="ck_school_access_code_reservations_converted_has_timestamp",
        ),
        db.CheckConstraint(
            "NOT (released_at IS NOT NULL AND converted_at IS NOT NULL)",
            name="ck_school_access_code_reservations_exclusive_terminal_ts",
        ),
        db.Index(
            "uq_school_access_code_reservations_active_code",
            "access_code_id",
            unique=True,
            postgresql_where=db.text("status IN ('ACTIVE', 'CONVERTED')"),
            sqlite_where=db.text("status IN ('ACTIVE', 'CONVERTED')"),
        ),
    )

    access_code = db.relationship(
        "SchoolAccessCode",
        back_populates="reservations",
        passive_deletes="all",
    )
    application = db.relationship(
        "SchoolRegistrationApplication",
        foreign_keys=[application_id],
        backref=db.backref("reservation", uselist=False, passive_deletes="all"),
        passive_deletes="all",
    )


class SchoolAccessCodeRedemption(db.Model):
    __tablename__ = "school_access_code_redemptions"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "school_access_codes.id",
            name="fk_school_access_code_redemptions_access_code_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    school_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "schools.id",
            name="fk_school_access_code_redemptions_school_id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )
    application_id = db.Column(
        db.Integer,
        db.ForeignKey(
            "school_registration_applications.id",
            name="fk_school_access_code_redemptions_application_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )
    redeemed_by_applicant_email = db.Column(db.String(255), nullable=False)
    redeemed_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint(
            "access_code_id",
            name="uq_school_access_code_redemptions_access_code_id",
        ),
        db.UniqueConstraint(
            "school_id",
            name="uq_school_access_code_redemptions_school_id",
        ),
        db.UniqueConstraint(
            "application_id",
            name="uq_school_access_code_redemptions_application_id",
        ),
        db.ForeignKeyConstraint(
            ["application_id", "access_code_id"],
            [
                "school_registration_applications.id",
                "school_registration_applications.access_code_id",
            ],
            name="fk_school_access_code_redemptions_app_code_match",
            ondelete="RESTRICT",
        ),
        db.Index(
            "ix_school_access_code_redemptions_code_redeemed_at",
            "access_code_id",
            "redeemed_at",
        ),
    )

    access_code = db.relationship(
        "SchoolAccessCode",
        back_populates="redemption",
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
        foreign_keys=[application_id],
        backref=db.backref("redemption", uselist=False, passive_deletes="all"),
        passive_deletes="all",
    )
