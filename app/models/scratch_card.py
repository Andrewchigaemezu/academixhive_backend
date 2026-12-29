from datetime import datetime, timezone
import re
from sqlalchemy.orm import validates
from app.extensions import db


class ScratchCard(db.Model):
    __tablename__ = "scratch_cards"

    STATUS_ACTIVE = "ACTIVE"
    STATUS_REVOKED = "REVOKED"

    VALID_STATUSES = {
        STATUS_ACTIVE,
        STATUS_REVOKED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    school_class_id = db.Column(
        db.Integer,
        db.ForeignKey("school_classes.id", ondelete="RESTRICT"),
        nullable=False,
    )
    academic_session_id = db.Column(
        db.Integer, db.ForeignKey("academic_sessions.id"), nullable=False
    )
    academic_term_id = db.Column(
        db.Integer, db.ForeignKey("academic_terms.id"), nullable=False
    )
    pin = db.Column(db.String(12), nullable=False)
    pin_fingerprint = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(20), default=STATUS_ACTIVE, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    usage_count = db.Column(
        db.Integer,
        default=0,
        server_default=db.text("0"),
        nullable=False,
    )
    first_used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "pin_fingerprint",
            name="uq_scratch_cards_pin_fingerprint",
        ),
        db.Index(
            "uq_scratch_cards_active_student_scope",
            "school_id",
            "student_id",
            "academic_session_id",
            "academic_term_id",
            unique=True,
            postgresql_where=db.text("status = 'ACTIVE'"),
        ),
        db.CheckConstraint(
            "status IN ('ACTIVE', 'REVOKED')",
            name="ck_scratch_cards_status_valid",
        ),
        db.CheckConstraint(
            "(status = 'ACTIVE' AND revoked_at IS NULL) OR "
            "(status = 'REVOKED' AND revoked_at IS NOT NULL)",
            name="ck_scratch_cards_status_lifecycle",
        ),
        db.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_scratch_cards_revoked_at_after_created",
        ),
        db.CheckConstraint(
            "revoked_at IS NULL OR last_used_at IS NULL OR revoked_at >= last_used_at",
            name="ck_scratch_cards_revoked_at_after_last_used",
        ),
        db.CheckConstraint(
            "usage_count >= 0",
            name="ck_scratch_cards_usage_count_non_negative",
        ),
        db.CheckConstraint(
            "(usage_count = 0 AND first_used_at IS NULL AND last_used_at IS NULL) OR "
            "(usage_count > 0 AND first_used_at IS NOT NULL AND last_used_at IS NOT NULL)",
            name="ck_scratch_cards_usage_timestamps_consistency",
        ),
        db.CheckConstraint(
            "first_used_at IS NULL OR first_used_at >= created_at",
            name="ck_scratch_cards_first_used_after_created",
        ),
        db.CheckConstraint(
            "last_used_at IS NULL OR first_used_at IS NULL OR last_used_at >= first_used_at",
            name="ck_scratch_cards_last_used_after_first",
        ),
        db.CheckConstraint(
            "length(pin) = 12 AND pin ~ '^[0-9]{12}$'",
            name="ck_scratch_cards_pin_format",
        ),
        db.CheckConstraint(
            "length(pin_fingerprint) = 64 AND pin_fingerprint ~ '^[0-9a-fA-F]{64}$'",
            name="ck_scratch_cards_pin_fingerprint_format",
        ),
        db.Index("ix_scratch_cards_school_id", "school_id"),
        db.Index("ix_scratch_cards_student_id", "student_id"),
        db.Index("ix_scratch_cards_school_class_id", "school_class_id"),
        db.Index("ix_scratch_cards_academic_session_id", "academic_session_id"),
        db.Index("ix_scratch_cards_academic_term_id", "academic_term_id"),
        db.Index("ix_scratch_cards_created_by", "created_by"),
        db.Index("ix_scratch_cards_status", "status"),
        db.Index("ix_scratch_cards_student_term", "student_id", "academic_term_id"),
        db.Index(
            "ix_scratch_cards_school_term_status",
            "school_id",
            "academic_term_id",
            "status",
        ),
        db.Index(
            "ix_scratch_cards_school_session_term_class_status",
            "school_id",
            "academic_session_id",
            "academic_term_id",
            "school_class_id",
            "status",
        ),
    )

    school = db.relationship("School")
    student = db.relationship("Student")
    school_class = db.relationship("SchoolClass")
    academic_session = db.relationship("AcademicSession")
    academic_term = db.relationship("AcademicTerm")
    created_by_user = db.relationship("User", foreign_keys=[created_by])

    @property
    def creator(self):
        """Convenience property returning the user who generated/created this card."""
        return self.created_by_user

    @property
    def is_active(self) -> bool:
        return self.status == self.STATUS_ACTIVE

    @property
    def is_revoked(self) -> bool:
        return self.status == self.STATUS_REVOKED

    @staticmethod
    def _ensure_utc(dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def record_use(self, used_at: datetime | None = None) -> None:
        """
        Records a reusable public result check on an ACTIVE scratch card without deactivating it.

        Note: This ORM method is NOT independently atomic; concurrency safety requires the caller
        to hold a SELECT ... FOR UPDATE row lock on this ScratchCard row through transaction commit.
        """
        if self.status != self.STATUS_ACTIVE:
            raise ValueError(
                f"Cannot record scratch card use: current status is '{self.status}' (expected '{self.STATUS_ACTIVE}')."
            )
        if used_at is not None and not isinstance(used_at, datetime):
            raise ValueError("used_at must be a datetime instance.")

        explicit_timestamp = used_at is not None
        timestamp = self._ensure_utc(used_at) if used_at is not None else datetime.now(timezone.utc)

        if self.created_at is not None:
            created_utc = self._ensure_utc(self.created_at)
            if timestamp < created_utc:
                raise ValueError("Usage timestamp cannot precede created_at.")

        current_count = self.usage_count if self.usage_count is not None else 0
        if isinstance(current_count, bool) or not isinstance(current_count, int) or current_count < 0:
            raise ValueError("usage_count must be a non-negative integer.")

        if current_count == 0:
            if self.first_used_at is not None or self.last_used_at is not None:
                raise ValueError(
                    "Inconsistent scratch card usage state: usage timestamps must be NULL when usage_count is 0."
                )
            self.first_used_at = timestamp
            self.last_used_at = timestamp
            self.usage_count = 1
            return

        if self.first_used_at is None or self.last_used_at is None:
            raise ValueError(
                "Inconsistent scratch card usage state: first_used_at and last_used_at must both be set when usage_count is positive."
            )

        first_utc = self._ensure_utc(self.first_used_at)
        if timestamp < first_utc:
            if explicit_timestamp:
                raise ValueError("last_used_at cannot precede first_used_at.")
            timestamp = first_utc

        last_utc = self._ensure_utc(self.last_used_at)
        if timestamp < last_utc:
            if explicit_timestamp:
                raise ValueError("last_used_at cannot move backwards before existing last_used_at.")
            timestamp = last_utc

        self.usage_count = current_count + 1
        self.last_used_at = timestamp

    def revoke(self, revoked_at: datetime | None = None) -> None:
        """
        Transitions an ACTIVE card to REVOKED status.
        Sets revoked_at (not preceding created_at or last_used_at) while preserving historical
        usage statistics.
        """
        if self.status != self.STATUS_ACTIVE:
            raise ValueError(
                f"Cannot revoke card: current status is '{self.status}' (expected '{self.STATUS_ACTIVE}'). Only ACTIVE cards can be revoked."
            )
        if revoked_at is not None and not isinstance(revoked_at, datetime):
            raise ValueError("revoked_at must be a datetime instance.")

        timestamp = self._ensure_utc(revoked_at) if revoked_at is not None else datetime.now(timezone.utc)
        if self.created_at is not None:
            created_utc = self._ensure_utc(self.created_at)
            if timestamp < created_utc:
                raise ValueError("revoked_at cannot precede created_at.")

        if self.last_used_at is not None:
            last_used_utc = self._ensure_utc(self.last_used_at)
            if timestamp < last_used_utc:
                raise ValueError("revoked_at cannot precede last_used_at.")

        self.status = self.STATUS_REVOKED
        self.revoked_at = timestamp

    @validates("status")
    def validate_status(self, key, value):
        if value not in self.VALID_STATUSES:
            raise ValueError(
                f"Invalid status: {value}. Expected one of {sorted(self.VALID_STATUSES)}."
            )
        return value

    @validates("usage_count")
    def validate_usage_count(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("usage_count must be a non-negative integer.")
        return value

    @validates("pin")
    def validate_pin(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("pin must be a 12-digit numeric string.")
        if any(c.isspace() for c in value) or value.strip() != value:
            raise ValueError("pin cannot contain whitespace.")
        if len(value) != 12:
            raise ValueError("pin must be exactly 12 numeric digits.")
        if not re.fullmatch(r"^[0-9]{12}$", value):
            raise ValueError("pin must contain only ASCII digits.")
        return value

    @validates("pin_fingerprint")
    def validate_pin_fingerprint(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("pin_fingerprint must be a 64-character hexadecimal string.")
        if any(c.isspace() for c in value) or value.strip() != value:
            raise ValueError("pin_fingerprint cannot contain whitespace.")
        if len(value) != 64 or not re.fullmatch(r"^[0-9a-fA-F]{64}$", value):
            raise ValueError("pin_fingerprint must be exactly 64 hexadecimal characters.")
        return value.lower()

    @validates(
        "school_id",
        "student_id",
        "school_class_id",
        "academic_session_id",
        "academic_term_id",
        "created_by",
    )
    def validate_foreign_key_ids(self, key, value):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
        ):
            raise ValueError(f"{key} must be a positive integer.")
        return value

    @validates("student")
    def validate_student(self, key, student):
        """Lightweight in-memory guard; authoritative checks live in service layer."""
        effective_school_id = self.school_id if self.school_id is not None else (
            self.school.id if self.school is not None else None
        )
        if student is not None and effective_school_id is not None:
            if student.school_id != effective_school_id:
                raise ValueError("Student does not belong to the scratch card's school.")
        return student

    @validates("school_class")
    def validate_school_class(self, key, school_class):
        """Lightweight in-memory guard; authoritative checks live in service layer."""
        effective_school_id = self.school_id if self.school_id is not None else (
            self.school.id if self.school is not None else None
        )
        effective_session_id = (
            self.academic_session_id
            if self.academic_session_id is not None
            else (self.academic_session.id if self.academic_session is not None else None)
        )
        if school_class is not None:
            if effective_school_id is not None and school_class.school_id != effective_school_id:
                raise ValueError("School class does not belong to the scratch card's school.")
            if (
                effective_session_id is not None
                and school_class.academic_session_id != effective_session_id
            ):
                raise ValueError(
                    "School class does not belong to the scratch card's academic session."
                )
        return school_class

    @validates("academic_term")
    def validate_academic_term(self, key, term):
        """Lightweight in-memory guard; authoritative checks live in service layer."""
        effective_session_id = (
            self.academic_session_id
            if self.academic_session_id is not None
            else (self.academic_session.id if self.academic_session is not None else None)
        )
        if term is not None and effective_session_id is not None:
            if term.academic_session_id != effective_session_id:
                raise ValueError(
                    "Academic term does not belong to the scratch card's academic session."
                )
        return term

    @validates("academic_session")
    def validate_academic_session(self, key, session):
        """Lightweight in-memory guard; authoritative checks live in service layer."""
        effective_school_id = self.school_id if self.school_id is not None else (
            self.school.id if self.school is not None else None
        )
        if session is not None and effective_school_id is not None:
            if session.school_id != effective_school_id:
                raise ValueError(
                    "Academic session does not belong to the scratch card's school."
                )
        return session

    def validate_relationships(self):
        """
        Best-effort in-memory sanity check across already-loaded relationship instances.

        Because SQLAlchemy attribute assignment order and unloaded FK/relationship combinations
        cannot be guaranteed at the model layer, service-layer validation (ScratchCardService
        and PublicResultService) remains authoritative for school, session, term, class, and
        student placement consistency.
        """
        effective_school_id = self.school_id if self.school_id is not None else (
            self.school.id if self.school is not None else None
        )
        effective_session_id = (
            self.academic_session_id
            if self.academic_session_id is not None
            else (self.academic_session.id if self.academic_session is not None else None)
        )
        if self.student is not None and effective_school_id is not None:
            if self.student.school_id != effective_school_id:
                raise ValueError("Student does not belong to the scratch card's school.")
        if self.school_class is not None:
            if (
                effective_school_id is not None
                and self.school_class.school_id != effective_school_id
            ):
                raise ValueError("School class does not belong to the scratch card's school.")
            if (
                effective_session_id is not None
                and self.school_class.academic_session_id != effective_session_id
            ):
                raise ValueError(
                    "School class does not belong to the scratch card's academic session."
                )
        if self.academic_session is not None and effective_school_id is not None:
            if self.academic_session.school_id != effective_school_id:
                raise ValueError(
                    "Academic session does not belong to the scratch card's school."
                )
        if self.academic_term is not None and effective_session_id is not None:
            if self.academic_term.academic_session_id != effective_session_id:
                raise ValueError(
                    "Academic term does not belong to the scratch card's academic session."
                )

    def validate_credentials(self):
        """
        Validates that the scratch card has a valid 12-digit ASCII plaintext PIN
        and a valid 64-character hexadecimal HMAC-SHA256 fingerprint.
        """
        if self.pin is None or isinstance(self.pin, bool) or not isinstance(self.pin, str):
            raise ValueError("ScratchCard must have a valid 12-digit numeric plaintext PIN.")
        if any(c.isspace() for c in self.pin) or self.pin.strip() != self.pin:
            raise ValueError("pin cannot contain whitespace.")
        if len(self.pin) != 12:
            raise ValueError("pin must be exactly 12 numeric digits.")
        if not re.fullmatch(r"^[0-9]{12}$", self.pin):
            raise ValueError("pin must contain only ASCII digits.")

        if (
            self.pin_fingerprint is None
            or isinstance(self.pin_fingerprint, bool)
            or not isinstance(self.pin_fingerprint, str)
        ):
            raise ValueError("ScratchCard must have a valid 64-character hexadecimal pin_fingerprint.")
        if any(c.isspace() for c in self.pin_fingerprint) or self.pin_fingerprint.strip() != self.pin_fingerprint:
            raise ValueError("pin_fingerprint cannot contain whitespace.")
        if len(self.pin_fingerprint) != 64 or not re.fullmatch(r"^[0-9a-fA-F]{64}$", self.pin_fingerprint):
            raise ValueError("pin_fingerprint must be exactly 64 hexadecimal characters.")
        self.pin_fingerprint = self.pin_fingerprint.lower()


@db.event.listens_for(ScratchCard, "before_insert")
@db.event.listens_for(ScratchCard, "before_update")
def _validate_scratch_card_credentials(mapper, connection, target):
    target.validate_credentials()
