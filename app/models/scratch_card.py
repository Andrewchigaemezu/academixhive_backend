from datetime import datetime, timezone
import re
from sqlalchemy.orm import validates
from app.extensions import db


class ScratchCard(db.Model):
    __tablename__ = "scratch_cards"

    STATUS_ACTIVE = "ACTIVE"
    STATUS_USED = "USED"
    STATUS_REVOKED = "REVOKED"

    VALID_STATUSES = {
        STATUS_ACTIVE,
        STATUS_USED,
        STATUS_REVOKED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    academic_session_id = db.Column(
        db.Integer, db.ForeignKey("academic_sessions.id"), nullable=False
    )
    academic_term_id = db.Column(
        db.Integer, db.ForeignKey("academic_terms.id"), nullable=False
    )
    pin = db.Column(db.String(12), nullable=True)
    pin_hash = db.Column(db.String(255), nullable=True)
    pin_fingerprint = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(20), default=STATUS_ACTIVE, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "pin_fingerprint",
            name="uq_scratch_cards_pin_fingerprint",
        ),
        db.CheckConstraint(
            "status IN ('ACTIVE', 'USED', 'REVOKED')",
            name="ck_scratch_cards_status_valid",
        ),
        db.CheckConstraint(
            "(status = 'ACTIVE' AND used_at IS NULL AND revoked_at IS NULL) OR "
            "(status = 'USED' AND used_at IS NOT NULL AND revoked_at IS NULL) OR "
            "(status = 'REVOKED' AND used_at IS NULL AND revoked_at IS NOT NULL)",
            name="ck_scratch_cards_status_lifecycle",
        ),
        db.CheckConstraint(
            "used_at IS NULL OR used_at >= created_at",
            name="ck_scratch_cards_used_at_after_created",
        ),
        db.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_scratch_cards_revoked_at_after_created",
        ),
        db.CheckConstraint(
            "(pin IS NOT NULL AND length(pin) = 12 AND pin ~ '^[0-9]{12}$') OR "
            "(pin IS NULL AND pin_hash IS NOT NULL AND length(trim(pin_hash)) > 0)",
            name="ck_scratch_cards_pin_presence",
        ),
        db.CheckConstraint(
            "pin IS NULL OR (length(pin) = 12 AND pin ~ '^[0-9]{12}$')",
            name="ck_scratch_cards_pin_format",
        ),
        db.Index("ix_scratch_cards_school_id", "school_id"),
        db.Index("ix_scratch_cards_student_id", "student_id"),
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
    )

    school = db.relationship("School")
    student = db.relationship("Student")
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
    def is_used(self) -> bool:
        return self.status == self.STATUS_USED

    @property
    def is_revoked(self) -> bool:
        return self.status == self.STATUS_REVOKED

    def mark_used(self, used_at: datetime | None = None) -> None:
        """
        Transitions an ACTIVE card to USED status.
        Sets used_at and guarantees revoked_at is None.
        """
        if self.status != self.STATUS_ACTIVE:
            raise ValueError(
                f"Cannot mark card as USED: current status is '{self.status}' (expected '{self.STATUS_ACTIVE}')."
            )
        timestamp = used_at or datetime.now(timezone.utc)
        if self.created_at and timestamp < self.created_at:
            raise ValueError("used_at cannot precede created_at.")
        self.status = self.STATUS_USED
        self.used_at = timestamp
        self.revoked_at = None

    def revoke(self, revoked_at: datetime | None = None) -> None:
        """
        Transitions an ACTIVE card to REVOKED status.
        Sets revoked_at and guarantees used_at is None.
        """
        if self.status != self.STATUS_ACTIVE:
            raise ValueError(
                f"Cannot revoke card: current status is '{self.status}' (expected '{self.STATUS_ACTIVE}'). Only ACTIVE cards can be revoked."
            )
        timestamp = revoked_at or datetime.now(timezone.utc)
        if self.created_at and timestamp < self.created_at:
            raise ValueError("revoked_at cannot precede created_at.")
        self.status = self.STATUS_REVOKED
        self.revoked_at = timestamp
        self.used_at = None

    @validates("status")
    def validate_status(self, key, value):
        if value not in self.VALID_STATUSES:
            raise ValueError(
                f"Invalid status: {value}. Expected one of {sorted(self.VALID_STATUSES)}."
            )
        return value

    @validates("pin")
    def validate_pin(self, key, value):
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("pin must be a 12-digit numeric string.")
        if any(c.isspace() for c in value) or value.strip() != value:
            raise ValueError("pin cannot contain whitespace.")
        if len(value) != 12:
            raise ValueError("pin must be exactly 12 numeric digits.")
        if not re.fullmatch(r"^[0-9]{12}$", value):
            raise ValueError("pin must contain only ASCII digits.")
        return value

    @validates("pin_hash")
    def validate_pin_hash(self, key, value):
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("pin_hash must be a non-empty string or None.")
        stripped = value.strip()
        if not stripped:
            raise ValueError("pin_hash cannot be empty or whitespace.")
        if len(stripped) > 255:
            raise ValueError("pin_hash must be 255 characters or fewer.")
        return stripped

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
        if student is not None and self.school_id is not None:
            if student.school_id != self.school_id:
                raise ValueError("Student does not belong to the scratch card's school.")
        return student

    @validates("academic_term")
    def validate_academic_term(self, key, term):
        if term is not None and self.academic_session_id is not None:
            if term.academic_session_id != self.academic_session_id:
                raise ValueError(
                    "Academic term does not belong to the scratch card's academic session."
                )
        return term

    @validates("academic_session")
    def validate_academic_session(self, key, session):
        if session is not None and self.school_id is not None:
            if session.school_id != self.school_id:
                raise ValueError(
                    "Academic session does not belong to the scratch card's school."
                )
        return session

    def validate_relationships(self):
        """
        Validates cross-entity consistency when relationship instances are loaded:
        - student belongs to school
        - academic_session belongs to school
        - academic_term belongs to academic_session
        """
        if self.student and self.school_id and self.student.school_id != self.school_id:
            raise ValueError("Student does not belong to the scratch card's school.")
        if (
            self.academic_session
            and self.school_id
            and self.academic_session.school_id != self.school_id
        ):
            raise ValueError(
                "Academic session does not belong to the scratch card's school."
            )
        if (
            self.academic_term
            and self.academic_session_id
            and self.academic_term.academic_session_id != self.academic_session_id
        ):
            raise ValueError(
                "Academic term does not belong to the scratch card's academic session."
            )

    def validate_credentials(self):
        """
        Validates that the scratch card has a valid credential configuration:
        - A valid 12-digit ASCII plaintext PIN may exist with an optional legacy hash; or
        - A hash-only record is valid only when pin is NULL and pin_hash is non-empty.

        Rules:
        - If pin is populated (not None), it must be a valid 12-digit ASCII numeric string.
          A populated invalid PIN is strictly rejected even when a legacy hash exists.
        - If pin is None, pin_hash must be a valid non-empty string of 255 characters or fewer.
        - If both pin and pin_hash are None, raises ValueError.
        - Booleans and malformed values are strictly rejected.
        """
        if self.pin is not None:
            if isinstance(self.pin, bool) or not isinstance(self.pin, str):
                raise ValueError("pin must be a 12-digit numeric string.")
            if any(c.isspace() for c in self.pin) or self.pin.strip() != self.pin:
                raise ValueError("pin cannot contain whitespace.")
            if len(self.pin) != 12:
                raise ValueError("pin must be exactly 12 numeric digits.")
            if not re.fullmatch(r"^[0-9]{12}$", self.pin):
                raise ValueError("pin must contain only ASCII digits.")

            # pin is valid; optional pin_hash must also be valid if provided
            if self.pin_hash is not None:
                if isinstance(self.pin_hash, bool) or not isinstance(self.pin_hash, str):
                    raise ValueError("pin_hash must be a non-empty string or None.")
                stripped_hash = self.pin_hash.strip()
                if not stripped_hash:
                    raise ValueError("pin_hash cannot be empty or whitespace.")
                if len(stripped_hash) > 255:
                    raise ValueError("pin_hash must be 255 characters or fewer.")
            return

        # pin is None: must have a non-empty legacy pin_hash
        if self.pin_hash is None:
            raise ValueError(
                "ScratchCard must have either a valid 12-digit plaintext PIN or a non-empty legacy pin_hash."
            )
        if isinstance(self.pin_hash, bool) or not isinstance(self.pin_hash, str):
            raise ValueError("pin_hash must be a non-empty string or None.")
        stripped_hash = self.pin_hash.strip()
        if not stripped_hash:
            raise ValueError("pin_hash cannot be empty or whitespace.")
        if len(stripped_hash) > 255:
            raise ValueError("pin_hash must be 255 characters or fewer.")


@db.event.listens_for(ScratchCard, "before_insert")
@db.event.listens_for(ScratchCard, "before_update")
def _validate_scratch_card_credentials(mapper, connection, target):
    target.validate_credentials()


