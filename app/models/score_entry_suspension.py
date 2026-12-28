from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class ScoreEntrySuspension(db.Model):
    __tablename__ = "score_entry_suspensions"

    SCOPE_GLOBAL = "GLOBAL"
    SCOPE_CLASS_TERM = "CLASS_TERM"

    VALID_SCOPES = {
        SCOPE_GLOBAL,
        SCOPE_CLASS_TERM,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    scope = db.Column(db.String(20), nullable=False)
    school_class_id = db.Column(
        db.Integer,
        db.ForeignKey("school_classes.id", ondelete="RESTRICT"),
        nullable=True,
    )
    academic_term_id = db.Column(
        db.Integer,
        db.ForeignKey("academic_terms.id", ondelete="RESTRICT"),
        nullable=True,
    )
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    reason = db.Column(db.String(500), nullable=True)
    suspended_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    suspended_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    lifted_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    lifted_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        db.CheckConstraint(
            "scope IN ('GLOBAL', 'CLASS_TERM')",
            name="ck_score_entry_suspension_scope_valid",
        ),
        db.CheckConstraint(
            "(scope = 'GLOBAL' AND school_class_id IS NULL AND academic_term_id IS NULL) OR "
            "(scope = 'CLASS_TERM' AND school_class_id IS NOT NULL AND academic_term_id IS NOT NULL)",
            name="ck_score_entry_suspension_scope_targets",
        ),
        db.CheckConstraint(
            "(is_active = TRUE AND lifted_by IS NULL AND lifted_at IS NULL) OR "
            "(is_active = FALSE AND lifted_by IS NOT NULL AND lifted_at IS NOT NULL)",
            name="ck_score_entry_suspension_lifecycle_consistency",
        ),
        db.CheckConstraint(
            "lifted_at IS NULL OR lifted_at >= suspended_at",
            name="ck_score_entry_suspension_lifted_after_suspended",
        ),
        db.Index(
            "uq_active_score_entry_suspension_global",
            "school_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE AND scope = 'GLOBAL'"),
        ),
        db.Index(
            "uq_active_score_entry_suspension_class_term",
            "school_class_id",
            "academic_term_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE AND scope = 'CLASS_TERM'"),
        ),
        db.Index("ix_score_entry_suspensions_school_id", "school_id"),
        db.Index("ix_score_entry_suspensions_school_class_id", "school_class_id"),
        db.Index("ix_score_entry_suspensions_academic_term_id", "academic_term_id"),
    )

    school = db.relationship("School")
    school_class = db.relationship("SchoolClass")
    academic_term = db.relationship("AcademicTerm")
    suspended_by_user = db.relationship("User", foreign_keys=[suspended_by])
    lifted_by_user = db.relationship("User", foreign_keys=[lifted_by])

    @validates("scope")
    def validate_scope(self, key, value):
        if value not in self.VALID_SCOPES:
            raise ValueError(f"Invalid scope: {value}. Expected one of {sorted(self.VALID_SCOPES)}.")
        return value

    @validates("reason")
    def validate_reason(self, key, value):
        if value is not None:
            if not isinstance(value, str):
                raise ValueError("reason must be a string.")
            stripped = value.strip()
            if len(stripped) > 500:
                raise ValueError("reason must be 500 characters or fewer.")
            return stripped if stripped else None
        return None
