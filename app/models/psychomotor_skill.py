from datetime import datetime, timezone
from sqlalchemy import func
from sqlalchemy.orm import validates
from app.extensions import db


class PsychomotorSkill(db.Model):
    __tablename__ = "psychomotor_skills"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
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
        db.Index(
            "uq_psychomotor_skill_school_name_lower",
            "school_id",
            func.lower(name),
            unique=True,
        ),
    )

    school = db.relationship("School")

    @validates("name")
    def validate_name(self, key, value):
        if value is None or not isinstance(value, str) or isinstance(value, bool):
            raise ValueError("name must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name cannot be empty.")
        if len(cleaned) > 100:
            raise ValueError("name must not exceed 100 characters.")
        return cleaned

    @validates("is_active")
    def validate_is_active(self, key, value):
        if value is None or not isinstance(value, bool):
            raise ValueError("is_active must be a boolean.")
        return value
