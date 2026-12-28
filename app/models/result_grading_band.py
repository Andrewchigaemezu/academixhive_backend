from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class ResultGradingBand(db.Model):
    __tablename__ = "result_grading_bands"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    grade = db.Column(db.String(50), nullable=False)
    min_score = db.Column(db.Integer, nullable=False)
    max_score = db.Column(db.Integer, nullable=False)
    remark = db.Column(db.String(100), nullable=False)
    display_order = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint("school_id", "grade", name="uq_result_grading_band_school_grade"),
        db.CheckConstraint("min_score >= 0 AND min_score <= 100", name="ck_result_grading_band_min_score_range"),
        db.CheckConstraint("max_score >= 0 AND max_score <= 100", name="ck_result_grading_band_max_score_range"),
        db.CheckConstraint("min_score <= max_score", name="ck_result_grading_band_min_le_max"),
        db.CheckConstraint("display_order > 0", name="ck_result_grading_band_display_order_positive"),
    )

    school = db.relationship("School")

    @validates("grade")
    def validate_grade(self, key, value):
        if value is None or not isinstance(value, str) or isinstance(value, bool):
            raise ValueError("grade must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("grade cannot be empty.")
        return cleaned

    @validates("min_score")
    def validate_min_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise ValueError("min_score must be an integer between 0 and 100.")
        return value

    @validates("max_score")
    def validate_max_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise ValueError("max_score must be an integer between 0 and 100.")
        return value

    @validates("remark")
    def validate_remark(self, key, value):
        if value is None or not isinstance(value, str) or isinstance(value, bool):
            raise ValueError("remark must be a string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("remark cannot be empty.")
        return cleaned

    @validates("display_order")
    def validate_display_order(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("display_order must be a positive integer.")
        return value
