from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class ClassSubjectOffering(db.Model):
    __tablename__ = "class_subject_offerings"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    subject_id = db.Column(db.Integer, db.ForeignKey("subjects.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    display_order = db.Column(db.Integer, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.UniqueConstraint(
            "school_class_id",
            "subject_id",
            "academic_term_id",
            name="uq_class_subject_offering_class_subject_term",
        ),
        db.CheckConstraint(
            "display_order > 0",
            name="ck_class_subject_offering_display_order_positive",
        ),
        db.Index(
            "uq_active_class_subject_offering_display_order",
            "school_class_id",
            "academic_term_id",
            "display_order",
            unique=True,
            postgresql_where=db.text("is_active = TRUE"),
        ),
    )

    school_class = db.relationship("SchoolClass", back_populates="class_subject_offerings")
    subject = db.relationship("Subject", back_populates="class_subject_offerings")
    academic_term = db.relationship("AcademicTerm", back_populates="class_subject_offerings")

    @validates("display_order")
    def validate_display_order(self, key, value):
        if value is None or not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError("display_order must be a positive integer")
        return value
