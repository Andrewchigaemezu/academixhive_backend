from datetime import datetime, timezone
from app.extensions import db


class StudentTermPlacement(db.Model):
    __tablename__ = "student_term_placements"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_enrollment_id = db.Column(db.Integer, db.ForeignKey("student_enrollments.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    placement_date = db.Column(db.Date, nullable=False)
    is_current = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.Index(
            "uq_student_term_placement_enrollment_term_current",
            "student_enrollment_id",
            "academic_term_id",
            unique=True,
            postgresql_where=db.text("is_current = TRUE"),
        ),
        db.Index(
            "ix_student_term_placements_class_term_current",
            "school_class_id",
            "academic_term_id",
            "is_current",
        ),
        db.Index(
            "ix_student_term_placements_student_enrollment_id",
            "student_enrollment_id",
        ),
        db.Index(
            "ix_student_term_placements_academic_term_id",
            "academic_term_id",
        ),
    )

    student_enrollment = db.relationship("StudentEnrollment", back_populates="student_term_placements")
    academic_term = db.relationship("AcademicTerm", back_populates="student_term_placements")
    school_class = db.relationship("SchoolClass", back_populates="student_term_placements")
