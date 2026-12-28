from datetime import datetime, timezone
from app.extensions import db


class SubjectTeacherAssignment(db.Model):
    __tablename__ = "subject_teacher_assignments"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    subject_id = db.Column(db.Integer, db.ForeignKey("subjects.id"), nullable=False)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.UniqueConstraint(
            "teacher_id",
            "subject_id",
            "school_class_id",
            "academic_term_id",
            name="uq_subject_teacher_assignment",
        ),
        db.Index(
            "uq_active_subject_teacher_assignment_scope",
            "subject_id",
            "school_class_id",
            "academic_term_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE"),
        ),
    )

    teacher = db.relationship("User", back_populates="subject_teacher_assignments")
    subject = db.relationship("Subject", back_populates="subject_teacher_assignments")
    school_class = db.relationship("SchoolClass", back_populates="subject_teacher_assignments")
    academic_term = db.relationship("AcademicTerm", back_populates="subject_teacher_assignments")
