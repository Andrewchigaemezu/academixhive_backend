from datetime import datetime, timezone
from app.extensions import db


class FormTeacherAssignment(db.Model):
    __tablename__ = "form_teacher_assignments"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    is_portfolio = db.Column(db.Boolean, default=False, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.UniqueConstraint(
            "teacher_id",
            "school_class_id",
            "academic_term_id",
            name="uq_form_teacher_assignment",
        ),
    )

    teacher = db.relationship("User", back_populates="form_teacher_assignments")
    school_class = db.relationship("SchoolClass", back_populates="form_teacher_assignments")
    academic_term = db.relationship("AcademicTerm", back_populates="form_teacher_assignments")
