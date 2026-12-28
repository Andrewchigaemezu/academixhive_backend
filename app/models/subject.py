from datetime import datetime, timezone
from sqlalchemy import func, text
from app.extensions import db


class Subject(db.Model):
    __tablename__ = "subjects"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    code = db.Column(db.String(30), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.Index(
            "uq_subject_school_name_ci",
            "school_id",
            func.lower(name),
            unique=True,
        ),
        db.Index(
            "uq_subject_school_code_ci",
            "school_id",
            func.lower(code),
            unique=True,
            postgresql_where=text("code IS NOT NULL"),
        ),
    )

    school = db.relationship("School", back_populates="subjects")
    subject_teacher_assignments = db.relationship("SubjectTeacherAssignment", back_populates="subject")
    class_subject_offerings = db.relationship("ClassSubjectOffering", back_populates="subject")
