from datetime import datetime, timezone
from sqlalchemy import func
from app.extensions import db


class SchoolClass(db.Model):
    __tablename__ = "school_classes"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    academic_session_id = db.Column(
        db.Integer,
        db.ForeignKey("academic_sessions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    level = db.Column(db.String(20), nullable=False)
    arm = db.Column(db.String(50), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.Index(
            "uq_school_class_school_session_level_arm_ci",
            "school_id",
            "academic_session_id",
            func.lower(level),
            func.lower(arm),
            unique=True,
        ),
        db.Index(
            "ix_school_classes_school_session",
            "school_id",
            "academic_session_id",
        ),
    )

    school = db.relationship("School", back_populates="school_classes")
    academic_session = db.relationship("AcademicSession", back_populates="school_classes")
    student_term_placements = db.relationship("StudentTermPlacement", back_populates="school_class")
    subject_teacher_assignments = db.relationship("SubjectTeacherAssignment", back_populates="school_class")
    form_teacher_assignments = db.relationship("FormTeacherAssignment", back_populates="school_class")
    class_subject_offerings = db.relationship("ClassSubjectOffering", back_populates="school_class")

