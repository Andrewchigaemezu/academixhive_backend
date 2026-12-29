from datetime import datetime, timezone
from sqlalchemy import func
from app.extensions import db


class AcademicTerm(db.Model):
    __tablename__ = "academic_terms"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    academic_session_id = db.Column(db.Integer, db.ForeignKey("academic_sessions.id"), nullable=False)
    name = db.Column(db.String(20), nullable=False)
    term_number = db.Column(db.Integer, nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    is_active = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.Index("ix_academic_terms_academic_session_id", "academic_session_id"),
        db.Index(
            "uq_academic_term_one_active_per_session",
            "academic_session_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE"),
        ),
        db.Index(
            "uq_academic_term_session_number",
            "academic_session_id",
            "term_number",
            unique=True,
        ),
        db.Index(
            "uq_academic_term_session_name_ci",
            "academic_session_id",
            func.lower(func.btrim(name)),
            unique=True,
        ),
    )

    academic_session = db.relationship("AcademicSession", back_populates="academic_terms")
    student_term_placements = db.relationship("StudentTermPlacement", back_populates="academic_term")
    subject_teacher_assignments = db.relationship("SubjectTeacherAssignment", back_populates="academic_term")
    form_teacher_assignments = db.relationship("FormTeacherAssignment", back_populates="academic_term")
    class_subject_offerings = db.relationship("ClassSubjectOffering", back_populates="academic_term")

