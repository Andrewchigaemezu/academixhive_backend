from datetime import datetime, timezone
from app.extensions import db


class AcademicSession(db.Model):
    __tablename__ = "academic_sessions"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    name = db.Column(db.String(50), nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    is_active = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.Index("ix_academic_sessions_school_id", "school_id"),
        db.Index(
            "uq_academic_session_one_active_per_school",
            "school_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE"),
        ),
    )

    school = db.relationship("School", back_populates="academic_sessions")
    academic_terms = db.relationship("AcademicTerm", back_populates="academic_session")
    student_enrollments = db.relationship("StudentEnrollment", back_populates="academic_session")
    school_classes = db.relationship("SchoolClass", back_populates="academic_session")
