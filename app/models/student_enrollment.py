from datetime import datetime, timezone
from app.extensions import db


class StudentEnrollment(db.Model):
    __tablename__ = "student_enrollments"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    academic_session_id = db.Column(db.Integer, db.ForeignKey("academic_sessions.id"), nullable=False)
    enrollment_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(20), default="active", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.UniqueConstraint("student_id", "academic_session_id", name="uq_student_enrollment_student_session"),
    )

    student = db.relationship("Student", back_populates="student_enrollments")
    academic_session = db.relationship("AcademicSession", back_populates="student_enrollments")
    student_term_placements = db.relationship("StudentTermPlacement", back_populates="student_enrollment")
