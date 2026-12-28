from datetime import datetime, timezone
from app.extensions import db


class Student(db.Model):
    __tablename__ = "students"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    registration_number = db.Column(db.String(50), nullable=False)
    surname = db.Column(db.String(100), nullable=False)
    first_name = db.Column(db.String(100), nullable=False)
    other_name = db.Column(db.String(100), nullable=True)
    gender = db.Column(db.String(20), nullable=False)
    date_of_birth = db.Column(db.Date, nullable=False)
    passport_photo_key = db.Column(db.String(500), nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        db.UniqueConstraint("school_id", "registration_number", name="uq_student_school_registration_number"),
    )

    school = db.relationship("School", back_populates="students")
    student_enrollments = db.relationship("StudentEnrollment", back_populates="student")
