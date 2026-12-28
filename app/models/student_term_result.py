from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class StudentTermResult(db.Model):
    __tablename__ = "student_term_results"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    computation_run_id = db.Column(
        db.Integer,
        db.ForeignKey("result_computation_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    student_enrollment_id = db.Column(
        db.Integer, db.ForeignKey("student_enrollments.id"), nullable=False
    )
    student_term_placement_id = db.Column(
        db.Integer, db.ForeignKey("student_term_placements.id"), nullable=False
    )
    total_score = db.Column(db.Integer, nullable=False)
    divisor = db.Column(db.Integer, nullable=False)
    average_score = db.Column(db.Numeric(5, 2), nullable=True)
    position = db.Column(db.Integer, nullable=True)
    class_size = db.Column(db.Integer, nullable=False)
    is_access_blocked = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint(
            "computation_run_id",
            "student_id",
            name="uq_student_term_result_run_student",
        ),
        db.CheckConstraint(
            "total_score >= 0",
            name="ck_student_term_result_total_non_negative",
        ),
        db.CheckConstraint(
            "divisor > 0",
            name="ck_student_term_result_divisor_positive",
        ),
        db.CheckConstraint(
            "class_size >= 0",
            name="ck_student_term_result_class_size_non_negative",
        ),
        db.CheckConstraint(
            "position IS NULL OR position > 0",
            name="ck_student_term_result_position_positive",
        ),
        db.CheckConstraint(
            "average_score IS NULL OR average_score >= 0",
            name="ck_student_term_result_average_non_negative",
        ),
    )

    computation_run = db.relationship("ResultComputationRun", back_populates="student_term_results")
    student = db.relationship("Student")
    student_enrollment = db.relationship("StudentEnrollment")
    student_term_placement = db.relationship("StudentTermPlacement")
    student_subject_results = db.relationship(
        "StudentSubjectResult",
        back_populates="student_term_result",
        cascade="all, delete-orphan",
    )

    @validates("total_score")
    def validate_total_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("total_score must be a non-negative integer.")
        return value

    @validates("divisor")
    def validate_divisor(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("divisor must be a positive integer.")
        return value

    @validates("class_size")
    def validate_class_size(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("class_size must be a non-negative integer.")
        return value

    @validates("position")
    def validate_position(self, key, value):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value <= 0):
            raise ValueError("position must be a positive integer or None.")
        return value

    @validates("is_access_blocked")
    def validate_is_access_blocked(self, key, value):
        if value is None or not isinstance(value, bool):
            raise ValueError("is_access_blocked must be a boolean.")
        return value
