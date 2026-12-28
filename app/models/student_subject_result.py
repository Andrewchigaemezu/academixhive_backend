from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class StudentSubjectResult(db.Model):
    __tablename__ = "student_subject_results"

    DEFAULT_CA_WEIGHT: int = 40
    DEFAULT_EXAM_WEIGHT: int = 60

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_term_result_id = db.Column(
        db.Integer,
        db.ForeignKey("student_term_results.id", ondelete="CASCADE"),
        nullable=False,
    )
    computation_run_id = db.Column(
        db.Integer,
        db.ForeignKey("result_computation_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    class_subject_offering_id = db.Column(
        db.Integer, db.ForeignKey("class_subject_offerings.id"), nullable=False
    )
    subject_id = db.Column(db.Integer, db.ForeignKey("subjects.id"), nullable=False)
    raw_score_id = db.Column(
        db.Integer,
        db.ForeignKey("student_subject_scores.id", ondelete="SET NULL"),
        nullable=True,
    )
    ca_score = db.Column(db.Integer, nullable=False)
    exam_score = db.Column(db.Integer, nullable=False)
    total_score = db.Column(db.Integer, nullable=False)
    is_score_missing = db.Column(db.Boolean, default=False, nullable=False)
    grade = db.Column(db.String(50), nullable=True)
    remark = db.Column(db.String(100), nullable=True)
    grading_band_id = db.Column(
        db.Integer,
        db.ForeignKey("result_grading_bands.id", ondelete="SET NULL"),
        nullable=True,
    )
    ca_weight = db.Column(db.Integer, default=DEFAULT_CA_WEIGHT, nullable=False)
    exam_weight = db.Column(db.Integer, default=DEFAULT_EXAM_WEIGHT, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint(
            "student_term_result_id",
            "class_subject_offering_id",
            name="uq_student_subject_result_term_offering",
        ),
        db.CheckConstraint(
            "ca_weight >= 1 AND ca_weight <= 99",
            name="ck_student_subject_result_ca_weight_range",
        ),
        db.CheckConstraint(
            "exam_weight >= 1 AND exam_weight <= 99",
            name="ck_student_subject_result_exam_weight_range",
        ),
        db.CheckConstraint(
            "ca_weight + exam_weight = 100",
            name="ck_student_subject_result_weight_sum",
        ),
        db.CheckConstraint(
            "ca_score >= 0 AND ca_score <= ca_weight",
            name="ck_student_subject_result_ca_range",
        ),
        db.CheckConstraint(
            "exam_score >= 0 AND exam_score <= exam_weight",
            name="ck_student_subject_result_exam_range",
        ),
        db.CheckConstraint(
            "total_score >= 0 AND total_score <= 100",
            name="ck_student_subject_result_total_range",
        ),
        db.CheckConstraint(
            "total_score = ca_score + exam_score",
            name="ck_student_subject_result_total_sum",
        ),
        db.Index(
            "ix_student_subject_results_computation_run_id",
            "computation_run_id",
        ),
        db.Index(
            "ix_student_subject_results_raw_score_id",
            "raw_score_id",
        ),
        db.Index(
            "ix_student_subject_results_student_id",
            "student_id",
        ),
    )

    student_term_result = db.relationship(
        "StudentTermResult", back_populates="student_subject_results"
    )
    computation_run = db.relationship(
        "ResultComputationRun", back_populates="student_subject_results"
    )
    student = db.relationship("Student")
    class_subject_offering = db.relationship("ClassSubjectOffering")
    subject = db.relationship("Subject")
    raw_score = db.relationship("StudentSubjectScore")
    grading_band = db.relationship("ResultGradingBand")

    @validates("ca_score")
    def validate_ca_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 99:
            raise ValueError("ca_score must be an integer between 0 and 99.")
        return value

    @validates("exam_score")
    def validate_exam_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 99:
            raise ValueError("exam_score must be an integer between 0 and 99.")
        return value

    @validates("ca_weight", "exam_weight")
    def validate_weights(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 99:
            raise ValueError(f"{key} must be an integer between 1 and 99.")
        return value

    @validates("total_score")
    def validate_total_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise ValueError("total_score must be an integer between 0 and 100.")
        return value

    @validates("is_score_missing")
    def validate_is_score_missing(self, key, value):
        if value is None or not isinstance(value, bool):
            raise ValueError("is_score_missing must be a boolean.")
        return value
