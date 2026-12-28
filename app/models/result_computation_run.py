from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class ResultComputationRun(db.Model):
    __tablename__ = "result_computation_runs"

    STATUS_COMPUTED = "COMPUTED"
    STATUS_PUBLISHED = "PUBLISHED"
    STATUS_UNLOCKED = "UNLOCKED"
    STATUS_SUPERSEDED = "SUPERSEDED"

    VALID_STATUSES = {
        STATUS_COMPUTED,
        STATUS_PUBLISHED,
        STATUS_UNLOCKED,
        STATUS_SUPERSEDED,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    academic_session_id = db.Column(db.Integer, db.ForeignKey("academic_sessions.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    computation_version = db.Column(db.Integer, default=1, nullable=False)
    status = db.Column(db.String(20), default=STATUS_COMPUTED, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    divisor = db.Column(db.Integer, nullable=False)
    student_count = db.Column(db.Integer, default=0, nullable=False)
    computed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    published_at = db.Column(db.DateTime(timezone=True), nullable=True)
    published_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    unlocked_at = db.Column(db.DateTime(timezone=True), nullable=True)
    unlocked_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    unlock_reason = db.Column(db.Text, nullable=True)

    __table_args__ = (
        db.UniqueConstraint(
            "school_class_id",
            "academic_term_id",
            "computation_version",
            name="uq_result_computation_run_class_term_version",
        ),
        db.Index(
            "uq_active_result_computation_run_class_term",
            "school_class_id",
            "academic_term_id",
            unique=True,
            postgresql_where=db.text("is_active = TRUE"),
        ),
        db.CheckConstraint(
            "computation_version > 0",
            name="ck_result_computation_run_version_positive",
        ),
        db.CheckConstraint(
            "divisor > 0",
            name="ck_result_computation_run_divisor_positive",
        ),
        db.CheckConstraint(
            "student_count >= 0",
            name="ck_result_computation_run_student_count_non_negative",
        ),
        db.CheckConstraint(
            "status IN ('COMPUTED', 'PUBLISHED', 'UNLOCKED', 'SUPERSEDED')",
            name="ck_result_computation_run_status_valid",
        ),
        db.Index(
            "ix_result_computation_runs_school_id",
            "school_id",
        ),
        db.Index(
            "ix_result_computation_runs_academic_session_id",
            "academic_session_id",
        ),
    )

    school = db.relationship("School")
    academic_session = db.relationship("AcademicSession")
    academic_term = db.relationship("AcademicTerm")
    school_class = db.relationship("SchoolClass")
    computed_by_user = db.relationship("User", foreign_keys=[computed_by])
    published_by_user = db.relationship("User", foreign_keys=[published_by])
    unlocked_by_user = db.relationship("User", foreign_keys=[unlocked_by])

    student_term_results = db.relationship(
        "StudentTermResult",
        back_populates="computation_run",
        cascade="all, delete-orphan",
    )
    student_subject_results = db.relationship(
        "StudentSubjectResult",
        back_populates="computation_run",
        cascade="all, delete-orphan",
    )
    grading_bands = db.relationship(
        "ResultComputationRunGradingBand",
        back_populates="computation_run",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ResultComputationRunGradingBand.display_order",
    )

    @validates("status")
    def validate_status(self, key, value):
        if value not in self.VALID_STATUSES:
            raise ValueError(f"Invalid status: {value}. Expected one of {sorted(self.VALID_STATUSES)}.")
        return value

    @validates("computation_version")
    def validate_computation_version(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("computation_version must be a positive integer.")
        return value

    @validates("divisor")
    def validate_divisor(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("divisor must be a positive integer.")
        return value

    @validates("student_count")
    def validate_student_count(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("student_count must be a non-negative integer.")
        return value
