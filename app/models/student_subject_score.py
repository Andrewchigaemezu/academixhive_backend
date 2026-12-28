from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class StudentSubjectScore(db.Model):
    __tablename__ = "student_subject_scores"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    class_subject_offering_id = db.Column(
        db.Integer, db.ForeignKey("class_subject_offerings.id"), nullable=False
    )
    ca_score = db.Column(db.Integer, nullable=False)
    test_score = db.Column(db.Integer, nullable=False)
    exam_score = db.Column(db.Integer, nullable=False)
    entered_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=True,
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        db.UniqueConstraint(
            "student_id",
            "class_subject_offering_id",
            name="uq_student_subject_score_student_offering",
        ),
        db.CheckConstraint(
            "ca_score >= 0 AND ca_score <= 30",
            name="ck_student_subject_score_ca_range",
        ),
        db.CheckConstraint(
            "test_score >= 0 AND test_score <= 20",
            name="ck_student_subject_score_test_range",
        ),
        db.Index(
            "ix_student_subject_scores_class_subject_offering_id",
            "class_subject_offering_id",
        ),
        db.CheckConstraint(
            "exam_score >= 0 AND exam_score <= 50",
            name="ck_student_subject_score_exam_range",
        ),
    )

    student = db.relationship("Student")
    class_subject_offering = db.relationship("ClassSubjectOffering")
    entered_by_user = db.relationship("User", foreign_keys=[entered_by])
    updated_by_user = db.relationship("User", foreign_keys=[updated_by])

    @validates("ca_score")
    def validate_ca_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 30:
            raise ValueError("ca_score must be an integer between 0 and 30.")
        return value

    @validates("test_score")
    def validate_test_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 20:
            raise ValueError("test_score must be an integer between 0 and 20.")
        return value

    @validates("exam_score")
    def validate_exam_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 50:
            raise ValueError("exam_score must be an integer between 0 and 50.")
        return value

    @property
    def total(self) -> int:
        """
        Dynamic total score computed on the fly. Not stored in database.
        Returns ca_score + test_score + exam_score.
        """
        return self.ca_score + self.test_score + self.exam_score
