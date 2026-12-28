from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class StudentSubjectScoreAudit(db.Model):
    __tablename__ = "student_subject_score_audits"

    ACTION_CREATE = "CREATE"
    ACTION_UPDATE = "UPDATE"

    VALID_ACTIONS = {
        ACTION_CREATE,
        ACTION_UPDATE,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    student_subject_score_id = db.Column(
        db.Integer,
        db.ForeignKey("student_subject_scores.id", ondelete="CASCADE"),
        nullable=False,
    )
    student_id = db.Column(
        db.Integer,
        db.ForeignKey("students.id", ondelete="CASCADE"),
        nullable=False,
    )
    class_subject_offering_id = db.Column(
        db.Integer,
        db.ForeignKey("class_subject_offerings.id", ondelete="CASCADE"),
        nullable=False,
    )
    action = db.Column(db.String(20), nullable=False)
    old_ca_score = db.Column(db.Integer, nullable=True)
    old_test_score = db.Column(db.Integer, nullable=True)
    old_exam_score = db.Column(db.Integer, nullable=True)
    new_ca_score = db.Column(db.Integer, nullable=False)
    new_test_score = db.Column(db.Integer, nullable=False)
    new_exam_score = db.Column(db.Integer, nullable=False)
    changed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    changed_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    source = db.Column(db.String(50), nullable=True)

    __table_args__ = (
        db.CheckConstraint(
            "action IN ('CREATE', 'UPDATE')",
            name="ck_student_subject_score_audit_action_valid",
        ),
        db.CheckConstraint(
            "new_ca_score >= 0 AND new_ca_score <= 30",
            name="ck_student_subject_score_audit_new_ca_range",
        ),
        db.CheckConstraint(
            "new_test_score >= 0 AND new_test_score <= 20",
            name="ck_student_subject_score_audit_new_test_range",
        ),
        db.CheckConstraint(
            "new_exam_score >= 0 AND new_exam_score <= 50",
            name="ck_student_subject_score_audit_new_exam_range",
        ),
        db.CheckConstraint(
            "old_ca_score IS NULL OR (old_ca_score >= 0 AND old_ca_score <= 30)",
            name="ck_student_subject_score_audit_old_ca_range",
        ),
        db.CheckConstraint(
            "old_test_score IS NULL OR (old_test_score >= 0 AND old_test_score <= 20)",
            name="ck_student_subject_score_audit_old_test_range",
        ),
        db.CheckConstraint(
            "old_exam_score IS NULL OR (old_exam_score >= 0 AND old_exam_score <= 50)",
            name="ck_student_subject_score_audit_old_exam_range",
        ),
        db.Index(
            "ix_student_subject_score_audits_school_offering",
            "school_id",
            "class_subject_offering_id",
        ),
        db.Index(
            "ix_student_subject_score_audits_score_id",
            "student_subject_score_id",
        ),
        db.Index(
            "ix_student_subject_score_audits_student_id",
            "student_id",
        ),
        db.Index(
            "ix_student_subject_score_audits_changed_at",
            "changed_at",
        ),
    )

    school = db.relationship("School")
    student_subject_score = db.relationship("StudentSubjectScore")
    student = db.relationship("Student")
    class_subject_offering = db.relationship("ClassSubjectOffering")
    changed_by_user = db.relationship("User", foreign_keys=[changed_by])

    @validates("action")
    def validate_action(self, key, value):
        if value not in self.VALID_ACTIONS:
            raise ValueError(
                f"Invalid action: {value}. Expected one of {sorted(self.VALID_ACTIONS)}."
            )
        return value

    @validates("new_ca_score")
    def validate_new_ca_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 30:
            raise ValueError("new_ca_score must be an integer between 0 and 30.")
        return value

    @validates("new_test_score")
    def validate_new_test_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 20:
            raise ValueError("new_test_score must be an integer between 0 and 20.")
        return value

    @validates("new_exam_score")
    def validate_new_exam_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 50:
            raise ValueError("new_exam_score must be an integer between 0 and 50.")
        return value

    @validates("old_ca_score")
    def validate_old_ca_score(self, key, value):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 30):
            raise ValueError("old_ca_score must be None or an integer between 0 and 30.")
        return value

    @validates("old_test_score")
    def validate_old_test_score(self, key, value):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 20):
            raise ValueError("old_test_score must be None or an integer between 0 and 20.")
        return value

    @validates("old_exam_score")
    def validate_old_exam_score(self, key, value):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 50):
            raise ValueError("old_exam_score must be None or an integer between 0 and 50.")
        return value
