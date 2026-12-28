from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class StudentPsychomotorEvaluation(db.Model):
    __tablename__ = "student_psychomotor_evaluations"

    RATING_MIN: int = 1
    RATING_MAX: int = 4

    RATING_SCALE = {
        1: "Needs Improvement",
        2: "Fair",
        3: "Good",
        4: "Excellent",
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False)
    academic_term_id = db.Column(db.Integer, db.ForeignKey("academic_terms.id"), nullable=False)
    school_class_id = db.Column(db.Integer, db.ForeignKey("school_classes.id"), nullable=False)
    psychomotor_skill_id = db.Column(db.Integer, db.ForeignKey("psychomotor_skills.id"), nullable=False)
    rating = db.Column(db.Integer, nullable=False)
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
            "academic_term_id",
            "psychomotor_skill_id",
            name="uq_student_term_psychomotor_skill",
        ),
        db.CheckConstraint(
            "rating >= 1 AND rating <= 4",
            name="ck_student_psychomotor_evaluation_rating_range",
        ),
        db.Index(
            "ix_student_psychomotor_evaluations_school_id",
            "school_id",
        ),
        db.Index(
            "ix_student_psychomotor_evaluations_class_term",
            "school_class_id",
            "academic_term_id",
        ),
    )

    school = db.relationship("School")
    student = db.relationship("Student")
    academic_term = db.relationship("AcademicTerm")
    school_class = db.relationship("SchoolClass")
    psychomotor_skill = db.relationship("PsychomotorSkill")
    entered_by_user = db.relationship("User", foreign_keys=[entered_by])
    updated_by_user = db.relationship("User", foreign_keys=[updated_by])

    @validates("rating")
    def validate_rating(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < self.RATING_MIN or value > self.RATING_MAX:
            raise ValueError(f"rating must be an integer between {self.RATING_MIN} and {self.RATING_MAX}.")
        return value
