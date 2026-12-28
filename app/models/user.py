from app.extensions import db


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=True)
    full_name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    phone = db.Column(db.String(30), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    must_change_password = db.Column(db.Boolean, default=False, nullable=False)

    __table_args__ = (
        db.Index("ix_users_school_id", "school_id"),
    )

    school = db.relationship("School", back_populates="users", foreign_keys=[school_id])
    verification_codes = db.relationship("VerificationCode", back_populates="user")
    user_roles = db.relationship("UserRole", back_populates="user")
    subject_teacher_assignments = db.relationship("SubjectTeacherAssignment", back_populates="teacher")
    form_teacher_assignments = db.relationship("FormTeacherAssignment", back_populates="teacher")

