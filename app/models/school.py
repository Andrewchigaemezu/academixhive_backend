from sqlalchemy import text
from app.extensions import db


class School(db.Model):
    __tablename__ = "schools"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(30), nullable=False)
    address = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    owner_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    access_code_id = db.Column(
        db.Integer,
        db.ForeignKey("school_access_codes.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    __table_args__ = (
        db.Index(
            "uq_schools_email_ci",
            text("lower(TRIM(BOTH FROM email))"),
            unique=True,
        ),
    )

    owner = db.relationship("User", foreign_keys=[owner_id], backref=db.backref("owned_schools", lazy="dynamic"))
    access_code = db.relationship("SchoolAccessCode", foreign_keys=[access_code_id], backref=db.backref("schools", lazy="dynamic"))
    users = db.relationship("User", back_populates="school", foreign_keys="User.school_id")
    verification_codes = db.relationship("VerificationCode", back_populates="school")
    user_roles = db.relationship("UserRole", back_populates="school")
    academic_sessions = db.relationship("AcademicSession", back_populates="school")
    school_classes = db.relationship("SchoolClass", back_populates="school")
    students = db.relationship("Student", back_populates="school")
    subjects = db.relationship("Subject", back_populates="school")

