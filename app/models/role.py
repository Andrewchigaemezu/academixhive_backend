from app.extensions import db


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(255), unique=True, nullable=False)

    role_permissions = db.relationship("RolePermission", back_populates="role")
    user_roles = db.relationship("UserRole", back_populates="role")
