from app.extensions import db

class Permission(db.Model):
    __tablename__ = "permissions"
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(255), unique=True, nullable=False)
    description = db.Column(db.String(255), nullable=False)

    role_permissions = db.relationship("RolePermission", back_populates="permission")