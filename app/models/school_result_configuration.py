from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class SchoolResultConfiguration(db.Model):
    __tablename__ = "school_result_configurations"

    DEFAULT_CA_WEIGHT: int = 40
    DEFAULT_EXAM_WEIGHT: int = 60
    TOTAL_WEIGHT: int = 100
    MIN_COMPONENT_WEIGHT: int = 1
    MAX_COMPONENT_WEIGHT: int = 99

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    ca_weight = db.Column(db.Integer, default=DEFAULT_CA_WEIGHT, nullable=False)
    exam_weight = db.Column(db.Integer, default=DEFAULT_EXAM_WEIGHT, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint("school_id", name="uq_school_result_configuration_school_id"),
        db.CheckConstraint(
            f"ca_weight >= {MIN_COMPONENT_WEIGHT} AND ca_weight <= {MAX_COMPONENT_WEIGHT}",
            name="ck_school_result_configuration_ca_weight_range",
        ),
        db.CheckConstraint(
            f"exam_weight >= {MIN_COMPONENT_WEIGHT} AND exam_weight <= {MAX_COMPONENT_WEIGHT}",
            name="ck_school_result_configuration_exam_weight_range",
        ),
        db.CheckConstraint(
            f"ca_weight + exam_weight = {TOTAL_WEIGHT}",
            name="ck_school_result_configuration_total_weight",
        ),
    )

    school = db.relationship("School")

    @property
    def total_weight(self) -> int:
        return self.ca_weight + self.exam_weight

    @validates("ca_weight", "exam_weight")
    def validate_weight_fields(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"{key} must be an integer between {self.MIN_COMPONENT_WEIGHT} and {self.MAX_COMPONENT_WEIGHT}."
            )
        if value < self.MIN_COMPONENT_WEIGHT or value > self.MAX_COMPONENT_WEIGHT:
            raise ValueError(
                f"{key} must be between {self.MIN_COMPONENT_WEIGHT} and {self.MAX_COMPONENT_WEIGHT} (received {value})."
            )
        return value

