from datetime import datetime, timezone
from sqlalchemy.orm import validates
from app.extensions import db


class SchoolResultConfiguration(db.Model):
    __tablename__ = "school_result_configurations"

    FIXED_CA_WEIGHT: int = 30
    FIXED_TEST_WEIGHT: int = 20
    FIXED_EXAM_WEIGHT: int = 50

    EXPECTED_WEIGHTS = {
        "ca_weight": FIXED_CA_WEIGHT,
        "test_weight": FIXED_TEST_WEIGHT,
        "exam_weight": FIXED_EXAM_WEIGHT,
    }

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    school_id = db.Column(db.Integer, db.ForeignKey("schools.id"), nullable=False)
    ca_weight = db.Column(db.Integer, default=FIXED_CA_WEIGHT, nullable=False)
    test_weight = db.Column(db.Integer, default=FIXED_TEST_WEIGHT, nullable=False)
    exam_weight = db.Column(db.Integer, default=FIXED_EXAM_WEIGHT, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint("school_id", name="uq_school_result_configuration_school_id"),
        db.CheckConstraint(f"ca_weight = {FIXED_CA_WEIGHT}", name="ck_school_result_configuration_ca_weight_fixed"),
        db.CheckConstraint(f"test_weight = {FIXED_TEST_WEIGHT}", name="ck_school_result_configuration_test_weight_fixed"),
        db.CheckConstraint(f"exam_weight = {FIXED_EXAM_WEIGHT}", name="ck_school_result_configuration_exam_weight_fixed"),
        db.CheckConstraint(
            f"ca_weight + test_weight + exam_weight = {FIXED_CA_WEIGHT + FIXED_TEST_WEIGHT + FIXED_EXAM_WEIGHT}",
            name="ck_school_result_configuration_total_weight",
        ),
    )

    school = db.relationship("School")

    @property
    def total_weight(self) -> int:
        return self.ca_weight + self.test_weight + self.exam_weight

    @validates("ca_weight", "test_weight", "exam_weight")
    def validate_weight_fields(self, key, value):
        expected = self.EXPECTED_WEIGHTS.get(key)
        if value is None or isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} must be an integer (expected {expected}).")
        if value != expected:
            raise ValueError(f"{key} must be exactly {expected} (received {value}).")
        return value

