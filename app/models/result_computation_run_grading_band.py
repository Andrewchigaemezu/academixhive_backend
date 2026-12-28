from datetime import datetime, timezone
from sqlalchemy import event, inspect
from sqlalchemy.orm import Session, validates

from app.extensions import db
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand


class ResultComputationRunGradingBand(db.Model):
    __tablename__ = "result_computation_run_grading_bands"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    computation_run_id = db.Column(
        db.Integer,
        db.ForeignKey("result_computation_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_grading_band_id = db.Column(
        db.Integer,
        db.ForeignKey("result_grading_bands.id", ondelete="SET NULL"),
        nullable=True,
    )
    grade = db.Column(db.String(50), nullable=False)
    min_score = db.Column(db.Integer, nullable=False)
    max_score = db.Column(db.Integer, nullable=False)
    remark = db.Column(db.String(100), nullable=False)
    display_order = db.Column(db.Integer, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        db.UniqueConstraint(
            "computation_run_id",
            "grade",
            name="uq_run_grading_band_run_grade",
        ),
        db.UniqueConstraint(
            "computation_run_id",
            "display_order",
            name="uq_run_grading_band_run_display_order",
        ),
        db.CheckConstraint(
            "min_score >= 0 AND min_score <= 100",
            name="ck_run_grading_band_min_score_range",
        ),
        db.CheckConstraint(
            "max_score >= 0 AND max_score <= 100",
            name="ck_run_grading_band_max_score_range",
        ),
        db.CheckConstraint(
            "min_score <= max_score",
            name="ck_run_grading_band_min_le_max",
        ),
        db.CheckConstraint(
            "display_order > 0",
            name="ck_run_grading_band_display_order_positive",
        ),
        db.CheckConstraint(
            "length(trim(grade)) > 0",
            name="ck_run_grading_band_grade_non_blank",
        ),
        db.CheckConstraint(
            "length(trim(remark)) > 0",
            name="ck_run_grading_band_remark_non_blank",
        ),
        db.Index(
            "ix_run_grading_bands_source_grading_band_id",
            "source_grading_band_id",
        ),
    )

    computation_run = db.relationship(
        "ResultComputationRun",
        back_populates="grading_bands",
    )
    source_grading_band = db.relationship("ResultGradingBand")

    @validates("computation_run_id")
    def validate_computation_run_id(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("computation_run_id must be a positive integer.")
        return value

    @validates("source_grading_band_id")
    def validate_source_grading_band_id(self, key, value):
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("source_grading_band_id must be a positive integer or None.")
        return value

    @validates("grade")
    def validate_grade(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("grade must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("grade cannot be empty.")
        if len(cleaned) > 50:
            raise ValueError("grade must not exceed 50 characters.")
        return cleaned

    @validates("min_score")
    def validate_min_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise ValueError("min_score must be an integer between 0 and 100.")
        return value

    @validates("max_score")
    def validate_max_score(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 100:
            raise ValueError("max_score must be an integer between 0 and 100.")
        return value

    @validates("remark")
    def validate_remark(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, str):
            raise ValueError("remark must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("remark cannot be empty.")
        if len(cleaned) > 100:
            raise ValueError("remark must not exceed 100 characters.")
        return cleaned

    @validates("display_order")
    def validate_display_order(self, key, value):
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("display_order must be a positive integer.")
        return value


_IMMUTABLE_SNAPSHOT_FIELDS = (
    "id",
    "computation_run_id",
    "grade",
    "min_score",
    "max_score",
    "remark",
    "display_order",
    "created_at",
)


@event.listens_for(Session, "before_flush")
def _guard_run_grading_band_immutability(session, flush_context, instances):
    """
    Enforces immutability of ResultComputationRunGradingBand snapshot rows at the ORM layer:
    - Rejects any modification to historical grading fields (computation_run_id, grade,
      min_score, max_score, remark, display_order, created_at, id).
    - Allows source_grading_band_id to transition from a positive ID to None ONLY when
      the referenced source ResultGradingBand is genuinely being deleted in the same flush.
    - Rejects arbitrary edits to source_grading_band_id / source_grading_band.
    - Rejects direct snapshot deletion while permitting parent ResultComputationRun cascades.
    """
    dirty_snapshots = [
        obj for obj in session.dirty if isinstance(obj, ResultComputationRunGradingBand)
    ]
    deleted_snapshots = [
        obj for obj in session.deleted if isinstance(obj, ResultComputationRunGradingBand)
    ]
    if not dirty_snapshots and not deleted_snapshots:
        return

    deleted_source_band_ids = {
        obj.id
        for obj in session.deleted
        if isinstance(obj, ResultGradingBand) and obj.id is not None
    }

    for obj in dirty_snapshots:
        if not session.is_modified(obj, include_collections=False):
            continue

        state = inspect(obj)
        for field_name in _IMMUTABLE_SNAPSHOT_FIELDS:
            if state.attrs[field_name].history.has_changes():
                raise ValueError(
                    "ResultComputationRunGradingBand snapshot records are immutable and cannot be modified."
                )

        src_id_hist = state.attrs["source_grading_band_id"].history
        if src_id_hist.has_changes():
            previous_id = src_id_hist.deleted[0] if len(src_id_hist.deleted) == 1 else None
            legitimate_source_delete = (
                obj.source_grading_band_id is None
                and previous_id is not None
                and previous_id in deleted_source_band_ids
            )
            if not legitimate_source_delete:
                raise ValueError(
                    "ResultComputationRunGradingBand source_grading_band_id is immutable and cannot be modified arbitrarily."
                )

        src_rel_hist = state.attrs["source_grading_band"].history
        if src_rel_hist.has_changes():
            removed_band = src_rel_hist.deleted[0] if len(src_rel_hist.deleted) == 1 else None
            added_none_or_empty = len(src_rel_hist.added) == 0 or (
                len(src_rel_hist.added) == 1 and src_rel_hist.added[0] is None
            )
            legitimate_rel_clear = (
                added_none_or_empty
                and isinstance(removed_band, ResultGradingBand)
                and removed_band.id is not None
                and removed_band.id in deleted_source_band_ids
            )
            if not legitimate_rel_clear:
                raise ValueError(
                    "ResultComputationRunGradingBand source_grading_band relationship is immutable."
                )

    if deleted_snapshots:
        deleted_run_ids = {
            obj.id
            for obj in session.deleted
            if isinstance(obj, ResultComputationRun) and obj.id is not None
        }
        for obj in deleted_snapshots:
            if obj.computation_run_id not in deleted_run_ids:
                raise ValueError(
                    "ResultComputationRunGradingBand snapshot records are immutable and cannot be deleted directly."
                )
