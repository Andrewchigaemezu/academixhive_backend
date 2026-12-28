from typing import Any, Dict, List, Optional, Tuple, Union
from sqlalchemy import func

from app.extensions import db
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.result_computation_run import ResultComputationRun
from app.models.result_grading_band import ResultGradingBand
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.student_subject_score import StudentSubjectScore
from app.models.user import User
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

_UNSET: Any = object()


class ResultConfigurationService:
    PERMISSION_NAME: str = "manage_result_settings"

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> User:
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to manage result settings for this school.")

        return user

    @classmethod
    def get_effective_weight_metadata(cls, school_id: int) -> Dict[str, Any]:
        """
        Resolves effective CA/Exam weights and source metadata for a school from
        one consistent configuration read:
        - Returns saved SchoolResultConfiguration weights with weight_source="school"
          and is_using_default_weights=False when a saved configuration exists.
        - Otherwise returns system defaults (CA=40, Exam=60) with
          weight_source="system_default" and is_using_default_weights=True.
        """
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")

        config = (
            SchoolResultConfiguration.query.filter_by(school_id=school_id)
            .populate_existing()
            .first()
        )
        if config is not None:
            return {
                "ca_weight": config.ca_weight,
                "exam_weight": config.exam_weight,
                "weight_source": "school",
                "is_using_default_weights": False,
            }

        return {
            "ca_weight": SchoolResultConfiguration.DEFAULT_CA_WEIGHT,
            "exam_weight": SchoolResultConfiguration.DEFAULT_EXAM_WEIGHT,
            "weight_source": "system_default",
            "is_using_default_weights": True,
        }

    @classmethod
    def get_effective_weights(cls, school_id: int) -> Tuple[int, int]:
        """
        Returns the effective (ca_weight, exam_weight) for a school:
        - Returns the saved SchoolResultConfiguration weights if present.
        - Automatically falls back to system defaults (CA=40, Exam=60) otherwise.
        """
        metadata = cls.get_effective_weight_metadata(school_id)
        return metadata["ca_weight"], metadata["exam_weight"]

    @classmethod
    def _validate_weight_value(cls, value: Any, name: str) -> int:
        if value is None:
            raise ValueError(f"{name} is required.")
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"{name} must be an integer between "
                f"{SchoolResultConfiguration.MIN_COMPONENT_WEIGHT} and "
                f"{SchoolResultConfiguration.MAX_COMPONENT_WEIGHT}."
            )
        if (
            value < SchoolResultConfiguration.MIN_COMPONENT_WEIGHT
            or value > SchoolResultConfiguration.MAX_COMPONENT_WEIGHT
        ):
            raise ValueError(
                f"{name} must be between "
                f"{SchoolResultConfiguration.MIN_COMPONENT_WEIGHT} and "
                f"{SchoolResultConfiguration.MAX_COMPONENT_WEIGHT}."
            )
        return value

    @classmethod
    def _validate_assessment_weights(
        cls,
        ca_weight: Any = _UNSET,
        exam_weight: Any = _UNSET,
        default_ca: int = SchoolResultConfiguration.DEFAULT_CA_WEIGHT,
        default_exam: int = SchoolResultConfiguration.DEFAULT_EXAM_WEIGHT,
    ) -> Tuple[int, int]:
        """
        Validates school-configurable (ca_weight, exam_weight):
        - If both are omitted (_UNSET), returns (default_ca, default_exam).
        - If only one is omitted, rejects with ValueError.
        - Enforces non-bool integer in [1, 99] and exact sum == 100.
        """
        if ca_weight is _UNSET and exam_weight is _UNSET:
            return default_ca, default_exam

        if ca_weight is _UNSET or exam_weight is _UNSET:
            raise ValueError("Both ca_weight and exam_weight must be supplied together.")

        c_ca = cls._validate_weight_value(ca_weight, "ca_weight")
        c_exam = cls._validate_weight_value(exam_weight, "exam_weight")

        if c_ca + c_exam != SchoolResultConfiguration.TOTAL_WEIGHT:
            raise ValueError(
                f"ca_weight and exam_weight must add up to {SchoolResultConfiguration.TOTAL_WEIGHT} "
                f"(received {c_ca} + {c_exam} = {c_ca + c_exam})."
            )

        return c_ca, c_exam

    @classmethod
    def _validate_no_conflicting_raw_scores_for_weights(
        cls,
        school_id: int,
        new_ca_weight: int,
        new_exam_weight: int,
    ) -> None:
        """
        Prevents reducing CA/Exam caps below existing unfinalized raw scores for the school.
        Raw scores belonging to class-terms with an active COMPUTED or PUBLISHED computation run
        are already snapshotted and finalized, so they do not block weight updates.
        Scores in class-terms with NO active run, UNLOCKED active runs, or only SUPERSEDED
        historical runs remain unfinalized for future computation and must stay valid.
        """
        finalized_run_exists = (
            db.session.query(ResultComputationRun.id)
            .filter(
                ResultComputationRun.school_id == school_id,
                ResultComputationRun.school_class_id == ClassSubjectOffering.school_class_id,
                ResultComputationRun.academic_term_id == ClassSubjectOffering.academic_term_id,
                ResultComputationRun.is_active.is_(True),
                ResultComputationRun.status.in_(
                    (
                        ResultComputationRun.STATUS_COMPUTED,
                        ResultComputationRun.STATUS_PUBLISHED,
                    )
                ),
            )
            .exists()
        )

        conflict = (
            db.session.query(
                StudentSubjectScore.ca_score,
                StudentSubjectScore.exam_score,
            )
            .join(
                ClassSubjectOffering,
                ClassSubjectOffering.id == StudentSubjectScore.class_subject_offering_id,
            )
            .join(SchoolClass, SchoolClass.id == ClassSubjectOffering.school_class_id)
            .filter(
                SchoolClass.school_id == school_id,
                db.or_(
                    StudentSubjectScore.ca_score > new_ca_weight,
                    StudentSubjectScore.exam_score > new_exam_weight,
                ),
                ~finalized_run_exists,
            )
            .first()
        )

        if conflict is not None:
            ca_val, exam_val = conflict
            raise ValueError(
                f"Cannot set assessment weights to CA={new_ca_weight}/Exam={new_exam_weight}: "
                f"existing unfinalized student scores (e.g., CA={ca_val}, Exam={exam_val}) exceed these limits."
            )

    @classmethod
    def _validate_grade(cls, grade: Any) -> str:
        if grade is None:
            raise ValueError("grade is required.")
        if not isinstance(grade, str) or isinstance(grade, bool):
            raise ValueError("grade must be a string.")
        cleaned = grade.strip()
        if not cleaned:
            raise ValueError("grade cannot be empty.")
        if len(cleaned) > 50:
            raise ValueError("grade must not exceed 50 characters.")
        return cleaned

    @classmethod
    def _validate_score(cls, score: Any, name: str) -> int:
        if score is None:
            raise ValueError(f"{name} is required.")
        if isinstance(score, bool) or not isinstance(score, int):
            raise ValueError(f"{name} must be an integer between 0 and 100.")
        if score < 0 or score > 100:
            raise ValueError(f"{name} must be an integer between 0 and 100.")
        return score

    @classmethod
    def _validate_remark(cls, remark: Any) -> str:
        if remark is None:
            raise ValueError("remark is required.")
        if not isinstance(remark, str) or isinstance(remark, bool):
            raise ValueError("remark must be a string.")
        cleaned = remark.strip()
        if not cleaned:
            raise ValueError("remark cannot be empty.")
        if len(cleaned) > 100:
            raise ValueError("remark must not exceed 100 characters.")
        return cleaned

    @classmethod
    def _validate_display_order(cls, display_order: Any) -> int:
        if display_order is None:
            raise ValueError("display_order is required.")
        if isinstance(display_order, bool) or not isinstance(display_order, int) or display_order <= 0:
            raise ValueError("display_order must be a positive integer.")
        return display_order

    @classmethod
    def _validate_bands_configuration(
        cls,
        bands: List[Dict[str, Any]],
        allow_ids: bool = True,
    ) -> List[Dict[str, Any]]:
        if not isinstance(bands, list) or len(bands) == 0:
            raise ValueError("bands must be a non-empty list.")

        allowed_keys = (
            {"id", "grade", "min_score", "max_score", "remark", "display_order"}
            if allow_ids
            else {"grade", "min_score", "max_score", "remark", "display_order"}
        )
        cleaned_bands = []
        seen_grades = set()
        submitted_ids = []

        for idx, band_data in enumerate(bands):
            if not isinstance(band_data, dict):
                raise ValueError(f"Each grading band item must be a JSON object (item index {idx}).")

            if not allow_ids and "id" in band_data and band_data["id"] is not None:
                raise ValueError(
                    f"Grading band IDs are not accepted during initial creation because all bands are new records (found at index {idx})."
                )

            disallowed = [k for k in band_data if k not in allowed_keys]
            if disallowed:
                raise ValueError(f"Fields not allowed in grading band: {', '.join(sorted(disallowed))}")

            band_id = None
            if allow_ids and "id" in band_data and band_data["id"] is not None:
                b_id = band_data["id"]
                if isinstance(b_id, bool) or not isinstance(b_id, int) or b_id <= 0:
                    raise ValueError(f"id must be a positive integer at index {idx}.")
                band_id = b_id
                submitted_ids.append(band_id)

            for req in ("grade", "min_score", "max_score", "remark", "display_order"):
                if req not in band_data:
                    raise ValueError(f"{req} is required for grading band at index {idx}.")

            c_grade = cls._validate_grade(band_data["grade"])
            c_min = cls._validate_score(band_data["min_score"], "min_score")
            c_max = cls._validate_score(band_data["max_score"], "max_score")
            c_remark = cls._validate_remark(band_data["remark"])
            c_display_order = cls._validate_display_order(band_data["display_order"])

            if c_min > c_max:
                raise ValueError(
                    f"min_score ({c_min}) cannot be greater than max_score ({c_max}) for grade '{c_grade}'."
                )

            grade_lower = c_grade.lower()
            if grade_lower in seen_grades:
                raise ValueError(f"Duplicate grade name '{c_grade}' in submitted configuration.")
            seen_grades.add(grade_lower)

            cleaned_bands.append({
                "id": band_id,
                "grade": c_grade,
                "min_score": c_min,
                "max_score": c_max,
                "remark": c_remark,
                "display_order": c_display_order,
            })

        # Reject duplicate submitted IDs
        if len(submitted_ids) != len(set(submitted_ids)):
            raise ValueError("Duplicate grading band IDs submitted in configuration.")

        # Reject duplicate display orders
        display_orders = [b["display_order"] for b in cleaned_bands]
        if len(display_orders) != len(set(display_orders)):
            raise ValueError("Grading bands cannot have duplicate display orders.")

        # Display orders must form a contiguous sequence beginning at 1
        expected_sequence = list(range(1, len(cleaned_bands) + 1))
        if sorted(display_orders) != expected_sequence:
            raise ValueError(
                "display_order values must form a contiguous sequence starting from 1 (e.g. 1, 2, 3, ...)."
            )

        # Check for overlapping ranges among all pairs
        for i in range(len(cleaned_bands)):
            b1 = cleaned_bands[i]
            for j in range(i + 1, len(cleaned_bands)):
                b2 = cleaned_bands[j]
                if b1["min_score"] <= b2["max_score"] and b2["min_score"] <= b1["max_score"]:
                    raise ValueError(
                        f"Grading ranges overlap between '{b1['grade']}' ({b1['min_score']}–{b1['max_score']}) "
                        f"and '{b2['grade']}' ({b2['min_score']}–{b2['max_score']})."
                    )

        return cleaned_bands

    @classmethod
    def get_result_configuration(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> Tuple[Optional[SchoolResultConfiguration], List[ResultGradingBand]]:
        """
        Retrieves the school's result configuration and its grading bands:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies the school exists
        - Loads SchoolResultConfiguration if initialized, or None if unconfigured
        - Loads ResultGradingBand records ordered by display_order ascending, then id ascending
        - Returns a tuple of (Optional[SchoolResultConfiguration], List[ResultGradingBand])
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        config = SchoolResultConfiguration.query.filter_by(school_id=school_id).first()

        bands = (
            ResultGradingBand.query.filter_by(school_id=school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
        )

        return config, bands

    @classmethod
    def create_initial_configuration(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        bands: Optional[List[Dict[str, Any]]] = None,
        ca_weight: Any = _UNSET,
        exam_weight: Any = _UNSET,
    ) -> Tuple[SchoolResultConfiguration, List[ResultGradingBand]]:
        """
        Creates the initial assessment weight configuration for a school (optionally with initial grading bands):
        - Validates calling user and enforces manage_result_settings permission
        - Verifies the school exists
        - Acquires exclusive school lock via ScoreEntryControlLockService
        - Rejects duplicate configuration if SchoolResultConfiguration already exists for this school
        - Validates configurable assessment weights (defaulting to CA=40, Exam=60 when omitted)
        - Verifies no existing unfinalized raw scores exceed the configured caps
        - When bands is None (omitted):
          * initializes SchoolResultConfiguration without creating, duplicating, or deleting existing grading bands
          * works both when the school has 0 grading bands and when grading bands were already created independently
        - When bands is supplied:
          * validates non-empty grading bands (IDs rejected as new records)
          * rejects if grading bands already exist for this school to prevent duplicate/conflicting bands
        - Commits atomically once and returns (config, school_grading_bands)
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        c_ca, c_exam = cls._validate_assessment_weights(ca_weight, exam_weight)

        cleaned_bands = None
        if bands is not None:
            if not isinstance(bands, list) or len(bands) == 0:
                raise ValueError("bands must be a non-empty list when provided.")
            cleaned_bands = cls._validate_bands_configuration(bands, allow_ids=False)

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            existing_config = (
                SchoolResultConfiguration.query.filter_by(school_id=school_id)
                .populate_existing()
                .first()
            )
            if existing_config:
                raise ValueError(f"Result configuration already exists for school with ID {school_id}.")

            if cleaned_bands is not None:
                existing_bands_count = ResultGradingBand.query.filter_by(school_id=school_id).count()
                if existing_bands_count > 0:
                    raise ValueError(
                        "Grading bands already exist for this school. "
                        "Omit bands when initializing assessment weights, or use configuration sync after initialization."
                    )

            cls._validate_no_conflicting_raw_scores_for_weights(school_id, c_ca, c_exam)

            config = SchoolResultConfiguration(
                school_id=school_id,
                ca_weight=c_ca,
                exam_weight=c_exam,
            )
            db.session.add(config)

            if cleaned_bands is not None:
                for b in cleaned_bands:
                    band = ResultGradingBand(
                        school_id=school_id,
                        grade=b["grade"],
                        min_score=b["min_score"],
                        max_score=b["max_score"],
                        remark=b["remark"],
                        display_order=b["display_order"],
                    )
                    db.session.add(band)

            db.session.commit()
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to create result configuration due to a database error.")

        saved_bands = (
            ResultGradingBand.query.filter_by(school_id=school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
        )

        return config, saved_bands

    @classmethod
    def update_assessment_weights(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        ca_weight: Any = _UNSET,
        exam_weight: Any = _UNSET,
        **kwargs: Any,
    ) -> Tuple[SchoolResultConfiguration, List[ResultGradingBand]]:
        """
        Independently updates (or initializes) a school's CA/Exam assessment weights
        without requiring, creating, modifying, or deleting grading bands:
        - Enforces manage_result_settings permission and school ownership.
        - Rejects unknown fields via kwargs.
        - Validates any supplied ca_weight / exam_weight as strict integers in [1, 99]
          (explicit None, booleans, floats, and strings are rejected).
        - Acquires exclusive school lock before reading/writing SchoolResultConfiguration.
        - If no configuration exists yet, defaults omitted component(s) to CA=40 / Exam=60
          and creates SchoolResultConfiguration.
        - If a configuration exists, preserves omitted component weight(s) from the saved row.
        - Enforces ca_weight + exam_weight == 100 and verifies existing unfinalized raw scores
          do not exceed any reduced cap.
        - Commits atomically once (rolling back on any failure) and returns (config, bands).
        """
        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed: {disallowed}")

        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        parsed_ca = (
            cls._validate_weight_value(ca_weight, "ca_weight")
            if ca_weight is not _UNSET
            else _UNSET
        )
        parsed_exam = (
            cls._validate_weight_value(exam_weight, "exam_weight")
            if exam_weight is not _UNSET
            else _UNSET
        )

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            config = (
                SchoolResultConfiguration.query.filter_by(school_id=school_id)
                .populate_existing()
                .first()
            )

            default_ca = (
                config.ca_weight
                if config is not None
                else SchoolResultConfiguration.DEFAULT_CA_WEIGHT
            )
            default_exam = (
                config.exam_weight
                if config is not None
                else SchoolResultConfiguration.DEFAULT_EXAM_WEIGHT
            )

            eff_ca = parsed_ca if parsed_ca is not _UNSET else default_ca
            eff_exam = parsed_exam if parsed_exam is not _UNSET else default_exam

            if eff_ca + eff_exam != SchoolResultConfiguration.TOTAL_WEIGHT:
                raise ValueError(
                    f"ca_weight and exam_weight must add up to {SchoolResultConfiguration.TOTAL_WEIGHT} "
                    f"(received {eff_ca} + {eff_exam} = {eff_ca + eff_exam})."
                )

            if config is None or (eff_ca, eff_exam) != (config.ca_weight, config.exam_weight):
                cls._validate_no_conflicting_raw_scores_for_weights(school_id, eff_ca, eff_exam)

            if config is None:
                config = SchoolResultConfiguration(
                    school_id=school_id,
                    ca_weight=eff_ca,
                    exam_weight=eff_exam,
                )
                db.session.add(config)
            else:
                config.ca_weight = eff_ca
                config.exam_weight = eff_exam

            db.session.commit()
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to update assessment weights due to a database error.")

        saved_bands = (
            ResultGradingBand.query.filter_by(school_id=school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
        )

        return config, saved_bands

    @classmethod
    def sync_result_configuration(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        bands: List[Dict[str, Any]],
        ca_weight: Any = _UNSET,
        exam_weight: Any = _UNSET,
    ) -> Tuple[SchoolResultConfiguration, List[ResultGradingBand]]:
        """
        Canonical full result configuration synchronization for an initialized school:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies school exists and acquires exclusive school lock
        - Requires that the school has already been initialized with a result configuration
        - Validates configurable assessment weights (preserving existing weights if omitted)
        - Rejects weight changes that invalidate existing unfinalized raw scores
        - Validates complete submitted grading band configuration
        - Verifies any submitted band IDs belong to this school
        - Commits configuration and grading bands atomically
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        cleaned_bands = cls._validate_bands_configuration(bands, allow_ids=True)

        submitted_ids = [b["id"] for b in cleaned_bands if b.get("id") is not None]
        if len(submitted_ids) != len(set(submitted_ids)):
            raise ValueError("Duplicate grading band IDs submitted in configuration.")

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            config = (
                SchoolResultConfiguration.query.filter_by(school_id=school_id)
                .populate_existing()
                .first()
            )
            if not config:
                raise ValueError(
                    f"Result configuration has not been initialized for school with ID {school_id}. "
                    "Please perform initial configuration before synchronizing."
                )

            c_ca, c_exam = cls._validate_assessment_weights(
                ca_weight,
                exam_weight,
                default_ca=config.ca_weight,
                default_exam=config.exam_weight,
            )

            if (c_ca, c_exam) != (config.ca_weight, config.exam_weight):
                cls._validate_no_conflicting_raw_scores_for_weights(school_id, c_ca, c_exam)

            existing_bands_for_school = {
                b.id: b
                for b in ResultGradingBand.query.filter_by(school_id=school_id)
                .populate_existing()
                .all()
            }

            # Verify all supplied IDs belong to this school
            for s_id in submitted_ids:
                if s_id not in existing_bands_for_school:
                    other_band = db.session.get(ResultGradingBand, s_id)
                    if other_band:
                        raise ValueError(f"Grading band with ID {s_id} does not belong to this school.")
                    raise ValueError(f"Grading band with ID {s_id} not found.")

            submitted_id_set = set(submitted_ids)

            # 1. Update SchoolResultConfiguration weights
            config.ca_weight = c_ca
            config.exam_weight = c_exam

            # 2. Remove existing bands whose IDs are not present in the submitted configuration
            for band_id, band in existing_bands_for_school.items():
                if band_id not in submitted_id_set:
                    db.session.delete(band)

            db.session.flush()

            # 3. Temporarily rename existing bands being updated to prevent transient unique
            # constraint collisions on (school_id, grade) if grades are swapped or altered
            for b_data in cleaned_bands:
                if b_data.get("id") is not None:
                    band = existing_bands_for_school[b_data["id"]]
                    band.grade = f"__temp_{band.id}__"

            db.session.flush()

            # 4. Update existing submitted bands and create new bands
            for b_data in cleaned_bands:
                band_id = b_data.get("id")
                if band_id is not None:
                    band = existing_bands_for_school[band_id]
                    band.grade = b_data["grade"]
                    band.min_score = b_data["min_score"]
                    band.max_score = b_data["max_score"]
                    band.remark = b_data["remark"]
                    band.display_order = b_data["display_order"]
                else:
                    new_band = ResultGradingBand(
                        school_id=school_id,
                        grade=b_data["grade"],
                        min_score=b_data["min_score"],
                        max_score=b_data["max_score"],
                        remark=b_data["remark"],
                        display_order=b_data["display_order"],
                    )
                    db.session.add(new_band)

            db.session.commit()
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to synchronize result configuration due to a database error.")

        saved_bands = (
            ResultGradingBand.query.filter_by(school_id=school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
        )

        return config, saved_bands

    @classmethod
    def list_grading_bands(
        cls,
        calling_user: Union[User, int],
        school_id: int,
    ) -> List[ResultGradingBand]:
        """
        Lists all grading bands belonging to a school:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies school exists
        - Returns grading bands ordered by display_order ascending, then id ascending
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        return (
            ResultGradingBand.query.filter_by(school_id=school_id)
            .order_by(ResultGradingBand.display_order.asc(), ResultGradingBand.id.asc())
            .all()
        )

    @classmethod
    def _shift_display_orders_for_insert(cls, school_id: int, position: int) -> None:
        """
        Shifts all existing bands with display_order >= position upward by 1
        to make room for inserting a new band at `position`.
        """
        bands = (
            ResultGradingBand.query.filter(
                ResultGradingBand.school_id == school_id,
                ResultGradingBand.display_order >= position,
            )
            .order_by(ResultGradingBand.display_order.desc())
            .populate_existing()
            .all()
        )
        for band in bands:
            band.display_order += 1
        db.session.flush()

    @classmethod
    def _reorder_display_orders_on_update(
        cls, school_id: int, band_id: int, old_order: int, new_order: int
    ) -> None:
        """
        Reorders bands when an existing band's display_order changes:
        - If new_order == old_order: no reordering needed.
        - If new_order < old_order:
          shifts bands in [new_order, old_order - 1] upward by 1.
        - If new_order > old_order:
          shifts bands in [old_order + 1, new_order] downward by 1.
        """
        if old_order == new_order:
            return

        if new_order < old_order:
            bands = (
                ResultGradingBand.query.filter(
                    ResultGradingBand.school_id == school_id,
                    ResultGradingBand.id != band_id,
                    ResultGradingBand.display_order >= new_order,
                    ResultGradingBand.display_order <= old_order - 1,
                )
                .order_by(ResultGradingBand.display_order.desc())
                .populate_existing()
                .all()
            )
            for band in bands:
                band.display_order += 1
        else:
            bands = (
                ResultGradingBand.query.filter(
                    ResultGradingBand.school_id == school_id,
                    ResultGradingBand.id != band_id,
                    ResultGradingBand.display_order >= old_order + 1,
                    ResultGradingBand.display_order <= new_order,
                )
                .order_by(ResultGradingBand.display_order.asc())
                .populate_existing()
                .all()
            )
            for band in bands:
                band.display_order -= 1

        db.session.flush()

    @classmethod
    def _normalize_display_orders_after_delete(cls, school_id: int, deleted_order: int) -> None:
        """
        Shifts all bands with display_order > deleted_order downward by 1
        to keep display_order contiguous (1..N) after deleting a band.
        """
        bands = (
            ResultGradingBand.query.filter(
                ResultGradingBand.school_id == school_id,
                ResultGradingBand.display_order > deleted_order,
            )
            .order_by(ResultGradingBand.display_order.asc())
            .populate_existing()
            .all()
        )
        for band in bands:
            band.display_order -= 1
        db.session.flush()

    @classmethod
    def create_grading_band(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        grade: str,
        min_score: int,
        max_score: int,
        remark: str,
        display_order: int,
    ) -> ResultGradingBand:
        """
        Creates a single grading band for a school:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies school exists (does not require a saved SchoolResultConfiguration)
        - Validates fields: scores within 0–100, min_score <= max_score, display_order > 0, non-empty grade and remark
        - Acquires exclusive school lock via ScoreEntryControlLockService before authoritative reads and writes
        - Validates display_order insertion position:
          * if no bands exist, must be 1
          * if N bands exist, valid range is 1..N+1
        - Shifts existing bands at >= display_order upward by 1 to maintain contiguous sequence
        - Prevents duplicate grade names within the school (case-insensitively)
        - Prevents overlapping score ranges with existing grading bands in the school
        - Commits once (or rolls back on failure) and returns the created ResultGradingBand
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        c_grade = cls._validate_grade(grade)
        c_min = cls._validate_score(min_score, "min_score")
        c_max = cls._validate_score(max_score, "max_score")
        c_remark = cls._validate_remark(remark)
        c_display_order = cls._validate_display_order(display_order)

        if c_min > c_max:
            raise ValueError(f"min_score ({c_min}) cannot be greater than max_score ({c_max}).")

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            current_count = ResultGradingBand.query.filter_by(school_id=school_id).count()
            if current_count == 0:
                if c_display_order != 1:
                    raise ValueError("display_order must be 1 when no grading bands exist for this school.")
            else:
                if c_display_order < 1 or c_display_order > current_count + 1:
                    raise ValueError(
                        f"display_order must be between 1 and {current_count + 1} (received {c_display_order})."
                    )

            # Duplicate grade check within school
            duplicate_grade = (
                ResultGradingBand.query.filter(
                    ResultGradingBand.school_id == school_id,
                    func.lower(ResultGradingBand.grade) == c_grade.lower(),
                )
                .populate_existing()
                .first()
            )
            if duplicate_grade:
                raise ValueError(f"A grading band with grade '{c_grade}' already exists for this school.")

            # Range overlap check against existing bands in school
            overlapping_band = (
                ResultGradingBand.query.filter(
                    ResultGradingBand.school_id == school_id,
                    ResultGradingBand.min_score <= c_max,
                    c_min <= ResultGradingBand.max_score,
                )
                .populate_existing()
                .first()
            )
            if overlapping_band:
                raise ValueError(
                    f"Score range {c_min}–{c_max} overlaps with existing grade '{overlapping_band.grade}' "
                    f"({overlapping_band.min_score}–{overlapping_band.max_score})."
                )

            if c_display_order <= current_count:
                cls._shift_display_orders_for_insert(school_id, c_display_order)

            band = ResultGradingBand(
                school_id=school_id,
                grade=c_grade,
                min_score=c_min,
                max_score=c_max,
                remark=c_remark,
                display_order=c_display_order,
            )
            db.session.add(band)
            db.session.commit()
            return band
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to create grading band due to a database error.")

    @classmethod
    def update_grading_band(
        cls,
        calling_user: Union[User, int],
        band_id: int,
        grade: Any = _UNSET,
        min_score: Any = _UNSET,
        max_score: Any = _UNSET,
        remark: Any = _UNSET,
        display_order: Any = _UNSET,
        **kwargs: Any,
    ) -> ResultGradingBand:
        """
        Updates an individual grading band:
        - Rejects unknown fields via kwargs
        - Verifies grading band exists and enforces manage_result_settings permission for the band's school
        - Does not require a saved SchoolResultConfiguration
        - Pre-validates supplied field types/ranges
        - Acquires exclusive school lock via ScoreEntryControlLockService and refreshes target band
        - Checks for duplicate grade name excluding this band
        - If display_order is updated:
          * verifies requested order is between 1 and total count N
          * automatically reorders other bands to preserve contiguous 1..N sequence
        - Checks for overlapping score ranges against other grading bands in the school
        - Commits once (or rolls back on failure) and returns updated ResultGradingBand
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not band_id or not isinstance(band_id, int) or isinstance(band_id, bool) or band_id <= 0:
            raise ValueError("Valid grading band ID is required.")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if (
            grade is _UNSET
            and min_score is _UNSET
            and max_score is _UNSET
            and remark is _UNSET
            and display_order is _UNSET
        ):
            raise ValueError("At least one field must be provided for update.")

        band = db.session.get(ResultGradingBand, band_id)
        if not band:
            raise ValueError(f"Grading band with ID {band_id} not found.")

        cls._require_permission(calling_user, band.school_id)
        school_id = band.school_id

        parsed_grade = cls._validate_grade(grade) if grade is not _UNSET else _UNSET
        parsed_min = cls._validate_score(min_score, "min_score") if min_score is not _UNSET else _UNSET
        parsed_max = cls._validate_score(max_score, "max_score") if max_score is not _UNSET else _UNSET
        parsed_remark = cls._validate_remark(remark) if remark is not _UNSET else _UNSET
        parsed_order = (
            cls._validate_display_order(display_order) if display_order is not _UNSET else _UNSET
        )

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            band = (
                ResultGradingBand.query.filter_by(id=band_id, school_id=school_id)
                .populate_existing()
                .first()
            )
            if not band:
                raise ValueError(f"Grading band with ID {band_id} not found.")

            eff_grade = parsed_grade if parsed_grade is not _UNSET else band.grade
            eff_min = parsed_min if parsed_min is not _UNSET else band.min_score
            eff_max = parsed_max if parsed_max is not _UNSET else band.max_score
            eff_remark = parsed_remark if parsed_remark is not _UNSET else band.remark
            eff_display_order = parsed_order if parsed_order is not _UNSET else band.display_order

            if eff_min > eff_max:
                raise ValueError(f"min_score ({eff_min}) cannot be greater than max_score ({eff_max}).")

            if parsed_order is not _UNSET:
                current_count = ResultGradingBand.query.filter_by(school_id=school_id).count()
                if eff_display_order < 1 or eff_display_order > current_count:
                    raise ValueError(
                        f"display_order must be between 1 and {current_count} (received {eff_display_order})."
                    )

            # Check duplicate grade within school excluding this band
            if parsed_grade is not _UNSET:
                duplicate_grade = (
                    ResultGradingBand.query.filter(
                        ResultGradingBand.school_id == school_id,
                        ResultGradingBand.id != band.id,
                        func.lower(ResultGradingBand.grade) == eff_grade.lower(),
                    )
                    .populate_existing()
                    .first()
                )
                if duplicate_grade:
                    raise ValueError(f"A grading band with grade '{eff_grade}' already exists for this school.")

            # Check range overlap against other bands in this school
            if parsed_min is not _UNSET or parsed_max is not _UNSET:
                overlapping_band = (
                    ResultGradingBand.query.filter(
                        ResultGradingBand.school_id == school_id,
                        ResultGradingBand.id != band.id,
                        ResultGradingBand.min_score <= eff_max,
                        eff_min <= ResultGradingBand.max_score,
                    )
                    .populate_existing()
                    .first()
                )
                if overlapping_band:
                    raise ValueError(
                        f"Score range {eff_min}–{eff_max} overlaps with existing grade '{overlapping_band.grade}' "
                        f"({overlapping_band.min_score}–{overlapping_band.max_score})."
                    )

            if parsed_grade is not _UNSET:
                band.grade = eff_grade
            if parsed_min is not _UNSET:
                band.min_score = eff_min
            if parsed_max is not _UNSET:
                band.max_score = eff_max
            if parsed_remark is not _UNSET:
                band.remark = eff_remark
            if parsed_order is not _UNSET and eff_display_order != band.display_order:
                cls._reorder_display_orders_on_update(
                    school_id=school_id,
                    band_id=band.id,
                    old_order=band.display_order,
                    new_order=eff_display_order,
                )
                band.display_order = eff_display_order

            db.session.commit()
            return band
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to update grading band due to a database error.")

    @classmethod
    def remove_grading_band(
        cls,
        calling_user: Union[User, int],
        band_id: int,
    ) -> bool:
        """
        Removes an individual grading band:
        - Verifies grading band exists and enforces manage_result_settings permission for the band's school
        - Does not require a saved SchoolResultConfiguration
        - Acquires exclusive school lock via ScoreEntryControlLockService and refreshes target band
        - Prevents removing the only remaining grading band for the school
        - Deletes band and shifts subsequent bands downward by 1 to maintain contiguous 1..N order
        - Commits once (or rolls back on failure) and returns True
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not band_id or not isinstance(band_id, int) or isinstance(band_id, bool) or band_id <= 0:
            raise ValueError("Valid grading band ID is required.")

        band = db.session.get(ResultGradingBand, band_id)
        if not band:
            raise ValueError(f"Grading band with ID {band_id} not found.")

        cls._require_permission(calling_user, band.school_id)
        school_id = band.school_id

        try:
            ScoreEntryControlLockService.lock_school_exclusive(school_id)

            band = (
                ResultGradingBand.query.filter_by(id=band_id, school_id=school_id)
                .populate_existing()
                .first()
            )
            if not band:
                raise ValueError(f"Grading band with ID {band_id} not found.")

            current_count = ResultGradingBand.query.filter_by(school_id=school_id).count()
            if current_count <= 1:
                raise ValueError(
                    "Cannot remove the only remaining grading band. A school result configuration must have at least one grading band."
                )

            deleted_order = band.display_order
            db.session.delete(band)
            db.session.flush()
            cls._normalize_display_orders_after_delete(school_id, deleted_order)
            db.session.commit()
            return True
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to remove grading band due to a database error.")
