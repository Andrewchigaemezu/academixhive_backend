from typing import Any, Dict, List, Optional, Tuple, Union
from sqlalchemy import func

from app.extensions import db
from app.models.result_grading_band import ResultGradingBand
from app.models.school import School
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.user import User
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
    def _validate_assessment_structure(cls) -> Tuple[int, int, int]:
        """
        Returns the authoritative fixed assessment structure (CA=30, Test=20, Exam=50).
        The assessment structure is fixed by client specification and is not school-configurable.
        """
        return (
            SchoolResultConfiguration.FIXED_CA_WEIGHT,
            SchoolResultConfiguration.FIXED_TEST_WEIGHT,
            SchoolResultConfiguration.FIXED_EXAM_WEIGHT,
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
        bands: List[Dict[str, Any]],
    ) -> Tuple[SchoolResultConfiguration, List[ResultGradingBand]]:
        """
        Creates the initial result configuration for a school:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies the school exists
        - Rejects duplicate configuration if already exists for this school
        - Enforces fixed assessment weights: CA=30, Test=20, Exam=50
        - Requires initial grading bands (bands cannot be empty; IDs rejected as new records)
        - Commits configuration and bands atomically once and returns (config, bands)
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        existing_config = SchoolResultConfiguration.query.filter_by(school_id=school_id).first()
        if existing_config:
            raise ValueError(f"Result configuration already exists for school with ID {school_id}.")

        if bands is None or not isinstance(bands, list) or len(bands) == 0:
            raise ValueError("Grading bands are required for initial result configuration.")

        c_ca, c_test, c_exam = cls._validate_assessment_structure()
        cleaned_bands = cls._validate_bands_configuration(bands, allow_ids=False)

        try:
            config = SchoolResultConfiguration(
                school_id=school_id,
                ca_weight=c_ca,
                test_weight=c_test,
                exam_weight=c_exam,
            )
            db.session.add(config)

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
    def sync_result_configuration(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        bands: List[Dict[str, Any]],
    ) -> Tuple[SchoolResultConfiguration, List[ResultGradingBand]]:
        """
        Canonical full result configuration synchronization for an initialized school:
        - Validates calling user and enforces manage_result_settings permission
        - Verifies school exists
        - Requires that the school has already been initialized with a result configuration
        - Enforces fixed assessment weights: CA=30, Test=20, Exam=50
        - Validates complete submitted grading band configuration
        - Verifies any submitted band IDs belong to this school
        - In a single atomic transaction:
          * ensures SchoolResultConfiguration has fixed weights (30/20/50)
          * removes omitted existing grading bands
          * safely swaps grades using temporary placeholders to satisfy unique constraints
          * updates existing grading bands
          * creates newly submitted grading bands
          * commits once on success; rolls back completely on any failure
        - Returns (SchoolResultConfiguration, List[ResultGradingBand])
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        config = SchoolResultConfiguration.query.filter_by(school_id=school_id).first()
        if not config:
            raise ValueError(
                f"Result configuration has not been initialized for school with ID {school_id}. "
                "Please perform initial configuration before synchronizing."
            )

        c_ca, c_test, c_exam = cls._validate_assessment_structure()
        cleaned_bands = cls._validate_bands_configuration(bands, allow_ids=True)

        submitted_ids = [b["id"] for b in cleaned_bands if b.get("id") is not None]
        if len(submitted_ids) != len(set(submitted_ids)):
            raise ValueError("Duplicate grading band IDs submitted in configuration.")

        existing_bands_for_school = {
            b.id: b for b in ResultGradingBand.query.filter_by(school_id=school_id).all()
        }

        # Verify all supplied IDs belong to this school
        for s_id in submitted_ids:
            if s_id not in existing_bands_for_school:
                other_band = db.session.get(ResultGradingBand, s_id)
                if other_band:
                    raise ValueError(f"Grading band with ID {s_id} does not belong to this school.")
                raise ValueError(f"Grading band with ID {s_id} not found.")

        submitted_id_set = set(submitted_ids)

        try:
            # 1. Ensure SchoolResultConfiguration has fixed weights (30/20/50)
            config.ca_weight = c_ca
            config.test_weight = c_test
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
        - Verifies school exists
        - Validates fields: scores within 0–100, min_score <= max_score, display_order > 0, non-empty grade and remark
        - Validates display_order insertion position:
          * if no bands exist, must be 1
          * if N bands exist, valid range is 1..N+1
        - Shifts existing bands at >= display_order upward by 1 to maintain contiguous sequence
        - Prevents duplicate grade names within the school (case-insensitively)
        - Prevents overlapping score ranges with existing grading bands in the school
        - Commits once and returns the created ResultGradingBand
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        config = SchoolResultConfiguration.query.filter_by(school_id=school_id).first()
        if not config:
            raise ValueError(
                f"Result configuration has not been initialized for school with ID {school_id}. "
                "Please initialize result configuration before adding individual grading bands."
            )

        c_grade = cls._validate_grade(grade)
        c_min = cls._validate_score(min_score, "min_score")
        c_max = cls._validate_score(max_score, "max_score")
        c_remark = cls._validate_remark(remark)
        c_display_order = cls._validate_display_order(display_order)

        if c_min > c_max:
            raise ValueError(f"min_score ({c_min}) cannot be greater than max_score ({c_max}).")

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
        duplicate_grade = ResultGradingBand.query.filter(
            ResultGradingBand.school_id == school_id,
            func.lower(ResultGradingBand.grade) == c_grade.lower(),
        ).first()
        if duplicate_grade:
            raise ValueError(f"A grading band with grade '{c_grade}' already exists for this school.")

        # Range overlap check against existing bands in school
        overlapping_band = ResultGradingBand.query.filter(
            ResultGradingBand.school_id == school_id,
            ResultGradingBand.min_score <= c_max,
            c_min <= ResultGradingBand.max_score,
        ).first()
        if overlapping_band:
            raise ValueError(
                f"Score range {c_min}–{c_max} overlaps with existing grade '{overlapping_band.grade}' "
                f"({overlapping_band.min_score}–{overlapping_band.max_score})."
            )

        try:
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
        - Validates supplied fields
        - Checks for duplicate grade name excluding this band
        - If display_order is updated:
          * verifies requested order is between 1 and total count N
          * automatically reorders other bands to preserve contiguous 1..N sequence
        - Checks for overlapping score ranges against other grading bands in the school
        - Commits once and returns updated ResultGradingBand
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

        config = SchoolResultConfiguration.query.filter_by(school_id=band.school_id).first()
        if not config:
            raise ValueError(
                f"Result configuration has not been initialized for school with ID {band.school_id}."
            )

        eff_grade = cls._validate_grade(grade) if grade is not _UNSET else band.grade
        eff_min = cls._validate_score(min_score, "min_score") if min_score is not _UNSET else band.min_score
        eff_max = cls._validate_score(max_score, "max_score") if max_score is not _UNSET else band.max_score
        eff_remark = cls._validate_remark(remark) if remark is not _UNSET else band.remark
        eff_display_order = (
            cls._validate_display_order(display_order) if display_order is not _UNSET else band.display_order
        )

        if eff_min > eff_max:
            raise ValueError(f"min_score ({eff_min}) cannot be greater than max_score ({eff_max}).")

        if display_order is not _UNSET:
            current_count = ResultGradingBand.query.filter_by(school_id=band.school_id).count()
            if eff_display_order < 1 or eff_display_order > current_count:
                raise ValueError(
                    f"display_order must be between 1 and {current_count} (received {eff_display_order})."
                )

        # Check duplicate grade within school excluding this band
        if grade is not _UNSET:
            duplicate_grade = ResultGradingBand.query.filter(
                ResultGradingBand.school_id == band.school_id,
                ResultGradingBand.id != band.id,
                func.lower(ResultGradingBand.grade) == eff_grade.lower(),
            ).first()
            if duplicate_grade:
                raise ValueError(f"A grading band with grade '{eff_grade}' already exists for this school.")

        # Check range overlap against other bands in this school
        if min_score is not _UNSET or max_score is not _UNSET:
            overlapping_band = ResultGradingBand.query.filter(
                ResultGradingBand.school_id == band.school_id,
                ResultGradingBand.id != band.id,
                ResultGradingBand.min_score <= eff_max,
                eff_min <= ResultGradingBand.max_score,
            ).first()
            if overlapping_band:
                raise ValueError(
                    f"Score range {eff_min}–{eff_max} overlaps with existing grade '{overlapping_band.grade}' "
                    f"({overlapping_band.min_score}–{overlapping_band.max_score})."
                )

        try:
            if grade is not _UNSET:
                band.grade = eff_grade
            if min_score is not _UNSET:
                band.min_score = eff_min
            if max_score is not _UNSET:
                band.max_score = eff_max
            if remark is not _UNSET:
                band.remark = eff_remark
            if display_order is not _UNSET and eff_display_order != band.display_order:
                cls._reorder_display_orders_on_update(
                    school_id=band.school_id,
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
        - Deletes band and shifts subsequent bands downward by 1 to maintain contiguous 1..N order
        - Commits once and returns True
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not band_id or not isinstance(band_id, int) or isinstance(band_id, bool) or band_id <= 0:
            raise ValueError("Valid grading band ID is required.")

        band = db.session.get(ResultGradingBand, band_id)
        if not band:
            raise ValueError(f"Grading band with ID {band_id} not found.")

        cls._require_permission(calling_user, band.school_id)

        config = SchoolResultConfiguration.query.filter_by(school_id=band.school_id).first()
        if not config:
            raise ValueError(
                f"Result configuration has not been initialized for school with ID {band.school_id}."
            )

        current_count = ResultGradingBand.query.filter_by(school_id=band.school_id).count()
        if current_count <= 1:
            raise ValueError(
                "Cannot remove the only remaining grading band. A school result configuration must have at least one grading band."
            )

        deleted_order = band.display_order
        school_id = band.school_id

        try:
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
