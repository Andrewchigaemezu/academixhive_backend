from typing import Any, List, Optional, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.school import School
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

_UNSET: Any = object()


class PsychomotorSkillService:
    PERMISSION_NAME: str = "manage_psychomotor_skills"
    PERMISSION_ENTER_SCORES: str = "enter_psychomotor_scores"
    UNIQUE_NAME_INDEX_NAME: str = "uq_psychomotor_skill_school_name_lower"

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
            raise PermissionError("User does not have permission to manage psychomotor skills for this school.")

        return user

    @classmethod
    def _is_unique_name_violation(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a violation
        of the specific unique index `uq_psychomotor_skill_school_name_lower`.
        """
        orig = getattr(error, "orig", None)
        if orig is not None:
            diag = getattr(orig, "diag", None)
            if diag is not None:
                constraint_name = getattr(diag, "constraint_name", None)
                if constraint_name == cls.UNIQUE_NAME_INDEX_NAME:
                    return True

        return cls.UNIQUE_NAME_INDEX_NAME in str(error).lower()

    @classmethod
    def _validate_name(cls, name: Any) -> str:
        if name is None:
            raise ValueError("name is required.")
        if not isinstance(name, str) or isinstance(name, bool):
            raise ValueError("name must be a string.")
        cleaned = name.strip()
        if not cleaned:
            raise ValueError("name cannot be empty.")
        if len(cleaned) > 100:
            raise ValueError("name must not exceed 100 characters.")
        return cleaned

    @classmethod
    def _validate_is_active(cls, is_active: Any) -> bool:
        if is_active is None:
            raise ValueError("is_active is required.")
        if not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean.")
        return is_active

    @classmethod
    def list_psychomotor_skills(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        is_active: Optional[bool] = None,
    ) -> List[PsychomotorSkill]:
        """
        Lists psychomotor skills belonging to a school:
        - Validates calling user and enforces manage_psychomotor_skills or enter_psychomotor_scores
        - For teachers with enter_psychomotor_scores, returns ONLY active skills (never exposes inactive)
        - For managers (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN with manage_psychomotor_skills),
          preserves management visibility (can view active, inactive, or all based on is_active param)
        - Verifies school exists
        - Returns skills ordered deterministically by name ascending, then id ascending
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")

        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )

        is_manager = AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        )

        is_evaluator = False
        if not is_manager:
            is_evaluator = AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.PERMISSION_ENTER_SCORES,
                school_id=target_school.id,
            )

        if not is_manager and not is_evaluator:
            raise PermissionError("User does not have permission to view psychomotor skills for this school.")

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        query = PsychomotorSkill.query.filter_by(school_id=school_id)
        if is_manager:
            if is_active is not None:
                query = query.filter_by(is_active=is_active)
        else:
            # TEACHER: return ONLY active psychomotor skills (is_active = True); do not expose inactive skills
            if is_active is False:
                return []
            query = query.filter_by(is_active=True)

        return query.order_by(
            func.lower(PsychomotorSkill.name).asc(),
            PsychomotorSkill.id.asc(),
        ).all()

    @classmethod
    def create_psychomotor_skill(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        name: str,
        is_active: bool = True,
    ) -> PsychomotorSkill:
        """
        Creates a new psychomotor skill for a school:
        - Validates calling user and enforces manage_psychomotor_skills permission
        - Verifies school exists
        - Validates fields: name, is_active
        - Prevents duplicate skill names within the school (case-insensitively)
        - Catches unique index race conditions (IntegrityError) and raises friendly ValueError
        - Commits once on success and rolls back on failure
        - Returns created PsychomotorSkill
        """
        cls._require_permission(calling_user, school_id)

        school = db.session.get(School, school_id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        c_name = cls._validate_name(name)
        c_active = cls._validate_is_active(is_active)

        duplicate_name = PsychomotorSkill.query.filter(
            PsychomotorSkill.school_id == school_id,
            func.lower(PsychomotorSkill.name) == c_name.lower(),
        ).first()
        if duplicate_name:
            raise ValueError(f"A psychomotor skill with name '{c_name}' already exists for this school.")

        try:
            skill = PsychomotorSkill(
                school_id=school_id,
                name=c_name,
                is_active=c_active,
            )
            db.session.add(skill)
            db.session.commit()
            return skill
        except IntegrityError as e:
            db.session.rollback()
            if cls._is_unique_name_violation(e):
                raise ValueError(f"A psychomotor skill with name '{c_name}' already exists for this school.")
            raise ValueError("Failed to create psychomotor skill due to a database error.")
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to create psychomotor skill due to a database error.")

    @classmethod
    def update_psychomotor_skill(
        cls,
        calling_user: Union[User, int],
        skill_id: int,
        name: Any = _UNSET,
        is_active: Any = _UNSET,
        **kwargs: Any,
    ) -> PsychomotorSkill:
        """
        Updates an individual psychomotor skill:
        - Rejects unknown fields via kwargs
        - Verifies skill exists and derives school from skill.school_id
        - Enforces manage_psychomotor_skills permission for the skill's school
        - Validates supplied fields
        - Checks for duplicate skill name within school excluding this skill (case-insensitively)
        - Catches unique index race conditions (IntegrityError) and raises friendly ValueError
        - Commits once on success and rolls back on failure
        - Returns updated PsychomotorSkill
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not skill_id or not isinstance(skill_id, int) or isinstance(skill_id, bool) or skill_id <= 0:
            raise ValueError("Valid psychomotor skill ID is required.")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if name is _UNSET and is_active is _UNSET:
            raise ValueError("At least one field must be provided for update.")

        skill = db.session.get(PsychomotorSkill, skill_id)
        if not skill:
            raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

        cls._require_permission(calling_user, skill.school_id)

        eff_name = cls._validate_name(name) if name is not _UNSET else skill.name
        eff_active = cls._validate_is_active(is_active) if is_active is not _UNSET else skill.is_active

        if name is not _UNSET:
            duplicate_name = PsychomotorSkill.query.filter(
                PsychomotorSkill.school_id == skill.school_id,
                PsychomotorSkill.id != skill.id,
                func.lower(PsychomotorSkill.name) == eff_name.lower(),
            ).first()
            if duplicate_name:
                raise ValueError(f"A psychomotor skill with name '{eff_name}' already exists for this school.")

        try:
            if name is not _UNSET:
                skill.name = eff_name
            if is_active is not _UNSET:
                skill.is_active = eff_active

            db.session.commit()
            return skill
        except IntegrityError as e:
            db.session.rollback()
            if cls._is_unique_name_violation(e):
                raise ValueError(f"A psychomotor skill with name '{eff_name}' already exists for this school.")
            raise ValueError("Failed to update psychomotor skill due to a database error.")
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to update psychomotor skill due to a database error.")

    @classmethod
    def delete_psychomotor_skill(
        cls,
        calling_user: Union[User, int],
        skill_id: int,
    ) -> bool:
        """
        Deletes an individual psychomotor skill:
        - Verifies skill exists and derives school from skill.school_id
        - Enforces manage_psychomotor_skills permission for the skill's school
        - Deletes skill, commits once on success and rolls back on failure
        - Returns True
        """
        if not calling_user:
            raise ValueError("Calling user is required.")
        if not skill_id or not isinstance(skill_id, int) or isinstance(skill_id, bool) or skill_id <= 0:
            raise ValueError("Valid psychomotor skill ID is required.")

        skill = db.session.get(PsychomotorSkill, skill_id)
        if not skill:
            raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

        cls._require_permission(calling_user, skill.school_id)

        try:
            db.session.delete(skill)
            db.session.commit()
            return True
        except ValueError:
            db.session.rollback()
            raise
        except Exception:
            db.session.rollback()
            raise ValueError("Failed to delete psychomotor skill due to a database error.")
