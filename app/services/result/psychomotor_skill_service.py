from typing import Any, List, Optional, Union
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.school import School
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

_UNSET: Any = object()


class PsychomotorSkillService:
    PERMISSION_NAME: str = "manage_psychomotor_skills"
    PERMISSION_ENTER_SCORES: str = "enter_psychomotor_scores"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    UNIQUE_NAME_INDEX_NAME: str = "uq_psychomotor_skill_school_name_lower"

    @classmethod
    def _enforce_school_access(cls, user: User, school: School) -> None:
        """
        Enforces platform SUPER_ADMIN strict school ownership and active-school
        restrictions for school-bound callers against an authoritative School instance.
        """
        if AuthorizationService.is_super_admin(user):
            if school.owner_id != user.id:
                raise PermissionError("Access denied: You do not own this school.")
            return

        if user.school_id is None:
            raise PermissionError("User is not associated with any school.")
        if user.school_id != school.id:
            raise PermissionError("Cannot access or operate on another school.")
        if not school.is_active:
            raise PermissionError("School is deactivated. Contact platform administration.")

    @classmethod
    def _lock_actor_and_roles(cls, actor_id: int) -> User:
        """
        Acquires exclusive row locks (FOR UPDATE) after the parent School lock:
        1. Acting user's User row (FOR UPDATE, populate_existing=True).
        2. Actor's existing UserRole rows in ascending UserRole.id order (FOR UPDATE).
        Blocking concurrent UserRole updates, deletes, and foreign-key inserts
        while authorization is evaluated and the mutation commits.
        """
        locked_actor = (
            db.session.query(User)
            .filter(User.id == actor_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        refreshed_actor = TargetSchoolResolver.resolve_calling_user(locked_actor)

        (
            db.session.query(UserRole)
            .filter(UserRole.user_id == refreshed_actor.id)
            .order_by(UserRole.id.asc())
            .populate_existing()
            .with_for_update()
            .all()
        )

        return refreshed_actor

    @classmethod
    def _revalidate_locked_manager(
        cls,
        actor_id: int,
        target_school: School,
        explicit_school_id: Optional[int] = None,
        require_explicit_school_match: bool = False,
    ) -> User:
        """
        Locks the actor and their UserRole assignments, then revalidates active status,
        authoritative school access/ownership, and manage_psychomotor_skills permission
        against the locked database state.
        """
        locked_actor = cls._lock_actor_and_roles(actor_id)
        cls._enforce_school_access(user=locked_actor, school=target_school)

        if require_explicit_school_match:
            resolved_school = TargetSchoolResolver.resolve_target_school(
                calling_user=locked_actor,
                explicit_school_id=explicit_school_id,
            )
            if resolved_school.id != target_school.id:
                raise PermissionError("Target school access changed concurrently; retry the operation.")

        if not AuthorizationService.has_permission_for_school(
            user=locked_actor,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to manage psychomotor skills for this school.")

        return locked_actor

    @classmethod
    def _require_permission(cls, calling_user: Union[User, int], school_id: int) -> User:
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")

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
        Inspects an IntegrityError to determine whether it was caused by PostgreSQL
        SQLSTATE 23505 on the specific unique index `uq_psychomotor_skill_school_name_lower`.
        """
        orig = getattr(error, "orig", None)
        if orig is None:
            return False

        diag = getattr(orig, "diag", None)
        sqlstate = (
            getattr(orig, "pgcode", None)
            or getattr(orig, "sqlstate", None)
            or (getattr(diag, "sqlstate", None) if diag is not None else None)
        )
        if sqlstate != cls.PG_UNIQUE_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        if constraint_name:
            return constraint_name == cls.UNIQUE_NAME_INDEX_NAME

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
        - Validates calling user, school_id, and optional is_active filter (None, True, False)
        - Enforces manage_psychomotor_skills or enter_psychomotor_scores
        - For evaluators with enter_psychomotor_scores, returns ONLY active skills (never exposes inactive)
        - For managers with manage_psychomotor_skills,
          preserves management visibility (can view active, inactive, or all based on is_active param)
        - Verifies school exists
        - Returns skills ordered deterministically by name ascending, then id ascending
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not school_id or not isinstance(school_id, int) or isinstance(school_id, bool) or school_id <= 0:
            raise ValueError("Valid school ID is required.")
        if is_active is not None and not isinstance(is_active, bool):
            raise ValueError("is_active must be a boolean or None.")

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

        school = db.session.get(School, target_school.id)
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")

        query = PsychomotorSkill.query.filter_by(school_id=target_school.id)
        if is_manager:
            if is_active is not None:
                query = query.filter_by(is_active=is_active)
        else:
            # TEACHER / evaluator: return ONLY active psychomotor skills; never expose inactive skills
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
        - Validates calling user, inputs (name, is_active), and pre-lock permissions
        - Acquires canonical locks: School (FOR SHARE) -> Actor User (FOR UPDATE) ->
          Actor UserRole (id ASC, FOR UPDATE)
        - Revalidates actor status, school access/ownership, and manage_psychomotor_skills permission
        - Prevents duplicate skill names within the school (case-insensitively)
        - Translates only uq_psychomotor_skill_school_name_lower SQLSTATE 23505 into ValueError
        - Rolls back on any error and re-raises unexpected errors cleanly
        - Returns created PsychomotorSkill
        """
        actor = cls._require_permission(calling_user, school_id)

        c_name = cls._validate_name(name)
        c_active = cls._validate_is_active(is_active)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(school_id)
            cls._revalidate_locked_manager(
                actor_id=actor.id,
                target_school=locked_school,
                explicit_school_id=school_id,
                require_explicit_school_match=True,
            )

            duplicate_name = PsychomotorSkill.query.filter(
                PsychomotorSkill.school_id == locked_school.id,
                func.lower(PsychomotorSkill.name) == c_name.lower(),
            ).first()
            if duplicate_name:
                raise ValueError(f"A psychomotor skill with name '{c_name}' already exists for this school.")

            skill = PsychomotorSkill(
                school_id=locked_school.id,
                name=c_name,
                is_active=c_active,
            )
            db.session.add(skill)
            db.session.commit()
            return skill
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_unique_name_violation(exc):
                raise ValueError(
                    f"A psychomotor skill with name '{c_name}' already exists for this school."
                ) from exc
            raise
        except Exception:
            db.session.rollback()
            raise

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
        - Rejects unknown fields via kwargs and validates supplied fields
        - Verifies skill exists and derives school from skill.school_id
        - Acquires canonical locks: School (FOR SHARE) -> Actor User (FOR UPDATE) ->
          Actor UserRole (id ASC, FOR UPDATE) -> PsychomotorSkill (FOR UPDATE)
        - Revalidates actor status, school access/ownership, manage_psychomotor_skills permission,
          and that the locked skill still belongs to the originally resolved school
        - Checks for duplicate skill name within school excluding this skill (case-insensitively)
        - Translates only uq_psychomotor_skill_school_name_lower SQLSTATE 23505 into ValueError
        - Rolls back on any error and re-raises unexpected errors cleanly
        - Returns updated PsychomotorSkill
        """
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not skill_id or not isinstance(skill_id, int) or isinstance(skill_id, bool) or skill_id <= 0:
            raise ValueError("Valid psychomotor skill ID is required.")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if name is _UNSET and is_active is _UNSET:
            raise ValueError("At least one field must be provided for update.")

        validated_name = cls._validate_name(name) if name is not _UNSET else _UNSET
        validated_active = cls._validate_is_active(is_active) if is_active is not _UNSET else _UNSET

        pre_skill = db.session.get(PsychomotorSkill, skill_id)
        if not pre_skill:
            raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

        pre_school_id = pre_skill.school_id
        cls._require_permission(actor, pre_school_id)

        eff_name = validated_name if validated_name is not _UNSET else pre_skill.name
        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(pre_school_id)
            cls._revalidate_locked_manager(
                actor_id=actor.id,
                target_school=locked_school,
            )

            skill = (
                db.session.query(PsychomotorSkill)
                .filter(PsychomotorSkill.id == skill_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not skill:
                raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

            if skill.school_id != locked_school.id:
                raise ValueError("Psychomotor skill no longer belongs to the authorized school.")

            eff_name = validated_name if validated_name is not _UNSET else skill.name
            eff_active = validated_active if validated_active is not _UNSET else skill.is_active

            if validated_name is not _UNSET:
                duplicate_name = PsychomotorSkill.query.filter(
                    PsychomotorSkill.school_id == skill.school_id,
                    PsychomotorSkill.id != skill.id,
                    func.lower(PsychomotorSkill.name) == eff_name.lower(),
                ).first()
                if duplicate_name:
                    raise ValueError(f"A psychomotor skill with name '{eff_name}' already exists for this school.")

            if validated_name is not _UNSET:
                skill.name = eff_name
            if validated_active is not _UNSET:
                skill.is_active = eff_active

            db.session.commit()
            return skill
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_unique_name_violation(exc):
                raise ValueError(
                    f"A psychomotor skill with name '{eff_name}' already exists for this school."
                ) from exc
            raise
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def delete_psychomotor_skill(
        cls,
        calling_user: Union[User, int],
        skill_id: int,
    ) -> bool:
        """
        Deletes an individual psychomotor skill:
        - Verifies skill exists and derives school from skill.school_id
        - Acquires canonical locks: School (FOR SHARE) -> Actor User (FOR UPDATE) ->
          Actor UserRole (id ASC, FOR UPDATE) -> PsychomotorSkill (FOR UPDATE)
        - Revalidates actor status, school access/ownership, manage_psychomotor_skills permission,
          and that the locked skill still belongs to the originally resolved school
        - Deletes skill, commits once on success, and rolls back + re-raises on any failure
        - Returns True
        """
        actor = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not skill_id or not isinstance(skill_id, int) or isinstance(skill_id, bool) or skill_id <= 0:
            raise ValueError("Valid psychomotor skill ID is required.")

        pre_skill = db.session.get(PsychomotorSkill, skill_id)
        if not pre_skill:
            raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

        pre_school_id = pre_skill.school_id
        cls._require_permission(actor, pre_school_id)

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(pre_school_id)
            cls._revalidate_locked_manager(
                actor_id=actor.id,
                target_school=locked_school,
            )

            skill = (
                db.session.query(PsychomotorSkill)
                .filter(PsychomotorSkill.id == skill_id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not skill:
                raise ValueError(f"Psychomotor skill with ID {skill_id} not found.")

            if skill.school_id != locked_school.id:
                raise ValueError("Psychomotor skill no longer belongs to the authorized school.")

            db.session.delete(skill)
            db.session.commit()
            return True
        except Exception:
            db.session.rollback()
            raise
