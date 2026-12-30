import hashlib
import hmac
import re
import secrets
import string
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from flask import current_app, has_app_context
from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload, selectinload

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.result_computation_run import ResultComputationRun
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.student_term_result import StudentTermResult
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class IncompleteScratchCardCoverageError(PermissionError):
    """
    Raised when a computed ResultComputationRun has one or more StudentTermResult rows
    lacking an exact-context ACTIVE ScratchCard. Exposes only aggregate coverage counts
    and never student PII, registration numbers, scores, or card credentials.
    """

    CODE: str = "SCRATCH_CARD_COVERAGE_INCOMPLETE"
    DEFAULT_MESSAGE: str = (
        "Access to this academic result is restricted because Scratch Card coverage is "
        "incomplete for the selected academic context. All computed students must have an "
        "active Scratch Card before results can be viewed or exported."
    )

    def __init__(
        self,
        total_students: int,
        covered_students: int,
        missing_students: int,
        message: Optional[str] = None,
    ) -> None:
        super().__init__(message or self.DEFAULT_MESSAGE)
        self.code = self.CODE
        self.total_students = int(total_students)
        self.covered_students = int(covered_students)
        self.missing_students = int(missing_students)

    def to_error_payload(self) -> Dict[str, Any]:
        return {
            "error": str(self),
            "code": self.code,
            "coverage": {
                "total_students": self.total_students,
                "covered_students": self.covered_students,
                "missing_students": self.missing_students,
            },
        }


class ScratchCardService:
    """
    Service managing reusable, context-locked Scratch Card generation, plaintext PIN
    persistence for authorized printing, HMAC-SHA256 fingerprinting, lifecycle
    administration, and queries exclusively for owning platform SUPER_ADMIN users.
    """

    PERMISSION_NAME: str = "print_scratch_cards"
    PIN_LENGTH: int = 12
    MIN_HMAC_SECRET_BYTES: int = 32
    MAX_RETRIES: int = 5
    MAX_REPRINT_BATCH_SIZE: int = 100
    MAX_GENERATION_BATCH_SIZE: int = 2000
    UNIQUE_FINGERPRINT_CONSTRAINT: str = "uq_scratch_cards_pin_fingerprint"
    ACTIVE_SCOPE_UNIQUE_INDEX: str = "uq_scratch_cards_active_student_scope"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"

    # =========================================================================
    # Validation, Secret & Integrity Error Helpers
    # =========================================================================

    @classmethod
    def _extract_pg_unique_constraint_name(cls, error: IntegrityError) -> Optional[str]:
        orig = getattr(error, "orig", None)
        if orig is None:
            return None

        diag = getattr(orig, "diag", None)
        pgcode = (
            getattr(orig, "pgcode", None)
            or getattr(orig, "sqlstate", None)
            or (getattr(diag, "sqlstate", None) if diag is not None else None)
        )
        if not pgcode or pgcode != cls.PG_UNIQUE_VIOLATION_CODE:
            return None

        return (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )

    @classmethod
    def _is_fingerprint_collision(cls, error: IntegrityError) -> bool:
        """
        Determines whether an IntegrityError was caused by a violation of
        uq_scratch_cards_pin_fingerprint (PostgreSQL SQLSTATE 23505).
        """
        return cls._extract_pg_unique_constraint_name(error) == cls.UNIQUE_FINGERPRINT_CONSTRAINT

    @classmethod
    def _is_active_scope_conflict(cls, error: IntegrityError) -> bool:
        """
        Determines whether an IntegrityError was caused by a violation of the
        active-card partial unique index uq_scratch_cards_active_student_scope.
        """
        return cls._extract_pg_unique_constraint_name(error) == cls.ACTIVE_SCOPE_UNIQUE_INDEX

    @classmethod
    def _validate_id(cls, value: Any, name: str) -> int:
        if (
            value is None
            or isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def _get_hmac_secret(cls, override_secret: Optional[str] = None) -> bytes:
        """
        Resolves and validates the HMAC secret:
        - Accepts an optional override for isolated testing.
        - Otherwise reads SCRATCH_CARD_HMAC_SECRET from current_app.config or Config.
        - Requires a non-empty string of at least 32 bytes (256 bits).
        """
        secret = override_secret
        if secret is None:
            if has_app_context():
                secret = current_app.config.get("SCRATCH_CARD_HMAC_SECRET")
            if not secret:
                from app.config import Config
                secret = getattr(Config, "SCRATCH_CARD_HMAC_SECRET", None)

        if not secret or not isinstance(secret, str) or isinstance(secret, bool):
            raise ValueError(
                "SCRATCH_CARD_HMAC_SECRET is not configured. A persistent secret of at least 32 bytes is required."
            )

        secret_bytes = secret.encode("utf-8")
        if len(secret_bytes) < cls.MIN_HMAC_SECRET_BYTES:
            raise ValueError(
                f"SCRATCH_CARD_HMAC_SECRET is too short ({len(secret_bytes)} bytes). "
                f"A persistent secret of at least {cls.MIN_HMAC_SECRET_BYTES} bytes is required."
            )

        return secret_bytes

    # =========================================================================
    # Cryptographic PIN & Fingerprint Operations
    # =========================================================================

    @classmethod
    def generate_pin(cls, length: int = PIN_LENGTH) -> str:
        """
        Generates a cryptographically secure numeric PIN using Python's secrets module,
        preserving leading zeros.
        """
        if (
            length is None
            or isinstance(length, bool)
            or not isinstance(length, int)
            or length <= 0
        ):
            raise ValueError("PIN length must be a positive integer.")
        return "".join(secrets.choice(string.digits) for _ in range(length))

    @classmethod
    def generate_pin_fingerprint(
        cls, pin: str, secret: Optional[str] = None
    ) -> str:
        """
        Generates a deterministic HMAC-SHA256 fingerprint for a PIN.
        Requires exactly 12 ASCII digits without normalization or whitespace stripping.
        """
        if not isinstance(pin, str) or isinstance(pin, bool):
            raise ValueError("PIN is required and must be a string.")
        if not re.fullmatch(r"[0-9]{12}", pin):
            raise ValueError("PIN must be exactly 12 ASCII digits.")

        secret_bytes = cls._get_hmac_secret(secret)
        return hmac.new(
            secret_bytes,
            pin.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @classmethod
    def verify_pin(
        cls,
        pin: str,
        stored_pin: Optional[str] = None,
    ) -> bool:
        """
        Verifies a submitted 12-digit ASCII plaintext PIN against the stored
        plaintext PIN using constant-time comparison without whitespace stripping
        or numeric normalization.
        """
        if not isinstance(pin, str) or isinstance(pin, bool):
            return False
        if not re.fullmatch(r"[0-9]{12}", pin):
            return False

        if stored_pin is None or not isinstance(stored_pin, str) or isinstance(stored_pin, bool):
            return False
        if not re.fullmatch(r"[0-9]{12}", stored_pin):
            return False

        return hmac.compare_digest(stored_pin, pin)

    # =========================================================================
    # SUPER_ADMIN-Only Authorization & Target School Resolution
    # =========================================================================

    @classmethod
    def _enforce_super_admin_school_access(cls, user: User, school: School) -> None:
        """
        Enforces strict platform-level SUPER_ADMIN-only scratch-card access policy:
        - Caller must hold a genuine platform SUPER_ADMIN role (school_id IS NULL).
        - School-scoped users (PRINCIPAL, ICT_ADMIN, TEACHER, or malformed school-scoped SUPER_ADMIN)
          are unconditionally denied.
        - Target school must be owned by the platform SUPER_ADMIN caller (school.owner_id == user.id).
        """
        if not AuthorizationService.is_super_admin(user):
            raise PermissionError(
                "Only owning platform SUPER_ADMIN accounts can access or manage scratch cards."
            )
        if school.owner_id != user.id:
            raise PermissionError("Access denied: You do not own this school.")

    @classmethod
    def _authorize_caller(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int],
        deny_message: str = "User does not have permission to manage scratch cards for this school.",
    ) -> Tuple[User, School]:
        """
        Pre-lock authorization check and target school resolution for collection/generation operations.
        Requires a genuine platform SUPER_ADMIN caller owning explicit target school_id and holding
        the scratch-card permission.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(user):
            raise PermissionError(
                "Only owning platform SUPER_ADMIN accounts can access or manage scratch cards."
            )

        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=target_school.id,
        ):
            raise PermissionError(deny_message)

        return user, target_school

    @classmethod
    def _authorize_resource_access(
        cls,
        calling_user: Union[User, int],
        resource_school_id: int,
    ) -> Tuple[User, School]:
        """
        Pre-lock authorization check for resource-scoped operations where school_id is derived
        authoritatively from the card. Requires an owning platform SUPER_ADMIN.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        if not AuthorizationService.is_super_admin(user):
            raise PermissionError(
                "Only owning platform SUPER_ADMIN accounts can access or manage scratch cards."
            )

        school = TargetSchoolResolver.resolve_resource_school(
            calling_user=user,
            resource_school_id=resource_school_id,
        )

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.PERMISSION_NAME,
            school_id=school.id,
        ):
            raise PermissionError(
                "User does not have permission to access scratch cards for this school."
            )

        return user, school

    @classmethod
    def _lock_actor_and_roles(cls, actor_id: int, exclusive: bool = True) -> User:
        """
        Locks and refreshes the calling User row and its existing UserRole rows
        in ascending UserRole.id order after acquiring the School shared root lock.
        """
        actor_query = (
            db.session.query(User)
            .filter(User.id == actor_id)
            .populate_existing()
        )
        locked_actor = (
            actor_query.with_for_update().first()
            if exclusive
            else actor_query.with_for_update(read=True).first()
        )
        refreshed_actor = TargetSchoolResolver.resolve_calling_user(locked_actor)

        roles_query = (
            db.session.query(UserRole)
            .filter(UserRole.user_id == refreshed_actor.id)
            .order_by(UserRole.id.asc())
            .populate_existing()
        )
        if exclusive:
            roles_query.with_for_update().all()
        else:
            roles_query.with_for_update(read=True).all()

        return refreshed_actor

    @classmethod
    def _authorize_and_lock_school_context(
        cls,
        actor_id: int,
        target_school_id: int,
        explicit_school_id: Optional[int] = None,
        require_explicit_school_match: bool = False,
        deny_message: str = "User does not have permission to access scratch cards for this school.",
        exclusive_actor_lock: bool = True,
    ) -> Tuple[User, School]:
        """
        Acquires canonical School -> Actor User -> Actor UserRole locks and revalidates:
        - Actor active status.
        - Platform SUPER_ADMIN role (UserRole.school_id IS NULL).
        - Target school ownership (School.owner_id == actor.id).
        - Explicit permission assignment via AuthorizationService.
        """
        locked_school = ScoreEntryControlLockService.lock_school_shared(target_school_id)
        locked_actor = cls._lock_actor_and_roles(actor_id, exclusive=exclusive_actor_lock)
        cls._enforce_super_admin_school_access(user=locked_actor, school=locked_school)

        if require_explicit_school_match:
            resolved = TargetSchoolResolver.resolve_target_school(
                calling_user=locked_actor,
                explicit_school_id=explicit_school_id,
            )
            if resolved.id != locked_school.id:
                raise PermissionError("Target school access changed concurrently; retry the operation.")

        if not AuthorizationService.has_permission_for_school(
            user=locked_actor,
            permission_name=cls.PERMISSION_NAME,
            school_id=locked_school.id,
        ):
            raise PermissionError(deny_message)

        return locked_actor, locked_school

    # =========================================================================
    # Canonical Academic, Placement & PIN Batch Helpers
    # =========================================================================

    @classmethod
    def _lock_and_validate_session_term(
        cls,
        school_id: int,
        academic_session_id: int,
        academic_term_id: int,
    ) -> Tuple[AcademicSession, AcademicTerm]:
        """
        Acquires compatible shared locks (FOR SHARE, populate_existing=True) in canonical order:
            AcademicSession -> AcademicTerm
        and confirms hierarchy membership in the target school.
        """
        session = (
            db.session.query(AcademicSession)
            .populate_existing()
            .filter(AcademicSession.id == academic_session_id)
            .with_for_update(read=True)
            .first()
        )
        if not session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")
        if session.school_id != school_id:
            raise ValueError("Academic session does not belong to the specified school.")

        term = (
            db.session.query(AcademicTerm)
            .populate_existing()
            .filter(AcademicTerm.id == academic_term_id)
            .with_for_update(read=True)
            .first()
        )
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")
        if term.academic_session_id != session.id:
            raise ValueError(
                "Academic term does not belong to the specified academic session."
            )

        return session, term

    @classmethod
    def _lock_school_classes_for_session(
        cls,
        school_id: int,
        session_id: int,
    ) -> Dict[int, SchoolClass]:
        """
        Locks all SchoolClass rows belonging to (school_id, session_id) in deterministic
        ascending ID order (FOR SHARE, populate_existing=True) BEFORE locking students.
        Preserves canonical SchoolClass -> Student ordering across services.
        """
        classes = (
            db.session.query(SchoolClass)
            .populate_existing()
            .filter(
                SchoolClass.school_id == school_id,
                SchoolClass.academic_session_id == session_id,
            )
            .order_by(SchoolClass.id.asc())
            .with_for_update(read=True)
            .all()
        )
        return {sc.id: sc for sc in classes}

    @classmethod
    def _lock_and_validate_enrollments(
        cls,
        sorted_student_ids: List[int],
        session_id: int,
    ) -> Dict[int, StudentEnrollment]:
        """
        Locks StudentEnrollment rows in deterministic ascending ID order (FOR SHARE,
        populate_existing=True) for the specified students and academic session.
        """
        if not sorted_student_ids:
            return {}
        enrollments = (
            db.session.query(StudentEnrollment)
            .populate_existing()
            .filter(
                StudentEnrollment.student_id.in_(sorted_student_ids),
                StudentEnrollment.academic_session_id == session_id,
            )
            .order_by(StudentEnrollment.id.asc())
            .with_for_update(read=True)
            .all()
        )
        return {e.student_id: e for e in enrollments}

    @classmethod
    def _lock_term_placements(
        cls,
        sorted_enrollment_ids: List[int],
        term_id: int,
    ) -> Dict[int, List[StudentTermPlacement]]:
        """
        Locks StudentTermPlacement rows in deterministic ascending ID order (FOR SHARE,
        populate_existing=True) for the specified enrollments and academic term.
        """
        if not sorted_enrollment_ids:
            return {}
        placements = (
            db.session.query(StudentTermPlacement)
            .populate_existing()
            .filter(
                StudentTermPlacement.student_enrollment_id.in_(sorted_enrollment_ids),
                StudentTermPlacement.academic_term_id == term_id,
            )
            .order_by(StudentTermPlacement.id.asc())
            .with_for_update(read=True)
            .all()
        )
        by_enrollment: Dict[int, List[StudentTermPlacement]] = {}
        for pl in placements:
            by_enrollment.setdefault(pl.student_enrollment_id, []).append(pl)
        return by_enrollment

    @classmethod
    def _generate_unique_pin_pairs_batched(
        cls,
        count: int,
    ) -> Optional[List[Tuple[str, str]]]:
        """
        Generates `count` distinct (pin, pin_fingerprint) pairs and validates them against
        the database using batched IN queries (at most MAX_RETRIES batched rounds) rather
        than issuing one SELECT per candidate card.
        Returns None if uniqueness could not be resolved within MAX_RETRIES rounds.
        """
        if count <= 0:
            return []

        results: List[Optional[Tuple[str, str]]] = [None] * count
        used_fps: Set[str] = set()
        pending_indices = list(range(count))

        for _ in range(cls.MAX_RETRIES):
            round_candidates: Dict[int, Tuple[str, str]] = {}
            round_fps: List[str] = []

            for idx in pending_indices:
                pair_found = False
                for _inner in range(cls.MAX_RETRIES):
                    cand_pin = cls.generate_pin()
                    cand_fp = cls.generate_pin_fingerprint(cand_pin)
                    if cand_fp not in used_fps:
                        used_fps.add(cand_fp)
                        round_candidates[idx] = (cand_pin, cand_fp)
                        round_fps.append(cand_fp)
                        pair_found = True
                        break
                if not pair_found:
                    return None

            existing_fps: Set[str] = set()
            if round_fps:
                # Chunk IN clause cleanly for large batches
                chunk_size = 500
                for start in range(0, len(round_fps), chunk_size):
                    chunk = round_fps[start : start + chunk_size]
                    rows = (
                        db.session.query(ScratchCard.pin_fingerprint)
                        .filter(ScratchCard.pin_fingerprint.in_(chunk))
                        .all()
                    )
                    existing_fps.update(r[0] for r in rows)

            next_pending: List[int] = []
            for idx in pending_indices:
                cand_pin, cand_fp = round_candidates[idx]
                if cand_fp in existing_fps:
                    next_pending.append(idx)
                else:
                    results[idx] = (cand_pin, cand_fp)

            if not next_pending:
                return [item for item in results if item is not None]
            pending_indices = next_pending

        return None

    @classmethod
    def _persist_bulk_cards_locked(
        cls,
        user: User,
        school: School,
        session: AcademicSession,
        term: AcademicTerm,
        student_class_pairs: List[Tuple[int, int]],
        duplicate_error_prefix: Optional[str] = None,
    ) -> Optional[List[Tuple[ScratchCard, str]]]:
        """
        Preflight-checks ACTIVE card uniqueness and stages + commits new ScratchCards for
        the locked (student_id, school_class_id) pairs in order.
        Returns None if batched fingerprint precheck needs a retry; lets IntegrityError
        propagate to the caller's bounded retry/conflict handler.
        """
        if not student_class_pairs:
            return []

        student_ids = [s_id for s_id, _ in student_class_pairs]
        sorted_student_ids = sorted(student_ids)

        if duplicate_error_prefix is not None:
            existing_active = (
                db.session.query(ScratchCard.student_id)
                .filter(
                    ScratchCard.school_id == school.id,
                    ScratchCard.student_id.in_(sorted_student_ids),
                    ScratchCard.academic_session_id == session.id,
                    ScratchCard.academic_term_id == term.id,
                    ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                )
                .all()
            )
            duplicate_ids = sorted({r[0] for r in existing_active})
            if duplicate_ids:
                count = len(duplicate_ids)
                ids_str = ", ".join(str(s_id) for s_id in duplicate_ids)
                raise ValueError(
                    f"{duplicate_error_prefix}: {count} student(s) already have an "
                    f"active scratch card for this academic session and term (Student ID(s): {ids_str}). "
                    f"Existing cards must be revoked or replaced individually if a new PIN is required."
                )

        pin_pairs = cls._generate_unique_pin_pairs_batched(len(student_class_pairs))
        if pin_pairs is None:
            return None

        now = datetime.now(timezone.utc)
        batch_cards: List[ScratchCard] = []
        batch_results: List[Tuple[ScratchCard, str]] = []

        for (s_id, class_id), (candidate_pin, candidate_fp) in zip(
            student_class_pairs, pin_pairs
        ):
            card = ScratchCard(
                school_id=school.id,
                student_id=s_id,
                school_class_id=class_id,
                academic_session_id=session.id,
                academic_term_id=term.id,
                pin=candidate_pin,
                pin_fingerprint=candidate_fp,
                status=ScratchCard.STATUS_ACTIVE,
                created_by=user.id,
                created_at=now,
                usage_count=0,
                first_used_at=None,
                last_used_at=None,
                revoked_at=None,
            )
            batch_cards.append(card)
            batch_results.append((card, candidate_pin))

        db.session.add_all(batch_cards)
        db.session.commit()
        reloaded_by_id = cls._reload_cards_by_ids_with_relations([c.id for c in batch_cards])
        return [
            (reloaded_by_id.get(card.id, card), candidate_pin)
            for card, candidate_pin in batch_results
        ]

    @classmethod
    def _build_with_eager_relations(cls, query):
        return query.options(
            joinedload(ScratchCard.created_by_user),
            joinedload(ScratchCard.school),
            joinedload(ScratchCard.student),
            joinedload(ScratchCard.school_class),
            joinedload(ScratchCard.academic_session),
            joinedload(ScratchCard.academic_term),
        )

    @classmethod
    def _build_with_selectin_relations(cls, query):
        """
        Loads serializer-required relationships via bounded IN queries without adding
        LEFT OUTER JOIN clauses to FOR SHARE / FOR UPDATE ScratchCard locking queries.
        """
        return query.options(
            selectinload(ScratchCard.created_by_user),
            selectinload(ScratchCard.school),
            selectinload(ScratchCard.student),
            selectinload(ScratchCard.school_class),
            selectinload(ScratchCard.academic_session),
            selectinload(ScratchCard.academic_term),
        )

    @classmethod
    def _reload_cards_by_ids_with_relations(cls, card_ids: List[int]) -> Dict[int, ScratchCard]:
        """
        Reloads committed ScratchCard rows with all serializer-required relationships
        in bounded batch queries (never one query per card).
        """
        unique_ids = sorted({cid for cid in card_ids if cid is not None})
        if not unique_ids:
            return {}

        reloaded_by_id: Dict[int, ScratchCard] = {}
        chunk_size = 1000
        for start in range(0, len(unique_ids), chunk_size):
            chunk = unique_ids[start : start + chunk_size]
            rows = (
                cls._build_with_eager_relations(db.session.query(ScratchCard))
                .filter(ScratchCard.id.in_(chunk))
                .order_by(ScratchCard.id.asc())
                .all()
            )
            for card in rows:
                reloaded_by_id[card.id] = card
        return reloaded_by_id

    # =========================================================================
    # Individual Card Generation Workflow
    # =========================================================================

    @classmethod
    def generate_scratch_card(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        student_id: int,
        academic_session_id: int,
        academic_term_id: int,
    ) -> Tuple[ScratchCard, str]:
        """
        Generates and persists an individual reusable Scratch Card exclusively for an
        owning platform SUPER_ADMIN:
        - Resolves student's authoritative StudentTermPlacement for the session & term.
        - Binds immutable school_class_id from that placement.
        - Rejects generation if student is inactive, unenrolled, or lacks a valid current placement.
        - Enforces at most one ACTIVE card per (school, student, session, term).
        - Returns (card, plaintext_pin) after atomic commit.
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(student_id, "student ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to generate scratch cards for this school.",
            )

            for attempt in range(cls.MAX_RETRIES):
                # Canonical lock order: School -> Actor User -> Actor UserRole -> Session -> Term -> SchoolClass -> Student -> Enrollment -> Placement
                user, school = cls._authorize_and_lock_school_context(
                    actor_id=pre_user.id,
                    target_school_id=pre_school.id,
                    explicit_school_id=school_id,
                    require_explicit_school_match=True,
                    deny_message="User does not have permission to generate scratch cards for this school.",
                )

                session, term = cls._lock_and_validate_session_term(
                    school_id=school.id,
                    academic_session_id=academic_session_id,
                    academic_term_id=academic_term_id,
                )

                locked_classes = cls._lock_school_classes_for_session(
                    school_id=school.id,
                    session_id=session.id,
                )

                student = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.id == student_id)
                    .with_for_update()
                    .first()
                )
                if not student:
                    raise ValueError(f"Student with ID {student_id} not found.")
                if student.school_id != school.id:
                    raise ValueError("Student does not belong to the specified school.")
                if not student.is_active:
                    raise ValueError("Cannot generate scratch card for an inactive student.")

                enrollment_map = cls._lock_and_validate_enrollments(
                    sorted_student_ids=[student.id],
                    session_id=session.id,
                )
                enrollment = enrollment_map.get(student.id)
                if not enrollment:
                    raise ValueError(
                        f"Cannot generate scratch card: student with ID {student_id} is not "
                        f"enrolled in academic session with ID {session.id}."
                    )
                if enrollment.status != "active":
                    raise ValueError(
                        f"Cannot generate scratch card: student with ID {student_id} has an inactive "
                        f"enrollment (status: '{enrollment.status}') for academic session with ID {session.id}."
                    )

                placements_by_enr = cls._lock_term_placements(
                    sorted_enrollment_ids=[enrollment.id],
                    term_id=term.id,
                )
                term_pls = placements_by_enr.get(enrollment.id, [])
                current_pls = [pl for pl in term_pls if pl.is_current]
                if len(current_pls) == 0:
                    raise ValueError(
                        f"Cannot generate scratch card: student with ID {student_id} has no "
                        f"current class placement for academic term with ID {term.id}."
                    )
                if len(current_pls) > 1:
                    raise ValueError(
                        f"Cannot generate scratch card: student with ID {student_id} has multiple "
                        f"conflicting current placements for academic term with ID {term.id}."
                    )

                target_class = locked_classes.get(current_pls[0].school_class_id)
                if (
                    not target_class
                    or target_class.school_id != school.id
                    or target_class.academic_session_id != session.id
                ):
                    raise ValueError(
                        f"Cannot generate scratch card: student with ID {student_id} is placed in a class "
                        f"that does not belong to the specified school and academic session."
                    )

                existing_active = (
                    db.session.query(ScratchCard)
                    .filter(
                        ScratchCard.school_id == school.id,
                        ScratchCard.student_id == student.id,
                        ScratchCard.academic_session_id == session.id,
                        ScratchCard.academic_term_id == term.id,
                        ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                    )
                    .first()
                )
                if existing_active:
                    raise ValueError(
                        f"Cannot generate scratch card: an active scratch card (ID: {existing_active.id}) "
                        f"already exists for this student in the specified academic session and term. "
                        f"Existing cards must be revoked or replaced individually if a new PIN is required."
                    )

                try:
                    batch = cls._persist_bulk_cards_locked(
                        user=user,
                        school=school,
                        session=session,
                        term=term,
                        student_class_pairs=[(student.id, target_class.id)],
                        duplicate_error_prefix=None,
                    )
                    if batch is None:
                        db.session.rollback()
                        continue
                    card, pin = batch[0]
                    return card, pin
                except IntegrityError as ie:
                    db.session.rollback()
                    if cls._is_active_scope_conflict(ie):
                        raise ValueError(
                            "Cannot generate scratch card: an active scratch card already exists "
                            "for this student in the specified academic session and term."
                        ) from ie
                    if cls._is_fingerprint_collision(ie):
                        if attempt < cls.MAX_RETRIES - 1:
                            continue
                        raise RuntimeError(
                            "Failed to generate a unique scratch card PIN after multiple attempts due to collision."
                        ) from ie
                    raise

            db.session.rollback()
            raise RuntimeError(
                "Failed to generate a unique scratch card PIN after multiple attempts."
            )
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def create_scratch_card(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        student_id: int,
        academic_session_id: int,
        academic_term_id: int,
    ) -> Tuple[ScratchCard, str]:
        """Convenience alias for generate_scratch_card."""
        return cls.generate_scratch_card(
            calling_user=calling_user,
            school_id=school_id,
            student_id=student_id,
            academic_session_id=academic_session_id,
            academic_term_id=academic_term_id,
        )

    # =========================================================================
    # Explicit Bulk Generation Workflow
    # =========================================================================

    @classmethod
    def generate_scratch_cards_bulk(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        student_ids: List[int],
        academic_session_id: int,
        academic_term_id: int,
    ) -> List[Tuple[ScratchCard, str]]:
        """
        Generates reusable scratch cards in bulk for an explicit list of student IDs.
        Resolves each student's own authoritative StudentTermPlacement and binds their individual
        school_class_id cleanly within an all-or-nothing atomic transaction.
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if not isinstance(student_ids, list) or len(student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        if len(student_ids) > cls.MAX_GENERATION_BATCH_SIZE:
            raise ValueError(
                f"Bulk generation batch size cannot exceed {cls.MAX_GENERATION_BATCH_SIZE} students."
            )

        for s_id in student_ids:
            cls._validate_id(s_id, "student ID")

        if len(student_ids) != len(set(student_ids)):
            raise ValueError("Duplicate student IDs are not allowed in a bulk generation request.")

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to generate scratch cards for this school.",
            )

            sorted_student_ids = sorted(student_ids)

            for attempt in range(cls.MAX_RETRIES):
                user, school = cls._authorize_and_lock_school_context(
                    actor_id=pre_user.id,
                    target_school_id=pre_school.id,
                    explicit_school_id=school_id,
                    require_explicit_school_match=True,
                    deny_message="User does not have permission to generate scratch cards for this school.",
                )

                session, term = cls._lock_and_validate_session_term(
                    school_id=school.id,
                    academic_session_id=academic_session_id,
                    academic_term_id=academic_term_id,
                )

                locked_classes = cls._lock_school_classes_for_session(
                    school_id=school.id,
                    session_id=session.id,
                )

                locked_students = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.id.in_(sorted_student_ids))
                    .order_by(Student.id.asc())
                    .with_for_update()
                    .all()
                )
                student_map = {s.id: s for s in locked_students}

                for s_id in student_ids:
                    s = student_map.get(s_id)
                    if not s:
                        raise ValueError(f"Student with ID {s_id} not found.")
                    if s.school_id != school.id:
                        raise ValueError(f"Student with ID {s_id} does not belong to the specified school.")
                    if not s.is_active:
                        raise ValueError(f"Cannot generate scratch card for inactive student ID {s_id}.")

                enrollment_map = cls._lock_and_validate_enrollments(
                    sorted_student_ids=sorted_student_ids,
                    session_id=session.id,
                )

                ordered_enrollment_ids: List[int] = []
                for s_id in student_ids:
                    enr = enrollment_map.get(s_id)
                    if not enr:
                        raise ValueError(
                            f"Cannot generate scratch cards in bulk: student with ID {s_id} is not "
                            f"enrolled in academic session with ID {session.id}."
                        )
                    if enr.status != "active":
                        raise ValueError(
                            f"Cannot generate scratch cards in bulk: student with ID {s_id} has an inactive "
                            f"enrollment (status: '{enr.status}') for academic session with ID {session.id}."
                        )
                    ordered_enrollment_ids.append(enr.id)

                placements_by_enr = cls._lock_term_placements(
                    sorted_enrollment_ids=sorted(set(ordered_enrollment_ids)),
                    term_id=term.id,
                )

                student_class_pairs: List[Tuple[int, int]] = []
                for s_id in student_ids:
                    enr = enrollment_map[s_id]
                    term_pls = placements_by_enr.get(enr.id, [])
                    current_pls = [pl for pl in term_pls if pl.is_current]
                    if len(current_pls) == 0:
                        raise ValueError(
                            f"Cannot generate scratch cards in bulk: student with ID {s_id} has no "
                            f"current class placement for academic term with ID {term.id}."
                        )
                    if len(current_pls) > 1:
                        raise ValueError(
                            f"Cannot generate scratch cards in bulk: student with ID {s_id} has multiple "
                            f"conflicting current placements for academic term with ID {term.id}."
                        )
                    target_class = locked_classes.get(current_pls[0].school_class_id)
                    if (
                        not target_class
                        or target_class.school_id != school.id
                        or target_class.academic_session_id != session.id
                    ):
                        raise ValueError(
                            f"Cannot generate scratch cards in bulk: student with ID {s_id} is placed in a class "
                            f"that does not belong to the specified school and academic session."
                        )
                    student_class_pairs.append((s_id, target_class.id))

                try:
                    batch_results = cls._persist_bulk_cards_locked(
                        user=user,
                        school=school,
                        session=session,
                        term=term,
                        student_class_pairs=student_class_pairs,
                        duplicate_error_prefix="Cannot generate scratch cards in bulk",
                    )
                    if batch_results is None:
                        db.session.rollback()
                        continue
                    return batch_results
                except IntegrityError as ie:
                    db.session.rollback()
                    if cls._is_active_scope_conflict(ie):
                        raise ValueError(
                            "Cannot generate scratch cards in bulk: at least one selected student "
                            "already has an active scratch card for this academic session and term."
                        ) from ie
                    if cls._is_fingerprint_collision(ie):
                        if attempt < cls.MAX_RETRIES - 1:
                            continue
                        raise RuntimeError(
                            "Failed to generate unique scratch card PINs for bulk request due to collision."
                        ) from ie
                    raise

            db.session.rollback()
            raise RuntimeError(
                "Failed to generate unique scratch card PINs for bulk request after multiple attempts."
            )
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Class-Roster Generation Workflow
    # =========================================================================

    @classmethod
    def generate_scratch_cards_for_class_roster(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
        academic_term_id: int,
        school_class_id: Optional[int] = None,
        level: Optional[str] = None,
        arm: Optional[str] = None,
    ) -> List[Tuple[ScratchCard, str]]:
        """
        Generates reusable scratch cards for all eligible students placed in a specified class roster,
        persisting the selected school_class_id on every card atomically.
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        clean_level: Optional[str] = None
        clean_arm: Optional[str] = None
        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
        elif level is not None and arm is not None:
            if not isinstance(level, str) or not level.strip() or isinstance(level, bool):
                raise ValueError("level must be a non-empty string.")
            if not isinstance(arm, str) or not arm.strip() or isinstance(arm, bool):
                raise ValueError("arm must be a non-empty string.")
            clean_level = level.strip().lower()
            clean_arm = arm.strip().lower()
        else:
            raise ValueError(
                "Either school_class_id or both level and arm must be provided to identify the class roster."
            )

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to generate scratch cards for this school.",
            )

            for attempt in range(cls.MAX_RETRIES):
                user, school = cls._authorize_and_lock_school_context(
                    actor_id=pre_user.id,
                    target_school_id=pre_school.id,
                    explicit_school_id=school_id,
                    require_explicit_school_match=True,
                    deny_message="User does not have permission to generate scratch cards for this school.",
                )

                session, term = cls._lock_and_validate_session_term(
                    school_id=school.id,
                    academic_session_id=academic_session_id,
                    academic_term_id=academic_term_id,
                )

                target_class: Optional[SchoolClass] = None
                if school_class_id is not None:
                    target_class = (
                        db.session.query(SchoolClass)
                        .populate_existing()
                        .filter(SchoolClass.id == school_class_id)
                        .with_for_update(read=True)
                        .first()
                    )
                    if not target_class:
                        raise ValueError(f"School class with ID {school_class_id} not found.")
                else:
                    matched_classes = (
                        db.session.query(SchoolClass)
                        .populate_existing()
                        .filter(
                            SchoolClass.school_id == school.id,
                            SchoolClass.academic_session_id == session.id,
                            func.lower(SchoolClass.level) == clean_level,
                            func.lower(SchoolClass.arm) == clean_arm,
                        )
                        .order_by(SchoolClass.id.asc())
                        .with_for_update(read=True)
                        .all()
                    )
                    if not matched_classes:
                        raise ValueError(
                            f"School class '{level.strip()} {arm.strip()}' not found for the specified academic session."
                        )
                    if len(matched_classes) > 1:
                        raise ValueError(
                            f"Multiple school classes match '{level.strip()} {arm.strip()}' for the specified "
                            f"academic session; specify school_class_id explicitly."
                        )
                    target_class = matched_classes[0]

                if target_class.school_id != school.id:
                    raise ValueError("School class does not belong to the specified school.")
                if target_class.academic_session_id != session.id:
                    raise ValueError(
                        "School class does not belong to the specified academic session."
                    )

                roster_rows = (
                    db.session.query(Student.id)
                    .join(StudentEnrollment, StudentEnrollment.student_id == Student.id)
                    .join(
                        StudentTermPlacement,
                        StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
                    )
                    .filter(
                        Student.school_id == school.id,
                        StudentEnrollment.academic_session_id == session.id,
                        StudentEnrollment.status == "active",
                        StudentTermPlacement.academic_term_id == term.id,
                        StudentTermPlacement.school_class_id == target_class.id,
                        StudentTermPlacement.is_current.is_(True),
                        Student.is_active.is_(True),
                    )
                    .order_by(
                        func.lower(Student.surname).asc(),
                        func.lower(Student.first_name).asc(),
                        Student.id.asc(),
                    )
                    .all()
                )

                if not roster_rows:
                    raise ValueError(
                        "No eligible students found in the specified class roster for this academic term."
                    )

                candidate_ids: List[int] = []
                seen_ids: Set[int] = set()
                for (sid,) in roster_rows:
                    if sid not in seen_ids:
                        seen_ids.add(sid)
                        candidate_ids.append(sid)

                sorted_candidate_ids = sorted(candidate_ids)

                locked_students = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.id.in_(sorted_candidate_ids))
                    .order_by(Student.id.asc())
                    .with_for_update()
                    .all()
                )
                locked_student_map = {s.id: s for s in locked_students}

                enrollment_map = cls._lock_and_validate_enrollments(
                    sorted_student_ids=sorted_candidate_ids,
                    session_id=session.id,
                )
                locked_enrollment_ids = sorted(e.id for e in enrollment_map.values())
                placements_by_enrollment_id = cls._lock_term_placements(
                    sorted_enrollment_ids=locked_enrollment_ids,
                    term_id=term.id,
                )

                revalidated_students: List[Student] = []
                for sid in candidate_ids:
                    st = locked_student_map.get(sid)
                    if not st or st.school_id != school.id or not st.is_active:
                        continue
                    enr = enrollment_map.get(sid)
                    if not enr or enr.status != "active":
                        continue
                    term_pls = placements_by_enrollment_id.get(enr.id, [])
                    current_pls = [pl for pl in term_pls if pl.is_current]
                    if len(current_pls) != 1 or current_pls[0].school_class_id != target_class.id:
                        continue
                    revalidated_students.append(st)

                revalidated_students.sort(
                    key=lambda s: (
                        (s.surname or "").strip().lower(),
                        (s.first_name or "").strip().lower(),
                        s.id,
                    )
                )
                revalidated_pairs = [(s.id, target_class.id) for s in revalidated_students]

                if not revalidated_pairs:
                    raise ValueError(
                        "No eligible students found in the specified class roster for this academic term."
                    )

                if len(revalidated_pairs) > cls.MAX_GENERATION_BATCH_SIZE:
                    raise ValueError(
                        f"Class-roster generation batch size cannot exceed {cls.MAX_GENERATION_BATCH_SIZE} students."
                    )

                try:
                    batch_results = cls._persist_bulk_cards_locked(
                        user=user,
                        school=school,
                        session=session,
                        term=term,
                        student_class_pairs=revalidated_pairs,
                        duplicate_error_prefix="Cannot generate scratch cards for class roster",
                    )
                    if batch_results is None:
                        db.session.rollback()
                        continue
                    return batch_results
                except IntegrityError as ie:
                    db.session.rollback()
                    if cls._is_active_scope_conflict(ie):
                        raise ValueError(
                            "Cannot generate scratch cards for class roster: at least one student "
                            "already has an active scratch card for this academic session and term."
                        ) from ie
                    if cls._is_fingerprint_collision(ie):
                        if attempt < cls.MAX_RETRIES - 1:
                            continue
                        raise RuntimeError(
                            "Failed to generate unique scratch card PINs for class roster due to collision."
                        ) from ie
                    raise

            db.session.rollback()
            raise RuntimeError(
                "Failed to generate unique scratch card PINs for class roster after multiple attempts."
            )
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Whole-School Generation Workflow
    # =========================================================================

    @classmethod
    def generate_scratch_cards_for_school(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: int,
        academic_term_id: int,
    ) -> Dict[str, Any]:
        """
        Generates reusable scratch cards for all eligible students across an entire school
        in the selected (academic_session_id, academic_term_id):
        - Restricted exclusively to owning platform SUPER_ADMIN.
        - Locks canonical hierarchy: School -> Actor -> UserRole -> AcademicSession ->
          AcademicTerm -> SchoolClass (all in session, id ASC) -> Student (all in school, id ASC) ->
          StudentEnrollment (id ASC) -> StudentTermPlacement (id ASC).
        - Resolves each eligible student's own authoritative class placement for the term.
        - Skips students who already hold an ACTIVE card for the EXACT selected
          (school_id, student_id, academic_session_id, academic_term_id) and reports them.
          Cards from other terms or other sessions do NOT block generation.
        - Reports ineligible students (inactive, unenrolled, or missing/invalid placement).
        - Never exposes existing plaintext PINs in skipped items.
        - Returns informative summary even when generated_count == 0.
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to generate scratch cards for this school.",
            )

            for attempt in range(cls.MAX_RETRIES):
                user, school = cls._authorize_and_lock_school_context(
                    actor_id=pre_user.id,
                    target_school_id=pre_school.id,
                    explicit_school_id=school_id,
                    require_explicit_school_match=True,
                    deny_message="User does not have permission to generate scratch cards for this school.",
                )

                session, term = cls._lock_and_validate_session_term(
                    school_id=school.id,
                    academic_session_id=academic_session_id,
                    academic_term_id=academic_term_id,
                )

                locked_classes = cls._lock_school_classes_for_session(
                    school_id=school.id,
                    session_id=session.id,
                )

                # Lock all school students in deterministic Student.id order to avoid deadlocks
                locked_students = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.school_id == school.id)
                    .order_by(Student.id.asc())
                    .with_for_update()
                    .all()
                )
                # Deterministic display order: surname, first_name, id
                ordered_students = sorted(
                    locked_students,
                    key=lambda s: (
                        (s.surname or "").strip().lower(),
                        (s.first_name or "").strip().lower(),
                        s.id,
                    ),
                )

                # Only active students can be enrolled/placed; inactive rows remain Student-locked above
                active_student_ids = [s.id for s in locked_students if s.is_active]
                enrollment_map = cls._lock_and_validate_enrollments(
                    sorted_student_ids=active_student_ids,
                    session_id=session.id,
                )
                locked_enrollment_ids = sorted(e.id for e in enrollment_map.values())
                placements_by_enr = cls._lock_term_placements(
                    sorted_enrollment_ids=locked_enrollment_ids,
                    term_id=term.id,
                )

                eligible_students: List[Tuple[Student, int]] = []
                skipped_ineligible: List[Dict[str, Any]] = []

                for st in ordered_students:
                    if not st.is_active:
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": "Student account is inactive.",
                        })
                        continue

                    enr = enrollment_map.get(st.id)
                    if not enr:
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": f"Student is not enrolled in academic session '{session.name}'.",
                        })
                        continue

                    if enr.status != "active":
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": f"Student enrollment status is '{enr.status}' (expected 'active').",
                        })
                        continue

                    term_pls = placements_by_enr.get(enr.id, [])
                    current_pls = [pl for pl in term_pls if pl.is_current]
                    if len(current_pls) == 0:
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": f"Student has no current class placement for academic term '{term.name}'.",
                        })
                        continue

                    if len(current_pls) > 1:
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": "Student has multiple conflicting current class placements for this term.",
                        })
                        continue

                    placement_class = locked_classes.get(current_pls[0].school_class_id)
                    if (
                        not placement_class
                        or placement_class.school_id != school.id
                        or placement_class.academic_session_id != session.id
                    ):
                        skipped_ineligible.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "reason": "Student placement class does not belong to the target school and session.",
                        })
                        continue

                    eligible_students.append((st, placement_class.id))

                eligible_student_ids = sorted(st.id for st, _ in eligible_students)
                existing_active_map: Dict[int, int] = {}
                if eligible_student_ids:
                    existing_rows = (
                        db.session.query(ScratchCard.student_id, ScratchCard.id)
                        .filter(
                            ScratchCard.school_id == school.id,
                            ScratchCard.student_id.in_(eligible_student_ids),
                            ScratchCard.academic_session_id == session.id,
                            ScratchCard.academic_term_id == term.id,
                            ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                        )
                        .all()
                    )
                    existing_active_map = {s_id: c_id for s_id, c_id in existing_rows}

                to_generate: List[Tuple[int, int]] = []
                skipped_existing: List[Dict[str, Any]] = []

                for st, class_id in eligible_students:
                    if st.id in existing_active_map:
                        skipped_existing.append({
                            "student_id": st.id,
                            "registration_number": st.registration_number,
                            "existing_card_id": existing_active_map[st.id],
                            "reason": (
                                "Student already has an ACTIVE scratch card for the selected "
                                "academic session and term."
                            ),
                        })
                    else:
                        to_generate.append((st.id, class_id))

                if len(to_generate) > cls.MAX_GENERATION_BATCH_SIZE:
                    raise ValueError(
                        f"Whole-school generation cannot exceed {cls.MAX_GENERATION_BATCH_SIZE} cards "
                        f"in a single request (requested {len(to_generate)}). Generate by class roster instead."
                    )

                if not to_generate:
                    db.session.commit()
                    return {
                        "school_id": school.id,
                        "academic_session_id": session.id,
                        "academic_term_id": term.id,
                        "generated_count": 0,
                        "skipped_existing_count": len(skipped_existing),
                        "skipped_existing": skipped_existing,
                        "skipped_ineligible_count": len(skipped_ineligible),
                        "skipped_ineligible": skipped_ineligible,
                        "items": [],
                    }

                try:
                    batch_results = cls._persist_bulk_cards_locked(
                        user=user,
                        school=school,
                        session=session,
                        term=term,
                        student_class_pairs=to_generate,
                        duplicate_error_prefix=None,
                    )
                    if batch_results is None:
                        db.session.rollback()
                        continue

                    return {
                        "school_id": school.id,
                        "academic_session_id": session.id,
                        "academic_term_id": term.id,
                        "generated_count": len(batch_results),
                        "skipped_existing_count": len(skipped_existing),
                        "skipped_existing": skipped_existing,
                        "skipped_ineligible_count": len(skipped_ineligible),
                        "skipped_ineligible": skipped_ineligible,
                        "items": batch_results,
                    }
                except IntegrityError as ie:
                    db.session.rollback()
                    if cls._is_active_scope_conflict(ie):
                        raise ValueError(
                            "Concurrent scratch card generation created a duplicate active card "
                            "for one or more students; retry the operation."
                        ) from ie
                    if cls._is_fingerprint_collision(ie):
                        if attempt < cls.MAX_RETRIES - 1:
                            continue
                        raise RuntimeError(
                            "Failed to generate unique scratch card PINs for whole-school request due to collision."
                        ) from ie
                    raise

            db.session.rollback()
            raise RuntimeError(
                "Failed to generate unique scratch card PINs for whole-school request after multiple attempts."
            )
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Safe Listing & Detail Retrieval
    # =========================================================================

    @classmethod
    def get_scratch_card(
        cls,
        calling_user: Union[User, int],
        card_id: int,
    ) -> ScratchCard:
        """
        Retrieves a single ScratchCard by ID exclusively for the owning platform SUPER_ADMIN.
        """
        cls._validate_id(card_id, "card ID")

        try:
            pre_user = TargetSchoolResolver.resolve_calling_user(calling_user)
            if not AuthorizationService.is_super_admin(pre_user):
                raise PermissionError(
                    "Only owning platform SUPER_ADMIN accounts can access or manage scratch cards."
                )

            pre_card = db.session.get(ScratchCard, card_id)
            if not pre_card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")

            _, locked_school = cls._authorize_and_lock_school_context(
                actor_id=pre_user.id,
                target_school_id=pre_card.school_id,
                deny_message="User does not have permission to access scratch cards for this school.",
                exclusive_actor_lock=False,
            )

            card = (
                cls._build_with_eager_relations(
                    db.session.query(ScratchCard).populate_existing()
                )
                .filter(ScratchCard.id == card_id)
                .first()
            )
            if not card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")
            if card.school_id != locked_school.id:
                raise PermissionError(
                    "User does not have permission to access resources from another school."
                )

            return card
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def list_scratch_cards(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        student_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        status: Optional[str] = None,
        page: Optional[int] = None,
        per_page: Optional[int] = None,
    ) -> List[ScratchCard]:
        """
        Lists ScratchCard records with optional filters (including original school_class_id)
        and bounded pagination exclusively for the owning platform SUPER_ADMIN.
        """
        if school_id is not None:
            cls._validate_id(school_id, "school ID")

        if student_id is not None:
            cls._validate_id(student_id, "student ID")
        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
        if academic_session_id is not None:
            cls._validate_id(academic_session_id, "academic session ID")
        if academic_term_id is not None:
            cls._validate_id(academic_term_id, "academic term ID")

        if status is not None:
            if (
                not isinstance(status, str)
                or isinstance(status, bool)
                or status.strip() not in ScratchCard.VALID_STATUSES
            ):
                raise ValueError(
                    f"Invalid status: '{status}'. Expected one of {sorted(ScratchCard.VALID_STATUSES)}."
                )

        if page is not None or per_page is not None:
            if page is not None:
                if isinstance(page, bool) or not isinstance(page, int) or page < 1:
                    raise ValueError("page must be a positive integer.")
            else:
                page = 1

            if per_page is not None:
                if isinstance(per_page, bool) or not isinstance(per_page, int) or per_page < 1:
                    raise ValueError("per_page must be a positive integer.")
                per_page = min(per_page, 100)
            else:
                per_page = 50

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to access scratch cards for this school.",
            )
            _, school = cls._authorize_and_lock_school_context(
                actor_id=pre_user.id,
                target_school_id=pre_school.id,
                explicit_school_id=school_id,
                require_explicit_school_match=True,
                deny_message="User does not have permission to access scratch cards for this school.",
                exclusive_actor_lock=False,
            )

            query = cls._build_with_eager_relations(
                db.session.query(ScratchCard).populate_existing()
            ).filter(ScratchCard.school_id == school.id)

            if student_id is not None:
                query = query.filter(ScratchCard.student_id == student_id)

            if school_class_id is not None:
                query = query.filter(ScratchCard.school_class_id == school_class_id)

            if academic_session_id is not None:
                query = query.filter(ScratchCard.academic_session_id == academic_session_id)

            if academic_term_id is not None:
                query = query.filter(ScratchCard.academic_term_id == academic_term_id)

            if status is not None:
                query = query.filter(ScratchCard.status == status.strip())

            query = query.order_by(ScratchCard.created_at.desc(), ScratchCard.id.desc())

            if page is not None or per_page is not None:
                query = query.limit(per_page).offset((page - 1) * per_page)

            return query.all()
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Lifecycle Operations: Replacement & Revocation
    # =========================================================================

    @classmethod
    def replace_scratch_card(
        cls,
        calling_user: Union[User, int],
        card_id: int,
    ) -> Tuple[ScratchCard, str]:
        """
        Replaces an existing Scratch Card exclusively for the owning platform SUPER_ADMIN:
        - Performs a non-locking lookup first only to discover immutable resource identifiers
          and perform pre-lock authorization.
        - Acquires locks in canonical hierarchy order:
          School -> Actor User -> UserRole -> AcademicSession -> AcademicTerm ->
          SchoolClass -> Student -> StudentEnrollment -> StudentTermPlacement -> ScratchCard.
        - Revalidates card ownership, scope, and status under lock.
        - Preserves old_card's immutable scope (PIN, fingerprint, and original school_class_id).
        - If old_card is ACTIVE, revokes and flushes it BEFORE inserting replacement to satisfy
          the active-card partial unique index.
        - Resolves the replacement card's school_class_id from the student's authoritative
          current placement in the target session & term.
        - Rejects replacement if another ACTIVE card already exists for (school, student, session, term).
        """
        cls._validate_id(card_id, "card ID")

        try:
            pre_card = db.session.get(ScratchCard, card_id)
            if not pre_card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")

            pre_user, pre_school = cls._authorize_resource_access(calling_user, pre_card.school_id)
            pre_student_id = pre_card.student_id
            pre_session_id = pre_card.academic_session_id
            pre_term_id = pre_card.academic_term_id

            for attempt in range(cls.MAX_RETRIES):
                user, school = cls._authorize_and_lock_school_context(
                    actor_id=pre_user.id,
                    target_school_id=pre_school.id,
                    deny_message="User does not have permission to access scratch cards for this school.",
                )

                session, term = cls._lock_and_validate_session_term(
                    school_id=school.id,
                    academic_session_id=pre_session_id,
                    academic_term_id=pre_term_id,
                )

                locked_classes = cls._lock_school_classes_for_session(
                    school_id=school.id,
                    session_id=session.id,
                )

                student = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.id == pre_student_id)
                    .with_for_update()
                    .first()
                )
                if not student:
                    raise ValueError(f"Student with ID {pre_student_id} not found.")
                if student.school_id != school.id:
                    raise ValueError("Student does not belong to the specified school.")
                if not student.is_active:
                    raise ValueError(
                        f"Cannot replace scratch card for inactive student ID {pre_student_id}."
                    )

                enrollment_map = cls._lock_and_validate_enrollments(
                    sorted_student_ids=[student.id],
                    session_id=session.id,
                )
                enrollment = enrollment_map.get(student.id)
                if not enrollment:
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {student.id} is not "
                        f"enrolled in academic session with ID {session.id}."
                    )
                if enrollment.status != "active":
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {student.id} has an inactive "
                        f"enrollment (status: '{enrollment.status}') for academic session with ID {session.id}."
                    )

                placements_by_enr = cls._lock_term_placements(
                    sorted_enrollment_ids=[enrollment.id],
                    term_id=term.id,
                )
                term_pls = placements_by_enr.get(enrollment.id, [])
                current_pls = [pl for pl in term_pls if pl.is_current]
                if len(current_pls) == 0:
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {student.id} has no "
                        f"current class placement for academic term with ID {term.id}."
                    )
                if len(current_pls) > 1:
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {student.id} has multiple "
                        f"conflicting current placements for academic term with ID {term.id}."
                    )

                replacement_class = locked_classes.get(current_pls[0].school_class_id)
                if (
                    not replacement_class
                    or replacement_class.school_id != school.id
                    or replacement_class.academic_session_id != session.id
                ):
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {student.id} placement class "
                        f"does not belong to the specified school and academic session."
                    )

                old_card = (
                    db.session.query(ScratchCard)
                    .populate_existing()
                    .filter(ScratchCard.id == card_id)
                    .with_for_update()
                    .first()
                )
                if not old_card:
                    raise ValueError(f"Scratch card with ID {card_id} not found.")
                if old_card.school_id != school.id:
                    raise PermissionError(
                        "User does not have permission to access resources from another school."
                    )
                if (
                    old_card.student_id != student.id
                    or old_card.academic_session_id != session.id
                    or old_card.academic_term_id != term.id
                ):
                    raise ValueError(
                        "Scratch card context changed concurrently; retry the operation."
                    )
                if old_card.status not in (ScratchCard.STATUS_ACTIVE, ScratchCard.STATUS_REVOKED):
                    raise ValueError(
                        f"Cannot replace scratch card: unexpected card status '{old_card.status}'."
                    )

                old_card_class = locked_classes.get(old_card.school_class_id)
                if not old_card_class:
                    raise ValueError(
                        f"Cannot replace scratch card: original school class with ID {old_card.school_class_id} "
                        f"was not found for the card's school and academic session."
                    )
                if (
                    old_card_class.school_id != old_card.school_id
                    or old_card_class.academic_session_id != old_card.academic_session_id
                ):
                    raise ValueError(
                        "Cannot replace scratch card: original scratch card class association is inconsistent "
                        "with the card's school or academic session."
                    )

                target_school_id = school.id
                target_student_id = student.id
                target_session_id = session.id
                target_term_id = term.id

                other_active = (
                    db.session.query(ScratchCard)
                    .filter(
                        ScratchCard.school_id == target_school_id,
                        ScratchCard.student_id == target_student_id,
                        ScratchCard.academic_session_id == target_session_id,
                        ScratchCard.academic_term_id == target_term_id,
                        ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                        ScratchCard.id != old_card.id,
                    )
                    .first()
                )
                if other_active:
                    raise ValueError(
                        f"Cannot replace scratch card: another active scratch card (ID: {other_active.id}) "
                        f"already exists for this student in the same academic session and term."
                    )

                pin_pairs = cls._generate_unique_pin_pairs_batched(1)
                if pin_pairs is None:
                    db.session.rollback()
                    continue
                candidate_pin, candidate_fp = pin_pairs[0]

                now = datetime.now(timezone.utc)

                if old_card.status == ScratchCard.STATUS_ACTIVE:
                    old_card.revoke(revoked_at=now)
                    db.session.flush()

                new_card = ScratchCard(
                    school_id=target_school_id,
                    student_id=target_student_id,
                    school_class_id=replacement_class.id,
                    academic_session_id=target_session_id,
                    academic_term_id=target_term_id,
                    pin=candidate_pin,
                    pin_fingerprint=candidate_fp,
                    status=ScratchCard.STATUS_ACTIVE,
                    created_by=user.id,
                    created_at=now,
                    usage_count=0,
                    first_used_at=None,
                    last_used_at=None,
                    revoked_at=None,
                )

                try:
                    db.session.add(new_card)
                    db.session.commit()
                    reloaded_by_id = cls._reload_cards_by_ids_with_relations([new_card.id])
                    return reloaded_by_id.get(new_card.id, new_card), candidate_pin
                except IntegrityError as ie:
                    db.session.rollback()
                    if cls._is_active_scope_conflict(ie):
                        raise ValueError(
                            "Cannot replace scratch card: another active scratch card already exists "
                            "for this student in the same academic session and term."
                        ) from ie
                    if cls._is_fingerprint_collision(ie):
                        if attempt < cls.MAX_RETRIES - 1:
                            continue
                        raise RuntimeError(
                            "Failed to generate a unique scratch card PIN for replacement due to collision."
                        ) from ie
                    raise

            db.session.rollback()
            raise RuntimeError(
                "Failed to generate a unique scratch card PIN for replacement after multiple attempts."
            )
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def revoke_scratch_card(
        cls,
        calling_user: Union[User, int],
        card_id: int,
    ) -> ScratchCard:
        """
        Revokes an ACTIVE scratch card exclusively for the owning platform SUPER_ADMIN.
        Participates in the canonical Student-level serialization lock hierarchy:
        School -> Actor User -> UserRole -> AcademicSession -> AcademicTerm ->
        SchoolClass -> Student -> StudentEnrollment -> StudentTermPlacement -> ScratchCard.
        Works regardless of usage_count; preserves usage timestamps while setting revoked_at.
        """
        cls._validate_id(card_id, "card ID")

        try:
            pre_card = db.session.get(ScratchCard, card_id)
            if not pre_card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")

            pre_user, pre_school = cls._authorize_resource_access(calling_user, pre_card.school_id)
            pre_student_id = pre_card.student_id
            pre_session_id = pre_card.academic_session_id
            pre_term_id = pre_card.academic_term_id
            pre_class_id = pre_card.school_class_id

            _, school = cls._authorize_and_lock_school_context(
                actor_id=pre_user.id,
                target_school_id=pre_school.id,
                deny_message="User does not have permission to access scratch cards for this school.",
            )

            session, term = cls._lock_and_validate_session_term(
                school_id=school.id,
                academic_session_id=pre_session_id,
                academic_term_id=pre_term_id,
            )

            card_class = (
                db.session.query(SchoolClass)
                .populate_existing()
                .filter(SchoolClass.id == pre_class_id)
                .with_for_update(read=True)
                .first()
            )
            if (
                not card_class
                or card_class.school_id != school.id
                or card_class.academic_session_id != session.id
            ):
                raise ValueError(
                    "Scratch card class association does not match the school and academic session."
                )

            student = (
                db.session.query(Student)
                .populate_existing()
                .filter(Student.id == pre_student_id)
                .with_for_update()
                .first()
            )
            if not student:
                raise ValueError(f"Student with ID {pre_student_id} not found.")
            if student.school_id != school.id:
                raise ValueError("Student does not belong to the specified school.")

            # Participate consistently in Enrollment -> Placement locking without blocking
            # revocation when a student is inactive or no longer actively enrolled/placed.
            enrollment_map = cls._lock_and_validate_enrollments(
                sorted_student_ids=[student.id],
                session_id=session.id,
            )
            sorted_enr_ids = sorted(e.id for e in enrollment_map.values())
            cls._lock_term_placements(
                sorted_enrollment_ids=sorted_enr_ids,
                term_id=term.id,
            )

            card = (
                db.session.query(ScratchCard)
                .populate_existing()
                .filter(ScratchCard.id == card_id)
                .with_for_update()
                .first()
            )
            if not card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")
            if card.school_id != school.id:
                raise PermissionError(
                    "User does not have permission to access resources from another school."
                )
            if (
                card.student_id != student.id
                or card.academic_session_id != session.id
                or card.academic_term_id != term.id
                or card.school_class_id != card_class.id
            ):
                raise ValueError(
                    "Scratch card context changed concurrently; retry the operation."
                )

            if card.status != ScratchCard.STATUS_ACTIVE:
                raise ValueError(
                    f"Cannot revoke card: current status is '{card.status}'. Only ACTIVE cards can be revoked."
                )

            now = datetime.now(timezone.utc)
            card.revoke(revoked_at=now)

            db.session.commit()
            return (
                cls._build_with_eager_relations(
                    db.session.query(ScratchCard).filter(ScratchCard.id == card.id)
                ).first()
                or card
            )
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Safe Metadata Serialization
    # =========================================================================

    @classmethod
    def serialize_card_metadata(cls, card: ScratchCard) -> Dict[str, Any]:
        """
        Serializes a ScratchCard model instance into a safe metadata dictionary for
        administrative responses, using stored school_class_id and usage statistics.
        Strictly excludes plaintext PINs, pin_fingerprint, and secrets.
        """
        if card is None or not isinstance(card, ScratchCard):
            raise ValueError("Valid ScratchCard instance is required for serialization.")

        creator = getattr(card, "created_by_user", None)
        creator_name = (
            creator.full_name
            if (creator and getattr(creator, "full_name", None))
            else "Platform Administration"
        )

        student = getattr(card, "student", None)
        student_surname = student.surname if student and getattr(student, "surname", None) else ""
        student_first_name = student.first_name if student and getattr(student, "first_name", None) else ""
        student_name = f"{student_surname} {student_first_name}".strip() if (student_surname or student_first_name) else ""
        registration_number = (
            student.registration_number
            if student and getattr(student, "registration_number", None)
            else ""
        )

        school = getattr(card, "school", None)
        school_name = school.name if school and getattr(school, "name", None) else ""

        school_class = getattr(card, "school_class", None)
        class_level = school_class.level if school_class and getattr(school_class, "level", None) else ""
        class_arm = school_class.arm if school_class and getattr(school_class, "arm", None) else ""
        class_name = f"{class_level} {class_arm}".strip() if (class_level or class_arm) else ""

        session = getattr(card, "academic_session", None)
        session_name = session.name if session and getattr(session, "name", None) else ""

        term = getattr(card, "academic_term", None)
        term_name = term.name if term and getattr(term, "name", None) else ""

        return {
            "id": card.id,
            "school_id": card.school_id,
            "school_name": school_name,
            "student_id": card.student_id,
            "student_name": student_name,
            "registration_number": registration_number,
            "school_class_id": card.school_class_id,
            "class_name": class_name,
            "class_level": class_level,
            "class_arm": class_arm,
            "academic_session_id": card.academic_session_id,
            "session_name": session_name,
            "academic_term_id": card.academic_term_id,
            "term_name": term_name,
            "status": card.status,
            "created_by": card.created_by,
            "created_by_name": creator_name,
            "created_at": card.created_at.isoformat() if card.created_at else None,
            "usage_count": card.usage_count if card.usage_count is not None else 0,
            "first_used_at": card.first_used_at.isoformat() if card.first_used_at else None,
            "last_used_at": card.last_used_at.isoformat() if card.last_used_at else None,
            "revoked_at": card.revoked_at.isoformat() if card.revoked_at else None,
        }

    @classmethod
    def serialize_scratch_card(cls, card: ScratchCard) -> Dict[str, Any]:
        """Convenience alias for serialize_card_metadata."""
        return cls.serialize_card_metadata(card)

    # =========================================================================
    # Authorized Printing Serialization & Reprinting
    # =========================================================================

    @classmethod
    def serialize_card_for_printing(cls, card: ScratchCard) -> Dict[str, Any]:
        """
        Serializes an ACTIVE ScratchCard model instance into a credential-bearing dictionary
        specifically for authorized SUPER_ADMIN printing and reprinting workflows.
        Uses the card's stored immutable school_class scope.
        """
        if card is None or not isinstance(card, ScratchCard):
            raise ValueError("Valid ScratchCard instance is required for printing serialization.")

        if card.status != ScratchCard.STATUS_ACTIVE:
            raise ValueError(
                f"Scratch card with ID {card.id} is not active (status: '{card.status}') and cannot be printed."
            )

        if not card.pin:
            raise ValueError(
                f"Scratch card with ID {card.id} has no stored plaintext PIN and cannot be serialized for printing."
            )

        if (
            not isinstance(card.pin, str)
            or isinstance(card.pin, bool)
            or not re.fullmatch(r"[0-9]{12}", card.pin)
        ):
            raise ValueError(
                f"Scratch card with ID {card.id} contains a malformed stored PIN and cannot be serialized for printing."
            )

        student = card.student
        student_surname = student.surname if student and student.surname else ""
        student_first_name = student.first_name if student and student.first_name else ""
        student_name = f"{student_surname} {student_first_name}".strip()
        registration_number = (
            student.registration_number if student and student.registration_number else ""
        )

        school_name = card.school.name if card.school and card.school.name else ""
        school_class = card.school_class
        class_level = school_class.level if school_class and school_class.level else ""
        class_arm = school_class.arm if school_class and school_class.arm else ""
        class_name = f"{class_level} {class_arm}".strip()
        session_name = (
            card.academic_session.name
            if card.academic_session and card.academic_session.name
            else ""
        )
        term_name = (
            card.academic_term.name
            if card.academic_term and card.academic_term.name
            else ""
        )

        pin_str = str(card.pin)

        return {
            "card": {
                "id": card.id,
                "card_id": card.id,
                "school_id": card.school_id,
                "school_name": school_name,
                "student_id": card.student_id,
                "student_name": student_name,
                "student_surname": student_surname,
                "student_first_name": student_first_name,
                "registration_number": registration_number,
                "school_class_id": card.school_class_id,
                "class_name": class_name,
                "class_level": class_level,
                "class_arm": class_arm,
                "academic_session_id": card.academic_session_id,
                "session_name": session_name,
                "academic_term_id": card.academic_term_id,
                "term_name": term_name,
                "status": card.status,
                "usage_count": card.usage_count if card.usage_count is not None else 0,
                "created_at": card.created_at.isoformat() if card.created_at else None,
            },
            "pin": pin_str,
        }

    @classmethod
    def reprint_scratch_cards(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int] = None,
        card_ids: Optional[List[int]] = None,
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        page: Optional[int] = None,
        per_page: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves existing ACTIVE scratch card credentials and original-class metadata for
        authorized SUPER_ADMIN printing/reprinting.
        Filters by stored ScratchCard.school_class_id (never dynamically inferred from current placement).
        Rejects/excludes REVOKED cards.
        """
        if school_id is not None:
            cls._validate_id(school_id, "school ID")

        if card_ids is not None:
            if not isinstance(card_ids, list) or isinstance(card_ids, bool) or len(card_ids) == 0:
                raise ValueError("card_ids must be a non-empty list of positive integers.")
            if len(card_ids) > cls.MAX_REPRINT_BATCH_SIZE:
                raise ValueError(
                    f"card_ids batch size cannot exceed {cls.MAX_REPRINT_BATCH_SIZE} items."
                )

            validated_ids: List[int] = []
            for idx, cid in enumerate(card_ids):
                if cid is None or isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
                    raise ValueError(f"card_ids[{idx}] must be a positive integer.")
                validated_ids.append(cid)

            if len(validated_ids) != len(set(validated_ids)):
                raise ValueError("Duplicate card IDs are not allowed in a reprint request.")

            if page is not None or per_page is not None:
                raise ValueError(
                    "Pagination parameters (page, per_page) are not allowed when explicit card_ids are provided."
                )

            if academic_session_id is not None:
                cls._validate_id(academic_session_id, "academic session ID")
            if academic_term_id is not None:
                cls._validate_id(academic_term_id, "academic term ID")
            if school_class_id is not None:
                cls._validate_id(school_class_id, "school class ID")
        else:
            if academic_session_id is None or academic_term_id is None:
                raise ValueError(
                    "Either card_ids or both academic_session_id and academic_term_id must be provided."
                )
            cls._validate_id(academic_session_id, "academic session ID")
            cls._validate_id(academic_term_id, "academic term ID")
            if school_class_id is not None:
                cls._validate_id(school_class_id, "school class ID")

            actual_page = 1
            if page is not None:
                if isinstance(page, bool) or not isinstance(page, int) or page < 1:
                    raise ValueError("page must be a positive integer.")
                actual_page = page

            actual_per_page = 50
            if per_page is not None:
                if isinstance(per_page, bool) or not isinstance(per_page, int) or per_page < 1:
                    raise ValueError("per_page must be a positive integer.")
                if per_page > cls.MAX_REPRINT_BATCH_SIZE:
                    raise ValueError(f"per_page cannot exceed {cls.MAX_REPRINT_BATCH_SIZE}.")
                actual_per_page = per_page

        try:
            pre_user, pre_school = cls._authorize_caller(
                calling_user,
                school_id,
                deny_message="User does not have permission to access scratch cards for this school.",
            )

            _, school = cls._authorize_and_lock_school_context(
                actor_id=pre_user.id,
                target_school_id=pre_school.id,
                explicit_school_id=school_id,
                require_explicit_school_match=True,
                deny_message="User does not have permission to access scratch cards for this school.",
            )

            # Mode A: Explicit card_ids
            # Canonical lock order: School -> Actor -> UserRole -> AcademicSession -> AcademicTerm -> SchoolClass -> Student -> ScratchCard
            if card_ids is not None:
                pre_cards_list = (
                    db.session.query(ScratchCard)
                    .filter(
                        ScratchCard.id.in_(sorted(validated_ids)),
                        ScratchCard.school_id == school.id,
                    )
                    .all()
                )
                pre_cards_by_id = {c.id: c for c in pre_cards_list}

                session_ids_to_lock: Set[int] = {c.academic_session_id for c in pre_cards_list}
                term_ids_to_lock: Set[int] = {c.academic_term_id for c in pre_cards_list}
                class_ids_to_lock: Set[int] = {c.school_class_id for c in pre_cards_list}
                student_ids_to_lock: Set[int] = {c.student_id for c in pre_cards_list}

                if academic_session_id is not None:
                    session_ids_to_lock.add(academic_session_id)

                if academic_term_id is not None:
                    supplied_term_session_id = (
                        db.session.query(AcademicTerm.academic_session_id)
                        .filter(AcademicTerm.id == academic_term_id)
                        .scalar()
                    )
                    if supplied_term_session_id is None:
                        raise ValueError(f"Academic term with ID {academic_term_id} not found.")
                    session_ids_to_lock.add(supplied_term_session_id)
                    term_ids_to_lock.add(academic_term_id)

                if school_class_id is not None:
                    class_ids_to_lock.add(school_class_id)

                locked_sessions_by_id: Dict[int, AcademicSession] = {}
                if session_ids_to_lock:
                    locked_sessions = (
                        db.session.query(AcademicSession)
                        .populate_existing()
                        .filter(AcademicSession.id.in_(sorted(session_ids_to_lock)))
                        .order_by(AcademicSession.id.asc())
                        .with_for_update(read=True)
                        .all()
                    )
                    locked_sessions_by_id = {s.id: s for s in locked_sessions}

                locked_terms_by_id: Dict[int, AcademicTerm] = {}
                if term_ids_to_lock:
                    locked_terms = (
                        db.session.query(AcademicTerm)
                        .populate_existing()
                        .filter(AcademicTerm.id.in_(sorted(term_ids_to_lock)))
                        .order_by(AcademicTerm.id.asc())
                        .with_for_update(read=True)
                        .all()
                    )
                    locked_terms_by_id = {t.id: t for t in locked_terms}

                locked_classes_by_id: Dict[int, SchoolClass] = {}
                if class_ids_to_lock:
                    locked_classes = (
                        db.session.query(SchoolClass)
                        .populate_existing()
                        .filter(SchoolClass.id.in_(sorted(class_ids_to_lock)))
                        .order_by(SchoolClass.id.asc())
                        .with_for_update(read=True)
                        .all()
                    )
                    locked_classes_by_id = {sc.id: sc for sc in locked_classes}

                if academic_session_id is not None:
                    session = locked_sessions_by_id.get(academic_session_id)
                    if not session:
                        raise ValueError(f"Academic session with ID {academic_session_id} not found.")
                    if session.school_id != school.id:
                        raise ValueError("Academic session does not belong to the specified school.")

                term: Optional[AcademicTerm] = None
                if academic_term_id is not None:
                    term = locked_terms_by_id.get(academic_term_id)
                    if not term:
                        raise ValueError(f"Academic term with ID {academic_term_id} not found.")
                    term_session = locked_sessions_by_id.get(term.academic_session_id)
                    if not term_session:
                        raise ValueError(
                            "Academic term session association changed concurrently; retry the operation."
                        )
                    if term_session.school_id != school.id:
                        raise ValueError("Academic term does not belong to the specified school.")
                    if academic_session_id is not None and term.academic_session_id != academic_session_id:
                        raise ValueError("Academic term does not belong to the specified academic session.")

                if school_class_id is not None:
                    target_class = locked_classes_by_id.get(school_class_id)
                    if not target_class:
                        raise ValueError(f"School class with ID {school_class_id} not found.")
                    if target_class.school_id != school.id:
                        raise ValueError("School class does not belong to the specified school.")
                    if academic_session_id is not None and target_class.academic_session_id != academic_session_id:
                        raise ValueError("School class does not belong to the specified academic session.")
                    if term is not None and target_class.academic_session_id != term.academic_session_id:
                        raise ValueError("School class does not belong to the specified academic session.")

                student_map: Dict[int, Student] = {}
                if student_ids_to_lock:
                    locked_students = (
                        db.session.query(Student)
                        .populate_existing()
                        .filter(Student.id.in_(sorted(student_ids_to_lock)))
                        .order_by(Student.id.asc())
                        .with_for_update(read=True)
                        .all()
                    )
                    student_map = {s.id: s for s in locked_students}

                cards_list = (
                    cls._build_with_selectin_relations(
                        db.session.query(ScratchCard).populate_existing()
                    )
                    .filter(
                        ScratchCard.id.in_(sorted(validated_ids)),
                        ScratchCard.school_id == school.id,
                    )
                    .order_by(ScratchCard.id.asc())
                    .with_for_update(read=True)
                    .all()
                )
                cards_by_id = {c.id: c for c in cards_list}

                ordered_cards: List[ScratchCard] = []
                for cid in validated_ids:
                    card = cards_by_id.get(cid)
                    if not card:
                        raise ValueError(f"Scratch card with ID {cid} not found.")

                    if cid not in pre_cards_by_id:
                        raise ValueError(
                            "Scratch card selection changed concurrently; retry the operation."
                        )

                    if card.status != ScratchCard.STATUS_ACTIVE:
                        raise ValueError(
                            f"Scratch card with ID {cid} is not active (status: '{card.status}'). "
                            f"Only ACTIVE cards can be reprinted."
                        )

                    if not card.pin:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not have a valid stored plaintext PIN "
                            f"and cannot be reprinted through this endpoint."
                        )

                    if (
                        not isinstance(card.pin, str)
                        or isinstance(card.pin, bool)
                        or not re.fullmatch(r"[0-9]{12}", card.pin)
                    ):
                        raise ValueError(
                            f"Scratch card with ID {cid} contains a malformed stored PIN and cannot be serialized for printing."
                        )

                    card_session = locked_sessions_by_id.get(card.academic_session_id)
                    card_term = locked_terms_by_id.get(card.academic_term_id)
                    card_class = locked_classes_by_id.get(card.school_class_id)
                    if not card_session or card_session.school_id != school.id:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not belong to a valid school academic session."
                        )
                    if not card_term or card_term.academic_session_id != card_session.id:
                        raise ValueError(
                            f"Scratch card with ID {cid} has an inconsistent academic term and session relationship."
                        )
                    if (
                        not card_class
                        or card_class.school_id != school.id
                        or card_class.academic_session_id != card_session.id
                    ):
                        raise ValueError(
                            f"Scratch card with ID {cid} has an inconsistent school class relationship."
                        )

                    card_student = student_map.get(card.student_id)
                    if not card_student or card_student.school_id != school.id or not card_student.is_active:
                        raise ValueError(
                            f"Scratch card with ID {cid} is not associated with an active student record."
                        )

                    if academic_session_id is not None and card.academic_session_id != academic_session_id:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not match the requested academic session."
                        )

                    if academic_term_id is not None and card.academic_term_id != academic_term_id:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not match the requested academic term."
                        )

                    if school_class_id is not None and card.school_class_id != school_class_id:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not match the requested school class."
                        )

                    ordered_cards.append(card)

                payload = [cls.serialize_card_for_printing(card) for card in ordered_cards]
                db.session.commit()
                return payload

            # Mode B: Criteria-based selection
            # Canonical lock order: School -> Actor -> UserRole -> AcademicSession -> AcademicTerm -> SchoolClass -> Student -> ScratchCard
            session, term = cls._lock_and_validate_session_term(
                school_id=school.id,
                academic_session_id=academic_session_id,
                academic_term_id=academic_term_id,
            )

            locked_classes_by_id = cls._lock_school_classes_for_session(
                school_id=school.id,
                session_id=session.id,
            )

            if school_class_id is not None:
                target_class = locked_classes_by_id.get(school_class_id)
                if not target_class:
                    raise ValueError(f"School class with ID {school_class_id} not found.")
                if target_class.school_id != school.id:
                    raise ValueError("School class does not belong to the specified school.")
                if target_class.academic_session_id != session.id:
                    raise ValueError(
                        "School class does not belong to the specified academic session."
                    )

            candidate_query = (
                db.session.query(ScratchCard.id, ScratchCard.student_id)
                .join(Student, Student.id == ScratchCard.student_id)
                .filter(
                    ScratchCard.school_id == school.id,
                    ScratchCard.academic_session_id == session.id,
                    ScratchCard.academic_term_id == term.id,
                    ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                    ScratchCard.pin.isnot(None),
                    ScratchCard.pin != "",
                    Student.is_active.is_(True),
                )
            )

            if school_class_id is not None:
                candidate_query = candidate_query.filter(
                    ScratchCard.school_class_id == school_class_id
                )

            candidate_query = candidate_query.order_by(
                func.lower(Student.surname).asc(),
                func.lower(Student.first_name).asc(),
                ScratchCard.id.asc(),
            )
            candidate_query = candidate_query.limit(actual_per_page).offset(
                (actual_page - 1) * actual_per_page
            )
            candidate_rows = candidate_query.all()

            if not candidate_rows:
                db.session.commit()
                return []

            candidate_card_ids = [cid for cid, _sid in candidate_rows]
            referenced_student_ids = sorted({sid for _cid, sid in candidate_rows})

            locked_students = (
                db.session.query(Student)
                .populate_existing()
                .filter(Student.id.in_(referenced_student_ids))
                .order_by(Student.id.asc())
                .with_for_update(read=True)
                .all()
            )
            student_map = {s.id: s for s in locked_students}

            locked_cards = (
                cls._build_with_selectin_relations(
                    db.session.query(ScratchCard).populate_existing()
                )
                .filter(
                    ScratchCard.id.in_(sorted(candidate_card_ids)),
                    ScratchCard.school_id == school.id,
                )
                .order_by(ScratchCard.id.asc())
                .with_for_update(read=True)
                .all()
            )
            locked_cards_by_id = {c.id: c for c in locked_cards}

            eligible_cards: List[ScratchCard] = []
            for cid in candidate_card_ids:
                card = locked_cards_by_id.get(cid)
                if (
                    not card
                    or card.school_id != school.id
                    or card.academic_session_id != session.id
                    or card.academic_term_id != term.id
                    or card.status != ScratchCard.STATUS_ACTIVE
                    or not card.pin
                    or not isinstance(card.pin, str)
                    or isinstance(card.pin, bool)
                    or not re.fullmatch(r"[0-9]{12}", card.pin)
                ):
                    continue

                card_class = locked_classes_by_id.get(card.school_class_id)
                if (
                    not card_class
                    or card_class.school_id != school.id
                    or card_class.academic_session_id != session.id
                ):
                    continue

                if school_class_id is not None and card.school_class_id != school_class_id:
                    continue

                st = student_map.get(card.student_id)
                if not st or st.school_id != school.id or not st.is_active:
                    continue

                eligible_cards.append(card)

            eligible_cards.sort(
                key=lambda c: (
                    (student_map[c.student_id].surname or "").strip().lower(),
                    (student_map[c.student_id].first_name or "").strip().lower(),
                    c.id,
                )
            )

            payload = [cls.serialize_card_for_printing(card) for card in eligible_cards]
            db.session.commit()
            return payload
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Complete-Coverage Result Visibility Verification
    # =========================================================================

    @classmethod
    def ensure_run_scratch_card_coverage(
        cls,
        run: ResultComputationRun,
    ) -> Tuple[int, int]:
        """
        Verifies via a single set-based indexed SQL EXISTS query that EVERY
        StudentTermResult belonging to `run` has a qualifying ACTIVE ScratchCard
        for the exact (school_id, student_id, school_class_id, academic_session_id,
        academic_term_id) context with status == 'ACTIVE' and revoked_at IS NULL.

        - Does NOT consider usage_count, first_used_at, or last_used_at.
        - Does NOT load ScratchCard rows, PINs, or fingerprints into Python memory.
        - Does NOT acquire row locks on ScratchCard or Student rows.
        - Includes access-blocked StudentTermResult rows in the required coverage set.
        - Raises IncompleteScratchCardCoverageError (a PermissionError subclass -> HTTP 403)
          if even one StudentTermResult lacks a qualifying ACTIVE ScratchCard.

        Returns (total_students, covered_students) when coverage is complete.
        """
        if run is None or not isinstance(run, ResultComputationRun):
            raise ValueError("Valid ResultComputationRun is required for coverage check.")

        run_id = cls._validate_id(run.id, "computation run ID")
        school_id = cls._validate_id(run.school_id, "school ID")
        school_class_id = cls._validate_id(run.school_class_id, "school class ID")
        academic_session_id = cls._validate_id(run.academic_session_id, "academic session ID")
        academic_term_id = cls._validate_id(run.academic_term_id, "academic term ID")

        active_card_exists = (
            db.session.query(ScratchCard.id)
            .filter(
                ScratchCard.school_id == school_id,
                ScratchCard.student_id == StudentTermResult.student_id,
                ScratchCard.school_class_id == school_class_id,
                ScratchCard.academic_session_id == academic_session_id,
                ScratchCard.academic_term_id == academic_term_id,
                ScratchCard.status == ScratchCard.STATUS_ACTIVE,
                ScratchCard.revoked_at.is_(None),
            )
            .correlate(StudentTermResult)
            .exists()
        )

        total_students, covered_students = (
            db.session.query(
                func.count(StudentTermResult.id),
                func.coalesce(func.sum(case((active_card_exists, 1), else_=0)), 0),
            )
            .filter(StudentTermResult.computation_run_id == run_id)
            .one()
        )

        total_count = int(total_students or 0)
        covered_count = int(covered_students or 0)
        missing_count = max(0, total_count - covered_count)
        if missing_count > 0:
            raise IncompleteScratchCardCoverageError(
                total_students=total_count,
                covered_students=covered_count,
                missing_students=missing_count,
            )

        return total_count, covered_count
