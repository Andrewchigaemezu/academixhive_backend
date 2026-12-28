import hashlib
import hmac
import re
import secrets
import string
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from flask import current_app, has_app_context
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver


class ScratchCardService:
    """
    Service managing Scratch Card generation, plaintext PIN persistence for printing,
    HMAC fingerprinting, legacy hash verification, lifecycle transitions,
    and administrative queries.
    """

    PERMISSION_NAME: str = "print_scratch_cards"
    PIN_LENGTH: int = 12
    MIN_HMAC_SECRET_BYTES: int = 32
    MAX_RETRIES: int = 5
    MAX_REPRINT_BATCH_SIZE: int = 100
    UNIQUE_FINGERPRINT_CONSTRAINT: str = "uq_scratch_cards_pin_fingerprint"
    PG_UNIQUE_VIOLATION_CODE: str = "23505"

    # =========================================================================
    # Validation & Secret Helpers
    # =========================================================================

    @classmethod
    def _is_fingerprint_collision(cls, error: IntegrityError) -> bool:
        """
        Inspects an IntegrityError to determine whether it was caused by a violation
        of the unique constraint uq_scratch_cards_pin_fingerprint.

        Prefers structured PostgreSQL diagnostic attributes (pgcode 23505 and
        diag.constraint_name) over matching arbitrary error text strings.
        """
        orig = getattr(error, "orig", None)
        if orig is None:
            return False

        diag = getattr(orig, "diag", None)

        pgcode = (
            getattr(orig, "pgcode", None)
            or getattr(orig, "sqlstate", None)
            or (getattr(diag, "sqlstate", None) if diag is not None else None)
        )
        if not pgcode or pgcode != cls.PG_UNIQUE_VIOLATION_CODE:
            return False

        constraint_name = (
            (getattr(diag, "constraint_name", None) if diag is not None else None)
            or getattr(orig, "constraint_name", None)
        )
        if not constraint_name or constraint_name != cls.UNIQUE_FINGERPRINT_CONSTRAINT:
            return False

        return True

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
        - Fails clearly without hardcoded fallbacks or secret generation.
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
        The fingerprint is used for duplicate detection and unique index lookups.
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
    def hash_pin(cls, pin: str) -> str:
        """
        Hashes a PIN using Werkzeug's salted password hashing.
        Retained for legacy hash compatibility and test utilities. Newly generated
        cards store plaintext PINs with pin_hash=None.
        """
        if not pin or not isinstance(pin, str) or isinstance(pin, bool):
            raise ValueError("PIN is required and must be a string.")
        cleaned_pin = pin.strip()
        if not cleaned_pin:
            raise ValueError("PIN is required and cannot be empty.")
        return generate_password_hash(cleaned_pin)

    @classmethod
    def verify_pin(
        cls,
        pin: str,
        pin_hash: Optional[str] = None,
        stored_pin: Optional[str] = None,
    ) -> bool:
        """
        Verifies a submitted plaintext PIN against either a stored plaintext PIN
        or a legacy salted PIN hash.

        Enforcement rules:
        - Submitted PIN must be a string containing exactly 12 ASCII digits (re.fullmatch(r"[0-9]{12}", pin)).
        - Submitted PIN is not stripped or normalized before verification.
        - If stored_pin is populated: requires a valid 12-digit ASCII string and compares
          with constant-time hmac.compare_digest. Does NOT fall back to pin_hash on failure.
        - If stored_pin is None: falls back to legacy check_password_hash for a valid, non-empty hash.
        - Returns False for malformed input or missing credentials.
        """
        if not isinstance(pin, str) or isinstance(pin, bool):
            return False
        if not re.fullmatch(r"[0-9]{12}", pin):
            return False

        # 1. Plaintext PIN verification (precedence when stored_pin is populated)
        if stored_pin is not None:
            if not isinstance(stored_pin, str) or isinstance(stored_pin, bool):
                return False
            if not re.fullmatch(r"[0-9]{12}", stored_pin):
                return False
            return hmac.compare_digest(stored_pin, pin)

        # 2. Legacy salted hash verification fallback (only when stored_pin is None)
        if pin_hash is not None:
            if not isinstance(pin_hash, str) or isinstance(pin_hash, bool):
                return False
            cleaned_hash = pin_hash.strip()
            if not cleaned_hash:
                return False
            return check_password_hash(cleaned_hash, pin)

        # 3. Neither credential is usable
        return False

    # =========================================================================
    # Authorization & Target School Resolution
    # =========================================================================

    @classmethod
    def _authorize_caller(
        cls,
        calling_user: Union[User, int],
        school_id: Optional[int],
    ) -> Tuple[User, School]:
        """
        Resolves calling user, verifies target school, and enforces authorization:
        - Resolves user and active state using TargetSchoolResolver
        - SUPER_ADMIN operates across schools, requires explicit school_id
        - School-scoped staff must match the target school
        - Enforces print_scratch_cards permission for all roles, including SUPER_ADMIN
        """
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
            raise PermissionError(
                "User does not have permission to generate scratch cards for this school."
            )

        return user, target_school

    @classmethod
    def _authorize_resource_access(
        cls,
        calling_user: Union[User, int],
        resource_school_id: int,
    ) -> Tuple[User, School]:
        """
        Resolves calling user, verifies resource school access, and enforces authorization:
        - Resolves user and active state using TargetSchoolResolver
        - Resolves school via TargetSchoolResolver.resolve_resource_school
        - SUPER_ADMIN operates across schools
        - School-scoped staff must match the resource school
        - Enforces print_scratch_cards permission for all roles, including SUPER_ADMIN
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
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

    # =========================================================================
    # Card Generation Workflow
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
        Generates and persists an individual Scratch Card:
        - Validates all IDs (rejects booleans and non-positive numbers)
        - Authorizes caller and resolves target school via AcademixHive auth services
        - Validates existence and cross-entity hierarchy:
          - Student belongs to school and is active
          - AcademicSession belongs to school
          - AcademicTerm belongs to session
        - Generates 12-digit PIN and deterministic HMAC-SHA256 fingerprint
        - Stores plaintext PIN with pin_hash=None for authorized printing/reprinting
        - Handles fingerprint collisions with a bounded retry strategy
        - Persists card with ACTIVE status; rolls back on failure
        - Returns (card, plaintext_pin) tuple for distribution/printing
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(student_id, "student ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        try:
            # 1. Authorize caller and resolve target school
            user, school = cls._authorize_caller(calling_user, school_id)

            # 2. Generate PIN and persist with bounded collision retries
            for attempt in range(cls.MAX_RETRIES):
                # Validate / revalidate AcademicSession and AcademicTerm inside retry loop
                session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
                if not session:
                    raise ValueError(f"Academic session with ID {academic_session_id} not found.")
                if session.school_id != school.id:
                    raise ValueError("Academic session does not belong to the specified school.")

                term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
                if not term:
                    raise ValueError(f"Academic term with ID {academic_term_id} not found.")
                if term.academic_session_id != session.id:
                    raise ValueError(
                        "Academic term does not belong to the specified academic session."
                    )

                # Acquire / reacquire Student row lock inside retry loop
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

                # Validate active student enrollment for the specified academic session
                enrollment = (
                    db.session.query(StudentEnrollment)
                    .populate_existing()
                    .filter(
                        StudentEnrollment.student_id == student.id,
                        StudentEnrollment.academic_session_id == session.id,
                    )
                    .first()
                )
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

                # Preflight duplicate check: enforce at most one ACTIVE card per student/session/term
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

                # Pre-check database for fingerprint collision without prematurely releasing row lock
                pin_found = False
                candidate_pin = None
                candidate_fp = None
                for _ in range(cls.MAX_RETRIES):
                    candidate_pin = cls.generate_pin()
                    candidate_fp = cls.generate_pin_fingerprint(candidate_pin)
                    if ScratchCard.query.filter_by(pin_fingerprint=candidate_fp).first() is None:
                        pin_found = True
                        break

                if not pin_found:
                    db.session.rollback()
                    continue

                now = datetime.now(timezone.utc)

                card = ScratchCard(
                    school_id=school.id,
                    student_id=student.id,
                    academic_session_id=session.id,
                    academic_term_id=term.id,
                    pin=candidate_pin,
                    pin_hash=None,
                    pin_fingerprint=candidate_fp,
                    status=ScratchCard.STATUS_ACTIVE,
                    created_by=user.id,
                    created_at=now,
                    used_at=None,
                    revoked_at=None,
                )

                try:
                    db.session.add(card)
                    db.session.commit()
                    return card, candidate_pin
                except IntegrityError as ie:
                    db.session.rollback()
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
    # Bulk & Class-Roster Generation Workflows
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
        Generates and persists scratch cards in bulk for an explicit list of student IDs:
        - Validates all IDs and batch constraints (rejects booleans, empty list, duplicates)
        - Authorizes caller for the target school
        - Validates school-session-term hierarchy
        - Validates every student's existence, school membership, and active status
        - Generates 12-digit PINs, storing plaintext pin with pin_hash=None and HMAC fingerprint
        - Enforces an all-or-nothing transactional boundary: any failure rolls back all cards
        - Handles PIN fingerprint collisions with bounded retries
        - Returns list of (card, plaintext_pin) tuples only after successful commit
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        if not isinstance(student_ids, list) or len(student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        for s_id in student_ids:
            cls._validate_id(s_id, "student ID")

        if len(student_ids) != len(set(student_ids)):
            raise ValueError("Duplicate student IDs are not allowed in a bulk generation request.")

        try:
            # 1. Authorize caller and resolve target school
            user, school = cls._authorize_caller(calling_user, school_id)

            sorted_student_ids = sorted(student_ids)

            # 2. Generate PINs and persist cards atomically with bounded collision retries
            for attempt in range(cls.MAX_RETRIES):
                # Validate / revalidate AcademicSession and AcademicTerm inside retry loop
                session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
                if not session:
                    raise ValueError(f"Academic session with ID {academic_session_id} not found.")
                if session.school_id != school.id:
                    raise ValueError("Academic session does not belong to the specified school.")

                term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
                if not term:
                    raise ValueError(f"Academic term with ID {academic_term_id} not found.")
                if term.academic_session_id != session.id:
                    raise ValueError(
                        "Academic term does not belong to the specified academic session."
                    )

                # Acquire / reacquire row-level locks on all students in deterministic ascending order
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

                # Validate active student enrollment for all students in the specified academic session
                enrollments = (
                    db.session.query(StudentEnrollment)
                    .populate_existing()
                    .filter(
                        StudentEnrollment.student_id.in_(sorted_student_ids),
                        StudentEnrollment.academic_session_id == session.id,
                    )
                    .all()
                )
                enrollment_map = {e.student_id: e for e in enrollments}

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

                # Preflight duplicate check: Detect any student who already has an ACTIVE card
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
                        f"Cannot generate scratch cards in bulk: {count} student(s) already have an "
                        f"active scratch card for this academic session and term (Student ID(s): {ids_str}). "
                        f"Existing cards must be revoked or replaced individually if a new PIN is required."
                    )

                batch_cards: List[ScratchCard] = []
                batch_results: List[Tuple[ScratchCard, str]] = []
                batch_fingerprints: Set[str] = set()

                collision_detected = False
                for s_id in student_ids:
                    pin_found = False
                    for _ in range(cls.MAX_RETRIES):
                        candidate_pin = cls.generate_pin()
                        candidate_fp = cls.generate_pin_fingerprint(candidate_pin)
                        if candidate_fp in batch_fingerprints:
                            continue
                        if ScratchCard.query.filter_by(pin_fingerprint=candidate_fp).first() is not None:
                            continue
                        batch_fingerprints.add(candidate_fp)
                        pin_found = True
                        break

                    if not pin_found:
                        collision_detected = True
                        break

                    now = datetime.now(timezone.utc)
                    card = ScratchCard(
                        school_id=school.id,
                        student_id=s_id,
                        academic_session_id=session.id,
                        academic_term_id=term.id,
                        pin=candidate_pin,
                        pin_hash=None,
                        pin_fingerprint=candidate_fp,
                        status=ScratchCard.STATUS_ACTIVE,
                        created_by=user.id,
                        created_at=now,
                        used_at=None,
                        revoked_at=None,
                    )
                    batch_cards.append(card)
                    batch_results.append((card, candidate_pin))

                if collision_detected:
                    db.session.rollback()
                    continue

                try:
                    db.session.add_all(batch_cards)
                    db.session.commit()
                    return batch_results
                except IntegrityError as ie:
                    db.session.rollback()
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
        Generates scratch cards for all eligible students placed in a specified class roster:
        - Resolves calling user and authorizes target school BEFORE querying class or roster data
        - Validates AcademicSession and AcademicTerm belong to the authorized school
        - Resolves SchoolClass by ID or (level, arm) and confirms it belongs to the school and session
        - Resolves authoritative class roster via StudentTermPlacement & StudentEnrollment
        - Validates roster is non-empty and contains eligible active students
        - Reuses bulk generation logic to ensure consistent security and all-or-nothing atomicity
        """
        cls._validate_id(school_id, "school ID")
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        try:
            # 1. Authorize caller and resolve target school FIRST
            user, school = cls._authorize_caller(calling_user, school_id)

            # 2. Validate AcademicSession belongs to the authorized school
            session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
            if not session:
                raise ValueError(f"Academic session with ID {academic_session_id} not found.")
            if session.school_id != school.id:
                raise ValueError("Academic session does not belong to the specified school.")

            # 3. Validate AcademicTerm belongs to the academic session
            term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            if term.academic_session_id != session.id:
                raise ValueError(
                    "Academic term does not belong to the specified academic session."
                )

            # 4. Resolve target class and verify it belongs to school and session
            target_class: Optional[SchoolClass] = None
            if school_class_id is not None:
                cls._validate_id(school_class_id, "school class ID")
                target_class = db.session.get(SchoolClass, school_class_id)
                if not target_class:
                    raise ValueError(f"School class with ID {school_class_id} not found.")
                if target_class.school_id != school.id:
                    raise ValueError("School class does not belong to the specified school.")
                if target_class.academic_session_id != session.id:
                    raise ValueError(
                        "School class does not belong to the specified academic session."
                    )
            elif level is not None and arm is not None:
                if not isinstance(level, str) or not level.strip() or isinstance(level, bool):
                    raise ValueError("level must be a non-empty string.")
                if not isinstance(arm, str) or not arm.strip() or isinstance(arm, bool):
                    raise ValueError("arm must be a non-empty string.")

                target_class = SchoolClass.query.filter(
                    SchoolClass.school_id == school.id,
                    SchoolClass.academic_session_id == session.id,
                    func.lower(SchoolClass.level) == level.strip().lower(),
                    func.lower(SchoolClass.arm) == arm.strip().lower(),
                ).first()
                if not target_class:
                    raise ValueError(
                        f"School class '{level.strip()} {arm.strip()}' not found for the specified academic session."
                    )
            else:
                raise ValueError(
                    "Either school_class_id or both level and arm must be provided to identify the class roster."
                )

            # 5. Authoritative roster query using StudentTermPlacement and StudentEnrollment
            roster_rows = (
                db.session.query(Student)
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

            student_ids: List[int] = []
            seen_ids: Set[int] = set()
            for s in roster_rows:
                if s.id not in seen_ids:
                    seen_ids.add(s.id)
                    student_ids.append(s.id)

            sorted_student_ids = sorted(student_ids)

            # Preflight concurrency lock & check: Detect students in class roster who already hold an ACTIVE scratch card
            # Acquires row-level locks on Student records in deterministic ascending ID order
            db.session.query(Student).filter(
                Student.id.in_(sorted_student_ids)
            ).order_by(Student.id.asc()).with_for_update().all()

            existing_active_cards = (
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
            duplicate_ids = sorted({row[0] for row in existing_active_cards})
            if duplicate_ids:
                count = len(duplicate_ids)
                ids_str = ", ".join(str(s_id) for s_id in duplicate_ids)
                raise ValueError(
                    f"Cannot generate scratch cards for class roster: {count} student(s) already have an "
                    f"active scratch card for this academic session and term (Student ID(s): {ids_str}). "
                    f"Existing cards must be revoked or replaced individually if a new PIN is required."
                )

            # 6. Delegate to bulk generation
            return cls.generate_scratch_cards_bulk(
                calling_user=calling_user,
                school_id=school.id,
                student_ids=student_ids,
                academic_session_id=session.id,
                academic_term_id=term.id,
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
        Retrieves a single ScratchCard by ID:
        - Validates card_id
        - Loads card or raises ValueError if not found
        - Enforces target school authorization for calling user
        - Returns the ScratchCard model instance
        """
        cls._validate_id(card_id, "card ID")

        try:
            card = (
                db.session.query(ScratchCard)
                .options(joinedload(ScratchCard.created_by_user))
                .filter(ScratchCard.id == card_id)
                .first()
            )
            if not card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")

            cls._authorize_resource_access(calling_user, card.school_id)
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
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        status: Optional[str] = None,
        page: Optional[int] = None,
        per_page: Optional[int] = None,
    ) -> List[ScratchCard]:
        """
        Lists ScratchCard records with optional filters and safe bounded pagination:
        - Authorizes caller for the target school
        - Applies school scoping to all queries
        - Validates filter parameters
        - Deterministically orders by created_at desc, id desc
        - Returns list of ScratchCard model instances
        """
        if school_id is not None:
            cls._validate_id(school_id, "school ID")

        try:
            user, school = cls._authorize_caller(calling_user, school_id)

            query = (
                db.session.query(ScratchCard)
                .options(joinedload(ScratchCard.created_by_user))
                .filter(ScratchCard.school_id == school.id)
            )

            if student_id is not None:
                cls._validate_id(student_id, "student ID")
                query = query.filter(ScratchCard.student_id == student_id)

            if academic_session_id is not None:
                cls._validate_id(academic_session_id, "academic session ID")
                query = query.filter(ScratchCard.academic_session_id == academic_session_id)

            if academic_term_id is not None:
                cls._validate_id(academic_term_id, "academic term ID")
                query = query.filter(ScratchCard.academic_term_id == academic_term_id)

            if status is not None:
                if (
                    not isinstance(status, str)
                    or isinstance(status, bool)
                    or status.strip() not in ScratchCard.VALID_STATUSES
                ):
                    raise ValueError(
                        f"Invalid status: '{status}'. Expected one of {sorted(ScratchCard.VALID_STATUSES)}."
                    )
                query = query.filter(ScratchCard.status == status.strip())

            query = query.order_by(ScratchCard.created_at.desc(), ScratchCard.id.desc())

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
        Replaces an existing Scratch Card:
        - Locks the previous card row with FOR UPDATE
        - Authorizes caller for the card's school
        - Preserves previous card as a historical record:
          - If ACTIVE, revokes it with a valid timestamp
          - If USED or REVOKED, preserves its existing status and timestamps
        - Generates a new independent ACTIVE card with a fresh plaintext PIN, pin_hash=None, and unique HMAC fingerprint
        - Ensures atomic replacement: rolls back on failure
        - Returns (new_card, plaintext_pin) tuple
        """
        cls._validate_id(card_id, "card ID")

        try:
            for attempt in range(cls.MAX_RETRIES):
                # 1. Acquire / re-acquire lock on the target card to be replaced
                old_card = (
                    db.session.query(ScratchCard)
                    .populate_existing()
                    .filter(ScratchCard.id == card_id)
                    .with_for_update()
                    .first()
                )
                if not old_card:
                    raise ValueError(f"Scratch card with ID {card_id} not found.")

                user, school = cls._authorize_resource_access(calling_user, old_card.school_id)

                target_school_id = old_card.school_id
                target_student_id = old_card.student_id
                target_session_id = old_card.academic_session_id
                target_term_id = old_card.academic_term_id

                # 2. Acquire / re-acquire lock on the target student row
                student = (
                    db.session.query(Student)
                    .populate_existing()
                    .filter(Student.id == target_student_id)
                    .with_for_update()
                    .first()
                )
                if not student:
                    raise ValueError(f"Student with ID {target_student_id} not found.")
                if student.school_id != target_school_id:
                    raise ValueError("Student does not belong to the specified school.")
                if not student.is_active:
                    raise ValueError(f"Cannot replace scratch card for inactive student ID {target_student_id}.")

                # 3. Validate / revalidate AcademicSession and AcademicTerm inside retry loop
                session = db.session.get(AcademicSession, target_session_id, populate_existing=True)
                if not session:
                    raise ValueError(f"Academic session with ID {target_session_id} not found.")
                if session.school_id != target_school_id:
                    raise ValueError("Academic session does not belong to the specified school.")

                term = db.session.get(AcademicTerm, target_term_id, populate_existing=True)
                if not term:
                    raise ValueError(f"Academic term with ID {target_term_id} not found.")
                if term.academic_session_id != session.id:
                    raise ValueError(
                        "Academic term does not belong to the specified academic session."
                    )

                # Validate active student enrollment for the specified academic session
                enrollment = (
                    db.session.query(StudentEnrollment)
                    .populate_existing()
                    .filter(
                        StudentEnrollment.student_id == student.id,
                        StudentEnrollment.academic_session_id == session.id,
                    )
                    .first()
                )
                if not enrollment:
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {target_student_id} is not "
                        f"enrolled in academic session with ID {session.id}."
                    )
                if enrollment.status != "active":
                    raise ValueError(
                        f"Cannot replace scratch card: student with ID {target_student_id} has an inactive "
                        f"enrollment (status: '{enrollment.status}') for academic session with ID {session.id}."
                    )

                # 4. Check whether another active card already exists for this student/session/term (excluding old_card)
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

                # Pre-check database for fingerprint collision without prematurely releasing row lock
                pin_found = False
                candidate_pin = None
                candidate_fp = None
                for _ in range(cls.MAX_RETRIES):
                    candidate_pin = cls.generate_pin()
                    candidate_fp = cls.generate_pin_fingerprint(candidate_pin)
                    if ScratchCard.query.filter_by(pin_fingerprint=candidate_fp).first() is None:
                        pin_found = True
                        break

                if not pin_found:
                    db.session.rollback()
                    continue

                now = datetime.now(timezone.utc)

                # If ACTIVE, revoke; if USED or REVOKED, leave intact
                if old_card.status == ScratchCard.STATUS_ACTIVE:
                    old_card.revoke(revoked_at=now)

                new_card = ScratchCard(
                    school_id=target_school_id,
                    student_id=target_student_id,
                    academic_session_id=target_session_id,
                    academic_term_id=target_term_id,
                    pin=candidate_pin,
                    pin_hash=None,
                    pin_fingerprint=candidate_fp,
                    status=ScratchCard.STATUS_ACTIVE,
                    created_by=user.id,
                    created_at=now,
                    used_at=None,
                    revoked_at=None,
                )

                try:
                    db.session.add(new_card)
                    db.session.commit()
                    return new_card, candidate_pin
                except IntegrityError as ie:
                    db.session.rollback()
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
        Revokes an ACTIVE scratch card:
        - Locks card row with FOR UPDATE
        - Authorizes caller for the card's school
        - Verifies card is ACTIVE (rejects USED or already REVOKED cards)
        - Transitions status to REVOKED and sets revoked_at timestamp
        - Commits atomically and returns the revoked ScratchCard
        """
        cls._validate_id(card_id, "card ID")

        try:
            card = (
                db.session.query(ScratchCard)
                .populate_existing()
                .filter(ScratchCard.id == card_id)
                .with_for_update()
                .first()
            )
            if not card:
                raise ValueError(f"Scratch card with ID {card_id} not found.")

            cls._authorize_resource_access(calling_user, card.school_id)

            if card.status != ScratchCard.STATUS_ACTIVE:
                raise ValueError(
                    f"Cannot revoke card: current status is '{card.status}'. Only ACTIVE cards can be revoked."
                )

            now = datetime.now(timezone.utc)
            card.revoke(revoked_at=now)

            db.session.commit()
            return card
        except Exception:
            db.session.rollback()
            raise

    # =========================================================================
    # Safe Metadata Serialization
    # =========================================================================

    @classmethod
    def serialize_card_metadata(cls, card: ScratchCard) -> Dict[str, Any]:
        """
        Serializes a ScratchCard model instance into a safe dictionary suitable
        for administrative responses.

        Strictly excludes:
        - Plaintext PINs
        - pin_hash
        - pin_fingerprint
        - HMAC secrets
        """
        if card is None or not isinstance(card, ScratchCard):
            raise ValueError("Valid ScratchCard instance is required for serialization.")

        creator = getattr(card, "created_by_user", None)
        creator_name = (
            creator.full_name
            if (creator and getattr(creator, "full_name", None))
            else "School Administration"
        )

        return {
            "id": card.id,
            "school_id": card.school_id,
            "student_id": card.student_id,
            "academic_session_id": card.academic_session_id,
            "academic_term_id": card.academic_term_id,
            "status": card.status,
            "created_by": card.created_by,
            "created_by_name": creator_name,
            "created_at": card.created_at.isoformat() if card.created_at else None,
            "used_at": card.used_at.isoformat() if card.used_at else None,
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
        Serializes a ScratchCard model instance into a credential-bearing dictionary
        specifically for authorized printing and reprinting workflows.

        Includes:
        - Card identifiers and status
        - Student name and registration number
        - School name and session/term names
        - Plaintext PIN preserving all 12 digits and leading zeros

        Strictly excludes:
        - pin_hash
        - pin_fingerprint
        - HMAC secrets
        """
        if card is None or not isinstance(card, ScratchCard):
            raise ValueError("Valid ScratchCard instance is required for printing serialization.")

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
                "academic_session_id": card.academic_session_id,
                "session_name": session_name,
                "academic_term_id": card.academic_term_id,
                "term_name": term_name,
                "status": card.status,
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
        Retrieves existing scratch card credentials and display metadata for authorized
        printing/reprinting.

        Access control:
        - Requires calling_user with 'print_scratch_cards' permission for target school.
        - Enforces tenant isolation: cards outside the authorized school are inaccessible.
        - For SUPER_ADMIN, requires an explicit school_id.

        Selection criteria:
        1. Explicit card_ids: Retrieves the specified cards by ID within the authorized school.
           Enforces strict eligibility: each card must exist in the school, have ACTIVE status,
           possess a stored plaintext PIN, and link to an active student. Preserves the exact
           ordering of requested card_ids.
        2. Session and Term criteria: Queries active cards with stored plaintext PINs matching
           the specified academic session, academic term, and optional school_class_id.
           Orders deterministically by student surname, student first name, and card ID.
           Supports bounded pagination (max MAX_REPRINT_BATCH_SIZE per page).

        Integrity:
        - Read-only operation. Does not alter card status, timestamps, PINs, or fingerprints.
        - Does not lock rows or mutate any database state.
        - Legacy hash-only cards without plaintext PINs are rejected with clear recovery guidance.
        """
        if school_id is not None:
            cls._validate_id(school_id, "school ID")

        # 1. Authorize caller and resolve target school
        user, school = cls._authorize_caller(calling_user, school_id)

        # 2. Mode A: Explicit card_ids
        if card_ids is not None:
            if not isinstance(card_ids, list) or isinstance(card_ids, bool):
                raise ValueError("card_ids must be a non-empty list of positive integers.")
            if len(card_ids) == 0:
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

            # Eager load relationships for efficiency and display metadata
            cards_list = (
                db.session.query(ScratchCard)
                .options(
                    joinedload(ScratchCard.student),
                    joinedload(ScratchCard.school),
                    joinedload(ScratchCard.academic_session),
                    joinedload(ScratchCard.academic_term),
                )
                .filter(
                    ScratchCard.id.in_(validated_ids),
                    ScratchCard.school_id == school.id,
                )
                .all()
            )
            cards_by_id = {c.id: c for c in cards_list}

            # If optional filters were also supplied alongside card_ids, validate them
            session: Optional[AcademicSession] = None
            if academic_session_id is not None:
                cls._validate_id(academic_session_id, "academic session ID")
                session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
                if not session:
                    raise ValueError(f"Academic session with ID {academic_session_id} not found.")
                if session.school_id != school.id:
                    raise ValueError("Academic session does not belong to the specified school.")

            term: Optional[AcademicTerm] = None
            if academic_term_id is not None:
                cls._validate_id(academic_term_id, "academic term ID")
                term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
                if not term:
                    raise ValueError(f"Academic term with ID {academic_term_id} not found.")
                term_session = db.session.get(AcademicSession, term.academic_session_id, populate_existing=True)
                if not term_session or term_session.school_id != school.id:
                    raise ValueError("Academic term does not belong to the specified school.")
                if academic_session_id is not None and term.academic_session_id != academic_session_id:
                    raise ValueError("Academic term does not belong to the specified academic session.")

            target_class: Optional[SchoolClass] = None
            if school_class_id is not None:
                cls._validate_id(school_class_id, "school class ID")
                target_class = db.session.get(SchoolClass, school_class_id, populate_existing=True)
                if not target_class:
                    raise ValueError(f"School class with ID {school_class_id} not found.")
                if target_class.school_id != school.id:
                    raise ValueError("School class does not belong to the specified school.")
                if academic_session_id is not None and target_class.academic_session_id != academic_session_id:
                    raise ValueError("School class does not belong to the specified academic session.")
                if term is not None and target_class.academic_session_id != term.academic_session_id:
                    raise ValueError("School class does not belong to the specified academic session.")

            ordered_cards: List[ScratchCard] = []
            for cid in validated_ids:
                card = cards_by_id.get(cid)
                if not card:
                    # Generic error avoids leaking whether the card ID exists in another school
                    raise ValueError(f"Scratch card with ID {cid} not found.")

                if card.status != ScratchCard.STATUS_ACTIVE:
                    raise ValueError(
                        f"Scratch card with ID {cid} is not active (status: '{card.status}'). "
                        f"Only ACTIVE cards can be reprinted."
                    )

                if not card.pin:
                    raise ValueError(
                        f"Scratch card with ID {cid} was created with legacy hashing and does not have "
                        f"a stored plaintext PIN. It cannot be reprinted through this endpoint. "
                        f"Use the card replacement workflow to generate a new card."
                    )

                if (
                    not isinstance(card.pin, str)
                    or isinstance(card.pin, bool)
                    or not re.fullmatch(r"[0-9]{12}", card.pin)
                ):
                    raise ValueError(
                        f"Scratch card with ID {cid} contains a malformed stored PIN and cannot be serialized for printing."
                    )

                if not card.student or not card.student.is_active:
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

                if target_class is not None:
                    placement_match = (
                        db.session.query(StudentTermPlacement.id)
                        .join(
                            StudentEnrollment,
                            StudentEnrollment.id == StudentTermPlacement.student_enrollment_id,
                        )
                        .filter(
                            StudentEnrollment.student_id == card.student_id,
                            StudentEnrollment.academic_session_id == card.academic_session_id,
                            StudentEnrollment.status == "active",
                            StudentTermPlacement.academic_term_id == card.academic_term_id,
                            StudentTermPlacement.school_class_id == target_class.id,
                            StudentTermPlacement.is_current.is_(True),
                        )
                        .first()
                    )
                    if not placement_match:
                        raise ValueError(
                            f"Scratch card with ID {cid} does not match the requested school class."
                        )

                ordered_cards.append(card)

            return [cls.serialize_card_for_printing(card) for card in ordered_cards]

        # 3. Mode B: Criteria-based selection
        if academic_session_id is None or academic_term_id is None:
            raise ValueError(
                "Either card_ids or both academic_session_id and academic_term_id must be provided."
            )

        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")

        session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
        if not session:
            raise ValueError(f"Academic session with ID {academic_session_id} not found.")
        if session.school_id != school.id:
            raise ValueError("Academic session does not belong to the specified school.")

        term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
        if not term:
            raise ValueError(f"Academic term with ID {academic_term_id} not found.")
        if term.academic_session_id != session.id:
            raise ValueError(
                "Academic term does not belong to the specified academic session."
            )

        target_class: Optional[SchoolClass] = None
        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
            target_class = db.session.get(SchoolClass, school_class_id, populate_existing=True)
            if not target_class:
                raise ValueError(f"School class with ID {school_class_id} not found.")
            if target_class.school_id != school.id:
                raise ValueError("School class does not belong to the specified school.")
            if target_class.academic_session_id != session.id:
                raise ValueError(
                    "School class does not belong to the specified academic session."
                )

        query = (
            db.session.query(ScratchCard)
            .options(
                joinedload(ScratchCard.student),
                joinedload(ScratchCard.school),
                joinedload(ScratchCard.academic_session),
                joinedload(ScratchCard.academic_term),
            )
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

        if target_class is not None:
            placement_subquery = (
                db.session.query(StudentEnrollment.student_id)
                .join(
                    StudentTermPlacement,
                    StudentTermPlacement.student_enrollment_id == StudentEnrollment.id,
                )
                .filter(
                    StudentEnrollment.academic_session_id == session.id,
                    StudentEnrollment.status == "active",
                    StudentTermPlacement.academic_term_id == term.id,
                    StudentTermPlacement.school_class_id == target_class.id,
                    StudentTermPlacement.is_current.is_(True),
                )
            )
            query = query.filter(ScratchCard.student_id.in_(placement_subquery))

        # Deterministic ordering by student surname, first name, and card ID
        query = query.order_by(
            func.lower(Student.surname).asc(),
            func.lower(Student.first_name).asc(),
            ScratchCard.id.asc(),
        )

        # Bounded pagination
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

        query = query.limit(actual_per_page).offset((actual_page - 1) * actual_per_page)

        cards = query.all()
        return [cls.serialize_card_for_printing(card) for card in cards]

