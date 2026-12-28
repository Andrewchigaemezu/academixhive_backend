from typing import Any

from app.extensions import db
from app.models.school import School
from app.models.school_class import SchoolClass


class ScoreEntryControlLockService:
    """
    Dedicated database locking service for score entry and suspension operations.
    Contains ONLY row-level locking helpers to enforce canonical lock ordering:
        School (FOR SHARE or FOR UPDATE)
          ↓
        SchoolClass (FOR UPDATE)
    Never acquires SchoolClass first and School second.
    """

    @classmethod
    def _validate_positive_int(cls, value: Any, name: str) -> int:
        if value is None or isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"Valid {name} is required.")
        return value

    @classmethod
    def lock_school_shared(cls, school_id: int) -> School:
        """
        Loads the School row and acquires a row-level shared lock (SELECT ... FOR SHARE)
        to coordinate concurrency between class-scoped operations and global operations.
        Refreshes any existing School ORM instance in the session identity map.
        Raises ValueError if school does not exist.
        """
        cls._validate_positive_int(school_id, "school ID")
        school = (
            db.session.query(School)
            .filter(School.id == school_id)
            .populate_existing()
            .with_for_update(read=True)
            .first()
        )
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")
        return school

    @classmethod
    def lock_school_exclusive(cls, school_id: int) -> School:
        """
        Loads the School row and acquires a row-level exclusive lock (SELECT ... FOR UPDATE)
        for school-wide global suspension and configuration operations.
        Refreshes any existing School ORM instance in the session identity map.
        Raises ValueError if school does not exist.
        """
        cls._validate_positive_int(school_id, "school ID")
        school = (
            db.session.query(School)
            .filter(School.id == school_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not school:
            raise ValueError(f"School with ID {school_id} not found.")
        return school

    @classmethod
    def lock_school_and_class(cls, school_id: int, school_class_id: int) -> SchoolClass:
        """
        Validates both IDs before acquiring locks, then acquires row-level locks in canonical order:
        1. School -> FOR SHARE
        2. SchoolClass -> FOR UPDATE
        Refreshes existing ORM instances in the session identity map and verifies school ownership.
        Returns the refreshed, locked SchoolClass.
        """
        cls._validate_positive_int(school_id, "school ID")
        cls._validate_positive_int(school_class_id, "school class ID")

        # 1. School shared lock first
        cls.lock_school_shared(school_id)

        # 2. SchoolClass exclusive lock second
        school_class = (
            db.session.query(SchoolClass)
            .filter(SchoolClass.id == school_class_id)
            .populate_existing()
            .with_for_update()
            .first()
        )
        if not school_class:
            raise ValueError(f"School class with ID {school_class_id} not found.")

        if school_class.school_id != school_id:
            raise ValueError("School class does not belong to the authorized school.")

        return school_class
