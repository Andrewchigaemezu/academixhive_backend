from datetime import date, datetime, timezone
from typing import Any, List, Optional, Set, Union
from sqlalchemy import and_, func, or_
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.role import Role
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.authorization_service import AuthorizationService
from app.services.auth.target_school_resolver import TargetSchoolResolver

_UNSET: Any = object()


class StudentService:
    CREATE_PERMISSION: str = "create_students"
    VIEW_PERMISSION: str = "view_students"
    EDIT_PERMISSION: str = "edit_students"
    ADMIN_ROLES: Set[str] = {"PRINCIPAL", "ICT_ADMIN"}
    PG_UNIQUE_VIOLATION_CODE: str = "23505"
    REG_NUM_UNIQUE_CONSTRAINT: str = "uq_student_school_registration_number"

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
    def _resolve_fresh_target_school(cls, user: User, school_id: Optional[int] = None) -> School:
        if school_id is not None:
            cls._validate_id(school_id, "school ID")
        target_school = TargetSchoolResolver.resolve_target_school(
            calling_user=user,
            explicit_school_id=school_id,
        )
        fresh_school = (
            db.session.query(School)
            .filter(School.id == target_school.id)
            .populate_existing()
            .first()
        )
        if not fresh_school:
            raise ValueError(f"School with ID {target_school.id} not found.")
        cls._enforce_school_access(user=user, school=fresh_school)
        return fresh_school

    @classmethod
    def _resolve_fresh_resource_school(cls, user: User, resource_school_id: int) -> School:
        cls._validate_id(resource_school_id, "school ID")
        target_school = TargetSchoolResolver.resolve_resource_school(
            calling_user=user,
            resource_school_id=resource_school_id,
        )
        fresh_school = (
            db.session.query(School)
            .filter(School.id == target_school.id)
            .populate_existing()
            .first()
        )
        if not fresh_school:
            raise ValueError(f"School with ID {resource_school_id} not found.")
        cls._enforce_school_access(user=user, school=fresh_school)
        return fresh_school

    @classmethod
    def _is_registration_number_unique_violation(cls, error: IntegrityError) -> bool:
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
            return constraint_name == cls.REG_NUM_UNIQUE_CONSTRAINT
        return cls.REG_NUM_UNIQUE_CONSTRAINT in str(error)

    @classmethod
    def _lock_school_class(cls, school_class_id: int, school_id: int) -> SchoolClass:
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
            raise ValueError("School class does not belong to this school.")
        return school_class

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
    def _parse_date(cls, value: Union[date, str], field_name: str) -> date:
        if value is None:
            raise ValueError(f"{field_name} is required.")
        if isinstance(value, datetime):
            return value.date()
        if isinstance(value, date):
            return value
        if isinstance(value, str):
            clean_str = value.strip()
            if not clean_str:
                raise ValueError(f"{field_name} is required.")
            try:
                return date.fromisoformat(clean_str)
            except (ValueError, TypeError):
                raise ValueError(f"Invalid format for {field_name}. Expected YYYY-MM-DD.")
        raise ValueError(f"Invalid type for {field_name}. Expected date or ISO string.")

    @classmethod
    def _parse_date_of_birth(cls, value: Union[date, str]) -> date:
        dob = cls._parse_date(value, "date_of_birth")
        if dob > datetime.now(timezone.utc).date():
            raise ValueError("Date of birth cannot be in the future.")
        return dob

    @classmethod
    def _normalize_and_validate_registration_number(cls, reg_num: Any) -> str:
        if reg_num is None or not isinstance(reg_num, str) or isinstance(reg_num, bool):
            raise ValueError("Registration number is required and must be a string.")
        cleaned = reg_num.strip()
        if not cleaned:
            raise ValueError("Registration number is required and cannot be empty.")
        if len(cleaned) > 50:
            raise ValueError("Registration number must not exceed 50 characters.")
        return cleaned

    @classmethod
    def _normalize_and_validate_name(cls, name: Any, field_name: str, max_length: int = 100) -> str:
        if name is None or not isinstance(name, str) or isinstance(name, bool):
            raise ValueError(f"{field_name} is required and must be a string.")
        cleaned = name.strip()
        if not cleaned:
            raise ValueError(f"{field_name} is required and cannot be empty.")
        if len(cleaned) > max_length:
            raise ValueError(f"{field_name} must not exceed {max_length} characters.")
        return cleaned

    @classmethod
    def _normalize_optional_name(cls, name: Any, field_name: str, max_length: int = 100) -> Optional[str]:
        if name is None:
            return None
        if not isinstance(name, str) or isinstance(name, bool):
            raise ValueError(f"{field_name} must be a string.")
        cleaned = name.strip()
        if not cleaned:
            return None
        if len(cleaned) > max_length:
            raise ValueError(f"{field_name} must not exceed {max_length} characters.")
        return cleaned

    @classmethod
    def _normalize_and_validate_gender(cls, gender: Any) -> str:
        if gender is None or not isinstance(gender, str) or isinstance(gender, bool):
            raise ValueError("Gender is required and must be a string.")
        cleaned = gender.strip()
        if not cleaned:
            raise ValueError("Gender is required and cannot be empty.")
        if len(cleaned) > 20:
            raise ValueError("Gender must not exceed 20 characters.")
        return cleaned

    @classmethod
    def _normalize_optional_passport_photo_key(cls, key: Any) -> Optional[str]:
        if key is None:
            return None
        if not isinstance(key, str) or isinstance(key, bool):
            raise ValueError("Passport photo key must be a string.")
        cleaned = key.strip()
        if not cleaned:
            return None
        if len(cleaned) > 500:
            raise ValueError("Passport photo key must not exceed 500 characters.")
        return cleaned

    @classmethod
    def _get_caller_roles(cls, user: User, school_id: int) -> Set[str]:
        return {
            role_name
            for (role_name,) in (
                db.session.query(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .filter(
                    UserRole.user_id == user.id,
                    UserRole.school_id == school_id,
                )
                .all()
            )
        }

    @classmethod
    def _revalidate_form_teacher_caller(
        cls,
        user_id: int,
        school_id: int,
        error_message: str,
    ) -> User:
        """
        Revalidates under active locks that the caller remains an active user in the
        authoritative school and still holds the school-scoped TEACHER role.
        """
        refreshed_caller = db.session.get(User, user_id, populate_existing=True)
        if (
            not refreshed_caller
            or not refreshed_caller.is_active
            or refreshed_caller.school_id != school_id
        ):
            raise PermissionError(error_message)

        refreshed_roles = cls._get_caller_roles(refreshed_caller, school_id)
        if "TEACHER" not in refreshed_roles:
            raise PermissionError(error_message)

        return refreshed_caller

    @classmethod
    def create_student(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        registration_number: str,
        surname: str,
        first_name: str,
        other_name: Optional[str],
        gender: str,
        date_of_birth: Union[date, str],
        academic_session_id: int,
        academic_term_id: int,
        school_class_id: int,
        passport_photo_key: Optional[str] = None,
    ) -> Student:
        """
        Creates a new student and registers them for an academic session, term, and class:
        - Validates calling user and enforces contextual student creation authorization:
          - Administrative users (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN) require create_students permission
          - Form Teachers require an active FormTeacherAssignment for the specified class and term
          - Ordinary subject teachers and unauthorized callers are rejected with PermissionError
        - Verifies school, academic session, academic term, and class exist and belong to the school
        - Validates student identity attributes and verifies registration_number uniqueness
        - Creates Student, StudentEnrollment, and StudentTermPlacement atomically in one transaction
        - Commits once and returns the created Student
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(school_id, "school ID")

        target_school = cls._resolve_fresh_target_school(user=user, school_id=school_id)

        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin
        is_teacher = False

        if is_super_admin:
            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.CREATE_PERMISSION,
                school_id=target_school.id,
            ):
                raise PermissionError("User does not have permission to create students for this school.")
        else:
            roles = cls._get_caller_roles(user, target_school.id)
            is_admin = bool(roles & cls.ADMIN_ROLES)
            is_teacher = "TEACHER" in roles

            if not is_admin and not is_teacher:
                raise PermissionError("User does not have permission to create students for this school.")

            if is_admin:
                if not AuthorizationService.has_permission_for_school(
                    user=user,
                    permission_name=cls.CREATE_PERMISSION,
                    school_id=target_school.id,
                ):
                    raise PermissionError("User does not have permission to create students for this school.")
            elif is_teacher:
                cls._validate_id(school_class_id, "school class ID")
                cls._validate_id(academic_term_id, "academic term ID")
                assignment = (
                    FormTeacherAssignment.query
                    .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
                    .filter(
                        FormTeacherAssignment.teacher_id == user.id,
                        FormTeacherAssignment.school_class_id == school_class_id,
                        FormTeacherAssignment.academic_term_id == academic_term_id,
                        FormTeacherAssignment.is_active.is_(True),
                        SchoolClass.school_id == target_school.id,
                        SchoolClass.school_id == user.school_id,
                    )
                    .first()
                )
                if not assignment:
                    raise PermissionError(
                        "Form teacher is not assigned to the specified class and academic term within their authorized school."
                    )
            else:
                raise PermissionError("User does not have permission to create students for this school.")

        # Validate student identity fields
        cleaned_reg = cls._normalize_and_validate_registration_number(registration_number)
        cleaned_surname = cls._normalize_and_validate_name(surname, "Surname", 100)
        cleaned_first_name = cls._normalize_and_validate_name(first_name, "First name", 100)
        cleaned_other_name = cls._normalize_optional_name(other_name, "Other name", 100)
        cleaned_gender = cls._normalize_and_validate_gender(gender)
        parsed_dob = cls._parse_date_of_birth(date_of_birth)
        cleaned_passport = cls._normalize_optional_passport_photo_key(passport_photo_key)

        # Validate academic session, term, class IDs before locking
        cls._validate_id(academic_session_id, "academic session ID")
        cls._validate_id(academic_term_id, "academic term ID")
        cls._validate_id(school_class_id, "school class ID")

        try:
            # Canonical root lock: School (FOR UPDATE) serializes concurrent registration-number
            # uniqueness checks within the same school, followed by SchoolClass (FOR UPDATE).
            locked_school = ScoreEntryControlLockService.lock_school_exclusive(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)

            # Validate school class under lock (School -> SchoolClass)
            school_class = cls._lock_school_class(school_class_id, locked_school.id)

            # Validate academic session
            session = db.session.get(AcademicSession, academic_session_id, populate_existing=True)
            if not session:
                raise ValueError(f"Academic session with ID {academic_session_id} not found.")
            if session.school_id != locked_school.id:
                raise ValueError("Academic session does not belong to this school.")

            # Validate academic term
            term = db.session.get(AcademicTerm, academic_term_id, populate_existing=True)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            if term.academic_session_id != session.id:
                raise ValueError("Academic term does not belong to the specified academic session.")
            if school_class.academic_session_id != session.id:
                raise ValueError("School class does not belong to the specified academic session.")

            # Revalidate caller role and active FormTeacherAssignment under School -> SchoolClass locks
            if is_teacher and not is_admin:
                refreshed_caller = cls._revalidate_form_teacher_caller(
                    user_id=user.id,
                    school_id=locked_school.id,
                    error_message="User does not have permission to create students for this school.",
                )
                locked_assignment = (
                    db.session.query(FormTeacherAssignment)
                    .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
                    .filter(
                        FormTeacherAssignment.teacher_id == refreshed_caller.id,
                        FormTeacherAssignment.school_class_id == school_class.id,
                        FormTeacherAssignment.academic_term_id == term.id,
                        FormTeacherAssignment.is_active.is_(True),
                        SchoolClass.school_id == locked_school.id,
                    )
                    .order_by(FormTeacherAssignment.id.asc())
                    .populate_existing()
                    .with_for_update()
                    .first()
                )
                if not locked_assignment:
                    raise PermissionError(
                        "Form teacher assignment is no longer active for the specified class and academic term."
                    )

            # Verify case-insensitive registration number uniqueness within the school under lock
            existing_reg = Student.query.filter(
                Student.school_id == locked_school.id,
                func.lower(Student.registration_number) == cleaned_reg.lower(),
            ).first()
            if existing_reg:
                raise ValueError(f"A student with registration number '{cleaned_reg}' already exists for this school.")

            current_date = datetime.now(timezone.utc).date()

            # Atomic creation workflow
            student = Student(
                school_id=locked_school.id,
                registration_number=cleaned_reg,
                surname=cleaned_surname,
                first_name=cleaned_first_name,
                other_name=cleaned_other_name,
                gender=cleaned_gender,
                date_of_birth=parsed_dob,
                passport_photo_key=cleaned_passport,
                is_active=True,
            )
            db.session.add(student)
            db.session.flush()

            enrollment = StudentEnrollment(
                student_id=student.id,
                academic_session_id=session.id,
                enrollment_date=current_date,
                status="active",
            )
            db.session.add(enrollment)
            db.session.flush()

            placement = StudentTermPlacement(
                student_enrollment_id=enrollment.id,
                academic_term_id=term.id,
                school_class_id=school_class.id,
                placement_date=current_date,
                is_current=True,
            )
            db.session.add(placement)

            db.session.commit()
            return student
        except IntegrityError as exc:
            db.session.rollback()
            if cls._is_registration_number_unique_violation(exc):
                raise ValueError(f"A student with registration number '{cleaned_reg}' already exists for this school.")
            raise
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def list_students(
        cls,
        calling_user: Union[User, int],
        school_id: int,
        academic_session_id: Optional[int] = None,
        academic_term_id: Optional[int] = None,
        school_class_id: Optional[int] = None,
        is_active: Optional[bool] = None,
    ) -> List[Student]:
        """
        Lists all students belonging to a school with optional filters:
        - Validates calling user and enforces contextual student listing authorization:
          - Administrative users (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN) require view_students permission
          - Form Teachers may only view students in classes/terms with active FormTeacherAssignment
          - Ordinary subject teachers and unauthorized callers are rejected with PermissionError
        - Verifies the school exists
        - Optionally filters by academic_session_id, academic_term_id, school_class_id, and is_active
        - Validates filter parameters to prevent cross-school data leaks
        - Returns students deterministically ordered by surname, first_name, then id
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(school_id, "school ID")

        school = cls._resolve_fresh_target_school(user=user, school_id=school_id)

        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin

        if is_super_admin:
            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.VIEW_PERMISSION,
                school_id=school.id,
            ):
                raise PermissionError("User does not have permission to view students for this school.")
        else:
            roles = cls._get_caller_roles(user, school.id)
            is_admin = bool(roles & cls.ADMIN_ROLES)
            is_teacher = "TEACHER" in roles

            if not is_admin and not is_teacher:
                raise PermissionError("User does not have permission to view students for this school.")

            if is_admin:
                if not AuthorizationService.has_permission_for_school(
                    user=user,
                    permission_name=cls.VIEW_PERMISSION,
                    school_id=school.id,
                ):
                    raise PermissionError("User does not have permission to view students for this school.")

        if is_active is not None and not isinstance(is_active, bool) and is_active != "all":
            raise ValueError("is_active must be a boolean or 'all'.")

        # Inactive student directory viewing is restricted to administrative roles
        if (is_active is False or is_active == "all") and not is_super_admin:
            roles = cls._get_caller_roles(user, school.id)
            if not bool(roles & cls.ADMIN_ROLES):
                raise PermissionError("Only administrative users can view inactive students.")

        query = Student.query.filter(Student.school_id == school.id)

        # Default to active students if is_active is None
        if is_active is None or is_active is True:
            query = query.filter(Student.is_active.is_(True))
        elif is_active is False:
            query = query.filter(Student.is_active.is_(False))

        # Validate filter references if provided
        if academic_session_id is not None:
            cls._validate_id(academic_session_id, "academic session ID")
            session = db.session.get(AcademicSession, academic_session_id)
            if not session:
                raise ValueError(f"Academic session with ID {academic_session_id} not found.")
            if session.school_id != school.id:
                raise ValueError("Academic session does not belong to this school.")

        if academic_term_id is not None:
            cls._validate_id(academic_term_id, "academic term ID")
            term = db.session.get(AcademicTerm, academic_term_id)
            if not term:
                raise ValueError(f"Academic term with ID {academic_term_id} not found.")
            term_session = db.session.get(AcademicSession, term.academic_session_id)
            if not term_session or term_session.school_id != school.id:
                raise ValueError("Academic term does not belong to this school.")
            if academic_session_id is not None and term.academic_session_id != academic_session_id:
                raise ValueError("Academic term does not belong to the specified academic session.")

        if school_class_id is not None:
            cls._validate_id(school_class_id, "school class ID")
            school_class = db.session.get(SchoolClass, school_class_id)
            if not school_class:
                raise ValueError(f"School class with ID {school_class_id} not found.")
            if school_class.school_id != school.id:
                raise ValueError("School class does not belong to this school.")
            if academic_session_id is not None and school_class.academic_session_id != academic_session_id:
                raise ValueError("School class does not belong to the specified academic session.")
            if academic_term_id is not None and school_class.academic_session_id != term.academic_session_id:
                raise ValueError("School class does not belong to the same academic session as the specified academic term.")

        if is_super_admin or is_admin:
            # Apply relational filtering using StudentEnrollment and StudentTermPlacement
            if academic_term_id is not None or school_class_id is not None:
                subquery = (
                    db.session.query(StudentEnrollment.student_id)
                    .join(StudentTermPlacement, StudentTermPlacement.student_enrollment_id == StudentEnrollment.id)
                )
                if academic_session_id is not None:
                    subquery = subquery.filter(StudentEnrollment.academic_session_id == academic_session_id)
                if academic_term_id is not None:
                    subquery = subquery.filter(StudentTermPlacement.academic_term_id == academic_term_id)
                if school_class_id is not None:
                    subquery = subquery.filter(StudentTermPlacement.school_class_id == school_class_id)
                query = query.filter(Student.id.in_(subquery))
            elif academic_session_id is not None:
                subquery = (
                    db.session.query(StudentEnrollment.student_id)
                    .filter(StudentEnrollment.academic_session_id == academic_session_id)
                )
                query = query.filter(Student.id.in_(subquery))
        else:
            # Form Teacher handling: only allow active assignments for this school
            assignments = (
                FormTeacherAssignment.query
                .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
                .filter(
                    FormTeacherAssignment.teacher_id == user.id,
                    FormTeacherAssignment.is_active.is_(True),
                    SchoolClass.school_id == school.id,
                )
                .all()
            )
            if not assignments:
                raise PermissionError("User does not have permission to view students for this school.")

            assigned_pairs = {(a.school_class_id, a.academic_term_id) for a in assignments}
            assigned_class_ids = {a.school_class_id for a in assignments}
            assigned_term_ids = {a.academic_term_id for a in assignments}

            if school_class_id is not None and academic_term_id is not None:
                if (school_class_id, academic_term_id) not in assigned_pairs:
                    raise PermissionError("User does not have permission to view students for the specified class and term.")
            elif school_class_id is not None:
                if school_class_id not in assigned_class_ids:
                    raise PermissionError("User does not have permission to view students for the specified class.")
            elif academic_term_id is not None:
                if academic_term_id not in assigned_term_ids:
                    raise PermissionError("User does not have permission to view students for the specified term.")

            placement_filters = []
            for (c_id, t_id) in assigned_pairs:
                if school_class_id is not None and c_id != school_class_id:
                    continue
                if academic_term_id is not None and t_id != academic_term_id:
                    continue
                placement_filters.append(
                    and_(
                        StudentTermPlacement.school_class_id == c_id,
                        StudentTermPlacement.academic_term_id == t_id,
                    )
                )

            if not placement_filters:
                raise PermissionError("User does not have permission to view students for the specified class and term.")

            subquery = (
                db.session.query(StudentEnrollment.student_id)
                .join(StudentTermPlacement, StudentTermPlacement.student_enrollment_id == StudentEnrollment.id)
                .join(SchoolClass, SchoolClass.id == StudentTermPlacement.school_class_id)
                .join(AcademicSession, AcademicSession.id == StudentEnrollment.academic_session_id)
                .filter(
                    StudentTermPlacement.is_current.is_(True),
                    SchoolClass.school_id == school.id,
                    AcademicSession.school_id == school.id,
                    or_(*placement_filters),
                )
            )
            if academic_session_id is not None:
                subquery = subquery.filter(StudentEnrollment.academic_session_id == academic_session_id)

            query = query.filter(Student.id.in_(subquery))

        return query.order_by(
            func.lower(Student.surname).asc(),
            func.lower(Student.first_name).asc(),
            Student.id.asc(),
        ).all()

    @classmethod
    def get_student(
        cls,
        calling_user: Union[User, int],
        student_id: int,
    ) -> Student:
        """
        Retrieves a single student by ID:
        - Validates calling user and student_id
        - Loads the student or raises ValueError if not found
        - Enforces contextual student viewing authorization:
          - Administrative users (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN) require view_students permission
          - Form Teachers require an active FormTeacherAssignment matching student's current placement
          - Ordinary subject teachers and unauthorized callers are rejected with PermissionError
        - Returns the Student
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        cls._validate_id(student_id, "student ID")

        student = db.session.get(Student, student_id)
        if not student:
            raise ValueError(f"Student with ID {student_id} not found.")

        # Establish school-level access via TargetSchoolResolver (refreshed from DB)
        target_school = cls._resolve_fresh_resource_school(user=user, resource_school_id=student.school_id)

        roles = cls._get_caller_roles(user, student.school_id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        is_teacher = "TEACHER" in roles

        if not is_admin and not is_teacher:
            raise PermissionError("User does not have permission to view this student.")

        if is_admin:
            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.VIEW_PERMISSION,
                school_id=target_school.id,
            ):
                raise PermissionError("User does not have permission to view this student.")
            return student

        if not student.is_active:
            raise PermissionError("Inactive student profiles are not available through normal teacher access.")

        if is_teacher:
            current_placements = (
                db.session.query(StudentTermPlacement)
                .join(StudentEnrollment, StudentEnrollment.id == StudentTermPlacement.student_enrollment_id)
                .join(SchoolClass, SchoolClass.id == StudentTermPlacement.school_class_id)
                .filter(
                    StudentEnrollment.student_id == student.id,
                    StudentTermPlacement.is_current.is_(True),
                    SchoolClass.school_id == target_school.id,
                )
                .all()
            )
            if not current_placements:
                raise PermissionError("User does not have permission to view this student.")

            is_authorized = False
            for placement in current_placements:
                matching_assignment = (
                    FormTeacherAssignment.query
                    .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
                    .filter(
                        FormTeacherAssignment.teacher_id == user.id,
                        FormTeacherAssignment.school_class_id == placement.school_class_id,
                        FormTeacherAssignment.academic_term_id == placement.academic_term_id,
                        FormTeacherAssignment.is_active.is_(True),
                        SchoolClass.school_id == target_school.id,
                    )
                    .first()
                )
                if matching_assignment:
                    is_authorized = True
                    break

            if not is_authorized:
                raise PermissionError("User does not have permission to view this student.")

            return student

        raise PermissionError("User does not have permission to view this student.")

    @classmethod
    def update_student(
        cls,
        calling_user: Union[User, int],
        student_id: int,
        surname: Any = _UNSET,
        first_name: Any = _UNSET,
        other_name: Any = _UNSET,
        gender: Any = _UNSET,
        date_of_birth: Any = _UNSET,
        passport_photo_key: Any = _UNSET,
        **kwargs: Any,
    ) -> Student:
        """
        Updates allowed student identity fields (surname, first_name, other_name, gender,
        date_of_birth, passport_photo_key):
        - Disallows changes to id, school_id, registration_number, is_active, created_at,
        academic placement/enrollment, or unknown fields via kwargs
        - Uses _UNSET sentinel to differentiate omitted values from explicit None
        - Enforces contextual student editing authorization:
          - Administrative users (SUPER_ADMIN, PRINCIPAL, ICT_ADMIN) require edit_students permission
          - Form Teachers require an active FormTeacherAssignment matching student's current placement
          - Ordinary subject teachers and unauthorized callers are rejected with PermissionError
        - Commits once and returns the updated Student
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        cls._validate_id(student_id, "student ID")

        if kwargs:
            disallowed = ", ".join(sorted(kwargs.keys()))
            raise ValueError(f"Fields not allowed to change: {disallowed}")

        if (
            surname is _UNSET
            and first_name is _UNSET
            and other_name is _UNSET
            and gender is _UNSET
            and date_of_birth is _UNSET
            and passport_photo_key is _UNSET
        ):
            raise ValueError("At least one field must be provided for update.")

        student = db.session.get(Student, student_id)
        if not student:
            raise ValueError(f"Student with ID {student_id} not found.")

        # Establish school-level access via TargetSchoolResolver
        target_school = cls._resolve_fresh_resource_school(user=user, resource_school_id=student.school_id)

        roles = cls._get_caller_roles(user, student.school_id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        is_teacher = "TEACHER" in roles

        if not is_admin and not is_teacher:
            raise PermissionError("User does not have permission to edit this student.")

        candidate_class_ids: List[int] = []
        if is_admin:
            if not AuthorizationService.has_permission_for_school(
                user=user,
                permission_name=cls.EDIT_PERMISSION,
                school_id=target_school.id,
            ):
                raise PermissionError("User does not have permission to edit this student.")
        elif is_teacher:
            current_placements = (
                db.session.query(StudentTermPlacement)
                .join(StudentEnrollment, StudentEnrollment.id == StudentTermPlacement.student_enrollment_id)
                .join(SchoolClass, SchoolClass.id == StudentTermPlacement.school_class_id)
                .filter(
                    StudentEnrollment.student_id == student.id,
                    StudentTermPlacement.is_current.is_(True),
                    SchoolClass.school_id == target_school.id,
                )
                .all()
            )
            if not current_placements:
                raise PermissionError("User does not have permission to edit this student.")

            authorized_class_ids = set()
            for placement in current_placements:
                matching_assignment = (
                    FormTeacherAssignment.query
                    .join(SchoolClass, SchoolClass.id == FormTeacherAssignment.school_class_id)
                    .filter(
                        FormTeacherAssignment.teacher_id == user.id,
                        FormTeacherAssignment.school_class_id == placement.school_class_id,
                        FormTeacherAssignment.academic_term_id == placement.academic_term_id,
                        FormTeacherAssignment.is_active.is_(True),
                        SchoolClass.school_id == target_school.id,
                    )
                    .first()
                )
                if matching_assignment:
                    authorized_class_ids.add(placement.school_class_id)

            if not authorized_class_ids:
                raise PermissionError("User does not have permission to edit this student.")
            candidate_class_ids = sorted(authorized_class_ids)

        try:
            # Canonical lock order compatible with FormTeacherService & StudentPlacementService:
            # School (FOR SHARE) -> SchoolClass (id ASC, FOR UPDATE) -> Student (FOR UPDATE) ->
            # StudentTermPlacement (id ASC, FOR UPDATE) -> FormTeacherAssignment (id ASC, FOR UPDATE)
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)

            if is_teacher and not is_admin:
                for cls_id in candidate_class_ids:
                    cls._lock_school_class(cls_id, locked_school.id)

            student = (
                db.session.query(Student)
                .filter(Student.id == student_id, Student.school_id == locked_school.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not student:
                raise ValueError(f"Student with ID {student_id} not found.")

            if not student.is_active:
                raise ValueError(f"Cannot update profile for inactive student with ID {student.id}.")

            # Revalidate caller role, active FormTeacherAssignment & current StudentTermPlacement under lock
            if is_teacher and not is_admin:
                refreshed_caller = cls._revalidate_form_teacher_caller(
                    user_id=user.id,
                    school_id=locked_school.id,
                    error_message="User does not have permission to edit this student.",
                )

                locked_placements = (
                    db.session.query(StudentTermPlacement)
                    .join(StudentEnrollment, StudentEnrollment.id == StudentTermPlacement.student_enrollment_id)
                    .filter(
                        StudentEnrollment.student_id == student.id,
                        StudentTermPlacement.is_current.is_(True),
                        StudentTermPlacement.school_class_id.in_(candidate_class_ids),
                    )
                    .order_by(StudentTermPlacement.id.asc())
                    .populate_existing()
                    .with_for_update()
                    .all()
                )
                revalidated_authorized = False
                for pl in locked_placements:
                    active_ft = (
                        db.session.query(FormTeacherAssignment)
                        .filter(
                            FormTeacherAssignment.teacher_id == refreshed_caller.id,
                            FormTeacherAssignment.school_class_id == pl.school_class_id,
                            FormTeacherAssignment.academic_term_id == pl.academic_term_id,
                            FormTeacherAssignment.is_active.is_(True),
                        )
                        .order_by(FormTeacherAssignment.id.asc())
                        .populate_existing()
                        .with_for_update()
                        .first()
                    )
                    if active_ft is not None:
                        revalidated_authorized = True
                        break

                if not revalidated_authorized:
                    raise PermissionError(
                        "Form teacher assignment or current student placement is no longer valid for editing this student."
                    )

            if surname is not _UNSET:
                student.surname = cls._normalize_and_validate_name(surname, "Surname", 100)

            if first_name is not _UNSET:
                student.first_name = cls._normalize_and_validate_name(first_name, "First name", 100)

            if other_name is not _UNSET:
                student.other_name = cls._normalize_optional_name(other_name, "Other name", 100)

            if gender is not _UNSET:
                student.gender = cls._normalize_and_validate_gender(gender)

            if date_of_birth is not _UNSET:
                student.date_of_birth = cls._parse_date_of_birth(date_of_birth)

            if passport_photo_key is not _UNSET:
                student.passport_photo_key = cls._normalize_optional_passport_photo_key(passport_photo_key)

            db.session.commit()
            return student
        except Exception:
            db.session.rollback()
            raise

    MAX_BULK_STUDENTS: int = 100

    @classmethod
    def deactivate_student(
        cls,
        calling_user: Union[User, int],
        student_id: int,
    ) -> Student:
        """
        Deactivates a single student:
        - Resolves calling user and enforces administrative edit_students permission for the school.
        - Resolves student and resource school under TargetSchoolResolver.
        - Acquires an exclusive row lock (FOR UPDATE).
        - Sets student.is_active = False.
        - Preserves all historical enrollments, placements, scores, and results.
        - Commits once and returns the updated Student.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(student_id, "student ID")

        pre_student = db.session.get(Student, student_id)
        if not pre_student:
            raise ValueError(f"Student with ID {student_id} not found.")

        target_school = cls._resolve_fresh_resource_school(
            user=user,
            resource_school_id=pre_student.school_id,
        )

        roles = cls._get_caller_roles(user, target_school.id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        if not is_admin:
            raise PermissionError("User does not have permission to deactivate students.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.EDIT_PERMISSION,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to deactivate students for this school.")

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)
            student = (
                db.session.query(Student)
                .filter(Student.id == student_id, Student.school_id == locked_school.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not student:
                raise ValueError(f"Student with ID {student_id} not found.")

            student.is_active = False
            db.session.commit()
            return student
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def reactivate_student(
        cls,
        calling_user: Union[User, int],
        student_id: int,
    ) -> Student:
        """
        Reactivates a single deactivated student:
        - Resolves calling user and enforces administrative edit_students permission for the school.
        - Resolves student and resource school under TargetSchoolResolver.
        - Acquires an exclusive row lock (FOR UPDATE).
        - Sets student.is_active = True.
        - Restores student active status without altering historical records.
        - Commits once and returns the updated Student.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)
        cls._validate_id(student_id, "student ID")

        pre_student = db.session.get(Student, student_id)
        if not pre_student:
            raise ValueError(f"Student with ID {student_id} not found.")

        target_school = cls._resolve_fresh_resource_school(
            user=user,
            resource_school_id=pre_student.school_id,
        )

        roles = cls._get_caller_roles(user, target_school.id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        if not is_admin:
            raise PermissionError("User does not have permission to reactivate students.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.EDIT_PERMISSION,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to reactivate students for this school.")

        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)
            student = (
                db.session.query(Student)
                .filter(Student.id == student_id, Student.school_id == locked_school.id)
                .populate_existing()
                .with_for_update()
                .first()
            )
            if not student:
                raise ValueError(f"Student with ID {student_id} not found.")

            student.is_active = True
            db.session.commit()
            return student
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def bulk_deactivate_students(
        cls,
        calling_user: Union[User, int],
        student_ids: List[int],
        school_id: Optional[int] = None,
    ) -> List[Student]:
        """
        Performs an atomic bulk deactivation of students within the authorized school context:
        - Validates student_ids: non-empty list, max 100 entries, positive integers, no duplicates.
        - Resolves calling user and authoritative target school.
        - Enforces administrative edit_students permission for the target school.
        - Acquires row locks in deterministic ascending ID order (with_for_update).
        - Verifies all student IDs exist and belong strictly to target_school.
        - Rejects cross-school or non-existent IDs atomically without partial updates.
        - Sets is_active = False on all target records.
        - Preserves all historical placements, scores, and results.
        - Commits once and returns the list of updated Students in requested order.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not isinstance(student_ids, list) or len(student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        if len(student_ids) > cls.MAX_BULK_STUDENTS:
            raise ValueError(f"Cannot process more than {cls.MAX_BULK_STUDENTS} students in a single request.")

        seen_ids = set()
        for s_id in student_ids:
            cls._validate_id(s_id, "student ID in student_ids")
            if s_id in seen_ids:
                raise ValueError(f"Duplicate student ID {s_id} found in student_ids.")
            seen_ids.add(s_id)

        target_school = cls._resolve_fresh_target_school(user=user, school_id=school_id)

        roles = cls._get_caller_roles(user, target_school.id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        if not is_admin:
            raise PermissionError("User does not have permission to deactivate students.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.EDIT_PERMISSION,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to deactivate students for this school.")

        sorted_ids = sorted(student_ids)
        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_students = (
                db.session.query(Student)
                .filter(Student.id.in_(sorted_ids))
                .order_by(Student.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )
            locked_by_id = {s.id: s for s in locked_students}

            for s_id in student_ids:
                if s_id not in locked_by_id:
                    raise ValueError(f"Student with ID {s_id} not found.")
                st = locked_by_id[s_id]
                if st.school_id != locked_school.id:
                    raise ValueError(f"Student with ID {s_id} does not belong to the authorized school.")

            for s_id in student_ids:
                locked_by_id[s_id].is_active = False

            db.session.commit()
            return [locked_by_id[s_id] for s_id in student_ids]
        except Exception:
            db.session.rollback()
            raise

    @classmethod
    def bulk_reactivate_students(
        cls,
        calling_user: Union[User, int],
        student_ids: List[int],
        school_id: Optional[int] = None,
    ) -> List[Student]:
        """
        Performs an atomic bulk reactivation of students within the authorized school context:
        - Validates student_ids: non-empty list, max 100 entries, positive integers, no duplicates.
        - Resolves calling user and authoritative target school.
        - Enforces administrative edit_students permission for the target school.
        - Acquires row locks in deterministic ascending ID order (with_for_update).
        - Verifies all student IDs exist and belong strictly to target_school.
        - Rejects cross-school or non-existent IDs atomically without partial updates.
        - Sets is_active = True on all target records.
        - Restores student active status without altering historical records.
        - Commits once and returns the list of updated Students in requested order.
        """
        user = TargetSchoolResolver.resolve_calling_user(calling_user)

        if not isinstance(student_ids, list) or len(student_ids) == 0:
            raise ValueError("student_ids must be a non-empty list of positive integers.")

        if len(student_ids) > cls.MAX_BULK_STUDENTS:
            raise ValueError(f"Cannot process more than {cls.MAX_BULK_STUDENTS} students in a single request.")

        seen_ids = set()
        for s_id in student_ids:
            cls._validate_id(s_id, "student ID in student_ids")
            if s_id in seen_ids:
                raise ValueError(f"Duplicate student ID {s_id} found in student_ids.")
            seen_ids.add(s_id)

        target_school = cls._resolve_fresh_target_school(user=user, school_id=school_id)

        roles = cls._get_caller_roles(user, target_school.id)
        is_super_admin = AuthorizationService.is_super_admin(user)
        is_admin = is_super_admin or bool(roles & cls.ADMIN_ROLES)
        if not is_admin:
            raise PermissionError("User does not have permission to reactivate students.")

        if not AuthorizationService.has_permission_for_school(
            user=user,
            permission_name=cls.EDIT_PERMISSION,
            school_id=target_school.id,
        ):
            raise PermissionError("User does not have permission to reactivate students for this school.")

        sorted_ids = sorted(student_ids)
        try:
            locked_school = ScoreEntryControlLockService.lock_school_shared(target_school.id)
            cls._enforce_school_access(user=user, school=locked_school)
            locked_students = (
                db.session.query(Student)
                .filter(Student.id.in_(sorted_ids))
                .order_by(Student.id.asc())
                .populate_existing()
                .with_for_update()
                .all()
            )
            locked_by_id = {s.id: s for s in locked_students}

            for s_id in student_ids:
                if s_id not in locked_by_id:
                    raise ValueError(f"Student with ID {s_id} not found.")
                st = locked_by_id[s_id]
                if st.school_id != locked_school.id:
                    raise ValueError(f"Student with ID {s_id} does not belong to the authorized school.")

            for s_id in student_ids:
                locked_by_id[s_id].is_active = True

            db.session.commit()
            return [locked_by_id[s_id] for s_id in student_ids]
        except Exception:
            db.session.rollback()
            raise

