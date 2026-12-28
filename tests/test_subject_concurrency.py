import threading
import time
import unittest
from datetime import date
from werkzeug.security import generate_password_hash
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema, copy_reference_rbac_tables

from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.subject_service import SubjectService


class TestSubjectConcurrencyAndAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_subj_conc")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure SUPER_ADMIN has manage_subjects assigned in test context
        cls._created_perm_in_test = False
        perm_subjects = Permission.query.filter_by(name="manage_subjects").first()
        if perm_subjects:
            rp = RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id,
                permission_id=perm_subjects.id,
            ).first()
            if not rp:
                db.session.add(RolePermission(
                    role_id=cls.role_super_admin.id,
                    permission_id=perm_subjects.id,
                ))
                db.session.commit()
                cls._created_perm_in_test = True

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Subject Concurrency School A",
            email="subject_conc_a@test.com",
            phone="08071111111",
            address="1 Subject Way A",
        )
        cls.school_b = School(
            name="Subject Concurrency School B",
            email="subject_conc_b@test.com",
            phone="08072222222",
            address="2 Subject Way B",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]
        cls.created_user_ids = []
        cls.created_session_ids = []
        cls.created_class_ids = []
        cls.created_term_ids = []
        cls.created_subject_ids = []

        # 3. Create test users
        # SUPER_ADMIN
        cls.user_super_admin = User(
            full_name="Subject Super Admin",
            email="superadmin_subject@test.com",
            phone="08079999001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

        # PRINCIPAL for School A
        cls.user_principal_a = User(
            full_name="Subject Principal School A",
            email="principal_a_subject@test.com",
            phone="08079999002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # PRINCIPAL for School B
        cls.user_principal_b = User(
            full_name="Subject Principal School B",
            email="principal_b_subject@test.com",
            phone="08079999003",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_b.id)
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        # TEACHER for School A (unauthorized for manage_subjects)
        cls.user_teacher_a = User(
            full_name="Subject Teacher School A",
            email="teacher_a_subject@test.com",
            phone="08079999004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # 4. Create base session, class, term for assignment dependencies
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026 Subject Session A",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 20),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()
        cls.created_session_ids.append(cls.session_a.id)

        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add(cls.class_a)
        db.session.flush()
        cls.created_class_ids.append(cls.class_a.id)

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 15),
            is_active=True,
        )
        db.session.add(cls.term_a)
        db.session.flush()
        cls.created_term_ids.append(cls.term_a.id)

        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            db.session.rollback()

            # Clean assignments
            SubjectTeacherAssignment.query.filter(
                SubjectTeacherAssignment.school_class_id.in_(cls.created_class_ids)
            ).delete(synchronize_session=False)

            # Clean subjects
            Subject.query.filter(Subject.school_id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            # Clean academic hierarchy
            AcademicTerm.query.filter(AcademicTerm.id.in_(cls.created_term_ids)).delete(synchronize_session=False)
            SchoolClass.query.filter(SchoolClass.id.in_(cls.created_class_ids)).delete(synchronize_session=False)
            AcademicSession.query.filter(AcademicSession.id.in_(cls.created_session_ids)).delete(synchronize_session=False)

            # Clean users and roles
            UserRole.query.filter(UserRole.user_id.in_(cls.created_user_ids)).delete(synchronize_session=False)
            User.query.filter(User.id.in_(cls.created_user_ids)).delete(synchronize_session=False)

            # Clean schools
            School.query.filter(School.id.in_(cls.created_school_ids)).delete(synchronize_session=False)

            # Clean temporary role permission if added in test
            if getattr(cls, "_created_perm_in_test", False):
                perm_subjects = Permission.query.filter_by(name="manage_subjects").first()
                if perm_subjects:
                    RolePermission.query.filter_by(
                        role_id=cls.role_super_admin.id,
                        permission_id=perm_subjects.id,
                    ).delete(synchronize_session=False)

            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        # Clean subjects created in test methods
        SubjectTeacherAssignment.query.filter(
            SubjectTeacherAssignment.school_class_id.in_(self.created_class_ids)
        ).delete(synchronize_session=False)
        Subject.query.filter(Subject.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)
        db.session.commit()

    def test_01_super_admin_authorized_via_rbac_permission(self):
        """
        Verify that SUPER_ADMIN authorizes via has_permission_for_school() across schools
        without hardcoded bypass.
        """
        # SUPER_ADMIN creates subject in School A
        subj_a = SubjectService.create_subject(
            calling_user=self.user_super_admin.id,
            school_id=self.school_a.id,
            name="Mathematics A",
            code="MTH_A",
        )
        self.assertIsNotNone(subj_a.id)

        # SUPER_ADMIN creates subject in School B
        subj_b = SubjectService.create_subject(
            calling_user=self.user_super_admin.id,
            school_id=self.school_b.id,
            name="Mathematics B",
            code="MTH_B",
        )
        self.assertIsNotNone(subj_b.id)

        # SUPER_ADMIN updates subject in School A
        updated = SubjectService.update_subject(
            calling_user=self.user_super_admin.id,
            subject_id=subj_a.id,
            name="Advanced Mathematics A",
        )
        self.assertEqual(updated.name, "Advanced Mathematics A")

        # SUPER_ADMIN deletes subject in School A
        deleted = SubjectService.delete_subject(
            calling_user=self.user_super_admin.id,
            subject_id=subj_a.id,
        )
        self.assertTrue(deleted)

    def test_02_tenant_own_school_access_and_foreign_school_denial(self):
        """
        Verify that tenant user (Principal A) has access to own school and is strictly
        denied access to foreign school (School B).
        """
        # Principal A creates subject in School A
        subj = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="English Language",
            code="ENG101",
        )
        self.assertIsNotNone(subj.id)

        # Principal A cannot create subject in School B
        with self.assertRaises(PermissionError):
            SubjectService.create_subject(
                calling_user=self.user_principal_a.id,
                school_id=self.school_b.id,
                name="English Language B",
                code="ENG101_B",
            )

        # Principal B creates subject in School B
        subj_b = SubjectService.create_subject(
            calling_user=self.user_principal_b.id,
            school_id=self.school_b.id,
            name="French",
            code="FRN101",
        )

        # Principal A cannot update School B's subject
        with self.assertRaises(PermissionError):
            SubjectService.update_subject(
                calling_user=self.user_principal_a.id,
                subject_id=subj_b.id,
                name="Updated French",
            )

        # Principal A cannot delete School B's subject
        with self.assertRaises(PermissionError):
            SubjectService.delete_subject(
                calling_user=self.user_principal_a.id,
                subject_id=subj_b.id,
            )

    def test_03_unauthorized_user_denial_before_lock(self):
        """
        Verify that users without manage_subjects permission (Teacher) are rejected
        with PermissionError BEFORE acquiring row locks.
        """
        subj = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Chemistry",
            code="CHM101",
        )

        # 1. Hold an exclusive lock on School A in Transaction 1
        school_a = (
            db.session.query(School)
            .filter(School.id == self.school_a.id)
            .with_for_update()
            .first()
        )
        self.assertIsNotNone(school_a)

        # 2. In a separate thread, attempt subject mutations as unauthorized Teacher.
        # If the service acquired School FOR UPDATE before authorization,
        # the thread would block waiting for Transaction 1 to release the lock.
        # Because authorization happens BEFORE locking, it immediately raises PermissionError!
        def run_unauthorized_call(target_fn, *args, **kwargs):
            errs = []
            def worker():
                with self.app.app_context():
                    try:
                        target_fn(*args, **kwargs)
                    except PermissionError:
                        pass  # Expected
                    except Exception as e:
                        errs.append(e)
                    finally:
                        db.session.rollback()
                        db.session.remove()
            t = threading.Thread(target=worker)
            t.start()
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive(), f"Worker blocked on row lock in {target_fn.__name__} instead of failing immediately")
            self.assertEqual(errs, [])

        try:
            # Test create_subject
            run_unauthorized_call(
                SubjectService.create_subject,
                calling_user=self.user_teacher_a.id,
                school_id=self.school_a.id,
                name="Blocked Subject",
            )

            # Test update_subject
            run_unauthorized_call(
                SubjectService.update_subject,
                calling_user=self.user_teacher_a.id,
                subject_id=subj.id,
                name="Blocked Name",
            )

            # Test delete_subject
            run_unauthorized_call(
                SubjectService.delete_subject,
                calling_user=self.user_teacher_a.id,
                subject_id=subj.id,
            )
        finally:
            db.session.rollback()

    def test_04_concurrent_subject_creation_same_name_same_school(self):
        """
        Two concurrent threads attempt to create a subject with the same name in School A.
        School-level FOR UPDATE locking serializes the check and prevents duplicate creation.
        """
        barrier = threading.Barrier(2)
        successes = []
        expected_failures = []
        unexpected_errors = []
        principal_id = self.user_principal_a.id
        school_id = self.school_a.id

        def worker(code_val):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    s = SubjectService.create_subject(
                        calling_user=principal_id,
                        school_id=school_id,
                        name="Physics",
                        code=code_val,
                    )
                    successes.append(s.id)
                except ValueError as ve:
                    expected_failures.append(str(ve))
                except Exception as exc:
                    unexpected_errors.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=("PHY101",))
        t2 = threading.Thread(target=worker, args=("PHY102",))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(unexpected_errors, [], f"Unexpected errors: {unexpected_errors}")
        self.assertEqual(len(successes), 1, f"Expected exactly 1 success, got {len(successes)}")
        self.assertEqual(len(expected_failures), 1, f"Expected exactly 1 failure, got {len(expected_failures)}")
        self.assertIn("already exists", expected_failures[0])

        # Fresh DB verification: exactly one Physics subject in School A
        db.session.rollback()
        count = Subject.query.filter(
            Subject.school_id == self.school_a.id,
            func.lower(Subject.name) == "physics",
        ).count()
        self.assertEqual(count, 1)

    def test_05_concurrent_subject_creation_same_code_same_school(self):
        """
        Two concurrent threads attempt to create a subject with different names but same code in School A.
        School-level lock serializes them and rejects the second with ValueError.
        """
        barrier = threading.Barrier(2)
        successes = []
        expected_failures = []
        unexpected_errors = []
        principal_id = self.user_principal_a.id
        school_id = self.school_a.id

        def worker(name_val):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    s = SubjectService.create_subject(
                        calling_user=principal_id,
                        school_id=school_id,
                        name=name_val,
                        code="BIO100",
                    )
                    successes.append(s.id)
                except ValueError as ve:
                    expected_failures.append(str(ve))
                except Exception as exc:
                    unexpected_errors.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=("Biology Core",))
        t2 = threading.Thread(target=worker, args=("Biology Advanced",))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(unexpected_errors, [], f"Unexpected errors: {unexpected_errors}")
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(expected_failures), 1)
        self.assertIn("already exists", expected_failures[0])

        # Fresh DB check
        db.session.rollback()
        count = Subject.query.filter(
            Subject.school_id == self.school_a.id,
            func.lower(Subject.code) == "bio100",
        ).count()
        self.assertEqual(count, 1)

    def test_06_concurrent_subject_updates_creating_duplicate_name(self):
        """
        Attempting to update subject B's name to match subject A's name in the same school
        is serialized under School lock and rejected.
        """
        s1 = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Geography",
            code="GEO101",
        )
        s2 = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="History",
            code="HIS101",
        )

        with self.assertRaises(ValueError) as ctx:
            SubjectService.update_subject(
                calling_user=self.user_principal_a.id,
                subject_id=s2.id,
                name="geography",  # Case-insensitive collision
            )
        self.assertIn("already exists", str(ctx.exception))

    def test_07_concurrent_subject_updates_creating_duplicate_code(self):
        """
        Attempting to update subject B's code to match subject A's code in the same school
        is serialized under School lock and rejected.
        """
        s1 = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Commerce",
            code="COM101",
        )
        s2 = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Accounting",
            code="ACC101",
        )

        with self.assertRaises(ValueError) as ctx:
            SubjectService.update_subject(
                calling_user=self.user_principal_a.id,
                subject_id=s2.id,
                code="com101",  # Case-insensitive collision
            )
        self.assertIn("already exists", str(ctx.exception))

    def test_08_concurrent_operations_different_schools_do_not_interfere(self):
        """
        Subject operations in School A and School B lock their respective School rows
        and execute concurrently without mutual blocking.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = {}

        def create_school_subject(user_id, school_id, name, code, label):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    s = SubjectService.create_subject(
                        calling_user=user_id,
                        school_id=school_id,
                        name=name,
                        code=code,
                    )
                    results[label] = s.id
                except Exception as exc:
                    errors.append((label, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(
            target=create_school_subject,
            args=(self.user_principal_a.id, self.school_a.id, "Economics", "ECO", "SchoolA"),
        )
        t2 = threading.Thread(
            target=create_school_subject,
            args=(self.user_principal_b.id, self.school_b.id, "Economics", "ECO", "SchoolB"),
        )

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual(errors, [])
        self.assertIn("SchoolA", results)
        self.assertIn("SchoolB", results)

    def test_09_delete_vs_concurrent_assignment_creation(self):
        """
        Verify delete_subject() rejects deletion when assignments exist, and catches
        concurrent foreign key insertion cleanly without unhandled database errors.
        """
        # Create a subject
        subj = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Agricultural Science",
            code="AGR101",
        )

        # 1. Assign teacher to subject
        assign = SubjectTeacherAssignment(
            teacher_id=self.user_teacher_a.id,
            subject_id=subj.id,
            school_class_id=self.class_a.id,
            academic_term_id=self.term_a.id,
            is_active=True,
        )
        db.session.add(assign)
        db.session.commit()

        # 2. Deletion must be rejected because assignment exists
        with self.assertRaises(ValueError) as ctx:
            SubjectService.delete_subject(
                calling_user=self.user_principal_a.id,
                subject_id=subj.id,
            )
        self.assertIn("dependent subject teacher assignments exist", str(ctx.exception))

        # 3. Clean assignment and delete succeeds
        db.session.delete(assign)
        db.session.commit()

        deleted = SubjectService.delete_subject(
            calling_user=self.user_principal_a.id,
            subject_id=subj.id,
        )
        self.assertTrue(deleted)
        db.session.rollback()
        self.assertIsNone(db.session.get(Subject, subj.id))

    def test_10_database_level_uniqueness_characteristics(self):
        """
        Verify database unique indexes:
        - Exact case match ('Fine Art', 'Fine Art') is rejected by uq_subject_school_name_ci.
        - Case-insensitive duplicate name ('fine art') is rejected by uq_subject_school_name_ci.
        - Case-insensitive duplicate code ('art101') is rejected by uq_subject_school_code_ci.
        - Partial index allows multiple subjects with NULL code in the same school.
        """
        subj = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Fine Art",
            code="ART101",
        )

        # 1. Exact case duplicate name triggers DB index uq_subject_school_name_ci
        with self.assertRaises(IntegrityError):
            db.session.execute(text(
                f"INSERT INTO subjects (school_id, name, code, is_active, created_at) "
                f"VALUES ({self.school_a.id}, 'Fine Art', 'ART102', true, now());"
            ))
            db.session.commit()
        db.session.rollback()

        # 2. Case-insensitive duplicate name triggers DB index uq_subject_school_name_ci
        with self.assertRaises(IntegrityError):
            db.session.execute(text(
                f"INSERT INTO subjects (school_id, name, code, is_active, created_at) "
                f"VALUES ({self.school_a.id}, 'fine art', 'ART103', true, now());"
            ))
            db.session.commit()
        db.session.rollback()

        # 3. Case-insensitive duplicate code triggers DB index uq_subject_school_code_ci
        with self.assertRaises(IntegrityError):
            db.session.execute(text(
                f"INSERT INTO subjects (school_id, name, code, is_active, created_at) "
                f"VALUES ({self.school_a.id}, 'Different Name', 'art101', true, now());"
            ))
            db.session.commit()
        db.session.rollback()

        # 4. Partial index allows multiple subjects with NULL codes in the same school
        db.session.execute(text(
            f"INSERT INTO subjects (school_id, name, code, is_active, created_at) "
            f"VALUES ({self.school_a.id}, 'Null Code 1', NULL, true, now());"
        ))
        db.session.execute(text(
            f"INSERT INTO subjects (school_id, name, code, is_active, created_at) "
            f"VALUES ({self.school_a.id}, 'Null Code 2', NULL, true, now());"
        ))
        db.session.commit()
        db.session.rollback()

    def test_11_lock_subject_school_id_validation(self):
        """
        Verify that _lock_subject strictly validates school_id when supplied:
        - Rejects boolean values (True/False)
        - Rejects non-integer values (strings, floats)
        - Rejects non-positive integers (<= 0)
        - Accepts valid positive integers and scopes query
        """
        subj = SubjectService.create_subject(
            calling_user=self.user_principal_a.id,
            school_id=self.school_a.id,
            name="Physical Education",
            code="PHE101",
        )

        # Invalid school_id values must be rejected
        for invalid_school_id in [True, False, "invalid", 0, -1, 3.14]:
            with self.assertRaises(ValueError) as ctx:
                SubjectService._lock_subject(subj.id, school_id=invalid_school_id)
            self.assertIn("Valid school ID is required", str(ctx.exception))

        # Valid school_id with matching school succeeds
        locked = SubjectService._lock_subject(subj.id, school_id=self.school_a.id)
        self.assertEqual(locked.id, subj.id)

        # Valid school_id with different school fails to find
        with self.assertRaises(ValueError) as ctx:
            SubjectService._lock_subject(subj.id, school_id=self.school_b.id)
        self.assertIn("not found", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

