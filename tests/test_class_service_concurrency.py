import hashlib
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from datetime import date, datetime, timezone
from werkzeug.security import generate_password_hash
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.extensions import db
from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema, copy_reference_rbac_tables

from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.result_computation_run import ResultComputationRun
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.score_entry_suspension import ScoreEntrySuspension
from app.models.student_term_placement import StudentTermPlacement
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.class_service import SchoolClassService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.session_service import AcademicSessionService


class TestClassServiceConcurrency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_class_conc")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. System roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Find or create a super admin user for calling the services
        super_admin = (
            db.session.query(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .filter(User.is_active.is_(True), Role.name == "SUPER_ADMIN")
            .first()
        )
        if not super_admin:
            super_admin = User(
                full_name="Super Admin Concurrency",
                email="super_admin_concurrency@example.com",
                phone="08000000099",
                password_hash=hashed_password,
                is_active=True,
            )
            db.session.add(super_admin)
            db.session.flush()
            db.session.add(UserRole(user_id=super_admin.id, role_id=cls.role_super_admin.id))
            db.session.flush()
        cls.admin_user_id = super_admin.id
        cls.user_super_admin = super_admin

        # Ensure SUPER_ADMIN has manage_classes assigned in test context if unapplied
        cls._created_perm_in_test = False
        perm_classes = Permission.query.filter_by(name="manage_classes").first()
        if perm_classes:
            rp = RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id,
                permission_id=perm_classes.id,
            ).first()
            if not rp:
                db.session.add(RolePermission(
                    role_id=cls.role_super_admin.id,
                    permission_id=perm_classes.id,
                ))
                db.session.commit()
                cls._created_perm_in_test = True

        # Pre-cleanup stale test data if previous test crashed
        stale_emails = ["principal_a_class@test.com", "principal_b_class@test.com", "teacher_a_class@test.com"]
        stale_users = User.query.filter(User.email.in_(stale_emails)).all()
        if stale_users:
            stale_uids = [u.id for u in stale_users]
            UserRole.query.filter(UserRole.user_id.in_(stale_uids)).delete(synchronize_session=False)
            User.query.filter(User.id.in_(stale_uids)).delete(synchronize_session=False)
            db.session.commit()

        stale_school_emails = ["concurrency_test_school_a@example.com", "concurrency_test_school_b@example.com"]
        stale_schools = School.query.filter(School.email.in_(stale_school_emails)).all()
        if stale_schools:
            s_ids = [s.id for s in stale_schools]
            sess_ids = [s.id for s in AcademicSession.query.filter(AcademicSession.school_id.in_(s_ids)).all()]
            if sess_ids:
                AcademicTerm.query.filter(AcademicTerm.academic_session_id.in_(sess_ids)).delete(synchronize_session=False)
            SchoolClass.query.filter(SchoolClass.school_id.in_(s_ids)).delete(synchronize_session=False)
            AcademicSession.query.filter(AcademicSession.school_id.in_(s_ids)).delete(synchronize_session=False)
            School.query.filter(School.id.in_(s_ids)).delete(synchronize_session=False)
            db.session.commit()

        # 2. Create single-use access codes owned by SUPER_ADMIN and isolated test schools
        now = datetime.now(timezone.utc)
        cls.access_code_a = SchoolAccessCode(
            code_prefix="ACX-CLSA",
            code_hash=hashlib.sha256(b"CLASS_CONC_SCHOOL_A").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        cls.access_code_b = SchoolAccessCode(
            code_prefix="ACX-CLSB",
            code_hash=hashlib.sha256(b"CLASS_CONC_SCHOOL_B").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([cls.access_code_a, cls.access_code_b])
        db.session.flush()

        cls.test_school = School(
            name="Concurrency Test School A",
            email="concurrency_test_school_a@example.com",
            phone="08000000001",
            address="123 Test Avenue A",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.access_code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Concurrency Test School B",
            email="concurrency_test_school_b@example.com",
            phone="08000000002",
            address="123 Test Avenue B",
            owner_id=cls.user_super_admin.id,
            access_code_id=cls.access_code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.test_school, cls.school_b])
        db.session.flush()

        # 3. Create isolated test AcademicSession for School A
        cls.test_session = AcademicSession(
            school_id=cls.test_school.id,
            name="2026/2027 Test Session A",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        # Create isolated test AcademicSession for School B
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 Test Session B",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.test_session, cls.session_b])
        db.session.flush()

        # Create isolated test AcademicTerm for School A
        cls.test_term = AcademicTerm(
            academic_session_id=cls.test_session.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add(cls.test_term)
        db.session.flush()

        cls.school_id = cls.test_school.id
        cls.session_id = cls.test_session.id
        cls.term_id = cls.test_term.id
        cls.school_b_id = cls.school_b.id
        cls.session_b_id = cls.session_b.id

        # 4. Create tenant users
        cls.created_user_ids = []
        cls.user_principal_a = User(
            full_name="Class Principal School A",
            email="principal_a_class@test.com",
            phone="08061111001",
            school_id=cls.school_id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Class Principal School B",
            email="principal_b_class@test.com",
            phone="08061111002",
            school_id=cls.school_b_id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="Class Teacher School A",
            email="teacher_a_class@test.com",
            phone="08061111003",
            school_id=cls.school_id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_super_admin_other = User(
            full_name="Other Super Admin Class Test",
            email="other_sa_class@test.com",
            phone="08061111004",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_inactive_caller = User(
            full_name="Inactive Caller Class Test",
            email="inactive_caller_class@test.com",
            phone="08061111005",
            school_id=cls.school_id,
            password_hash=hashed_password,
            is_active=False,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_principal_b,
            cls.user_teacher_a,
            cls.user_super_admin_other,
            cls.user_inactive_caller,
        ])
        db.session.flush()
        cls.created_user_ids.extend([
            cls.user_principal_a.id,
            cls.user_principal_b.id,
            cls.user_teacher_a.id,
            cls.user_super_admin_other.id,
            cls.user_inactive_caller.id,
        ])

        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_id))
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b_id))
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_id))
        db.session.add(UserRole(user_id=cls.user_super_admin_other.id, role_id=cls.role_super_admin.id, school_id=None))
        db.session.add(UserRole(user_id=cls.user_inactive_caller.id, role_id=cls.role_principal.id, school_id=cls.school_id))

        cls.user_principal_a_id = cls.user_principal_a.id
        cls.user_principal_b_id = cls.user_principal_b.id
        cls.user_teacher_a_id = cls.user_teacher_a.id
        cls.user_super_admin_other_id = cls.user_super_admin_other.id
        cls.user_inactive_caller_id = cls.user_inactive_caller.id

        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        try:
            # Clean up all dependent records and school
            db.session.rollback()
            db.session.query(ResultComputationRun).filter(
                ResultComputationRun.school_id == cls.school_id
            ).delete()
            db.session.query(ScoreEntrySuspension).filter(
                ScoreEntrySuspension.school_id == cls.school_id
            ).delete()
            db.session.query(FormTeacherAssignment).filter(
                FormTeacherAssignment.academic_term_id == cls.term_id
            ).delete()
            db.session.query(SchoolClass).filter(
                SchoolClass.school_id.in_([cls.school_id, getattr(cls, 'school_b_id', -1)])
            ).delete()
            db.session.query(AcademicTerm).filter(
                AcademicTerm.academic_session_id.in_([cls.session_id, getattr(cls, 'session_b_id', -1)])
            ).delete()
            db.session.query(AcademicSession).filter(
                AcademicSession.school_id.in_([cls.school_id, getattr(cls, 'school_b_id', -1)])
            ).delete()
            if hasattr(cls, 'created_user_ids') and cls.created_user_ids:
                UserRole.query.filter(UserRole.user_id.in_(cls.created_user_ids)).delete(synchronize_session=False)
                User.query.filter(User.id.in_(cls.created_user_ids)).delete(synchronize_session=False)
            db.session.query(School).filter(
                School.id.in_([cls.school_id, getattr(cls, 'school_b_id', -1)])
            ).delete()

            if getattr(cls, "_created_perm_in_test", False):
                perm_classes = Permission.query.filter_by(name="manage_classes").first()
                if perm_classes and cls.role_super_admin:
                    RolePermission.query.filter_by(
                        role_id=cls.role_super_admin.id,
                        permission_id=perm_classes.id,
                    ).delete()

            db.session.commit()
        except Exception:
            db.session.rollback()
        finally:
            teardown_isolated_schema(cls)

    def tearDown(self):
        # Clean up any classes created during each test
        db.session.rollback()
        try:
            db.session.query(ResultComputationRun).filter(
                ResultComputationRun.school_id.in_([self.school_id, getattr(self, 'school_b_id', -1)])
            ).delete()
            db.session.query(ScoreEntrySuspension).filter(
                ScoreEntrySuspension.school_id.in_([self.school_id, getattr(self, 'school_b_id', -1)])
            ).delete()
            db.session.query(FormTeacherAssignment).filter(
                FormTeacherAssignment.academic_term_id == self.term_id
            ).delete()
            db.session.query(SchoolClass).filter(
                SchoolClass.school_id.in_([self.school_id, getattr(self, 'school_b_id', -1)])
            ).delete()
            db.session.query(AcademicSession).filter(
                AcademicSession.school_id.in_([self.school_id, getattr(self, 'school_b_id', -1)]),
                ~AcademicSession.id.in_([self.session_id, getattr(self, 'session_b_id', -1)]),
            ).delete(synchronize_session=False)
            db.session.commit()
        except Exception:
            db.session.rollback()

        # Ensure test_school is reactivated between tests if a test deactivated it
        try:
            school_a = db.session.get(School, self.school_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
                db.session.commit()
        except Exception:
            db.session.rollback()

    def test_a_concurrent_same_class_updates_stale_identity_map_protection(self):
        """
        Test A — concurrent same-class updates / stale identity-map protection
        Initial class: Primary 1 / A
        Transaction A: explicitly acquires SchoolClass FOR UPDATE lock; pauses.
        Transaction B: loads class (stale in B's identity map); invokes update_class() to change arm to 'B';
                       blocks waiting for row lock.
        Transaction A: changes level Primary 1 -> Primary 2, then commits.
        Transaction B: unblocks, populates fresh state via populate_existing(), applies arm 'B', commits.
        Final state: Primary 2 / B.
        """
        # Create initial class
        initial_class = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 1",
            arm="A",
        )
        class_id = initial_class.id

        a_locked = threading.Event()
        b_loaded = threading.Event()
        b_finished = threading.Event()
        errors = []

        def worker_b():
            with self.app.app_context():
                try:
                    # 1. Wait until Transaction A holds the row lock
                    if not a_locked.wait(timeout=5):
                        raise TimeoutError("Transaction B timed out waiting for Transaction A lock")

                    # 2. Pre-load the same class before A commits (identity map has Primary 1 / A)
                    stale_obj = db.session.get(SchoolClass, class_id)
                    assert stale_obj is not None
                    assert stale_obj.level == "Primary 1"
                    assert stale_obj.arm == "A"

                    # 3. Signal that B has loaded the stale state and is invoking update_class()
                    b_loaded.set()

                    # 4. Invoke the real update_class() path in B to change only the arm
                    # This must block waiting for Transaction A to commit/release the lock
                    updated = SchoolClassService.update_class(
                        calling_user=self.admin_user_id,
                        school_class_id=class_id,
                        arm="B",
                    )
                    assert updated.level == "Primary 2", f"Expected level 'Primary 2', got '{updated.level}'"
                    assert updated.arm == "B", f"Expected arm 'B', got '{updated.arm}'"
                except Exception as exc:
                    errors.append(("B", exc))
                finally:
                    b_finished.set()
                    db.session.rollback()
                    db.session.remove()

        def worker_a():
            with self.app.app_context():
                try:
                    # 1. Explicitly acquire SchoolClass FOR UPDATE lock
                    cls_a = (
                        db.session.query(SchoolClass)
                        .filter(SchoolClass.id == class_id)
                        .with_for_update()
                        .first()
                    )
                    assert cls_a is not None
                    a_locked.set()

                    # 2. Wait until B has preloaded the stale object and is calling update_class
                    if not b_loaded.wait(timeout=5):
                        raise TimeoutError("Transaction A timed out waiting for Transaction B to load class")

                    # 3. Verify B is blocked on the row lock
                    time.sleep(0.3)
                    assert not b_finished.is_set(), "Transaction B should be blocked waiting for row lock"

                    # 4. Transaction A changes level to 'Primary 2' and commits
                    cls_a.level = "Primary 2"
                    db.session.commit()
                except Exception as exc:
                    errors.append(("A", exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        thread_b = threading.Thread(target=worker_b)
        thread_a = threading.Thread(target=worker_a)

        thread_b.start()
        thread_a.start()

        thread_a.join(timeout=10)
        thread_b.join(timeout=10)

        self.assertFalse(thread_a.is_alive(), "Thread A timed out")
        self.assertFalse(thread_b.is_alive(), "Thread B timed out")
        self.assertEqual(errors, [], f"Errors occurred during execution: {errors}")

        # Authoritative check from fresh database query
        db.session.rollback()
        final_class = db.session.get(SchoolClass, class_id)
        self.assertIsNotNone(final_class)
        self.assertEqual(final_class.level, "Primary 2")
        self.assertEqual(final_class.arm, "B")

    def test_b_concurrent_delete_vs_dependent_insertion(self):
        """
        Test B — Concurrency Scenario: delete vs dependent insertion
        Start with a clean class having no dependencies.
        Transaction A: invokes real delete_class(), acquires SchoolClass FOR UPDATE row lock, pauses.
        Transaction B: attempts to insert a valid dependent record (FormTeacherAssignment);
                       PostgreSQL foreign-key validation on the child INSERT requires FOR KEY SHARE
                       on the parent SchoolClass row, so Transaction B blocks on the row lock.
        Transaction A: released to proceed; completes delete and commits. delete_class() succeeds
                       because no dependent record existed at deletion time; delete_class() itself
                       does NOT receive the FK IntegrityError.
        Transaction B: unblocks after Transaction A commits; PostgreSQL checks the parent table,
                       discovers the referenced SchoolClass row was deleted, and rejects Transaction B's
                       INSERT with a foreign-key violation (SQLSTATE 23503).
        """
        clean_class = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 3",
            arm="A",
        )
        class_id = clean_class.id

        a_locked = threading.Event()
        a_can_proceed = threading.Event()
        b_finished = threading.Event()
        b_result = []
        errors = []

        def worker_a():
            with self.app.app_context():
                try:
                    # Hook into query execution in delete_class:
                    # Right after SchoolClass is locked FOR UPDATE, query(StudentTermPlacement.id) is called
                    real_query = db.session.query
                    def query_hook(*args, **kwargs):
                        q = real_query(*args, **kwargs)
                        if len(args) > 0 and getattr(args[0], "class_", None) is StudentTermPlacement:
                            a_locked.set()
                            if not a_can_proceed.wait(timeout=5):
                                raise TimeoutError("Thread A timed out waiting for signal to proceed")
                        return q

                    db.session.query = query_hook
                    try:
                        SchoolClassService.delete_class(
                            calling_user=self.admin_user_id,
                            school_class_id=class_id,
                        )
                    finally:
                        db.session.query = real_query
                except Exception as exc:
                    errors.append(("A", exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        def worker_b():
            with self.app.app_context():
                try:
                    # 1. Wait until Transaction A holds the SchoolClass lock
                    if not a_locked.wait(timeout=5):
                        raise TimeoutError("Transaction B timed out waiting for Transaction A lock")

                    # 2. Attempt to insert a valid dependent record referencing the class.
                    # PostgreSQL FK constraint requires KEY SHARE on parent, which blocks B.
                    assignment = FormTeacherAssignment(
                        teacher_id=self.admin_user_id,
                        school_class_id=class_id,
                        academic_term_id=self.term_id,
                    )
                    db.session.add(assignment)
                    try:
                        db.session.commit()
                        b_result.append("committed")
                    except IntegrityError as exc:
                        db.session.rollback()
                        b_result.append(("fk_violation", exc))
                except Exception as exc:
                    errors.append(("B", exc))
                finally:
                    b_finished.set()
                    db.session.rollback()
                    db.session.remove()

        thread_a = threading.Thread(target=worker_a)
        thread_b = threading.Thread(target=worker_b)

        thread_a.start()
        thread_b.start()

        # Wait until Transaction A has locked the class
        self.assertTrue(a_locked.wait(timeout=5), "Transaction A failed to lock class")

        # Allow B to attempt insert and verify B is blocked by PostgreSQL
        time.sleep(0.3)
        self.assertFalse(b_finished.is_set(), "Transaction B should be blocked on PostgreSQL FK check")

        # Now release Transaction A to complete deletion
        a_can_proceed.set()

        thread_a.join(timeout=10)
        thread_b.join(timeout=10)

        self.assertFalse(thread_a.is_alive(), "Thread A timed out")
        self.assertFalse(thread_b.is_alive(), "Thread B timed out")
        self.assertEqual(errors, [], f"Unexpected errors: {errors}")

        # Transaction B must have experienced real PostgreSQL FK violation
        self.assertEqual(len(b_result), 1)
        status, exc = b_result[0]
        self.assertEqual(status, "fk_violation")
        self.assertIn("form_teacher_assignments_school_class_id_fkey", str(exc))

        # Class was cleanly deleted by delete_class()
        db.session.rollback()
        deleted = db.session.get(SchoolClass, class_id)
        self.assertIsNone(deleted)

    def test_delete_class_commit_time_fk_defense_translates_to_value_error(self):
        """
        Commit-time FK defense & error-translation test for delete_class():
        Verifies that when a real PostgreSQL foreign key violation (SQLSTATE 23503)
        reaches delete_class() at commit time (e.g. defense-in-depth against a concurrent
        worker that successfully committed a dependent record after delete_class() passed
        its pre-checks), delete_class():
        1. Catches the PostgreSQL IntegrityError;
        2. Inspects and matches the constraint via _is_dependent_fk_violation();
        3. Rolls back the session so the transaction is not left in an aborted state;
        4. Translates the database-level IntegrityError into the expected business-level
           ValueError: "Cannot delete class with ID <id>: dependent records exist."
        """
        cls_obj = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 4",
            arm="A",
        )
        class_id = cls_obj.id

        # Insert a real dependent ResultComputationRun referencing the class
        # (raises SQLSTATE 23503 foreign_key_violation on delete)
        computation_run = ResultComputationRun(
            school_id=self.school_id,
            academic_session_id=self.session_id,
            academic_term_id=self.term_id,
            school_class_id=class_id,
            divisor=100,
            student_count=0,
            computed_by=self.admin_user_id,
        )
        db.session.add(computation_run)
        db.session.commit()
        db.session.remove()

        # To exercise the commit-time IntegrityError handler in delete_class(),
        # bypass only the pre-commit dependency check (simulating concurrent insert commit after pre-check)
        real_query = db.session.query
        def bypass_pre_check_query(*args, **kwargs):
            if len(args) > 0 and getattr(args[0], "class_", None) in (
                StudentTermPlacement,
                ClassSubjectOffering,
                FormTeacherAssignment,
                SubjectTeacherAssignment,
                ResultComputationRun,
                ScoreEntrySuspension,
            ):
                return real_query(*args, **kwargs).filter(False)
            return real_query(*args, **kwargs)

        db.session.query = bypass_pre_check_query
        try:
            with self.assertRaises(ValueError) as ctx:
                SchoolClassService.delete_class(
                    calling_user=self.admin_user_id,
                    school_class_id=class_id,
                )
            self.assertEqual(
                str(ctx.exception),
                f"Cannot delete class with ID {class_id}: dependent records exist.",
            )
        finally:
            db.session.query = real_query

        # Verify class and computation run are still intact in DB and session is clean
        db.session.rollback()
        survived_class = db.session.get(SchoolClass, class_id)
        self.assertIsNotNone(survived_class)
        survived_run = (
            db.session.query(ResultComputationRun)
            .filter_by(school_class_id=class_id)
            .first()
        )
        self.assertIsNotNone(survived_run)

    def test_c_concurrent_creation_same_class(self):
        """
        Test C — concurrent creation of the same class
        Two separate transactions simultaneously attempt:
        school + academic_session + Primary 1 + A
        Expected:
        - exactly one transaction succeeds;
        - exactly one transaction receives the duplicate business-level ValueError;
        - database contains exactly one class with that combination;
        - neither transaction leaves its SQLAlchemy session in an aborted/failed state.
        """
        barrier = threading.Barrier(2)
        results = []
        errors = []

        def worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    cls_obj = SchoolClassService.create_class(
                        calling_user=self.admin_user_id,
                        school_id=self.school_id,
                        academic_session_id=self.session_id,
                        level="Primary 1",
                        arm="A",
                    )
                    results.append(("success", cls_obj.id))
                except ValueError as val_err:
                    # Verify session is not in a broken/aborted state
                    session_healthy = True
                    try:
                        db.session.query(SchoolClass).count()
                    except Exception:
                        session_healthy = False
                    results.append(("value_error", str(val_err), session_healthy))
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Worker 1 timed out")
        self.assertFalse(t2.is_alive(), "Worker 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors: {errors}")
        self.assertEqual(len(results), 2)

        successes = [r for r in results if r[0] == "success"]
        value_errors = [r for r in results if r[0] == "value_error"]

        self.assertEqual(len(successes), 1, f"Expected exactly 1 success, got {len(successes)}")
        self.assertEqual(len(value_errors), 1, f"Expected exactly 1 ValueError, got {len(value_errors)}")
        self.assertIn("already exists", value_errors[0][1])
        self.assertTrue(value_errors[0][2], "Failed worker session should not be in aborted state")

        # Verify database has exactly 1 class with that combination
        db.session.rollback()
        classes = (
            db.session.query(SchoolClass)
            .filter_by(
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="Primary 1",
                arm="A",
            )
            .all()
        )
        self.assertEqual(len(classes), 1)

    def test_d_concurrent_updates_same_target_class_identity(self):
        """
        Test D — concurrent updates into the same target class identity
        Start with two different classes: Primary 1 / A and Primary 1 / B.
        Concurrently update both to attempt to become Primary 2 / A.
        Expected:
        - exactly one update commits;
        - the other receives the expected duplicate ValueError;
        - exactly one class ends up with the target combination;
        - no duplicate class exists afterward.
        """
        class1 = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 1",
            arm="A",
        )
        class2 = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 1",
            arm="B",
        )

        barrier = threading.Barrier(2)
        results = []
        errors = []

        def worker(target_class_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    updated = SchoolClassService.update_class(
                        calling_user=self.admin_user_id,
                        school_class_id=target_class_id,
                        level="Primary 2",
                        arm="A",
                    )
                    results.append(("success", updated.id))
                except ValueError as val_err:
                    session_healthy = True
                    try:
                        db.session.query(SchoolClass).count()
                    except Exception:
                        session_healthy = False
                    results.append(("value_error", target_class_id, str(val_err), session_healthy))
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=(class1.id,))
        t2 = threading.Thread(target=worker, args=(class2.id,))

        t1.start()
        t2.start()

        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertFalse(t1.is_alive(), "Worker 1 timed out")
        self.assertFalse(t2.is_alive(), "Worker 2 timed out")
        self.assertEqual(errors, [], f"Unexpected errors: {errors}")
        self.assertEqual(len(results), 2)

        successes = [r for r in results if r[0] == "success"]
        value_errors = [r for r in results if r[0] == "value_error"]

        self.assertEqual(len(successes), 1, f"Expected exactly 1 update to succeed, got {len(successes)}")
        self.assertEqual(len(value_errors), 1, f"Expected exactly 1 ValueError, got {len(value_errors)}")
        self.assertIn("already exists", value_errors[0][2])
        self.assertTrue(value_errors[0][3], "Failed worker session should not be in aborted state")

        # Database must have exactly one class with Primary 2 / A
        db.session.rollback()
        target_classes = (
            db.session.query(SchoolClass)
            .filter_by(
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="Primary 2",
                arm="A",
            )
            .all()
        )
        self.assertEqual(len(target_classes), 1)

    def test_is_dependent_fk_violation_helper_accuracy(self):
        """
        Verify that SchoolClassService._is_dependent_fk_violation:
        - returns True only for the 7 direct SchoolClass dependency FK constraints with SQLSTATE 23503;
        - returns False for other SQLSTATEs (23505, 23502);
        - returns False for unrelated FK constraints;
        - returns False when error has no orig.
        """
        class DummyDiag:
            def __init__(self, sqlstate, constraint_name):
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name

        class DummyOrig(Exception):
            def __init__(self, sqlstate, constraint_name):
                self.pgcode = sqlstate
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name
                self.diag = DummyDiag(sqlstate, constraint_name)

        # 1. Verify all 7 actual dependency FK constraints return True with SQLSTATE 23503
        self.assertEqual(len(SchoolClassService.DEPENDENT_FK_CONSTRAINTS), 7)
        self.assertIn("scratch_cards_school_class_id_fkey", SchoolClassService.DEPENDENT_FK_CONSTRAINTS)
        for fk_name in SchoolClassService.DEPENDENT_FK_CONSTRAINTS:
            err = IntegrityError("statement", {}, DummyOrig("23503", fk_name))
            self.assertTrue(
                SchoolClassService._is_dependent_fk_violation(err),
                f"Expected True for constraint {fk_name}",
            )

        # 2. Unrelated FK constraint with SQLSTATE 23503 must return False
        unrelated_fk = IntegrityError("statement", {}, DummyOrig("23503", "students_school_id_fkey"))
        self.assertFalse(SchoolClassService._is_dependent_fk_violation(unrelated_fk))

        # 3. Unique violation (23505) on a matching name must return False
        unique_err = IntegrityError("statement", {}, DummyOrig("23505", SchoolClassService.DEPENDENT_FK_CONSTRAINTS[0]))
        self.assertFalse(SchoolClassService._is_dependent_fk_violation(unique_err))

        # 4. Not null violation (23502) must return False
        not_null_err = IntegrityError("statement", {}, DummyOrig("23502", SchoolClassService.DEPENDENT_FK_CONSTRAINTS[0]))
        self.assertFalse(SchoolClassService._is_dependent_fk_violation(not_null_err))

        # 5. Generic IntegrityError without orig must return False
        generic_err = IntegrityError("statement", {}, None)
        self.assertFalse(SchoolClassService._is_dependent_fk_violation(generic_err))

    def test_delete_class_reraises_unrelated_integrity_error(self):
        """
        Verify that delete_class() re-raises IntegrityError when the error
        is NOT one of the seven SchoolClass dependency foreign keys (neither an
        unrelated unique violation nor an unrelated 23503 FK constraint).
        """
        cls_obj = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="Primary 5",
            arm="A",
        )
        class_id = cls_obj.id

        class DummyDiag:
            def __init__(self, sqlstate, constraint_name):
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name

        class DummyOrig(Exception):
            def __init__(self, sqlstate="23505", constraint_name="some_unrelated_unique_idx"):
                self.pgcode = sqlstate
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name
                self.diag = DummyDiag(sqlstate, constraint_name)

        for sqlstate, cname in (
            ("23505", "some_unrelated_unique_idx"),
            ("23503", "students_school_id_fkey"),
        ):
            unrelated_exc = IntegrityError("unrelated", {}, DummyOrig(sqlstate, cname))
            real_commit = db.session.commit

            def failing_commit():
                raise unrelated_exc

            db.session.commit = failing_commit
            try:
                with self.assertRaises(IntegrityError):
                    SchoolClassService.delete_class(
                        calling_user=self.admin_user_id,
                        school_class_id=class_id,
                    )
            finally:
                db.session.commit = real_commit

    # =========================================================================
    # Additional Authorization, Invariant & Concurrency Tests
    # =========================================================================

    def test_super_admin_rbac_via_manage_classes(self):
        """
        Verify that SUPER_ADMIN authorizes via has_permission_for_school() with manage_classes
        across multiple schools without hardcoded bypass.
        """
        # SUPER_ADMIN creates class in School A
        c_a = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 1",
            arm="A",
        )
        self.assertIsNotNone(c_a.id)

        # SUPER_ADMIN creates class in School B
        c_b = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_b_id,
            academic_session_id=self.session_b_id,
            level="JS 1",
            arm="B",
        )
        self.assertIsNotNone(c_b.id)

        # SUPER_ADMIN updates class in School A
        updated = SchoolClassService.update_class(
            calling_user=self.admin_user_id,
            school_class_id=c_a.id,
            arm="Alpha",
        )
        self.assertEqual(updated.arm, "Alpha")

        # SUPER_ADMIN deletes class in School A
        deleted = SchoolClassService.delete_class(
            calling_user=self.admin_user_id,
            school_class_id=c_a.id,
        )
        self.assertTrue(deleted)

    def test_tenant_own_school_access_and_foreign_school_denial(self):
        """
        Verify that tenant user (Principal A) has access to own school and is strictly
        denied access to foreign school (School B).
        """
        # Principal A creates class in own school
        c_a = SchoolClassService.create_class(
            calling_user=self.user_principal_a_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 2",
            arm="A",
        )
        self.assertIsNotNone(c_a.id)

        # Principal A is denied creating class in School B
        with self.assertRaises(PermissionError):
            SchoolClassService.create_class(
                calling_user=self.user_principal_a_id,
                school_id=self.school_b_id,
                academic_session_id=self.session_b_id,
                level="JS 2",
                arm="A",
            )

        # Principal B creates class in School B
        c_b = SchoolClassService.create_class(
            calling_user=self.user_principal_b_id,
            school_id=self.school_b_id,
            academic_session_id=self.session_b_id,
            level="JS 2",
            arm="B",
        )

        # Principal A is denied updating School B class
        with self.assertRaises(PermissionError):
            SchoolClassService.update_class(
                calling_user=self.user_principal_a_id,
                school_class_id=c_b.id,
                arm="Beta",
            )

        # Principal A is denied deleting School B class
        with self.assertRaises(PermissionError):
            SchoolClassService.delete_class(
                calling_user=self.user_principal_a_id,
                school_class_id=c_b.id,
            )

    def test_teacher_denial(self):
        """
        Verify that a user without manage_classes (e.g. Teacher) is rejected with PermissionError.
        """
        with self.assertRaises(PermissionError):
            SchoolClassService.create_class(
                calling_user=self.user_teacher_a_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="JS 3",
                arm="A",
            )

    def test_invalid_ids_rejected(self):
        """
        Verify that invalid school_id, school_class_id, and academic_session_id are rejected with ValueError.
        """
        for invalid_id in [None, True, False, "invalid", 0, -1, 3.14]:
            with self.assertRaises(ValueError):
                SchoolClassService.create_class(
                    calling_user=self.admin_user_id,
                    school_id=invalid_id,
                    academic_session_id=self.session_id,
                    level="SS 1",
                    arm="A",
                )
            with self.assertRaises(ValueError):
                SchoolClassService.create_class(
                    calling_user=self.admin_user_id,
                    school_id=self.school_id,
                    academic_session_id=invalid_id,
                    level="SS 1",
                    arm="A",
                )
            with self.assertRaises(ValueError):
                SchoolClassService.update_class(
                    calling_user=self.admin_user_id,
                    school_class_id=invalid_id,
                    arm="B",
                )
            with self.assertRaises(ValueError):
                SchoolClassService.delete_class(
                    calling_user=self.admin_user_id,
                    school_class_id=invalid_id,
                )

    def test_cross_school_session_rejection(self):
        """
        Verify that attempting to create a class in School A with an academic session belonging
        to School B is rejected with ValueError('Academic session does not belong to this school.').
        """
        with self.assertRaises(ValueError) as ctx:
            SchoolClassService.create_class(
                calling_user=self.admin_user_id,
                school_id=self.school_id,
                academic_session_id=self.session_b_id,
                level="SS 2",
                arm="A",
            )
        self.assertIn("Academic session does not belong to this school", str(ctx.exception))

    def test_cross_school_concurrency_non_interference(self):
        """
        Verify that concurrent class creation operations in different schools (School A and School B)
        do not block or interfere with each other.
        """
        barrier = threading.Barrier(2)
        errors = []
        results = {}

        def worker(user_id, school_id, session_id, label):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    c = SchoolClassService.create_class(
                        calling_user=user_id,
                        school_id=school_id,
                        academic_session_id=session_id,
                        level="SS 3",
                        arm="A",
                    )
                    results[label] = c.id
                except Exception as exc:
                    errors.append((label, exc))
                finally:
                    db.session.rollback()
                    db.session.remove()

        t1 = threading.Thread(
            target=worker,
            args=(self.user_principal_a_id, self.school_id, self.session_id, "SchoolA"),
        )
        t2 = threading.Thread(
            target=worker,
            args=(self.user_principal_b_id, self.school_b_id, self.session_b_id, "SchoolB"),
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

    def test_create_class_vs_delete_academic_session(self):
        """
        Verify that an academic session with dependent classes cannot be deleted,
        and deleting the class enables cleanly deleting the session.
        """
        # Create an isolated session for this test
        temp_session = AcademicSession(
            school_id=self.school_id,
            name="2028/2029 Temp Session",
            start_date=date(2028, 9, 1),
            end_date=date(2029, 7, 31),
            is_active=False,
        )
        db.session.add(temp_session)
        db.session.commit()

        # Create class in temp session
        temp_class = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=temp_session.id,
            level="Primary 1",
            arm="Temp",
        )

        # Deleting session must fail because class dependency exists
        with self.assertRaises(ValueError) as ctx:
            AcademicSessionService.delete_session(
                calling_user=self.admin_user_id,
                session_id=temp_session.id,
            )
        self.assertIn("dependent school classes exist", str(ctx.exception))

        # Delete the class
        SchoolClassService.delete_class(
            calling_user=self.admin_user_id,
            school_class_id=temp_class.id,
        )

        # Now deleting session succeeds
        deleted = AcademicSessionService.delete_session(
            calling_user=self.admin_user_id,
            session_id=temp_session.id,
        )
        self.assertTrue(deleted)

    def test_concurrent_create_class_vs_delete_session_create_wins(self):
        """
        Concurrency test: create_class races with delete_session.
        Transaction A (create_class) acquires the parent AcademicSession row lock first.
        Transaction B (delete_session) attempts to delete the session, blocking on the row lock.
        Transaction A completes class creation and commits.
        Transaction B unblocks, reloads fresh session state, and cleanly raises
        ValueError("Cannot delete academic session with ID ...: dependent school classes exist.").
        No unexpected foreign key error is leaked.
        """
        sess = AcademicSession(
            school_id=self.school_id,
            name="2030/2031 Race Test A",
            start_date=date(2030, 9, 1),
            end_date=date(2031, 7, 31),
            is_active=False,
        )
        db.session.add(sess)
        db.session.commit()
        sess_id = sess.id

        a_locked = threading.Event()
        b_finished = threading.Event()
        b_errors = []

        def worker_b():
            with self.app.app_context():
                try:
                    if not a_locked.wait(timeout=5):
                        raise TimeoutError("Worker B timed out waiting for Worker A lock")
                    # Worker B attempts to delete the session. Must block until A commits.
                    AcademicSessionService.delete_session(
                        calling_user=self.admin_user_id,
                        session_id=sess_id,
                    )
                except Exception as exc:
                    b_errors.append(exc)
                finally:
                    b_finished.set()

        # Thread A: locks session, creates class, commits
        locked_sess = SchoolClassService._lock_academic_session(sess_id, self.school_id)
        self.assertIsNotNone(locked_sess)

        # Start Thread B
        t_b = threading.Thread(target=worker_b)
        t_b.start()

        # Signal that lock is held
        a_locked.set()
        time.sleep(0.15)  # Ensure B has entered delete_session and is blocking on lock

        # Thread A creates the class and commits
        new_class = SchoolClass(
            school_id=self.school_id,
            academic_session_id=sess_id,
            level="Primary 1",
            arm="RaceA",
        )
        db.session.add(new_class)
        db.session.commit()

        # Wait for B to finish
        t_b.join(timeout=5)
        self.assertTrue(b_finished.is_set())

        # Worker B must have failed with clean ValueError
        self.assertEqual(len(b_errors), 1)
        self.assertIsInstance(b_errors[0], ValueError)
        self.assertIn("dependent school classes exist", str(b_errors[0]))

        # Verify class exists in DB and session was not deleted
        in_db = SchoolClass.query.filter_by(school_id=self.school_id, academic_session_id=sess_id, arm="RaceA").first()
        self.assertIsNotNone(in_db)
        sess_in_db = db.session.get(AcademicSession, sess_id)
        self.assertIsNotNone(sess_in_db)

    def test_concurrent_create_class_vs_delete_session_delete_wins(self):
        """
        Concurrency test: create_class races with delete_session.
        Transaction A (delete_session) acquires the AcademicSession row lock first.
        Transaction B (create_class) attempts to create a class, blocking on the parent session lock.
        Transaction A verifies no dependencies exist, deletes the session, and commits.
        Transaction B unblocks, discovers the parent session no longer exists, and cleanly raises
        ValueError("Academic session with ID ... not found.").
        No unexpected foreign key error is leaked.
        """
        sess = AcademicSession(
            school_id=self.school_id,
            name="2031/2032 Race Test B",
            start_date=date(2031, 9, 1),
            end_date=date(2032, 7, 31),
            is_active=False,
        )
        db.session.add(sess)
        db.session.commit()
        sess_id = sess.id

        a_locked = threading.Event()
        b_finished = threading.Event()
        b_errors = []

        def worker_b():
            with self.app.app_context():
                try:
                    if not a_locked.wait(timeout=5):
                        raise TimeoutError("Worker B timed out waiting for Worker A lock")
                    # Worker B attempts to create a class. Must block on session lock.
                    SchoolClassService.create_class(
                        calling_user=self.admin_user_id,
                        school_id=self.school_id,
                        academic_session_id=sess_id,
                        level="Primary 2",
                        arm="RaceB",
                    )
                except Exception as exc:
                    b_errors.append(exc)
                finally:
                    b_finished.set()

        # Thread A: locks session, deletes session, commits
        locked_sess = AcademicSessionService._lock_session(sess_id, self.school_id)
        self.assertIsNotNone(locked_sess)

        # Start Thread B
        t_b = threading.Thread(target=worker_b)
        t_b.start()

        # Signal that lock is held
        a_locked.set()
        time.sleep(0.15)  # Ensure B has entered create_class and is blocking on lock

        # Thread A deletes session and commits
        db.session.delete(locked_sess)
        db.session.commit()

        # Wait for B to finish
        t_b.join(timeout=5)
        self.assertTrue(b_finished.is_set())

        # Worker B must have failed with clean ValueError indicating session not found
        self.assertEqual(len(b_errors), 1)
        self.assertIsInstance(b_errors[0], ValueError)
        self.assertIn("not found", str(b_errors[0]))

        # Verify session is gone and class was not created
        sess_in_db = db.session.get(AcademicSession, sess_id)
        self.assertIsNone(sess_in_db)
        class_in_db = SchoolClass.query.filter_by(school_id=self.school_id, academic_session_id=sess_id).first()
        self.assertIsNone(class_in_db)

    def test_delete_session_success_when_no_dependencies(self):
        """
        Verify successful academic session deletion when no dependencies exist.
        """
        clean_session = AcademicSession(
            school_id=self.school_id,
            name="2032/2033 Clean Test Session",
            start_date=date(2032, 9, 1),
            end_date=date(2033, 7, 31),
            is_active=False,
        )
        db.session.add(clean_session)
        db.session.commit()
        session_id = clean_session.id

        result = AcademicSessionService.delete_session(
            calling_user=self.admin_user_id,
            session_id=session_id,
        )
        self.assertTrue(result)
        self.assertIsNone(db.session.get(AcademicSession, session_id))

    def test_domain_error_translation_defense_in_depth(self):
        """
        Verifies that FK error inspection helpers correctly recognize expected
        constraint violations across direct session and class dependencies.
        """
        # 1. SchoolClassService._is_session_fk_violation
        mock_orig = MagicMock(diag=None)
        mock_orig.pgcode = "23503"
        mock_orig.sqlstate = "23503"
        mock_orig.constraint_name = "fk_school_classes_academic_session_id_academic_sessions"
        mock_exc = IntegrityError("statement", {}, mock_orig)
        self.assertTrue(SchoolClassService._is_session_fk_violation(mock_exc))

        # Unrelated constraint name
        mock_orig.constraint_name = "unrelated_fkey"
        self.assertFalse(SchoolClassService._is_session_fk_violation(mock_exc))

        # 2. AcademicSessionService._is_dependent_fk_violation
        for fk_name in AcademicSessionService.DEPENDENT_FK_CONSTRAINTS:
            mock_orig.constraint_name = fk_name
            self.assertTrue(AcademicSessionService._is_dependent_fk_violation(mock_exc))

    def test_concurrent_create_class_vs_delete_session_live_race_barrier(self):
        """
        Concurrency test: create_class() and delete_session() launched simultaneously across threads
        using a threading.Barrier.
        Verifies:
        - Exactly one operation succeeds (either create_class or delete_session).
        - The other operation receives a clean domain-level ValueError, never an unhandled IntegrityError.
        - The final database state is completely valid and consistent.
        """
        sess = AcademicSession(
            school_id=self.school_id,
            name="2033/2034 Live Race Session",
            start_date=date(2033, 9, 1),
            end_date=date(2034, 7, 31),
            is_active=False,
        )
        db.session.add(sess)
        db.session.commit()
        sess_id = sess.id

        barrier = threading.Barrier(2)
        results = {}
        errors = {}

        def create_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    cls_obj = SchoolClassService.create_class(
                        calling_user=self.admin_user_id,
                        school_id=self.school_id,
                        academic_session_id=sess_id,
                        level="JS 1",
                        arm="LiveRace",
                    )
                    results["create"] = cls_obj.id
                except Exception as exc:
                    errors["create"] = exc

        def delete_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = AcademicSessionService.delete_session(
                        calling_user=self.admin_user_id,
                        session_id=sess_id,
                    )
                    results["delete"] = res
                except Exception as exc:
                    errors["delete"] = exc

        t1 = threading.Thread(target=create_worker)
        t2 = threading.Thread(target=delete_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        # Ensure no unhandled IntegrityError occurred in either thread
        for op, err in errors.items():
            self.assertIsInstance(err, ValueError, f"Operation {op} raised unexpected {type(err)}: {err}")

        # Exactly one succeeded and one failed
        self.assertEqual(len(results), 1, f"Expected 1 success, got results: {results}, errors: {errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 error, got results: {results}, errors: {errors}")

        db.session.expire_all()

        if "create" in results:
            # create_class won: delete_session must have failed with dependent classes exist
            self.assertIn("delete", errors)
            self.assertIn("dependent school classes exist", str(errors["delete"]))
            # DB state: session exists, class exists
            sess_in_db = db.session.get(AcademicSession, sess_id)
            self.assertIsNotNone(sess_in_db)
            class_in_db = SchoolClass.query.filter_by(school_id=self.school_id, academic_session_id=sess_id, arm="LiveRace").first()
            self.assertIsNotNone(class_in_db)
        else:
            # delete_session won: create_class must have failed with session not found
            self.assertIn("create", errors)
            self.assertIn("not found", str(errors["create"]))
            # DB state: session does not exist, class does not exist
            sess_in_db = db.session.get(AcademicSession, sess_id)
            self.assertIsNone(sess_in_db)
            class_in_db = SchoolClass.query.filter_by(school_id=self.school_id, academic_session_id=sess_id, arm="LiveRace").first()
            self.assertIsNone(class_in_db)

    def test_inactive_school_blocks_tenant_users_but_preserves_owning_super_admin(self):
        """
        Verify established school lifecycle policy in SchoolClassService:
        - School-bound users (Principal) are rejected with PermissionError across all
          class operations (create, list, get, update, delete) when their school is inactive.
        - Owning platform SUPER_ADMIN can still create, list, get, update, and delete classes
          when the school is inactive.
        - Reactivating the school restores school-bound access.
        """
        existing_cls = SchoolClassService.create_class(
            calling_user=self.user_principal_a_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="SS 1",
            arm="Lifecycle",
        )

        # Load School into session identity map before deactivation to also verify stale-cache protection
        _ = db.session.get(School, self.school_id)

        SchoolService.deactivate_school(self.admin_user_id, self.school_id)
        try:
            # School-bound Principal A is blocked across all operations
            with self.assertRaises(PermissionError) as ctx_create:
                SchoolClassService.create_class(
                    calling_user=self.user_principal_a_id,
                    school_id=self.school_id,
                    academic_session_id=self.session_id,
                    level="SS 1",
                    arm="Blocked",
                )
            self.assertIn("School is deactivated", str(ctx_create.exception))

            with self.assertRaises(PermissionError) as ctx_list:
                SchoolClassService.list_classes(
                    calling_user=self.user_principal_a_id,
                    school_id=self.school_id,
                    academic_session_id=self.session_id,
                )
            self.assertIn("School is deactivated", str(ctx_list.exception))

            with self.assertRaises(PermissionError) as ctx_get:
                SchoolClassService.get_class(
                    calling_user=self.user_principal_a_id,
                    school_class_id=existing_cls.id,
                )
            self.assertIn("School is deactivated", str(ctx_get.exception))

            with self.assertRaises(PermissionError) as ctx_update:
                SchoolClassService.update_class(
                    calling_user=self.user_principal_a_id,
                    school_class_id=existing_cls.id,
                    arm="BlockedUpdate",
                )
            self.assertIn("School is deactivated", str(ctx_update.exception))

            with self.assertRaises(PermissionError) as ctx_delete:
                SchoolClassService.delete_class(
                    calling_user=self.user_principal_a_id,
                    school_class_id=existing_cls.id,
                )
            self.assertIn("School is deactivated", str(ctx_delete.exception))

            # Owning SUPER_ADMIN retains access on the inactive school they own
            sa_created = SchoolClassService.create_class(
                calling_user=self.admin_user_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="SS 1",
                arm="SuperAdminInactive",
            )
            self.assertIsNotNone(sa_created.id)
            listed = SchoolClassService.list_classes(
                calling_user=self.admin_user_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
            )
            self.assertTrue(any(c.id == sa_created.id for c in listed))
            fetched = SchoolClassService.get_class(
                calling_user=self.admin_user_id,
                school_class_id=sa_created.id,
            )
            self.assertEqual(fetched.id, sa_created.id)
            updated = SchoolClassService.update_class(
                calling_user=self.admin_user_id,
                school_class_id=sa_created.id,
                arm="SuperAdminUpdated",
            )
            self.assertEqual(updated.arm, "SuperAdminUpdated")
            self.assertTrue(
                SchoolClassService.delete_class(
                    calling_user=self.admin_user_id,
                    school_class_id=sa_created.id,
                )
            )
        finally:
            SchoolService.reactivate_school(self.admin_user_id, self.school_id)

        # After reactivation, Principal A access is restored
        fetched_after = SchoolClassService.get_class(
            calling_user=self.user_principal_a_id,
            school_class_id=existing_cls.id,
        )
        self.assertEqual(fetched_after.id, existing_cls.id)

    def test_super_admin_ownership_and_tenant_read_isolation(self):
        """
        Verify:
        - A non-owning SUPER_ADMIN is denied across create, list, get, update, delete
          (both when the school is active and inactive).
        - A foreign school-bound user (Principal A) is denied on School B list/get as well.
        """
        class_a = SchoolClassService.create_class(
            calling_user=self.user_principal_a_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="SS 2",
            arm="OwnedA",
        )
        class_b = SchoolClassService.create_class(
            calling_user=self.user_principal_b_id,
            school_id=self.school_b_id,
            academic_session_id=self.session_b_id,
            level="SS 2",
            arm="OwnedB",
        )

        # Foreign tenant user rejected on list_classes and get_class
        with self.assertRaises(PermissionError):
            SchoolClassService.list_classes(
                calling_user=self.user_principal_a_id,
                school_id=self.school_b_id,
                academic_session_id=self.session_b_id,
            )
        with self.assertRaises(PermissionError):
            SchoolClassService.get_class(
                calling_user=self.user_principal_a_id,
                school_class_id=class_b.id,
            )

        # Non-owning SUPER_ADMIN rejected across all 5 operations (active school)
        for fn in (
            lambda: SchoolClassService.create_class(
                calling_user=self.user_super_admin_other_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="SS 2",
                arm="UnauthorizedSA",
            ),
            lambda: SchoolClassService.list_classes(
                calling_user=self.user_super_admin_other_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
            ),
            lambda: SchoolClassService.get_class(
                calling_user=self.user_super_admin_other_id,
                school_class_id=class_a.id,
            ),
            lambda: SchoolClassService.update_class(
                calling_user=self.user_super_admin_other_id,
                school_class_id=class_a.id,
                arm="Hijacked",
            ),
            lambda: SchoolClassService.delete_class(
                calling_user=self.user_super_admin_other_id,
                school_class_id=class_a.id,
            ),
        ):
            with self.assertRaises(PermissionError) as ctx:
                fn()
            self.assertIn("do not own this school", str(ctx.exception))

        # Verify inactive school is ALSO denied to non-owning SUPER_ADMIN
        SchoolService.deactivate_school(self.admin_user_id, self.school_id)
        try:
            with self.assertRaises(PermissionError) as ctx_inact:
                SchoolClassService.get_class(
                    calling_user=self.user_super_admin_other_id,
                    school_class_id=class_a.id,
                )
            self.assertIn("do not own this school", str(ctx_inact.exception))
        finally:
            SchoolService.reactivate_school(self.admin_user_id, self.school_id)

    def test_invalid_calling_user_inputs_rejected_authoritatively(self):
        """
        Verify invalid calling_user inputs (None, booleans including True, 0, negative ints,
        bad types, nonexistent user ID, inactive user ORM/ID) are rejected across all methods
        by TargetSchoolResolver.resolve_calling_user().
        """
        seed_cls = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 1",
            arm="CallingUserSeed",
        )

        inactive_user_orm = db.session.get(User, self.user_inactive_caller_id)
        invalid_callers = [
            None,
            True,
            False,
            0,
            -1,
            "1",
            1.5,
            9999999,
            inactive_user_orm,
            self.user_inactive_caller_id,
        ]
        for bad_caller in invalid_callers:
            for fn in (
                lambda c=bad_caller: SchoolClassService.create_class(
                    calling_user=c,
                    school_id=self.school_id,
                    academic_session_id=self.session_id,
                    level="JS 1",
                    arm="BadCaller",
                ),
                lambda c=bad_caller: SchoolClassService.list_classes(
                    calling_user=c,
                    school_id=self.school_id,
                    academic_session_id=self.session_id,
                ),
                lambda c=bad_caller: SchoolClassService.get_class(
                    calling_user=c,
                    school_class_id=seed_cls.id,
                ),
                lambda c=bad_caller: SchoolClassService.update_class(
                    calling_user=c,
                    school_class_id=seed_cls.id,
                    arm="Changed",
                ),
                lambda c=bad_caller: SchoolClassService.delete_class(
                    calling_user=c,
                    school_class_id=seed_cls.id,
                ),
            ):
                with self.assertRaises(ValueError):
                    fn()

    def test_deactivation_race_between_auth_and_lock_aborts_create_update_delete(self):
        """
        Deterministic race verification:
        When SchoolService.deactivate_school() completes and commits after initial pre-lock
        authorization has passed and before ScoreEntryControlLockService.lock_school_shared()
        acquires the School FOR SHARE lock:
        - create_class() must see locked_school.is_active == False and abort with PermissionError.
        - update_class() must see locked_school.is_active == False and abort with PermissionError.
        - delete_class() must see locked_school.is_active == False and abort with PermissionError.
        """
        # 1. Race vs create_class()
        target_cls = SchoolClassService.create_class(
            calling_user=self.user_principal_a_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="SS 3",
            arm="PreRace",
        )

        def run_interleaved_deactivation_race(operation_fn):
            entered_lock = threading.Event()
            deactivated = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            trigger_once = {"done": False}

            def wrapped_lock_shared(school_id):
                if not trigger_once["done"]:
                    trigger_once["done"] = True
                    entered_lock.set()
                    self.assertTrue(deactivated.wait(timeout=5))
                return orig_lock(school_id)

            op_errors = []

            def op_worker():
                with self.app.app_context():
                    try:
                        operation_fn()
                    except Exception as exc:
                        op_errors.append(exc)

            def deactivate_worker():
                with self.app.app_context():
                    self.assertTrue(entered_lock.wait(timeout=5))
                    SchoolService.deactivate_school(self.admin_user_id, self.school_id)
                    deactivated.set()

            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=wrapped_lock_shared):
                t_op = threading.Thread(target=op_worker)
                t_deact = threading.Thread(target=deactivate_worker)
                t_op.start()
                t_deact.start()
                t_op.join(timeout=10)
                t_deact.join(timeout=10)

            self.assertEqual(len(op_errors), 1, f"Expected PermissionError, got {op_errors}")
            self.assertIsInstance(op_errors[0], PermissionError)
            self.assertIn("School is deactivated", str(op_errors[0]))

        # A. create_class loses race to deactivate_school
        run_interleaved_deactivation_race(
            lambda: SchoolClassService.create_class(
                calling_user=self.user_principal_a_id,
                school_id=self.school_id,
                academic_session_id=self.session_id,
                level="SS 3",
                arm="ShouldNotExist",
            )
        )
        db.session.expire_all()
        self.assertIsNone(
            SchoolClass.query.filter_by(
                school_id=self.school_id,
                academic_session_id=self.session_id,
                arm="ShouldNotExist",
            ).first()
        )

        # Reactivate, then B. update_class loses race to deactivate_school
        SchoolService.reactivate_school(self.admin_user_id, self.school_id)
        run_interleaved_deactivation_race(
            lambda: SchoolClassService.update_class(
                calling_user=self.user_principal_a_id,
                school_class_id=target_cls.id,
                arm="ShouldNotUpdate",
            )
        )
        db.session.expire_all()
        self.assertEqual(db.session.get(SchoolClass, target_cls.id).arm, "PreRace")

        # Reactivate, then C. delete_class loses race to deactivate_school
        SchoolService.reactivate_school(self.admin_user_id, self.school_id)
        run_interleaved_deactivation_race(
            lambda: SchoolClassService.delete_class(
                calling_user=self.user_principal_a_id,
                school_class_id=target_cls.id,
            )
        )
        db.session.expire_all()
        self.assertIsNotNone(db.session.get(SchoolClass, target_cls.id))

    def test_delete_class_rejects_scratch_card_dependency(self):
        """
        SchoolClassService.delete_class rejects deletion when ScratchCard references
        school_class_id regardless of whether the card status is ACTIVE or REVOKED.
        """
        from datetime import date, datetime, timezone
        from app.models.academic_term import AcademicTerm
        from app.models.scratch_card import ScratchCard
        from app.models.student import Student
        from app.services.result.scratch_card_service import ScratchCardService

        cls_sc = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="SS 2",
            arm="SCDel",
        )
        term_sc = AcademicTerm(
            academic_session_id=self.session_id,
            name="SC Dep Term",
            term_number=3,
            start_date=date(2026, 4, 20),
            end_date=date(2026, 7, 15),
            is_active=False,
        )
        st_sc = Student(
            school_id=self.school_id,
            registration_number="CLS-SC-DEL-1",
            surname="Class",
            first_name="Card",
            gender="Male",
            date_of_birth=date(2010, 5, 5),
            is_active=True,
        )
        db.session.add_all([term_sc, st_sc])
        db.session.flush()
        card = ScratchCard(
            school_id=self.school_id,
            student_id=st_sc.id,
            school_class_id=cls_sc.id,
            academic_session_id=self.session_id,
            academic_term_id=term_sc.id,
            pin="112233445566",
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint("112233445566"),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.admin_user_id,
        )
        db.session.add(card)
        db.session.commit()

        # 1. Blocked when card is ACTIVE
        with self.assertRaises(ValueError) as ctx_active:
            SchoolClassService.delete_class(self.admin_user_id, cls_sc.id)
        self.assertIn("scratch cards", str(ctx_active.exception))

        # 2. Still blocked after card transitions to REVOKED
        card.revoke(revoked_at=datetime.now(timezone.utc))
        db.session.commit()
        with self.assertRaises(ValueError) as ctx_revoked:
            SchoolClassService.delete_class(self.admin_user_id, cls_sc.id)
        self.assertIn("scratch cards", str(ctx_revoked.exception))
        self.assertIsNotNone(db.session.get(SchoolClass, cls_sc.id))

    def test_caller_deactivation_and_role_revocation_race_abort_class_mutations(self):
        """
        If the calling staff member is deactivated, loses their UserRole, or loses
        RolePermission(manage_classes) between pre-lock authorization and transaction commit,
        _revalidate_caller_in_transaction() aborts class mutations cleanly.
        """
        from app.services.auth.staff_management_service import StaffManagementService

        seed_cls = SchoolClassService.create_class(
            calling_user=self.user_principal_a_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 2",
            arm="AuthRace",
        )

        # 1. Concurrent StaffManagementService.deactivate_staff race vs update_class
        entered_lock = threading.Event()
        deact_done = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        once = {"flag": False}
        errors = []

        def hook_deact(sid):
            if not once["flag"]:
                once["flag"] = True
                entered_lock.set()
                self.assertTrue(deact_done.wait(timeout=5))
            return orig_lock(sid)

        def op_worker():
            with self.app.app_context():
                try:
                    SchoolClassService.update_class(
                        calling_user=self.user_principal_a_id,
                        school_class_id=seed_cls.id,
                        arm="ShouldAbort",
                    )
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        def deact_worker():
            with self.app.app_context():
                self.assertTrue(entered_lock.wait(timeout=5))
                StaffManagementService.deactivate_staff(self.admin_user_id, self.user_principal_a_id)
                deact_done.set()
                db.session.remove()

        try:
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_deact):
                t1 = threading.Thread(target=op_worker)
                t2 = threading.Thread(target=deact_worker)
                t1.start(); t2.start(); t1.join(timeout=10); t2.join(timeout=10)

            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], ValueError)
            self.assertIn("inactive", str(errors[0]).lower())
        finally:
            StaffManagementService.reactivate_staff(self.admin_user_id, self.user_principal_a_id)

        # 2. Concurrent UserRole deletion race vs delete_class
        entered_lock.clear()
        rev_done = threading.Event()
        once2 = {"flag": False}
        role_errors = []

        def hook_role_rev(sid):
            if not once2["flag"]:
                once2["flag"] = True
                entered_lock.set()
                self.assertTrue(rev_done.wait(timeout=5))
            return orig_lock(sid)

        def del_worker():
            with self.app.app_context():
                try:
                    SchoolClassService.delete_class(
                        calling_user=self.user_principal_a_id,
                        school_class_id=seed_cls.id,
                    )
                except Exception as exc:
                    role_errors.append(exc)
                finally:
                    db.session.remove()

        def rev_worker():
            with self.app.app_context():
                self.assertTrue(entered_lock.wait(timeout=5))
                UserRole.query.filter_by(user_id=self.user_principal_a_id).delete(synchronize_session=False)
                db.session.commit()
                rev_done.set()
                db.session.remove()

        try:
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_role_rev):
                t1 = threading.Thread(target=del_worker)
                t2 = threading.Thread(target=rev_worker)
                t1.start(); t2.start(); t1.join(timeout=10); t2.join(timeout=10)

            self.assertEqual(len(role_errors), 1)
            self.assertIsInstance(role_errors[0], PermissionError)
        finally:
            if not UserRole.query.filter_by(user_id=self.user_principal_a_id, role_id=self.role_principal.id).first():
                db.session.add(
                    UserRole(user_id=self.user_principal_a_id, role_id=self.role_principal.id, school_id=self.school_id)
                )
                db.session.commit()

        # 3. Concurrent RolePermission revocation race vs update_class
        perm_classes = Permission.query.filter_by(name="manage_classes").one()
        entered_lock.clear()
        perm_rev_done = threading.Event()
        once3 = {"flag": False}
        perm_errors = []

        def hook_perm_rev(sid):
            if not once3["flag"]:
                once3["flag"] = True
                entered_lock.set()
                self.assertTrue(perm_rev_done.wait(timeout=5))
            return orig_lock(sid)

        def perm_upd_worker():
            with self.app.app_context():
                try:
                    SchoolClassService.update_class(
                        calling_user=self.user_principal_a_id,
                        school_class_id=seed_cls.id,
                        arm="ShouldFailPerm",
                    )
                except Exception as exc:
                    perm_errors.append(exc)
                finally:
                    db.session.remove()

        def perm_rev_worker():
            with self.app.app_context():
                self.assertTrue(entered_lock.wait(timeout=5))
                RolePermission.query.filter_by(
                    role_id=self.role_principal.id,
                    permission_id=perm_classes.id,
                ).delete(synchronize_session=False)
                db.session.commit()
                perm_rev_done.set()
                db.session.remove()

        try:
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_perm_rev):
                t1 = threading.Thread(target=perm_upd_worker)
                t2 = threading.Thread(target=perm_rev_worker)
                t1.start(); t2.start(); t1.join(timeout=10); t2.join(timeout=10)

            self.assertEqual(len(perm_errors), 1)
            self.assertIsInstance(perm_errors[0], PermissionError)
        finally:
            if not RolePermission.query.filter_by(role_id=self.role_principal.id, permission_id=perm_classes.id).first():
                db.session.add(RolePermission(role_id=self.role_principal.id, permission_id=perm_classes.id))
                db.session.commit()

    def test_cross_service_lock_safety_and_historical_class_label_behavior(self):
        """
        Verifies in PostgreSQL:
        - Concurrent SchoolClassService.update_class() by a dual-role user (PRINCIPAL+TEACHER)
          and FormTeacherService.assign_form_teacher() assigning that same user to the same class
          completes cleanly with zero (User, SchoolClass) AB-BA deadlock.
        - Concurrent SchoolClassService.update_class() and StudentPlacementService.bulk_transfer_students()
          complete without deadlock.
        - Concurrent SchoolClassService.create_class() and AcademicSessionService.update_session()
          complete without deadlock.
        - Updating a class's level/arm preserves ScratchCard.school_class_id and
          StudentTermPlacement.school_class_id FK bindings while reflecting the current class label
          on card metadata serialization.
        """
        from datetime import date
        from app.models.scratch_card import ScratchCard
        from app.models.student import Student
        from app.models.student_enrollment import StudentEnrollment
        from app.services.academic.form_teacher_service import FormTeacherService
        from app.services.academic.student_placement_service import StudentPlacementService
        from app.services.result.scratch_card_service import ScratchCardService

        cls_a = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 1",
            arm="CrossLockA",
        )
        cls_b = SchoolClassService.create_class(
            calling_user=self.admin_user_id,
            school_id=self.school_id,
            academic_session_id=self.session_id,
            level="JS 1",
            arm="CrossLockB",
        )
        st = Student(
            school_id=self.school_id,
            registration_number="CLS-CROSSLOCK-1",
            surname="Cross",
            first_name="Lock",
            gender="Male",
            date_of_birth=date(2012, 1, 1),
            is_active=True,
        )
        db.session.add(st)
        db.session.flush()
        enr = StudentEnrollment(
            student_id=st.id,
            academic_session_id=self.session_id,
            enrollment_date=date(2026, 9, 1),
            status="active",
        )
        db.session.add(enr)
        db.session.flush()
        pl = StudentTermPlacement(
            student_enrollment_id=enr.id,
            academic_term_id=self.term_id,
            school_class_id=cls_a.id,
            placement_date=date(2026, 9, 1),
            is_current=True,
        )
        move_perm = Permission.query.filter_by(name=StudentPlacementService.MOVE_PERMISSION).first()
        if not move_perm:
            move_perm = Permission(name=StudentPlacementService.MOVE_PERMISSION, description="Move students")
            db.session.add(move_perm)
            db.session.flush()
        sa_move_rp = RolePermission.query.filter_by(
            role_id=self.role_super_admin.id, permission_id=move_perm.id
        ).first()
        created_move_rp = False
        if not sa_move_rp:
            sa_move_rp = RolePermission(role_id=self.role_super_admin.id, permission_id=move_perm.id)
            db.session.add(sa_move_rp)
            created_move_rp = True

        # Grant Principal A temporary TEACHER role for dual-role concurrency test
        teacher_ur = UserRole(
            user_id=self.user_principal_a_id,
            role_id=self.role_teacher.id,
            school_id=self.school_id,
        )
        db.session.add_all([pl, teacher_ur])
        db.session.commit()

        cls_a_id = cls_a.id
        cls_b_id = cls_b.id
        st_id = st.id
        enr_id = enr.id
        teacher_ur_id = teacher_ur.id

        try:
            # 1. Dual-role update_class vs FormTeacherService.assign_form_teacher (no deadlock)
            b_ft = threading.Barrier(2)
            ft_errs = []

            def w_upd_dual():
                with self.app.app_context():
                    try:
                        b_ft.wait(timeout=5)
                        SchoolClassService.update_class(
                            calling_user=self.user_principal_a_id,
                            school_class_id=cls_a_id,
                            arm="DualUpdated",
                        )
                    except Exception as exc:
                        ft_errs.append(("upd", exc))
                    finally:
                        db.session.remove()

            def w_assign_ft():
                with self.app.app_context():
                    try:
                        b_ft.wait(timeout=5)
                        FormTeacherService.assign_form_teacher(
                            calling_user=self.admin_user_id,
                            teacher_id=self.user_principal_a_id,
                            school_class_id=cls_a_id,
                            academic_term_id=self.term_id,
                        )
                    except Exception as exc:
                        ft_errs.append(("ft", exc))
                    finally:
                        db.session.remove()

            tf1 = threading.Thread(target=w_upd_dual)
            tf2 = threading.Thread(target=w_assign_ft)
            tf1.start(); tf2.start(); tf1.join(timeout=15); tf2.join(timeout=15)
            self.assertEqual(ft_errs, [])

            # 2. Concurrent update_class vs StudentPlacementService.bulk_transfer_students (no deadlock)
            b_pl = threading.Barrier(2)
            pl_errs = []

            def w_upd_pl():
                with self.app.app_context():
                    try:
                        b_pl.wait(timeout=5)
                        SchoolClassService.update_class(
                            calling_user=self.admin_user_id,
                            school_class_id=cls_a_id,
                            arm="PlacedUpdated",
                        )
                    except Exception as exc:
                        pl_errs.append(("upd_pl", exc))
                    finally:
                        db.session.remove()

            def w_move():
                with self.app.app_context():
                    try:
                        b_pl.wait(timeout=5)
                        StudentPlacementService.bulk_transfer_students(
                            calling_user=self.admin_user_id,
                            source_academic_session_id=self.session_id,
                            source_academic_term_id=self.term_id,
                            source_school_class_id=cls_a_id,
                            destination_academic_session_id=self.session_id,
                            destination_academic_term_id=self.term_id,
                            destination_school_class_id=cls_b_id,
                            student_ids=[st_id],
                        )
                    except Exception as exc:
                        pl_errs.append(("move", exc))
                    finally:
                        db.session.remove()

            tp1 = threading.Thread(target=w_upd_pl)
            tp2 = threading.Thread(target=w_move)
            tp1.start(); tp2.start(); tp1.join(timeout=15); tp2.join(timeout=15)
            self.assertEqual(pl_errs, [])

            # 3. Concurrent create_class vs AcademicSessionService.update_session (no deadlock)
            b_sess = threading.Barrier(2)
            sess_errs = []

            def w_cr_cls():
                with self.app.app_context():
                    try:
                        b_sess.wait(timeout=5)
                        SchoolClassService.create_class(
                            calling_user=self.admin_user_id,
                            school_id=self.school_id,
                            academic_session_id=self.session_id,
                            level="JS 3",
                            arm="SessRace",
                        )
                    except Exception as exc:
                        sess_errs.append(("cr", exc))
                    finally:
                        db.session.remove()

            def w_upd_sess():
                with self.app.app_context():
                    try:
                        b_sess.wait(timeout=5)
                        AcademicSessionService.update_session(
                            calling_user=self.admin_user_id,
                            session_id=self.session_id,
                            name="2026/2027 Test Session A Renamed",
                        )
                    except Exception as exc:
                        sess_errs.append(("sess", exc))
                    finally:
                        db.session.remove()

            ts1 = threading.Thread(target=w_cr_cls)
            ts2 = threading.Thread(target=w_upd_sess)
            ts1.start(); ts2.start(); ts1.join(timeout=15); ts2.join(timeout=15)
            self.assertEqual(sess_errs, [])

            # 4. Historical class-label behavior: card retains school_class_id FK while displaying updated label
            card, _ = ScratchCardService.generate_scratch_card(
                self.admin_user_id, self.school_id, st_id, self.session_id, self.term_id
            )
            self.assertEqual(card.school_class_id, cls_b_id)
            SchoolClassService.update_class(self.admin_user_id, cls_b_id, level="JS 2", arm="RenamedB")
            db.session.expire_all()
            refreshed_card = ScratchCardService.get_scratch_card(self.admin_user_id, card.id)
            self.assertEqual(refreshed_card.school_class_id, cls_b_id)
            meta = ScratchCardService.serialize_card_metadata(refreshed_card)
            self.assertEqual(meta["class_level"], "JS 2")
            self.assertEqual(meta["class_arm"], "RenamedB")
        finally:
            ScratchCard.query.filter_by(school_id=self.school_id).delete(synchronize_session=False)
            FormTeacherAssignment.query.filter_by(academic_term_id=self.term_id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter_by(student_enrollment_id=enr_id).delete(synchronize_session=False)
            StudentEnrollment.query.filter_by(id=enr_id).delete(synchronize_session=False)
            Student.query.filter_by(id=st_id).delete(synchronize_session=False)
            UserRole.query.filter_by(id=teacher_ur_id).delete(synchronize_session=False)
            if created_move_rp:
                RolePermission.query.filter_by(id=sa_move_rp.id).delete(synchronize_session=False)
            sess_obj = db.session.get(AcademicSession, self.session_id)
            if sess_obj:
                sess_obj.name = "2026/2027 Test Session A"
            db.session.commit()


class TestClassServiceUnitHelpers(unittest.TestCase):
    """Pure non-DB unit tests for SchoolClassService FK/unique helpers and normalizers."""

    def test_is_dependent_fk_violation_all_seven_constraints(self):
        class DummyDiag:
            def __init__(self, sqlstate, constraint_name):
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name

        class DummyOrig(Exception):
            def __init__(self, sqlstate, constraint_name):
                self.pgcode = sqlstate
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name
                self.diag = DummyDiag(sqlstate, constraint_name)

        self.assertEqual(len(SchoolClassService.DEPENDENT_FK_CONSTRAINTS), 7)
        self.assertIn("scratch_cards_school_class_id_fkey", SchoolClassService.DEPENDENT_FK_CONSTRAINTS)

        for fk in SchoolClassService.DEPENDENT_FK_CONSTRAINTS:
            err = IntegrityError("stmt", {}, DummyOrig("23503", fk))
            self.assertTrue(SchoolClassService._is_dependent_fk_violation(err))

        # Unrelated FK 23503 and non-FK 23505/23502 must not be translated as dependent class errors
        self.assertFalse(
            SchoolClassService._is_dependent_fk_violation(
                IntegrityError("stmt", {}, DummyOrig("23503", "students_school_id_fkey"))
            )
        )
        self.assertFalse(
            SchoolClassService._is_dependent_fk_violation(
                IntegrityError("stmt", {}, DummyOrig("23505", "scratch_cards_school_class_id_fkey"))
            )
        )
        self.assertFalse(
            SchoolClassService._is_dependent_fk_violation(IntegrityError("stmt", {}, None))
        )

    def test_is_unique_and_session_fk_helpers_and_normalizers(self):
        class DummyDiag:
            def __init__(self, sqlstate, constraint_name):
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name

        class DummyOrig(Exception):
            def __init__(self, sqlstate, constraint_name):
                self.pgcode = sqlstate
                self.sqlstate = sqlstate
                self.constraint_name = constraint_name
                self.diag = DummyDiag(sqlstate, constraint_name)

        self.assertTrue(
            SchoolClassService._is_unique_violation_error(
                IntegrityError("stmt", {}, DummyOrig("23505", SchoolClassService.UNIQUE_INDEX_NAME))
            )
        )
        self.assertFalse(
            SchoolClassService._is_unique_violation_error(
                IntegrityError("stmt", {}, DummyOrig("23505", "unrelated_unique_idx"))
            )
        )
        for fk in SchoolClassService.SESSION_FK_CONSTRAINTS:
            self.assertTrue(
                SchoolClassService._is_session_fk_violation(
                    IntegrityError("stmt", {}, DummyOrig("23503", fk))
                )
            )
        self.assertFalse(
            SchoolClassService._is_session_fk_violation(
                IntegrityError("stmt", {}, DummyOrig("23503", "scratch_cards_school_class_id_fkey"))
            )
        )
        self.assertEqual(SchoolClassService._normalize_and_validate_level("  js 1 "), "JS 1")
        self.assertEqual(SchoolClassService._normalize_and_validate_arm("  Alpha "), "Alpha")
        with self.assertRaises(ValueError):
            SchoolClassService._normalize_and_validate_level("Invalid")


if __name__ == "__main__":
    unittest.main()
