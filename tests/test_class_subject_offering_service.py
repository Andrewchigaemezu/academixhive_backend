import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.subject import Subject
from app.models.subject_teacher_assignment import SubjectTeacherAssignment
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.class_subject_offering_service import ClassSubjectOfferingService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestClassSubjectOfferingService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for ClassSubjectOfferingService.
    Covers:
    - Platform SUPER_ADMIN ownership and cross-admin denial
    - School-bound tenant isolation (including stale foreign UserRole rejection)
    - Inactive school restrictions for tenant users vs owning SUPER_ADMIN preservation
    - Deactivation race protection under School FOR SHARE -> SchoolClass FOR UPDATE
    - Concurrent sync_offerings and create_offering serialization
    - Preserved teacher assignments during reordering & deactivation upon removal
    - Historical offering preservation and reactivation
    - Display-order and offering uniqueness enforcement
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_cso")

        hashed_pw = generate_password_hash("SecureCSOPassword123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        perm_subjects = Permission.query.filter_by(name="manage_subjects").first()
        if not perm_subjects:
            raise RuntimeError("Required permission 'manage_subjects' is missing.")

        cls.sa_a = User(
            full_name="CSO Super Admin Alpha",
            email="sa_alpha_cso@test.com",
            phone="08071000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="CSO Super Admin Beta",
            email="sa_beta_cso@test.com",
            phone="08071000002",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.sa_a, cls.sa_b])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.sa_a.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.sa_b.id, role_id=cls.role_super_admin.id, school_id=None),
            ]
        )

        # Ensure SUPER_ADMIN role holds manage_subjects in isolated schema
        if not RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id, permission_id=perm_subjects.id
        ).first():
            db.session.add(
                RolePermission(role_id=cls.role_super_admin.id, permission_id=perm_subjects.id)
            )
            db.session.flush()

        now = datetime.now(timezone.utc)
        cls.code_a = SchoolAccessCode(
            code_prefix="ACX-CSOA",
            code_hash=hashlib.sha256(b"CSO_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        cls.code_b = SchoolAccessCode(
            code_prefix="ACX-CSOB",
            code_hash=hashlib.sha256(b"CSO_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([cls.code_a, cls.code_b])
        db.session.flush()

        cls.school_a = School(
            name="CSO School Alpha",
            email="school_a_cso@test.com",
            phone="08072000001",
            address="10 Alpha Close",
            owner_id=cls.sa_a.id,
            access_code_id=cls.code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="CSO School Beta",
            email="school_b_cso@test.com",
            phone="08072000002",
            address="20 Beta Close",
            owner_id=cls.sa_b.id,
            access_code_id=cls.code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="CSO Principal Alpha",
            email="principal_a_cso@test.com",
            phone="08073000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="CSO Principal Beta",
            email="principal_b_cso@test.com",
            phone="08073000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_with_stale_role = User(
            full_name="CSO Principal Beta StaleRole",
            email="principal_b_stale_cso@test.com",
            phone="08073000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a = User(
            full_name="CSO Teacher Alpha",
            email="teacher_a_cso@test.com",
            phone="08073000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.inactive_user = User(
            full_name="CSO Inactive User",
            email="inactive_cso@test.com",
            phone="08073000005",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=False,
        )
        db.session.add_all(
            [
                cls.principal_a,
                cls.principal_b,
                cls.principal_b_with_stale_role,
                cls.teacher_a,
                cls.inactive_user,
            ]
        )
        db.session.flush()

        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                # Simulate an inconsistent/stale foreign UserRole assigned to a School B user for School A
                UserRole(
                    user_id=cls.principal_b_with_stale_role.id,
                    role_id=cls.role_principal.id,
                    school_id=cls.school_a.id,
                ),
                UserRole(user_id=cls.teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.inactive_user.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            ]
        )

        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 CSO Session A",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 CSO Session B",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.session_a, cls.session_b])
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.term_b])
        db.session.flush()

        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JS 1",
            arm="A",
        )
        cls.class_b = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JS 1",
            arm="B",
        )
        db.session.add_all([cls.class_a, cls.class_b])
        db.session.flush()

        cls.subj_math = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH", is_active=True)
        cls.subj_eng = Subject(school_id=cls.school_a.id, name="English Language", code="ENG", is_active=True)
        cls.subj_sci = Subject(school_id=cls.school_a.id, name="Basic Science", code="BSC", is_active=True)
        cls.subj_civic = Subject(school_id=cls.school_a.id, name="Civic Education", code="CIV", is_active=True)
        cls.subj_b = Subject(school_id=cls.school_b.id, name="Biology B", code="BIOB", is_active=True)
        db.session.add_all([cls.subj_math, cls.subj_eng, cls.subj_sci, cls.subj_civic, cls.subj_b])
        db.session.commit()

        # Store plain primitive IDs for safe cross-thread and post-rollback access
        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_with_stale_role.id
        cls.teacher_a_id = cls.teacher_a.id
        cls.inactive_user_id = cls.inactive_user.id
        cls.term_a_id = cls.term_a.id
        cls.term_b_id = cls.term_b.id
        cls.session_a_id = cls.session_a.id
        cls.class_a_id = cls.class_a.id
        cls.class_b_id = cls.class_b.id
        cls.math_id = cls.subj_math.id
        cls.eng_id = cls.subj_eng.id
        cls.sci_id = cls.subj_sci.id
        cls.civic_id = cls.subj_civic.id
        cls.subj_b_id = cls.subj_b.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(SubjectTeacherAssignment).delete(synchronize_session=False)
            db.session.query(ClassSubjectOffering).delete(synchronize_session=False)
            school_a = db.session.get(School, self.school_a_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    # =========================================================================
    # 1-4. Authorization: SUPER_ADMIN Ownership & School-Bound Tenant Isolation
    # =========================================================================

    def test_01_super_admin_owned_school_allowed_and_other_super_admin_denied(self):
        """Owned SUPER_ADMIN manages offerings; non-owning SUPER_ADMIN is denied on all operations."""
        off = ClassSubjectOfferingService.create_offering(
            calling_user=self.sa_a_id,
            school_class_id=self.class_a_id,
            subject_id=self.math_id,
            academic_term_id=self.term_a_id,
            display_order=1,
        )
        self.assertEqual(off.display_order, 1)

        listed = ClassSubjectOfferingService.list_offerings(
            calling_user=self.sa_a_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
        )
        self.assertEqual([o.id for o in listed], [off.id])

        fetched = ClassSubjectOfferingService.get_offering(self.sa_a_id, off.id)
        self.assertEqual(fetched.id, off.id)

        updated = ClassSubjectOfferingService.update_offering(self.sa_a_id, off.id, display_order=2)
        self.assertEqual(updated.display_order, 2)

        synced = ClassSubjectOfferingService.sync_offerings(
            calling_user=self.sa_a_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            subject_ids=[self.eng_id, self.math_id],
        )
        self.assertEqual([o.subject_id for o in synced], [self.eng_id, self.math_id])

        # Non-owning SUPER_ADMIN (sa_b) is denied on School A across all 6 methods
        for fn in (
            lambda: ClassSubjectOfferingService.create_offering(
                self.sa_b_id, self.class_a_id, self.sci_id, self.term_a_id, 3
            ),
            lambda: ClassSubjectOfferingService.list_offerings(self.sa_b_id, self.class_a_id, self.term_a_id),
            lambda: ClassSubjectOfferingService.get_offering(self.sa_b_id, off.id),
            lambda: ClassSubjectOfferingService.update_offering(self.sa_b_id, off.id, display_order=5),
            lambda: ClassSubjectOfferingService.remove_offering(self.sa_b_id, off.id),
            lambda: ClassSubjectOfferingService.sync_offerings(
                self.sa_b_id, self.class_a_id, self.term_a_id, [self.math_id]
            ),
        ):
            with self.assertRaises(PermissionError) as ctx:
                fn()
            self.assertIn("do not own this school", str(ctx.exception))

        removed = ClassSubjectOfferingService.remove_offering(self.sa_a_id, off.id)
        self.assertFalse(removed.is_active)

    def test_02_school_bound_own_school_allowed_and_cross_school_denied_even_with_stale_role(self):
        """
        School-bound Principal A accesses own school; Principal B (including a user with
        a stale foreign UserRole for School A) and unauthorized Teacher A are rejected.
        """
        off = ClassSubjectOfferingService.create_offering(
            calling_user=self.principal_a_id,
            school_class_id=self.class_a_id,
            subject_id=self.math_id,
            academic_term_id=self.term_a_id,
            display_order=1,
        )
        self.assertTrue(off.is_active)

        # Both ordinary foreign Principal B AND Principal B holding a stale School A UserRole are denied
        for foreign_user_id in (self.principal_b_id, self.principal_b_stale_id, self.teacher_a_id):
            for fn in (
                lambda u=foreign_user_id: ClassSubjectOfferingService.create_offering(
                    u, self.class_a_id, self.eng_id, self.term_a_id, 2
                ),
                lambda u=foreign_user_id: ClassSubjectOfferingService.list_offerings(
                    u, self.class_a_id, self.term_a_id
                ),
                lambda u=foreign_user_id: ClassSubjectOfferingService.get_offering(u, off.id),
                lambda u=foreign_user_id: ClassSubjectOfferingService.update_offering(u, off.id, display_order=3),
                lambda u=foreign_user_id: ClassSubjectOfferingService.remove_offering(u, off.id),
                lambda u=foreign_user_id: ClassSubjectOfferingService.sync_offerings(
                    u, self.class_a_id, self.term_a_id, [self.math_id]
                ),
            ):
                with self.assertRaises(PermissionError):
                    fn()

    def test_03_invalid_calling_user_inputs_rejected(self):
        """Invalid, boolean, nonexistent, and inactive callers are rejected with ValueError."""
        off = ClassSubjectOfferingService.create_offering(
            self.sa_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )
        inactive_orm = db.session.get(User, self.inactive_user_id)
        for bad_caller in (None, True, False, 0, -5, "1", 1.25, 9999999, self.inactive_user_id, inactive_orm):
            for fn in (
                lambda c=bad_caller: ClassSubjectOfferingService.create_offering(
                    c, self.class_a_id, self.eng_id, self.term_a_id, 2
                ),
                lambda c=bad_caller: ClassSubjectOfferingService.list_offerings(
                    c, self.class_a_id, self.term_a_id
                ),
                lambda c=bad_caller: ClassSubjectOfferingService.get_offering(c, off.id),
                lambda c=bad_caller: ClassSubjectOfferingService.update_offering(c, off.id, display_order=2),
                lambda c=bad_caller: ClassSubjectOfferingService.remove_offering(c, off.id),
                lambda c=bad_caller: ClassSubjectOfferingService.sync_offerings(
                    c, self.class_a_id, self.term_a_id, [self.math_id]
                ),
            ):
                with self.assertRaises(ValueError):
                    fn()

    # =========================================================================
    # 5-6. Inactive-School Restrictions & Concurrent Deactivation Race
    # =========================================================================

    def test_04_inactive_school_blocks_tenant_users_but_allows_owning_super_admin(self):
        """Deactivated school blocks all 6 methods for Principal A while owning SUPER_ADMIN still works."""
        off = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )
        # Prime identity map with School A before deactivation
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: ClassSubjectOfferingService.create_offering(
                    self.principal_a_id, self.class_a_id, self.eng_id, self.term_a_id, 2
                ),
                lambda: ClassSubjectOfferingService.list_offerings(
                    self.principal_a_id, self.class_a_id, self.term_a_id
                ),
                lambda: ClassSubjectOfferingService.get_offering(self.principal_a_id, off.id),
                lambda: ClassSubjectOfferingService.update_offering(
                    self.principal_a_id, off.id, display_order=2
                ),
                lambda: ClassSubjectOfferingService.remove_offering(self.principal_a_id, off.id),
                lambda: ClassSubjectOfferingService.sync_offerings(
                    self.principal_a_id, self.class_a_id, self.term_a_id, [self.eng_id]
                ),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            # Owning SUPER_ADMIN can still manage the inactive school they own
            sa_synced = ClassSubjectOfferingService.sync_offerings(
                self.sa_a_id, self.class_a_id, self.term_a_id, [self.eng_id, self.math_id]
            )
            self.assertEqual([o.subject_id for o in sa_synced], [self.eng_id, self.math_id])
            self.assertTrue(
                len(ClassSubjectOfferingService.list_offerings(self.sa_a_id, self.class_a_id, self.term_a_id)) == 2
            )
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        # Reactivation restores Principal A access
        listed_after = ClassSubjectOfferingService.list_offerings(
            self.principal_a_id, self.class_a_id, self.term_a_id
        )
        self.assertEqual(len(listed_after), 2)

    def test_05_school_deactivation_race_aborts_create_update_remove_and_sync(self):
        """
        Deterministic race test:
        When SchoolService.deactivate_school() commits after initial pre-lock authorization
        and before ScoreEntryControlLockService.lock_school_shared() acquires School FOR SHARE,
        create_offering, update_offering, remove_offering, and sync_offerings all abort with
        PermissionError and leave the database untouched.
        """
        off = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )

        def run_race(operation_fn):
            entered_lock = threading.Event()
            deactivated = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            triggered = {"done": False}

            def wrapped_lock_shared(school_id):
                if not triggered["done"]:
                    triggered["done"] = True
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
                    SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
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

        # A. create_offering race
        run_race(
            lambda: ClassSubjectOfferingService.create_offering(
                self.principal_a_id, self.class_a_id, self.eng_id, self.term_a_id, 2
            )
        )
        db.session.expire_all()
        self.assertIsNone(
            ClassSubjectOffering.query.filter_by(
                school_class_id=self.class_a_id, academic_term_id=self.term_a_id, subject_id=self.eng_id
            ).first()
        )

        # B. update_offering race
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            lambda: ClassSubjectOfferingService.update_offering(
                self.principal_a_id, off.id, display_order=5
            )
        )
        db.session.expire_all()
        self.assertEqual(db.session.get(ClassSubjectOffering, off.id).display_order, 1)

        # C. remove_offering race
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(lambda: ClassSubjectOfferingService.remove_offering(self.principal_a_id, off.id))
        db.session.expire_all()
        self.assertTrue(db.session.get(ClassSubjectOffering, off.id).is_active)

        # D. sync_offerings race (also verifies PermissionError is NOT swallowed into ValueError)
        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            lambda: ClassSubjectOfferingService.sync_offerings(
                self.principal_a_id, self.class_a_id, self.term_a_id, [self.eng_id, self.sci_id]
            )
        )
        db.session.expire_all()
        active_ids = [
            o.subject_id
            for o in ClassSubjectOffering.query.filter_by(
                school_class_id=self.class_a_id, academic_term_id=self.term_a_id, is_active=True
            ).all()
        ]
        self.assertEqual(active_ids, [self.math_id])

    # =========================================================================
    # 7-8. Concurrent Synchronization & Creation Serialization (PostgreSQL)
    # =========================================================================

    def test_06_concurrent_sync_same_class_and_term_serializes_cleanly(self):
        """
        Two concurrent sync_offerings() calls on the same empty class and term serialize
        cleanly under School (FOR SHARE) -> SchoolClass (FOR UPDATE) without partial mixes
        or database constraint errors.
        """
        config_1 = [self.math_id, self.eng_id, self.sci_id]
        config_2 = [self.civic_id, self.math_id]

        barrier = threading.Barrier(2)
        errors = []
        results = {}

        def worker(name, subjects):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = ClassSubjectOfferingService.sync_offerings(
                        calling_user=self.principal_a_id,
                        school_class_id=self.class_a_id,
                        academic_term_id=self.term_a_id,
                        subject_ids=subjects,
                    )
                    results[name] = [o.subject_id for o in res]
                except Exception as exc:
                    errors.append((name, exc))
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=("sync_1", config_1))
        t2 = threading.Thread(target=worker, args=("sync_2", config_2))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(errors, [], f"Concurrent sync_offerings raised errors: {errors}")
        self.assertEqual(len(results), 2)

        db.session.expire_all()
        final_active = (
            ClassSubjectOffering.query.filter_by(
                school_class_id=self.class_a_id,
                academic_term_id=self.term_a_id,
                is_active=True,
            )
            .order_by(ClassSubjectOffering.display_order.asc())
            .all()
        )
        final_subjects = [o.subject_id for o in final_active]
        final_orders = [o.display_order for o in final_active]

        self.assertIn(final_subjects, (config_1, config_2))
        self.assertEqual(final_orders, list(range(1, len(final_subjects) + 1)))

    def test_07_concurrent_create_and_sync_same_class_and_term(self):
        """
        Concurrent create_offering() (order=2) and sync_offerings([math, eng, sci]) serialize
        via School (FOR SHARE) -> SchoolClass (FOR UPDATE) without unhandled DB errors:
        - If create_offering(eng, order=2) commits first, sync_offerings reactivates/reorders cleanly.
        - If sync_offerings([math, eng, sci]) commits first (putting eng at order=2),
          create_offering fails cleanly with a domain ValueError rather than an unhandled DB IntegrityError.
        """
        ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )

        barrier = threading.Barrier(2)
        outcome = {"create_ok": False, "create_err": None, "sync_ok": False, "sync_err": None}

        def create_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ClassSubjectOfferingService.create_offering(
                        calling_user=self.principal_a_id,
                        school_class_id=self.class_a_id,
                        subject_id=self.eng_id,
                        academic_term_id=self.term_a_id,
                        display_order=2,
                    )
                    outcome["create_ok"] = True
                except Exception as exc:
                    outcome["create_err"] = exc
                finally:
                    db.session.remove()

        def sync_worker():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    ClassSubjectOfferingService.sync_offerings(
                        calling_user=self.principal_a_id,
                        school_class_id=self.class_a_id,
                        academic_term_id=self.term_a_id,
                        subject_ids=[self.math_id, self.eng_id, self.sci_id],
                    )
                    outcome["sync_ok"] = True
                except Exception as exc:
                    outcome["sync_err"] = exc
                finally:
                    db.session.remove()

        t_create = threading.Thread(target=create_worker)
        t_sync = threading.Thread(target=sync_worker)
        t_create.start()
        t_sync.start()
        t_create.join(timeout=15)
        t_sync.join(timeout=15)

        self.assertTrue(outcome["sync_ok"], f"sync_offerings failed: {outcome['sync_err']}")
        if not outcome["create_ok"]:
            self.assertIsInstance(outcome["create_err"], ValueError)

        db.session.expire_all()
        final_active = (
            ClassSubjectOffering.query.filter_by(
                school_class_id=self.class_a_id,
                academic_term_id=self.term_a_id,
                is_active=True,
            )
            .order_by(ClassSubjectOffering.display_order.asc())
            .all()
        )
        self.assertEqual([o.subject_id for o in final_active], [self.math_id, self.eng_id, self.sci_id])
        self.assertEqual([o.display_order for o in final_active], [1, 2, 3])

    # =========================================================================
    # 9-11. Lifecycle Preservation, Teacher Assignments, Uniqueness & Scope
    # =========================================================================

    def test_08_reordering_preserves_assignments_and_removal_deactivates_them(self):
        """
        - Reordering subjects via sync_offerings preserves active SubjectTeacherAssignment rows.
        - Soft-removing an offering via remove_offering, update_offering(is_active=False), or
          sync_offerings omission deactivates its active SubjectTeacherAssignment without hard-deleting.
        """
        synced = ClassSubjectOfferingService.sync_offerings(
            self.principal_a_id,
            self.class_a_id,
            self.term_a_id,
            [self.math_id, self.eng_id, self.sci_id],
        )
        off_by_subj = {o.subject_id: o for o in synced}

        sta_math = SubjectTeacherAssignment(
            teacher_id=self.teacher_a_id,
            subject_id=self.math_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_active=True,
        )
        sta_eng = SubjectTeacherAssignment(
            teacher_id=self.teacher_a_id,
            subject_id=self.eng_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_active=True,
        )
        db.session.add_all([sta_math, sta_eng])
        db.session.commit()
        sta_math_id, sta_eng_id = sta_math.id, sta_eng.id

        # Reorder and remove sci -> math and eng assignments stay active
        ClassSubjectOfferingService.sync_offerings(
            self.principal_a_id,
            self.class_a_id,
            self.term_a_id,
            [self.eng_id, self.math_id],
        )
        db.session.expire_all()
        self.assertTrue(db.session.get(SubjectTeacherAssignment, sta_math_id).is_active)
        self.assertTrue(db.session.get(SubjectTeacherAssignment, sta_eng_id).is_active)
        sci_hist = db.session.get(ClassSubjectOffering, off_by_subj[self.sci_id].id)
        self.assertIsNotNone(sci_hist)
        self.assertFalse(sci_hist.is_active)

        # Sync omitting eng -> sta_eng becomes inactive, offering preserved historically
        ClassSubjectOfferingService.sync_offerings(
            self.principal_a_id,
            self.class_a_id,
            self.term_a_id,
            [self.math_id],
        )
        db.session.expire_all()
        self.assertTrue(db.session.get(SubjectTeacherAssignment, sta_math_id).is_active)
        self.assertFalse(db.session.get(SubjectTeacherAssignment, sta_eng_id).is_active)
        self.assertIsNotNone(db.session.get(ClassSubjectOffering, off_by_subj[self.eng_id].id))

        # remove_offering on math -> sta_math becomes inactive, offering row retained as inactive
        ClassSubjectOfferingService.remove_offering(self.principal_a_id, off_by_subj[self.math_id].id)
        db.session.expire_all()
        self.assertFalse(db.session.get(SubjectTeacherAssignment, sta_math_id).is_active)
        math_hist = db.session.get(ClassSubjectOffering, off_by_subj[self.math_id].id)
        self.assertIsNotNone(math_hist)
        self.assertFalse(math_hist.is_active)

    def test_09_display_order_uniqueness_reactivation_and_same_school_checks(self):
        """
        Verify display_order uniqueness on create/update, inactive offering reactivation,
        and cross-school/cross-session alignment checks.
        """
        o1 = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )
        o2 = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.eng_id, self.term_a_id, 2
        )

        # Duplicate subject in active state rejected
        with self.assertRaises(ValueError):
            ClassSubjectOfferingService.create_offering(
                self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 3
            )

        # Conflicting display_order on create rejected
        with self.assertRaises(ValueError):
            ClassSubjectOfferingService.create_offering(
                self.principal_a_id, self.class_a_id, self.sci_id, self.term_a_id, 1
            )

        # Conflicting display_order on update rejected
        with self.assertRaises(ValueError):
            ClassSubjectOfferingService.update_offering(
                self.principal_a_id, o2.id, display_order=1
            )

        # Deactivate o1 and reactivate via create_offering at display_order=1 cleanly reuses row
        ClassSubjectOfferingService.update_offering(self.principal_a_id, o1.id, is_active=False)
        reactivated = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )
        self.assertEqual(reactivated.id, o1.id)
        self.assertTrue(reactivated.is_active)

        # Cross-school subject rejected
        with self.assertRaises(ValueError):
            ClassSubjectOfferingService.create_offering(
                self.sa_a_id, self.class_a_id, self.subj_b_id, self.term_a_id, 4
            )
        with self.assertRaises(ValueError):
            ClassSubjectOfferingService.sync_offerings(
                self.sa_a_id, self.class_a_id, self.term_a_id, [self.math_id, self.subj_b_id]
            )

    def test_10_concurrent_update_offering_same_display_order_serializes(self):
        """
        Two concurrent update_offering() calls trying to assign two offerings to the same
        display_order=3 serialize under School (FOR SHARE) -> SchoolClass (FOR UPDATE):
        exactly one wins and the other fails with a domain ValueError, never an unhandled IntegrityError.
        """
        o1 = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.math_id, self.term_a_id, 1
        )
        o2 = ClassSubjectOfferingService.create_offering(
            self.principal_a_id, self.class_a_id, self.eng_id, self.term_a_id, 2
        )

        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(off_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = ClassSubjectOfferingService.update_offering(
                        self.principal_a_id, off_id, display_order=3
                    )
                    successes.append(res.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=(o1.id,))
        t2 = threading.Thread(target=worker, args=(o2.id,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already uses display order 3", str(errors[0]))

    def test_11_two_classes_sync_concurrently_without_deadlock(self):
        """
        Two different classes in the same school can call sync_offerings() concurrently
        (both hold School FOR SHARE, each locks only its own SchoolClass FOR UPDATE).
        """
        class_a2 = SchoolClass(
            school_id=self.school_a_id,
            academic_session_id=self.session_a_id,
            level="JS 2",
            arm="A2",
        )
        db.session.add(class_a2)
        db.session.commit()
        class_a2_id = class_a2.id

        try:
            barrier = threading.Barrier(2)
            errors = []

            def worker(cls_id, subjects):
                with self.app.app_context():
                    try:
                        barrier.wait(timeout=5)
                        ClassSubjectOfferingService.sync_offerings(
                            self.principal_a_id, cls_id, self.term_a_id, subjects
                        )
                    except Exception as exc:
                        errors.append(exc)
                    finally:
                        db.session.remove()

            t1 = threading.Thread(target=worker, args=(self.class_a_id, [self.math_id, self.eng_id]))
            t2 = threading.Thread(target=worker, args=(class_a2_id, [self.sci_id, self.civic_id]))
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)

            self.assertEqual(errors, [])
            db.session.expire_all()
            self.assertEqual(
                [o.subject_id for o in ClassSubjectOfferingService.list_offerings(
                    self.principal_a_id, self.class_a_id, self.term_a_id, is_active=True
                )],
                [self.math_id, self.eng_id],
            )
            self.assertEqual(
                [o.subject_id for o in ClassSubjectOfferingService.list_offerings(
                    self.principal_a_id, class_a2_id, self.term_a_id, is_active=True
                )],
                [self.sci_id, self.civic_id],
            )
        finally:
            db.session.rollback()
            db.session.query(ClassSubjectOffering).filter_by(school_class_id=class_a2_id).delete(
                synchronize_session=False
            )
            db.session.query(SchoolClass).filter_by(id=class_a2_id).delete(synchronize_session=False)
            db.session.commit()
