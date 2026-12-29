import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.form_teacher_assignment import FormTeacherAssignment
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_class import SchoolClass
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.staff_management_service import StaffManagementService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestFormTeacherService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for FormTeacherService.
    Covers:
    - Platform SUPER_ADMIN ownership and cross-admin denial
    - School-bound tenant isolation (including stale foreign UserRole rejection)
    - Inactive school restrictions & deactivation race protection
    - Concurrent portfolio assignment creation and update serialization
    - Teacher eligibility checks on activation/reactivation
    - Soft removal preserving historical records
    - deactivate_all_assignments_for_teacher caller transaction & lock integration
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_fts")

        hashed_pw = generate_password_hash("SecureFTSPassword123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        perm_ft = Permission.query.filter_by(name="assign_form_teachers").first()
        if not perm_ft:
            raise RuntimeError("Required permission 'assign_form_teachers' is missing.")

        if not RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id, permission_id=perm_ft.id
        ).first():
            db.session.add(
                RolePermission(role_id=cls.role_super_admin.id, permission_id=perm_ft.id)
            )
            db.session.flush()

        cls.sa_a = User(
            full_name="FTS Super Admin Alpha",
            email="sa_alpha_fts@test.com",
            phone="08051000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="FTS Super Admin Beta",
            email="sa_beta_fts@test.com",
            phone="08051000002",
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

        now = datetime.now(timezone.utc)
        cls.code_a = SchoolAccessCode(
            code_prefix="ACX-FTSA",
            code_hash=hashlib.sha256(b"FTS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        cls.code_b = SchoolAccessCode(
            code_prefix="ACX-FTSB",
            code_hash=hashlib.sha256(b"FTS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([cls.code_a, cls.code_b])
        db.session.flush()

        cls.school_a = School(
            name="FTS School Alpha",
            email="school_a_fts@test.com",
            phone="08052000001",
            address="10 Alpha Lane",
            owner_id=cls.sa_a.id,
            access_code_id=cls.code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="FTS School Beta",
            email="school_b_fts@test.com",
            phone="08052000002",
            address="20 Beta Lane",
            owner_id=cls.sa_b.id,
            access_code_id=cls.code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="FTS Principal Alpha",
            email="principal_a_fts@test.com",
            phone="08053000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="FTS Principal Beta",
            email="principal_b_fts@test.com",
            phone="08053000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_stale_role = User(
            full_name="FTS Principal Beta StaleRole",
            email="principal_b_stale_fts@test.com",
            phone="08053000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a1 = User(
            full_name="FTS Teacher Alpha One",
            email="teacher_a1_fts@test.com",
            phone="08053000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a2 = User(
            full_name="FTS Teacher Alpha Two",
            email="teacher_a2_fts@test.com",
            phone="08053000005",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_b1 = User(
            full_name="FTS Teacher Beta One",
            email="teacher_b1_fts@test.com",
            phone="08053000006",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.inactive_caller = User(
            full_name="FTS Inactive Caller",
            email="inactive_caller_fts@test.com",
            phone="08053000007",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=False,
        )
        db.session.add_all(
            [
                cls.principal_a,
                cls.principal_b,
                cls.principal_b_stale_role,
                cls.teacher_a1,
                cls.teacher_a2,
                cls.teacher_b1,
                cls.inactive_caller,
            ]
        )
        db.session.flush()

        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                UserRole(
                    user_id=cls.principal_b_stale_role.id,
                    role_id=cls.role_principal.id,
                    school_id=cls.school_a.id,
                ),
                UserRole(user_id=cls.teacher_a1.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_b1.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
                UserRole(user_id=cls.inactive_caller.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            ]
        )

        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 FTS Session A",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 FTS Session B",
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
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Second Term",
            term_number=2,
            start_date=date(2027, 1, 10),
            end_date=date(2027, 4, 15),
            is_active=False,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        db.session.add_all([cls.term_a, cls.term_a2, cls.term_b])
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
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_stale_role.id
        cls.teacher_a1_id = cls.teacher_a1.id
        cls.teacher_a2_id = cls.teacher_a2.id
        cls.teacher_b1_id = cls.teacher_b1.id
        cls.inactive_caller_id = cls.inactive_caller.id
        cls.term_a_id = cls.term_a.id
        cls.term_a2_id = cls.term_a2.id
        cls.term_b_id = cls.term_b.id
        cls.class_a_id = cls.class_a.id
        cls.class_b_id = cls.class_b.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(FormTeacherAssignment).delete(synchronize_session=False)
            school_a = db.session.get(School, self.school_a_id)
            if school_a and not school_a.is_active:
                school_a.is_active = True
            for uid in (self.teacher_a1_id, self.teacher_a2_id):
                u = db.session.get(User, uid)
                if u and not u.is_active:
                    u.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    # =========================================================================
    # 1. SUPER_ADMIN Ownership & Cross-School Tenant Isolation
    # =========================================================================

    def test_01_super_admin_owned_school_allowed_and_other_super_admin_denied(self):
        """Owned SUPER_ADMIN manages form teachers; another SUPER_ADMIN is denied across all 6 methods."""
        fa = FormTeacherService.assign_form_teacher(
            calling_user=self.sa_a_id,
            teacher_id=self.teacher_a1_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_portfolio=True,
        )
        self.assertTrue(fa.is_active)
        self.assertTrue(fa.is_portfolio)

        self.assertEqual(
            [a.id for a in FormTeacherService.list_form_teachers(self.sa_a_id, self.class_a_id, self.term_a_id)],
            [fa.id],
        )
        self.assertEqual(
            [a.id for a in FormTeacherService.list_form_teachers_by_teacher(self.sa_a_id, self.teacher_a1_id)],
            [fa.id],
        )
        self.assertEqual(
            FormTeacherService.get_form_teacher_assignment(self.sa_a_id, fa.id).id,
            fa.id,
        )
        updated = FormTeacherService.update_form_teacher_assignment(self.sa_a_id, fa.id, is_portfolio=False)
        self.assertFalse(updated.is_portfolio)

        # Non-owning SUPER_ADMIN (sa_b) is denied across all 6 methods on School A
        for fn in (
            lambda: FormTeacherService.assign_form_teacher(
                self.sa_b_id, self.teacher_a2_id, self.class_a_id, self.term_a_id, False
            ),
            lambda: FormTeacherService.list_form_teachers(self.sa_b_id, self.class_a_id, self.term_a_id),
            lambda: FormTeacherService.list_form_teachers_by_teacher(self.sa_b_id, self.teacher_a1_id),
            lambda: FormTeacherService.get_form_teacher_assignment(self.sa_b_id, fa.id),
            lambda: FormTeacherService.update_form_teacher_assignment(self.sa_b_id, fa.id, is_portfolio=True),
            lambda: FormTeacherService.remove_form_teacher_assignment(self.sa_b_id, fa.id),
        ):
            with self.assertRaises(PermissionError) as ctx:
                fn()
            self.assertIn("do not own this school", str(ctx.exception))

        removed = FormTeacherService.remove_form_teacher_assignment(self.sa_a_id, fa.id)
        self.assertFalse(removed.is_active)

    def test_02_school_bound_cross_school_and_teacher_denied_even_with_stale_role(self):
        """
        School-bound Principal B (even with stale School A UserRole) and unauthorized Teacher A
        are rejected across all 6 methods on School A.
        """
        fa = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
        )
        for bad_actor in (self.principal_b_id, self.principal_b_stale_id, self.teacher_a1_id):
            for fn in (
                lambda u=bad_actor: FormTeacherService.assign_form_teacher(
                    u, self.teacher_a2_id, self.class_a_id, self.term_a_id, False
                ),
                lambda u=bad_actor: FormTeacherService.list_form_teachers(u, self.class_a_id, self.term_a_id),
                lambda u=bad_actor: FormTeacherService.list_form_teachers_by_teacher(u, self.teacher_a1_id),
                lambda u=bad_actor: FormTeacherService.get_form_teacher_assignment(u, fa.id),
                lambda u=bad_actor: FormTeacherService.update_form_teacher_assignment(u, fa.id, is_portfolio=True),
                lambda u=bad_actor: FormTeacherService.remove_form_teacher_assignment(u, fa.id),
            ):
                with self.assertRaises(PermissionError):
                    fn()

    def test_03_invalid_calling_user_inputs_rejected(self):
        """Invalid, boolean, nonexistent, and inactive calling users raise ValueError before resource lookup."""
        fa = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
        )
        inactive_orm = db.session.get(User, self.inactive_caller_id)
        for bad_caller in (None, True, False, 0, -1, "1", 1.5, 9999999, self.inactive_caller_id, inactive_orm):
            for fn in (
                lambda c=bad_caller: FormTeacherService.assign_form_teacher(
                    c, self.teacher_a2_id, self.class_a_id, self.term_a_id, False
                ),
                lambda c=bad_caller: FormTeacherService.list_form_teachers(c, self.class_a_id, self.term_a_id),
                lambda c=bad_caller: FormTeacherService.list_form_teachers_by_teacher(c, self.teacher_a1_id),
                lambda c=bad_caller: FormTeacherService.get_form_teacher_assignment(c, fa.id),
                lambda c=bad_caller: FormTeacherService.update_form_teacher_assignment(c, fa.id, is_portfolio=True),
                lambda c=bad_caller: FormTeacherService.remove_form_teacher_assignment(c, fa.id),
            ):
                with self.assertRaises(ValueError):
                    fn()

    # =========================================================================
    # 2. Inactive-School Restrictions & Deactivation Race
    # =========================================================================

    def test_04_inactive_school_blocks_tenant_users_but_allows_owning_super_admin(self):
        """Inactive school blocks school-bound users across all 6 methods while owning SUPER_ADMIN retains access."""
        fa = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
        )
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: FormTeacherService.assign_form_teacher(
                    self.principal_a_id, self.teacher_a2_id, self.class_a_id, self.term_a_id, True
                ),
                lambda: FormTeacherService.list_form_teachers(
                    self.principal_a_id, self.class_a_id, self.term_a_id
                ),
                lambda: FormTeacherService.list_form_teachers_by_teacher(
                    self.principal_a_id, self.teacher_a1_id
                ),
                lambda: FormTeacherService.get_form_teacher_assignment(self.principal_a_id, fa.id),
                lambda: FormTeacherService.update_form_teacher_assignment(
                    self.principal_a_id, fa.id, is_portfolio=True
                ),
                lambda: FormTeacherService.remove_form_teacher_assignment(self.principal_a_id, fa.id),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            # Owning SUPER_ADMIN can still manage the inactive school they own
            sa_updated = FormTeacherService.update_form_teacher_assignment(
                self.sa_a_id, fa.id, is_portfolio=True
            )
            self.assertTrue(sa_updated.is_portfolio)
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        fetched = FormTeacherService.get_form_teacher_assignment(self.principal_a_id, fa.id)
        self.assertTrue(fetched.is_portfolio)

    def test_05_deactivation_race_between_auth_and_lock_aborts_assign_update_remove(self):
        """
        When SchoolService.deactivate_school() commits between pre-lock auth and
        ScoreEntryControlLockService.lock_school_shared(), assign/update/remove all abort
        with PermissionError and preserve database state.
        """
        fa = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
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

        run_race(
            lambda: FormTeacherService.assign_form_teacher(
                self.principal_a_id, self.teacher_a2_id, self.class_a_id, self.term_a_id, True
            )
        )
        db.session.expire_all()
        self.assertIsNone(
            FormTeacherAssignment.query.filter_by(
                teacher_id=self.teacher_a2_id, school_class_id=self.class_a_id, academic_term_id=self.term_a_id
            ).first()
        )

        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            lambda: FormTeacherService.update_form_teacher_assignment(
                self.principal_a_id, fa.id, is_portfolio=True
            )
        )
        db.session.expire_all()
        self.assertFalse(db.session.get(FormTeacherAssignment, fa.id).is_portfolio)

        SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)
        run_race(
            lambda: FormTeacherService.remove_form_teacher_assignment(self.principal_a_id, fa.id)
        )
        db.session.expire_all()
        self.assertTrue(db.session.get(FormTeacherAssignment, fa.id).is_active)

    # =========================================================================
    # 3. Concurrent Portfolio Uniqueness Serialization (PostgreSQL)
    # =========================================================================

    def test_06_concurrent_portfolio_creations_allow_only_one_portfolio(self):
        """
        Two concurrent assign_form_teacher(..., is_portfolio=True) calls for different
        teachers on the same empty class and term serialize under SchoolClass FOR UPDATE:
        exactly one succeeds and the other fails with ValueError.
        """
        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(t_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = FormTeacherService.assign_form_teacher(
                        calling_user=self.principal_a_id,
                        teacher_id=t_id,
                        school_class_id=self.class_a_id,
                        academic_term_id=self.term_a_id,
                        is_portfolio=True,
                    )
                    successes.append(res.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=(self.teacher_a1_id,))
        t2 = threading.Thread(target=worker, args=(self.teacher_a2_id,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("active portfolio teacher already exists", str(errors[0]))

        db.session.expire_all()
        portfolio_rows = FormTeacherAssignment.query.filter_by(
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_active=True,
            is_portfolio=True,
        ).all()
        self.assertEqual(len(portfolio_rows), 1)

    def test_07_concurrent_portfolio_updates_allow_only_one_portfolio(self):
        """
        Two concurrent update_form_teacher_assignment(..., is_portfolio=True) calls on two
        non-portfolio assignments in the same class and term serialize cleanly:
        exactly one succeeds and only one active portfolio assignment exists in PostgreSQL.
        """
        fa1 = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
        )
        fa2 = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a2_id, self.class_a_id, self.term_a_id, False
        )

        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def worker(assign_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = FormTeacherService.update_form_teacher_assignment(
                        calling_user=self.principal_a_id,
                        assignment_id=assign_id,
                        is_portfolio=True,
                    )
                    successes.append(res.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=worker, args=(fa1.id,))
        t2 = threading.Thread(target=worker, args=(fa2.id,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1, f"Expected 1 success, got {successes}, errors={errors}")
        self.assertEqual(len(errors), 1, f"Expected 1 ValueError, got {errors}")
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("active portfolio teacher already exists", str(errors[0]))

        db.session.expire_all()
        portfolio_rows = FormTeacherAssignment.query.filter_by(
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_active=True,
            is_portfolio=True,
        ).all()
        self.assertEqual(len(portfolio_rows), 1)

    # =========================================================================
    # 4. Teacher Eligibility, Reactivation, Historical Removal & Bulk Helper
    # =========================================================================

    def test_08_teacher_eligibility_reactivation_and_historical_preservation(self):
        """
        - Inactive teacher cannot be assigned or reactivated.
        - Cross-school teacher and non-TEACHER (Principal) rejected.
        - remove_form_teacher_assignment preserves historical row with is_active=False and
          allows re-assigning/reactivating cleanly when eligible.
        """
        # Non-teacher (Principal) rejected
        with self.assertRaises(ValueError) as ctx_non_teacher:
            FormTeacherService.assign_form_teacher(
                self.principal_a_id, self.principal_a_id, self.class_a_id, self.term_a_id, False
            )
        self.assertIn("TEACHER role", str(ctx_non_teacher.exception))

        # Cross-school teacher rejected
        with self.assertRaises(ValueError):
            FormTeacherService.assign_form_teacher(
                self.principal_a_id, self.teacher_b1_id, self.class_a_id, self.term_a_id, False
            )

        # Create, then remove -> row preserved historically (is_active=False)
        fa = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, True
        )
        removed = FormTeacherService.remove_form_teacher_assignment(self.principal_a_id, fa.id)
        self.assertFalse(removed.is_active)
        db.session.expire_all()
        hist = db.session.get(FormTeacherAssignment, fa.id)
        self.assertIsNotNone(hist)
        self.assertFalse(hist.is_active)

        # Deactivate teacher via StaffManagementService -> reactivation of assignment fails
        StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a1_id)
        with self.assertRaises(ValueError) as ctx_inact:
            FormTeacherService.update_form_teacher_assignment(
                self.principal_a_id, fa.id, is_active=True
            )
        self.assertIn("inactive", str(ctx_inact.exception).lower())

        # Reactivate teacher -> assignment reactivation succeeds cleanly on same historical row
        StaffManagementService.reactivate_staff(self.principal_a_id, self.teacher_a1_id)
        reactivated = FormTeacherService.update_form_teacher_assignment(
            self.principal_a_id, fa.id, is_active=True, is_portfolio=True
        )
        self.assertEqual(reactivated.id, fa.id)
        self.assertTrue(reactivated.is_active)
        self.assertTrue(reactivated.is_portfolio)

    def test_09_deactivate_all_assignments_for_teacher_caller_lock_and_tx_contract(self):
        """
        Verify deactivate_all_assignments_for_teacher:
        - Preserves caller-managed transaction semantics (flushes without committing).
        - Works inside StaffManagementService.deactivate_staff() under School FOR SHARE -> User FOR UPDATE
          without deadlock alongside concurrent FormTeacherService operations.
        """
        fa_t1 = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a_id, False
        )
        fa_t2 = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a1_id, self.class_a_id, self.term_a2_id, True
        )

        # Direct helper test: flushes inside caller transaction and rolls back when caller rolls back
        closed_count = FormTeacherService.deactivate_all_assignments_for_teacher(self.teacher_a1_id)
        self.assertEqual(closed_count, 2)
        db.session.rollback()
        self.assertTrue(db.session.get(FormTeacherAssignment, fa_t1.id).is_active)
        self.assertTrue(db.session.get(FormTeacherAssignment, fa_t2.id).is_active)

        # End-to-end StaffManagementService.deactivate_staff commits both soft closures atomically
        StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a1_id)
        db.session.expire_all()
        self.assertFalse(db.session.get(User, self.teacher_a1_id).is_active)
        self.assertFalse(db.session.get(FormTeacherAssignment, fa_t1.id).is_active)
        self.assertFalse(db.session.get(FormTeacherAssignment, fa_t2.id).is_active)

        # Concurrent deactivate_staff(teacher_a2) vs update_form_teacher_assignment(fa_a2) completes deadlock-free
        StaffManagementService.reactivate_staff(self.principal_a_id, self.teacher_a2_id)
        fa_a2 = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a2_id, self.class_a_id, self.term_a_id, False
        )

        barrier = threading.Barrier(2)
        race_results = {"deact_ok": False, "deact_err": None, "upd_err": None}

        def th_deactivate():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a2_id)
                    race_results["deact_ok"] = True
                except Exception as exc:
                    race_results["deact_err"] = exc
                finally:
                    db.session.remove()

        def th_update():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    FormTeacherService.update_form_teacher_assignment(
                        self.principal_a_id, fa_a2.id, is_portfolio=True
                    )
                except Exception as exc:
                    race_results["upd_err"] = exc
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=th_deactivate)
        t2 = threading.Thread(target=th_update)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertTrue(race_results["deact_ok"], f"Deactivate failed: {race_results['deact_err']}")
        if race_results["upd_err"] is not None:
            self.assertIsInstance(race_results["upd_err"], ValueError)
        db.session.expire_all()
        self.assertFalse(db.session.get(User, self.teacher_a2_id).is_active)
        self.assertFalse(db.session.get(FormTeacherAssignment, fa_a2.id).is_active)
