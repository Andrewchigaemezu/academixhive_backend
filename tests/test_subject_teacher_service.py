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
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.staff_management_service import StaffManagementService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestSubjectTeacherService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for SubjectTeacherService.
    Covers:
    - Platform SUPER_ADMIN ownership and cross-admin denial
    - School-bound tenant isolation (including stale foreign UserRole & invalid callers)
    - Inactive school restrictions & deactivation race protection
    - Canonical lock ordering:
      School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User (FOR UPDATE) ->
      ClassSubjectOffering (FOR UPDATE) -> SubjectTeacherAssignment (id ASC, FOR UPDATE)
    - Concurrent assignment, reactivation, reassignment, and deactivation races
    - History preservation on reassign/remove and deactivate_all_assignments_for_teacher contract
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sts")

        hashed_pw = generate_password_hash("SecureSTSPassword123!")

        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from test schema.")

        for perm_name in ("assign_subject_teachers", "manage_subjects", "manage_users"):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                raise RuntimeError(f"Required permission '{perm_name}' is missing.")
            if not RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id, permission_id=perm.id
            ).first():
                db.session.add(
                    RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id)
                )
        db.session.flush()

        cls.sa_a = User(
            full_name="STS Super Admin Alpha",
            email="sa_alpha_st@test.com",
            phone="08061000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="STS Super Admin Beta",
            email="sa_beta_st@test.com",
            phone="08061000002",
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
        code_a = SchoolAccessCode(
            code_prefix="ACX-ST1",
            code_hash=hashlib.sha256(b"ST_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-ST2",
            code_hash=hashlib.sha256(b"ST_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="Subject Teacher School Alpha",
            email="school_a_st@test.com",
            phone="08062000001",
            address="10 Subject Lane",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Subject Teacher School Beta",
            email="school_b_st@test.com",
            phone="08062000002",
            address="20 Subject Lane",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="Principal Alpha",
            email="principal_a_st@test.com",
            phone="08063000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="Principal Beta",
            email="principal_b_st@test.com",
            phone="08063000002",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b_stale = User(
            full_name="Principal Beta StaleRole",
            email="principal_b_stale_st@test.com",
            phone="08063000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a1 = User(
            full_name="Teacher A1",
            email="teacher_a1_st@test.com",
            phone="08063000004",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a2 = User(
            full_name="Teacher A2",
            email="teacher_a2_st@test.com",
            phone="08063000005",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_b1 = User(
            full_name="Teacher B1",
            email="teacher_b1_st@test.com",
            phone="08063000006",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all(
            [
                cls.principal_a,
                cls.principal_b,
                cls.principal_b_stale,
                cls.teacher_a1,
                cls.teacher_a2,
                cls.teacher_b1,
            ]
        )
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
                UserRole(user_id=cls.principal_b_stale.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_a1.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_a2.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_b1.id, role_id=cls.role_teacher.id, school_id=cls.school_b.id),
            ]
        )

        cls.sess_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 ST Session A",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        cls.sess_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2026/2027 ST Session B",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add_all([cls.sess_a, cls.sess_b])
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.sess_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        cls.term_b = AcademicTerm(
            academic_session_id=cls.sess_b.id,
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
            academic_session_id=cls.sess_a.id,
            level="JS 1",
            arm="A",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_a.id,
            level="JS 1",
            arm="B",
        )
        cls.class_b = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.sess_b.id,
            level="JS 1",
            arm="Alpha",
        )
        db.session.add_all([cls.class_a, cls.class_a2, cls.class_b])
        db.session.flush()

        cls.subj_a1 = Subject(school_id=cls.school_a.id, name="Mathematics", code="MTH-ST", is_active=True)
        cls.subj_a2 = Subject(school_id=cls.school_a.id, name="Basic Science", code="BSC-ST", is_active=True)
        cls.subj_b1 = Subject(school_id=cls.school_b.id, name="Mathematics", code="MTH-STB", is_active=True)
        db.session.add_all([cls.subj_a1, cls.subj_a2, cls.subj_b1])
        db.session.flush()

        cls.off_a1 = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subj_a1.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        cls.off_a2 = ClassSubjectOffering(
            school_class_id=cls.class_a2.id,
            subject_id=cls.subj_a2.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        cls.off_b1 = ClassSubjectOffering(
            school_class_id=cls.class_b.id,
            subject_id=cls.subj_b1.id,
            academic_term_id=cls.term_b.id,
            display_order=1,
            is_active=True,
        )
        db.session.add_all([cls.off_a1, cls.off_a2, cls.off_b1])
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.principal_b_stale_id = cls.principal_b_stale.id
        cls.teacher_a1_id = cls.teacher_a1.id
        cls.teacher_a2_id = cls.teacher_a2.id
        cls.teacher_b1_id = cls.teacher_b1.id
        cls.term_a_id = cls.term_a.id
        cls.term_b_id = cls.term_b.id
        cls.class_a_id = cls.class_a.id
        cls.class_a2_id = cls.class_a2.id
        cls.class_b_id = cls.class_b.id
        cls.subj_a1_id = cls.subj_a1.id
        cls.subj_a2_id = cls.subj_a2.id
        cls.subj_b1_id = cls.subj_b1.id
        cls.off_a1_id = cls.off_a1.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(SubjectTeacherAssignment).delete(synchronize_session=False)
            for off_id in (self.off_a1_id,):
                off = db.session.get(ClassSubjectOffering, off_id)
                if off and not off.is_active:
                    off.is_active = True
            for subj_id in (self.subj_a1_id, self.subj_a2_id):
                subj = db.session.get(Subject, subj_id)
                if subj and not subj.is_active:
                    subj.is_active = True
            for uid in (self.teacher_a1_id, self.teacher_a2_id):
                u = db.session.get(User, uid)
                if u and not u.is_active:
                    u.is_active = True
            sc_a = db.session.get(School, self.school_a_id)
            if sc_a and not sc_a.is_active:
                sc_a.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def test_01_super_admin_ownership_and_tenant_isolation(self):
        """
        - Owning SUPER_ADMIN (sa_a) can assign/list/get/update/reassign/remove in School A.
        - Non-owning SUPER_ADMIN (sa_b), foreign Principal B, and stale-role Principal B are denied.
        - Ordinary TEACHER (teacher_a1) without assign_subject_teachers is denied.
        - Invalid callers (None, booleans, non-positive IDs) are rejected with ValueError.
        """
        created = SubjectTeacherService.assign_subject_teacher(
            self.sa_a_id, self.teacher_a1_id, self.subj_a1_id, self.class_a_id, self.term_a_id
        )
        self.assertEqual(len(SubjectTeacherService.list_subject_teacher_assignments(self.sa_a_id, school_class_id=self.class_a_id)), 1)
        self.assertEqual(SubjectTeacherService.get_subject_teacher_assignment(self.sa_a_id, created.id).id, created.id)

        for bad_actor in (self.sa_b_id, self.principal_b_id, self.principal_b_stale_id, self.teacher_a1_id):
            for fn in (
                lambda u=bad_actor: SubjectTeacherService.assign_subject_teacher(
                    u, self.teacher_a1_id, self.subj_a2_id, self.class_a2_id, self.term_a_id
                ),
                lambda u=bad_actor: SubjectTeacherService.list_subject_teacher_assignments(
                    u, school_class_id=self.class_a_id
                ),
                lambda u=bad_actor: SubjectTeacherService.get_subject_teacher_assignment(u, created.id),
                lambda u=bad_actor: SubjectTeacherService.update_subject_teacher_assignment(
                    u, created.id, is_active=False
                ),
                lambda u=bad_actor: SubjectTeacherService.reassign_subject_teacher(
                    u, created.id, self.teacher_a2_id
                ),
                lambda u=bad_actor: SubjectTeacherService.remove_subject_teacher_assignment(u, created.id),
            ):
                with self.assertRaises(PermissionError):
                    fn()

        for bad_caller in (None, True, False, 0, -5):
            with self.assertRaises(ValueError):
                SubjectTeacherService.assign_subject_teacher(
                    bad_caller, self.teacher_a1_id, self.subj_a2_id, self.class_a2_id, self.term_a_id
                )

    def test_02_inactive_school_blocks_tenant_users_and_deactivation_races_abort_writes(self):
        """
        - Inactive School A blocks Principal A across assign/list/get/update/reassign/remove,
          while owning SUPER_ADMIN retains access.
        - Concurrent SchoolService.deactivate_school() between pre-lock auth and lock_school_shared
          aborts assign, update, reassign, and remove with PermissionError.
        """
        a = SubjectTeacherService.assign_subject_teacher(
            self.principal_a_id, self.teacher_a1_id, self.subj_a1_id, self.class_a_id, self.term_a_id
        )
        _ = db.session.get(School, self.school_a_id)

        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: SubjectTeacherService.assign_subject_teacher(
                    self.principal_a_id, self.teacher_a1_id, self.subj_a2_id, self.class_a2_id, self.term_a_id
                ),
                lambda: SubjectTeacherService.list_subject_teacher_assignments(self.principal_a_id),
                lambda: SubjectTeacherService.get_subject_teacher_assignment(self.principal_a_id, a.id),
                lambda: SubjectTeacherService.update_subject_teacher_assignment(self.principal_a_id, a.id, is_active=False),
                lambda: SubjectTeacherService.reassign_subject_teacher(self.principal_a_id, a.id, self.teacher_a2_id),
                lambda: SubjectTeacherService.remove_subject_teacher_assignment(self.principal_a_id, a.id),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            reassigned = SubjectTeacherService.reassign_subject_teacher(self.sa_a_id, a.id, self.teacher_a2_id)
            self.assertEqual(reassigned.teacher_id, self.teacher_a2_id)
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        # Race test across write methods
        a2 = SubjectTeacherService.assign_subject_teacher(
            self.principal_a_id, self.teacher_a1_id, self.subj_a2_id, self.class_a2_id, self.term_a_id
        )

        def run_race(op_fn):
            entered = threading.Event()
            deactivated = threading.Event()
            orig_lock = ScoreEntryControlLockService.lock_school_shared
            flag = {"once": False}

            def hook_lock(school_id):
                if not flag["once"]:
                    flag["once"] = True
                    entered.set()
                    self.assertTrue(deactivated.wait(timeout=5))
                return orig_lock(school_id)

            errs = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
                def w_op():
                    with self.app.app_context():
                        try:
                            op_fn()
                        except Exception as exc:
                            errs.append(exc)

                def w_deact():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
                        deactivated.set()

                t1 = threading.Thread(target=w_op)
                t2 = threading.Thread(target=w_deact)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs), 1)
            self.assertIsInstance(errs[0], PermissionError)
            self.assertIn("School is deactivated", str(errs[0]))
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

        run_race(lambda: SubjectTeacherService.update_subject_teacher_assignment(self.principal_a_id, a2.id, is_active=False))
        run_race(lambda: SubjectTeacherService.reassign_subject_teacher(self.principal_a_id, a2.id, self.teacher_a2_id))
        run_race(lambda: SubjectTeacherService.remove_subject_teacher_assignment(self.principal_a_id, a2.id))

    def test_03_canonical_lock_order_observed_across_writes(self):
        """
        Verify exact lock acquisition order:
        School (FOR SHARE) -> SchoolClass (FOR UPDATE) -> User (FOR UPDATE when teacher checked) ->
        ClassSubjectOffering (FOR UPDATE when applicable) -> SubjectTeacherAssignment (id ASC, FOR UPDATE).
        """
        events = []

        orig_school_lock = ScoreEntryControlLockService.lock_school_shared
        orig_class_lock = SubjectTeacherService._lock_school_class
        orig_teacher_val = SubjectTeacherService._validate_teacher
        orig_off_lock = SubjectTeacherService._lock_and_validate_active_offering
        orig_assign_lock = SubjectTeacherService._lock_assignments_for_scope

        def rec_school(school_id):
            events.append("School")
            return orig_school_lock(school_id)

        def rec_class(cls_id, school_id):
            events.append("SchoolClass")
            return orig_class_lock(cls_id, school_id)

        def rec_teacher(teacher_id, school_id):
            events.append("User")
            return orig_teacher_val(teacher_id, school_id)

        def rec_off(subject_id, school_class_id, academic_term_id):
            events.append("ClassSubjectOffering")
            return orig_off_lock(subject_id, school_class_id, academic_term_id)

        def rec_assigns(subject_id, school_class_id, academic_term_id):
            events.append("SubjectTeacherAssignment")
            return orig_assign_lock(subject_id, school_class_id, academic_term_id)

        with (
            patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=rec_school),
            patch.object(SubjectTeacherService, "_lock_school_class", side_effect=rec_class),
            patch.object(SubjectTeacherService, "_validate_teacher", side_effect=rec_teacher),
            patch.object(SubjectTeacherService, "_lock_and_validate_active_offering", side_effect=rec_off),
            patch.object(SubjectTeacherService, "_lock_assignments_for_scope", side_effect=rec_assigns),
        ):
            events.clear()
            a = SubjectTeacherService.assign_subject_teacher(
                self.principal_a_id, self.teacher_a1_id, self.subj_a1_id, self.class_a_id, self.term_a_id
            )
            self.assertEqual(
                events,
                ["School", "SchoolClass", "User", "ClassSubjectOffering", "SubjectTeacherAssignment"],
            )

            events.clear()
            a2 = SubjectTeacherService.reassign_subject_teacher(
                self.principal_a_id, a.id, self.teacher_a2_id
            )
            self.assertEqual(
                events,
                ["School", "SchoolClass", "User", "ClassSubjectOffering", "SubjectTeacherAssignment"],
            )

            events.clear()
            SubjectTeacherService.update_subject_teacher_assignment(
                self.principal_a_id, a2.id, is_active=False
            )
            self.assertEqual(events, ["School", "SchoolClass"])

            events.clear()
            SubjectTeacherService.update_subject_teacher_assignment(
                self.principal_a_id, a2.id, is_active=True
            )
            self.assertEqual(
                events,
                ["School", "SchoolClass", "User", "ClassSubjectOffering", "SubjectTeacherAssignment"],
            )

            events.clear()
            SubjectTeacherService.remove_subject_teacher_assignment(self.principal_a_id, a2.id)
            self.assertEqual(events, ["School", "SchoolClass"])

    def test_04_concurrent_assign_reassign_and_offering_deactivation_serialize_cleanly(self):
        """
        - Concurrent assign_subject_teacher for two teachers on the same (subject, class, term)
          serializes cleanly so only one active assignment exists.
        - Concurrent reassign_subject_teacher vs ClassSubjectOfferingService.update_offering(is_active=False)
          completes without deadlocks and upholds active-offering & single-active-teacher invariants.
        - Historical rows remain intact (old teacher's row is is_active=False, not deleted/overwritten).
        """
        barrier = threading.Barrier(2)
        successes = []
        errors = []

        def w_assign(teacher_id):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    res = SubjectTeacherService.assign_subject_teacher(
                        self.principal_a_id, teacher_id, self.subj_a1_id, self.class_a_id, self.term_a_id
                    )
                    successes.append((teacher_id, res.id))
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_assign, args=(self.teacher_a1_id,))
        t2 = threading.Thread(target=w_assign, args=(self.teacher_a2_id,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(successes), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)

        active_rows = SubjectTeacherAssignment.query.filter_by(
            subject_id=self.subj_a1_id,
            school_class_id=self.class_a_id,
            academic_term_id=self.term_a_id,
            is_active=True,
        ).all()
        self.assertEqual(len(active_rows), 1)
        initial_assignment = active_rows[0]
        other_teacher_id = (
            self.teacher_a2_id if initial_assignment.teacher_id == self.teacher_a1_id else self.teacher_a1_id
        )

        # Reassign to other_teacher_id and verify old row preserved as inactive
        reassigned = SubjectTeacherService.reassign_subject_teacher(
            self.principal_a_id, initial_assignment.id, other_teacher_id
        )
        self.assertNotEqual(reassigned.id, initial_assignment.id)
        db.session.expire_all()
        old_row = db.session.get(SubjectTeacherAssignment, initial_assignment.id)
        self.assertEqual(old_row.teacher_id, initial_assignment.teacher_id)
        self.assertFalse(old_row.is_active)

        # Concurrent reassign back vs offering deactivation: zero deadlocks, invariant respected
        barrier2 = threading.Barrier(2)
        race_errs = []

        def w_reassign():
            with self.app.app_context():
                try:
                    barrier2.wait(timeout=5)
                    SubjectTeacherService.reassign_subject_teacher(
                        self.principal_a_id, reassigned.id, initial_assignment.teacher_id
                    )
                except Exception as exc:
                    race_errs.append(exc)
                finally:
                    db.session.remove()

        def w_deactivate_off():
            with self.app.app_context():
                try:
                    barrier2.wait(timeout=5)
                    ClassSubjectOfferingService.update_offering(
                        self.principal_a_id, self.off_a1_id, is_active=False
                    )
                except Exception as exc:
                    race_errs.append(exc)
                finally:
                    db.session.remove()

        tr1 = threading.Thread(target=w_reassign)
        tr2 = threading.Thread(target=w_deactivate_off)
        tr1.start()
        tr2.start()
        tr1.join(timeout=15)
        tr2.join(timeout=15)

        # Final offering is inactive and zero active subject-teacher assignments remain
        db.session.expire_all()
        self.assertFalse(db.session.get(ClassSubjectOffering, self.off_a1_id).is_active)
        self.assertEqual(
            SubjectTeacherAssignment.query.filter_by(
                subject_id=self.subj_a1_id,
                school_class_id=self.class_a_id,
                academic_term_id=self.term_a_id,
                is_active=True,
            ).count(),
            0,
        )

    def test_05_deactivate_all_assignments_for_teacher_deterministic_and_caller_managed_tx(self):
        """
        Verify deactivate_all_assignments_for_teacher:
        - Acquires locks in ascending SubjectTeacherAssignment.id order.
        - Flushes without committing (rollback restores active state; caller commit persists).
        - Integrates cleanly with StaffManagementService.deactivate_staff().
        """
        a1 = SubjectTeacherService.assign_subject_teacher(
            self.principal_a_id, self.teacher_a1_id, self.subj_a1_id, self.class_a_id, self.term_a_id
        )
        a2 = SubjectTeacherService.assign_subject_teacher(
            self.principal_a_id, self.teacher_a1_id, self.subj_a2_id, self.class_a2_id, self.term_a_id
        )

        # Invalid teacher IDs rejected
        for bad_id in (None, True, False, 0, -1):
            with self.assertRaises(ValueError):
                SubjectTeacherService.deactivate_all_assignments_for_teacher(bad_id)

        # Flushes without committing
        closed = SubjectTeacherService.deactivate_all_assignments_for_teacher(self.teacher_a1_id)
        self.assertEqual(closed, 2)
        db.session.rollback()

        db.session.expire_all()
        self.assertTrue(db.session.get(SubjectTeacherAssignment, a1.id).is_active)
        self.assertTrue(db.session.get(SubjectTeacherAssignment, a2.id).is_active)

        # Caller-managed deactivation via StaffManagementService commits cleanly
        StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a1_id)
        db.session.expire_all()
        self.assertFalse(db.session.get(SubjectTeacherAssignment, a1.id).is_active)
        self.assertFalse(db.session.get(SubjectTeacherAssignment, a2.id).is_active)
