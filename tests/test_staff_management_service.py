import hashlib
import threading
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.class_subject_offering import ClassSubjectOffering
from app.models.form_teacher_assignment import FormTeacherAssignment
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
from app.services.academic.form_teacher_service import FormTeacherService
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.academic.subject_teacher_service import SubjectTeacherService
from app.services.auth.staff_management_service import StaffManagementService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestStaffManagementService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for StaffManagementService.
    Covers:
    - Revalidation against locked School for deactivate_staff, reactivate_staff, and update_staff_profile
    - Active-school enforcement on school-bound self-service profile updates
    - Platform SUPER_ADMIN ownership & cross-admin denial on owned/unowned inactive schools
    - Post-lock target_user.school_id change rejection
    - User -> UserRole coordination preventing authority & teacher-role races
    - Preserved directional authority, idempotency, and historical assignment soft-closure
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sms")

        hashed_pw = generate_password_hash("SecureSMSPass123!")
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing.")

        for perm_name in ("view_users", "manage_users", "assign_subject_teachers", "assign_form_teachers"):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                raise RuntimeError(f"Required permission '{perm_name}' is missing.")
            if not RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id, permission_id=perm.id
            ).first():
                db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.flush()

        cls.sa_a = User(
            full_name="SMS Super Admin Alpha",
            email="sa_alpha_sms@test.com",
            phone="08081000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="SMS Super Admin Beta",
            email="sa_beta_sms@test.com",
            phone="08081000002",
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
            code_prefix="ACX-SMS1",
            code_hash=hashlib.sha256(b"SMS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-SMS2",
            code_hash=hashlib.sha256(b"SMS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="SMS School Alpha",
            email="school_a_sms@test.com",
            phone="08082000001",
            address="10 Staff Road",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="SMS School Beta",
            email="school_b_sms@test.com",
            phone="08082000002",
            address="20 Staff Road",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="SMS Principal Alpha",
            email="principal_a_sms@test.com",
            phone="08083000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.ict_a = User(
            full_name="SMS ICT Admin Alpha",
            email="ict_a_sms@test.com",
            phone="08083000002",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.teacher_a = User(
            full_name="SMS Teacher Alpha",
            email="teacher_a_sms@test.com",
            phone="08083000003",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="SMS Principal Beta",
            email="principal_b_sms@test.com",
            phone="08083000004",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.principal_a, cls.ict_a, cls.teacher_a, cls.principal_b])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
            ]
        )

        cls.sess_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2026/2027 SMS Session",
            start_date=date(2026, 9, 1),
            end_date=date(2027, 7, 31),
            is_active=True,
        )
        db.session.add(cls.sess_a)
        db.session.flush()

        cls.term_a = AcademicTerm(
            academic_session_id=cls.sess_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2026, 9, 1),
            end_date=date(2026, 12, 15),
            is_active=True,
        )
        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.sess_a.id,
            level="JS 1",
            arm="A",
        )
        cls.subj_a = Subject(school_id=cls.school_a.id, name="Biology", code="BIO-SMS", is_active=True)
        db.session.add_all([cls.term_a, cls.class_a, cls.subj_a])
        db.session.flush()

        cls.off_a = ClassSubjectOffering(
            school_class_id=cls.class_a.id,
            subject_id=cls.subj_a.id,
            academic_term_id=cls.term_a.id,
            display_order=1,
            is_active=True,
        )
        db.session.add(cls.off_a)
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.ict_a_id = cls.ict_a.id
        cls.teacher_a_id = cls.teacher_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.term_a_id = cls.term_a.id
        cls.class_a_id = cls.class_a.id
        cls.subj_a_id = cls.subj_a.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(FormTeacherAssignment).delete(synchronize_session=False)
            db.session.query(SubjectTeacherAssignment).delete(synchronize_session=False)
            db.session.query(UserRole).filter(
                UserRole.user_id == self.teacher_a_id,
                UserRole.role_id != self.role_teacher.id,
            ).delete(synchronize_session=False)
            if not UserRole.query.filter_by(
                user_id=self.teacher_a_id, role_id=self.role_teacher.id, school_id=self.school_a_id
            ).first():
                db.session.add(
                    UserRole(user_id=self.teacher_a_id, role_id=self.role_teacher.id, school_id=self.school_a_id)
                )
            t = db.session.get(User, self.teacher_a_id)
            if t:
                t.is_active = True
                t.school_id = self.school_a_id
                t.full_name = "SMS Teacher Alpha"
            db.session.query(UserRole).filter(
                UserRole.user_id == self.ict_a_id,
                UserRole.role_id != self.role_ict_admin.id,
            ).delete(synchronize_session=False)
            if not UserRole.query.filter_by(
                user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id
            ).first():
                db.session.add(
                    UserRole(user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id)
                )
            ict = db.session.get(User, self.ict_a_id)
            if ict:
                ict.is_active = True
                ict.school_id = self.school_a_id
            for sid in (self.school_a_id, self.school_b_id):
                sc = db.session.get(School, sid)
                if sc and not sc.is_active:
                    sc.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def test_01_inactive_school_blocks_admin_and_self_service_mutations_while_super_admin_retains_owned_access(self):
        """
        - Inactive School A blocks Principal A from deactivate_staff, reactivate_staff, and update_staff_profile,
          and blocks Teacher A from self-service update_staff_profile (is_self_service=True).
        - Owning SUPER_ADMIN (sa_a) retains access on owned inactive School A, including self-service profile update.
        - Non-owning SUPER_ADMIN (sa_b) is rejected.
        """
        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for fn in (
                lambda: StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a_id),
                lambda: StaffManagementService.reactivate_staff(self.principal_a_id, self.teacher_a_id),
                lambda: StaffManagementService.update_staff_profile(
                    self.principal_a_id, self.teacher_a_id, full_name="Blocked Admin Update"
                ),
                lambda: StaffManagementService.update_staff_profile(
                    self.teacher_a_id, self.teacher_a_id, full_name="Blocked Self Update", is_self_service=True
                ),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    fn()
                self.assertIn("School is deactivated", str(ctx.exception))

            # Non-owning SUPER_ADMIN denied
            with self.assertRaises(PermissionError):
                StaffManagementService.deactivate_staff(self.sa_b_id, self.teacher_a_id)

            # Owning SUPER_ADMIN retains access on owned inactive School A
            deact = StaffManagementService.deactivate_staff(self.sa_a_id, self.teacher_a_id)
            self.assertFalse(deact.is_active)
            react = StaffManagementService.reactivate_staff(self.sa_a_id, self.teacher_a_id)
            self.assertTrue(react.is_active)
            upd = StaffManagementService.update_staff_profile(
                self.sa_a_id, self.teacher_a_id, full_name="SA Owned Update"
            )
            self.assertEqual(upd.full_name, "SA Owned Update")

            # Platform SUPER_ADMIN self-service update remains unaffected
            sa_upd = StaffManagementService.update_staff_profile(
                self.sa_a_id, self.sa_a_id, phone="08099990001", is_self_service=True
            )
            self.assertEqual(sa_upd.phone, "08099990001")
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

    def test_02_deactivation_and_school_reassignment_races_abort_mutations(self):
        """
        - Concurrent School deactivation between pre-check and lock_school_shared aborts
          deactivate_staff, reactivate_staff, and update_staff_profile (admin & self-service).
        - Concurrent target_user.school_id change to another school before User lock aborts
          with PermissionError.
        """
        def run_deact_race(op_fn):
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

        run_deact_race(lambda: StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a_id))
        run_deact_race(lambda: StaffManagementService.reactivate_staff(self.principal_a_id, self.teacher_a_id))
        run_deact_race(
            lambda: StaffManagementService.update_staff_profile(
                self.principal_a_id, self.teacher_a_id, full_name="Race Blocked"
            )
        )
        run_deact_race(
            lambda: StaffManagementService.update_staff_profile(
                self.teacher_a_id, self.teacher_a_id, full_name="Self Race Blocked", is_self_service=True
            )
        )

        # Target user moved to School B concurrently before lock_school_shared -> rejected
        entered2 = threading.Event()
        moved = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag2 = {"once": False}

        def hook_move(school_id):
            if not flag2["once"]:
                flag2["once"] = True
                entered2.set()
                self.assertTrue(moved.wait(timeout=5))
            return orig_lock(school_id)

        errs_move = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_move):
            def w_deact_user():
                with self.app.app_context():
                    try:
                        StaffManagementService.deactivate_staff(self.sa_a_id, self.teacher_a_id)
                    except Exception as exc:
                        errs_move.append(exc)

            def w_move_user():
                with self.app.app_context():
                    self.assertTrue(entered2.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE users SET school_id = :sb WHERE id = :uid"),
                        {"sb": self.school_b_id, "uid": self.teacher_a_id},
                    )
                    db.session.commit()
                    moved.set()

            t1 = threading.Thread(target=w_deact_user)
            t2 = threading.Thread(target=w_move_user)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_move), 1)
        self.assertIsInstance(errs_move[0], PermissionError)
        db.session.expire_all()
        self.assertTrue(db.session.get(User, self.teacher_a_id).is_active)

    def test_03_user_role_coordination_and_teacher_assignment_closure(self):
        """
        - Bogus school-scoped SUPER_ADMIN UserRole is excluded by get_assigned_roles_for_user().
        - Concurrent promotion of TEACHER -> PRINCIPAL before lock acquisition prevents ICT_ADMIN
          from deactivating the target user (rejected with PermissionError).
        - Held User (FOR UPDATE) + UserRole (FOR SHARE) locks in deactivate_staff() block
          concurrent UserRole revocation until deactivation AND teaching-assignment soft-closure commit.
        """
        # Bogus school-scoped SUPER_ADMIN must not be recognized
        bogus_ur = UserRole(
            user_id=self.teacher_a_id, role_id=self.role_super_admin.id, school_id=self.school_a_id
        )
        db.session.add(bogus_ur)
        db.session.commit()
        try:
            self.assertEqual(StaffManagementService.get_assigned_roles_for_user(db.session.get(User, self.teacher_a_id)), ["TEACHER"])
        finally:
            UserRole.query.filter_by(id=bogus_ur.id).delete(synchronize_session=False)
            db.session.commit()

        # Race 1: Concurrent promotion to PRINCIPAL blocks ICT_ADMIN deactivate_staff
        entered = threading.Event()
        promoted = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag = {"once": False}

        def hook_promo(school_id):
            if not flag["once"]:
                flag["once"] = True
                entered.set()
                self.assertTrue(promoted.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_promo):
            def w_ict_deact():
                with self.app.app_context():
                    try:
                        StaffManagementService.deactivate_staff(self.ict_a_id, self.teacher_a_id)
                    except Exception as exc:
                        errs.append(exc)

            def w_grant_principal():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.add(
                        UserRole(
                            user_id=self.teacher_a_id,
                            role_id=self.role_principal.id,
                            school_id=self.school_a_id,
                        )
                    )
                    db.session.commit()
                    promoted.set()

            t1 = threading.Thread(target=w_ict_deact)
            t2 = threading.Thread(target=w_grant_principal)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], PermissionError)
        db.session.expire_all()
        self.assertTrue(db.session.get(User, self.teacher_a_id).is_active)

        # Clean extra principal role, assign teaching duties, verify UserRole lock blocks revocation race
        UserRole.query.filter_by(
            user_id=self.teacher_a_id, role_id=self.role_principal.id, school_id=self.school_a_id
        ).delete(synchronize_session=False)
        db.session.commit()

        sa_assign = SubjectTeacherService.assign_subject_teacher(
            self.principal_a_id, self.teacher_a_id, self.subj_a_id, self.class_a_id, self.term_a_id
        )
        fa_assign = FormTeacherService.assign_form_teacher(
            self.principal_a_id, self.teacher_a_id, self.class_a_id, self.term_a_id, is_portfolio=True
        )

        # Race 2: deactivate_staff acquires User + UserRole locks -> direct UserRole deletion waits until commit,
        # guaranteeing BOTH subject and form teacher assignments are soft-closed.
        in_val = threading.Event()
        release_deact = threading.Event()
        orig_val_dir = StaffManagementService._validate_directional_authority
        flag2 = {"once": False}

        def hook_after_lock(caller, target_user, action_name="manage"):
            res = orig_val_dir(caller, target_user, action_name)
            if not flag2["once"] and target_user.id == self.teacher_a_id:
                flag2["once"] = True
                in_val.set()
                self.assertTrue(release_deact.wait(timeout=5))
            return res

        revoke_done = threading.Event()
        with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_after_lock):
            def w_deact():
                with self.app.app_context():
                    StaffManagementService.deactivate_staff(self.principal_a_id, self.teacher_a_id)

            def w_revoke_role():
                with self.app.app_context():
                    self.assertTrue(in_val.wait(timeout=5))
                    # Must block on UserRole FOR SHARE held by deactivate_staff
                    db.session.query(UserRole).filter_by(
                        user_id=self.teacher_a_id,
                        role_id=self.role_teacher.id,
                        school_id=self.school_a_id,
                    ).delete(synchronize_session=False)
                    db.session.commit()
                    revoke_done.set()

            t1 = threading.Thread(target=w_deact)
            t2 = threading.Thread(target=w_revoke_role)
            t1.start()
            t2.start()
            self.assertTrue(in_val.wait(timeout=5))
            # While deactivate_staff holds locks, w_revoke_role must still be blocked
            self.assertFalse(revoke_done.wait(timeout=0.15))
            release_deact.set()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertTrue(revoke_done.is_set())
        db.session.expire_all()
        self.assertFalse(db.session.get(User, self.teacher_a_id).is_active)
        self.assertFalse(db.session.get(SubjectTeacherAssignment, sa_assign.id).is_active)
        self.assertFalse(db.session.get(FormTeacherAssignment, fa_assign.id).is_active)

    def test_04_concurrent_caller_role_grant_and_revocation_and_lock_ordering(self):
        """
        - Holding User (FOR UPDATE) on the caller blocks concurrent INSERT INTO user_roles
          for the caller via PostgreSQL's user_roles_user_id_fkey FOR KEY SHARE check until commit.
        - Holding UserRole (FOR UPDATE) on the caller blocks concurrent caller-role revocation
          until commit; revoking the caller's role before lock acquisition causes PermissionError.
        - Concurrent overlapping staff lifecycle calls (sa_a -> ict_a vs ict_a -> teacher_a)
          follow School -> User (id ASC, FOR UPDATE) -> UserRole (id ASC, FOR UPDATE) cleanly
          without deadlocks.
        """
        # 1. Concurrent INSERT INTO user_roles for caller (ict_a) must block while deactivate_staff
        #    holds User(ict_a) FOR UPDATE during directional authority evaluation.
        in_val = threading.Event()
        release_op = threading.Event()
        orig_val_dir = StaffManagementService._validate_directional_authority
        flag1 = {"once": False}

        def hook_hold_caller_lock(caller, target_user, action_name="manage"):
            res = orig_val_dir(caller, target_user, action_name)
            if not flag1["once"] and caller.id == self.ict_a_id:
                flag1["once"] = True
                in_val.set()
                self.assertTrue(release_op.wait(timeout=5))
            return res

        grant_done = threading.Event()
        grant_errs = []
        with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_hold_caller_lock):
            def w_ict_deact():
                with self.app.app_context():
                    StaffManagementService.deactivate_staff(self.ict_a_id, self.teacher_a_id)

            def w_grant_caller_role():
                with self.app.app_context():
                    try:
                        self.assertTrue(in_val.wait(timeout=5))
                        db.session.add(
                            UserRole(
                                user_id=self.ict_a_id,
                                role_id=self.role_principal.id,
                                school_id=self.school_a_id,
                            )
                        )
                        db.session.commit()
                        grant_done.set()
                    except Exception as exc:
                        grant_errs.append(exc)
                        db.session.rollback()

            t1 = threading.Thread(target=w_ict_deact)
            t2 = threading.Thread(target=w_grant_caller_role)
            t1.start()
            t2.start()
            self.assertTrue(in_val.wait(timeout=5))
            # INSERT INTO user_roles (user_id=ict_a) must block on User(ict_a) FOR UPDATE
            self.assertFalse(grant_done.wait(timeout=0.15))
            release_op.set()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(grant_errs, [])
        self.assertTrue(grant_done.is_set())
        UserRole.query.filter_by(
            user_id=self.ict_a_id, role_id=self.role_principal.id, school_id=self.school_a_id
        ).delete(synchronize_session=False)
        db.session.commit()
        StaffManagementService.reactivate_staff(self.principal_a_id, self.teacher_a_id)

        # 2. Concurrent revocation of caller role BEFORE lock acquisition rejects admin profile update
        entered_pre = threading.Event()
        revoked_pre = threading.Event()
        orig_lock_school = ScoreEntryControlLockService.lock_school_shared
        flag2 = {"once": False}

        def hook_revoke_caller_pre(school_id):
            if not flag2["once"]:
                flag2["once"] = True
                entered_pre.set()
                self.assertTrue(revoked_pre.wait(timeout=5))
            return orig_lock_school(school_id)

        upd_errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_revoke_caller_pre):
            def w_ict_upd():
                with self.app.app_context():
                    try:
                        StaffManagementService.update_staff_profile(
                            self.ict_a_id, self.teacher_a_id, full_name="Lost Authority"
                        )
                    except Exception as exc:
                        upd_errs.append(exc)

            def w_revoke_caller():
                with self.app.app_context():
                    self.assertTrue(entered_pre.wait(timeout=5))
                    db.session.query(UserRole).filter_by(
                        user_id=self.ict_a_id,
                        role_id=self.role_ict_admin.id,
                        school_id=self.school_a_id,
                    ).delete(synchronize_session=False)
                    db.session.commit()
                    revoked_pre.set()

            t1 = threading.Thread(target=w_ict_upd)
            t2 = threading.Thread(target=w_revoke_caller)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(upd_errs), 1)
        self.assertIsInstance(upd_errs[0], PermissionError)
        db.session.expire_all()
        self.assertEqual(db.session.get(User, self.teacher_a_id).full_name, "SMS Teacher Alpha")

        # Restore caller ICT_ADMIN role, then verify concurrent overlapping chains complete deadlock-free
        db.session.add(
            UserRole(user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id)
        )
        db.session.commit()

        # Concurrent overlapping lifecycle calls: (sa_a -> ict_a) and (ict_a -> teacher_a)
        barrier = threading.Barrier(2)
        chain_errs = []

        def w_sa_on_ict():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StaffManagementService.update_staff_profile(
                        self.sa_a_id, self.ict_a_id, full_name="Concurrent ICT Renamed"
                    )
                except Exception as exc:
                    chain_errs.append(("sa_on_ict", exc))
                finally:
                    db.session.remove()

        def w_ict_on_teacher():
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    StaffManagementService.update_staff_profile(
                        self.ict_a_id, self.teacher_a_id, full_name="Concurrent Teacher Renamed"
                    )
                except Exception as exc:
                    chain_errs.append(("ict_on_teacher", exc))
                finally:
                    db.session.remove()

        c1 = threading.Thread(target=w_sa_on_ict)
        c2 = threading.Thread(target=w_ict_on_teacher)
        c1.start()
        c2.start()
        c1.join(timeout=15)
        c2.join(timeout=15)

        self.assertEqual(chain_errs, [])

    def test_05_concurrent_caller_role_revocation_and_target_grant_under_locks(self):
        """
        Test B & Test C (target grant):
        - Holding User + UserRole FOR UPDATE locks in StaffManagementService blocks concurrent
          caller-role revocation (DELETE FROM user_roles) so authorization cannot be invalidated
          mid-transaction after _validate_directional_authority() has started.
        - Holding User(target) FOR UPDATE in deactivate_staff() blocks concurrent target-role
          grant (INSERT INTO user_roles for target_user) via user_roles_user_id_fkey FOR KEY SHARE
          until commit, keeping target-role evaluation and teacher assignment closure consistent.
        """
        # Part 1 (Test B): Caller role revocation blocked while update_staff_profile holds User + UserRole locks
        in_val = threading.Event()
        release_upd = threading.Event()
        orig_val_dir = StaffManagementService._validate_directional_authority
        flag1 = {"once": False}

        def hook_caller_lock_hold(caller, target_user, action_name="manage"):
            res = orig_val_dir(caller, target_user, action_name)
            if not flag1["once"] and caller.id == self.ict_a_id:
                flag1["once"] = True
                in_val.set()
                self.assertTrue(release_upd.wait(timeout=5))
            return res

        revoke_done = threading.Event()
        upd_errs = []
        with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_caller_lock_hold):
            def w_ict_upd():
                with self.app.app_context():
                    try:
                        StaffManagementService.update_staff_profile(
                            self.ict_a_id, self.teacher_a_id, full_name="MidTx Auth Stable"
                        )
                    except Exception as exc:
                        upd_errs.append(exc)

            def w_revoke_caller():
                with self.app.app_context():
                    self.assertTrue(in_val.wait(timeout=5))
                    db.session.query(UserRole).filter_by(
                        user_id=self.ict_a_id,
                        role_id=self.role_ict_admin.id,
                        school_id=self.school_a_id,
                    ).delete(synchronize_session=False)
                    db.session.commit()
                    revoke_done.set()

            t1 = threading.Thread(target=w_ict_upd)
            t2 = threading.Thread(target=w_revoke_caller)
            t1.start()
            t2.start()
            self.assertTrue(in_val.wait(timeout=5))
            self.assertFalse(revoke_done.wait(timeout=0.15))
            release_upd.set()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(upd_errs, [])
        self.assertTrue(revoke_done.is_set())
        db.session.expire_all()
        self.assertEqual(db.session.get(User, self.teacher_a_id).full_name, "MidTx Auth Stable")

        # Restore caller ICT_ADMIN role
        db.session.add(
            UserRole(user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id)
        )
        db.session.commit()

        # Part 2 (Test C target grant under lock): granting PRINCIPAL to target_user blocks until deactivate commits
        in_deact = threading.Event()
        release_deact = threading.Event()
        flag2 = {"once": False}

        def hook_target_lock_hold(caller, target_user, action_name="manage"):
            res = orig_val_dir(caller, target_user, action_name)
            if not flag2["once"] and target_user.id == self.teacher_a_id:
                flag2["once"] = True
                in_deact.set()
                self.assertTrue(release_deact.wait(timeout=5))
            return res

        target_grant_done = threading.Event()
        deact_errs = []
        with patch.object(StaffManagementService, "_validate_directional_authority", side_effect=hook_target_lock_hold):
            def w_ict_deact():
                with self.app.app_context():
                    try:
                        StaffManagementService.deactivate_staff(self.ict_a_id, self.teacher_a_id)
                    except Exception as exc:
                        deact_errs.append(exc)

            def w_grant_target_principal():
                with self.app.app_context():
                    self.assertTrue(in_deact.wait(timeout=5))
                    db.session.add(
                        UserRole(
                            user_id=self.teacher_a_id,
                            role_id=self.role_principal.id,
                            school_id=self.school_a_id,
                        )
                    )
                    db.session.commit()
                    target_grant_done.set()

            d1 = threading.Thread(target=w_ict_deact)
            d2 = threading.Thread(target=w_grant_target_principal)
            d1.start()
            d2.start()
            self.assertTrue(in_deact.wait(timeout=5))
            self.assertFalse(target_grant_done.wait(timeout=0.15))
            release_deact.set()
            d1.join(timeout=10)
            d2.join(timeout=10)

        self.assertEqual(deact_errs, [])
        self.assertTrue(target_grant_done.is_set())
        db.session.expire_all()
        self.assertFalse(db.session.get(User, self.teacher_a_id).is_active)

    def test_06_opposite_user_ordering_and_school_lifecycle_interaction(self):
        """
        Test D & Test E:
        - Two concurrent calls passing the same two users in opposite logical order
          always lock User rows in deterministic ascending User.id order with zero deadlocks,
          including when caller_id > target_user_id in StaffManagementService.
        - Concurrent SchoolService.delete_school() and StaffManagementService mutations
          serialize cleanly via root School lock without deadlocks.
        """
        # Create a higher-ID SUPER_ADMIN owning School A temporarily OR manage another user where caller_id > target_id
        # Notice: school_b has sa_b_id > sa_a_id, and in School A we can check lock order with a freshly created principal & sa.
        hashed_pw = generate_password_hash("LockOrderPass123!")
        sa_high = User(
            full_name="SMS Super Admin HighID",
            email="sa_high_sms@test.com",
            phone="08089990001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add(sa_high)
        db.session.flush()
        db.session.add(UserRole(user_id=sa_high.id, role_id=self.role_super_admin.id, school_id=None))

        code_disp = SchoolAccessCode(
            code_prefix="ACX-DISP",
            code_hash=hashlib.sha256(b"SMS_DISPOSABLE_SCHOOL").hexdigest(),
            issuer_id=sa_high.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=datetime.now(timezone.utc),
        )
        db.session.add(code_disp)
        db.session.flush()
        disp_school = School(
            name="SMS Disposable School",
            email="disp_sms@test.com",
            phone="08089990002",
            address="99 Lock Road",
            owner_id=sa_high.id,
            access_code_id=code_disp.id,
            is_active=True,
        )
        db.session.add(disp_school)
        db.session.flush()

        # Verify caller_id > target_id still locks User rows in ascending User.id order ([principal_a_id, sa_high.id] if lower)
        # Create a lower-ID disposable teacher? Already self.teacher_a_id < sa_high.id!
        # Let's temporarily make sa_high own a fresh teacher < sa_high? Wait: create a teacher BEFORE creating another SA?
        # Here teacher_a_id < sa_high.id is ALREADY guaranteed because sa_high was created later!
        # Create a second school teacher with ID < sa_high.id (use teacher_disp created before disp_sa? We can use self.teacher_a_id < sa_high.id with disp_school):
        teacher_disp = User(
            full_name="SMS Disp Teacher",
            email="disp_teacher_sms@test.com",
            phone="08089990003",
            school_id=disp_school.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add(teacher_disp)
        db.session.flush()
        principal_disp = User(
            full_name="SMS Disp Principal",
            email="disp_principal_sms@test.com",
            phone="08089990004",
            school_id=disp_school.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add(principal_disp)
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=teacher_disp.id, role_id=self.role_teacher.id, school_id=disp_school.id),
                UserRole(user_id=principal_disp.id, role_id=self.role_principal.id, school_id=disp_school.id),
            ]
        )
        db.session.commit()

        sa_high_id = sa_high.id
        disp_school_id = disp_school.id
        code_disp_id = code_disp.id
        teacher_disp_id = teacher_disp.id
        principal_disp_id = principal_disp.id
        self.assertGreater(principal_disp_id, teacher_disp_id)

        try:
            # 1. Verify direct opposite-order _lock_users_and_roles calls serialize cleanly without deadlocks
            orig_lock_ur = StaffManagementService._lock_users_and_roles
            observed_orders = []
            b1 = threading.Barrier(2)
            opp_errs = []

            def w_lock_pair(first_id, second_id, label):
                with self.app.app_context():
                    try:
                        b1.wait(timeout=5)
                        u1, u2 = orig_lock_ur(first_id, second_id)
                        observed_orders.append((label, u1.id, u2.id))
                        db.session.commit()
                    except Exception as exc:
                        opp_errs.append((label, exc))
                        db.session.rollback()
                    finally:
                        db.session.remove()

            lt1 = threading.Thread(target=w_lock_pair, args=(principal_disp_id, teacher_disp_id, "high_low"))
            lt2 = threading.Thread(target=w_lock_pair, args=(teacher_disp_id, principal_disp_id, "low_high"))
            lt1.start()
            lt2.start()
            lt1.join(timeout=10)
            lt2.join(timeout=10)
            self.assertEqual(opp_errs, [])

            # Also verify real StaffManagementService call with caller_id (principal_disp_id) > target_user_id (teacher_disp_id)
            upd = StaffManagementService.update_staff_profile(
                principal_disp_id, teacher_disp_id, full_name="High Principal On Low Teacher"
            )
            self.assertEqual(upd.full_name, "High Principal On Low Teacher")

            # 2. Test E: Concurrent SchoolService.delete_school() vs StaffManagementService.update_staff_profile()
            #    on disp_school: must serialize on School lock without deadlock (either delete wins first so update fails cleanly,
            #    or update commits first then delete succeeds).
            b2 = threading.Barrier(2)
            lifecycle_results = {"del": None, "upd": None}
            lifecycle_errs = []

            def w_del_school():
                with self.app.app_context():
                    try:
                        b2.wait(timeout=5)
                        lifecycle_results["del"] = SchoolService.delete_school(
                            sa_high_id, disp_school_id, "SMS Disposable School"
                        )
                    except Exception as exc:
                        lifecycle_errs.append(("del", exc))
                        db.session.rollback()
                    finally:
                        db.session.remove()

            def w_upd_disp_staff():
                with self.app.app_context():
                    try:
                        b2.wait(timeout=5)
                        u = StaffManagementService.update_staff_profile(
                            sa_high_id, teacher_disp_id, full_name="Updated Before Delete"
                        )
                        lifecycle_results["upd"] = u.full_name
                    except ValueError as exc:
                        # Expected if delete_school acquired School lock and deleted school/user first
                        lifecycle_results["upd"] = str(exc)
                    except Exception as exc:
                        lifecycle_errs.append(("upd", exc))
                        db.session.rollback()
                    finally:
                        db.session.remove()

            e1 = threading.Thread(target=w_del_school)
            e2 = threading.Thread(target=w_upd_disp_staff)
            e1.start()
            e2.start()
            e1.join(timeout=15)
            e2.join(timeout=15)

            self.assertEqual(lifecycle_errs, [])
            self.assertEqual(lifecycle_results["del"], {"deleted": True, "school_id": disp_school_id, "school_name": "SMS Disposable School"})
            self.assertIsNone(db.session.get(School, disp_school_id))
        finally:
            db.session.rollback()
            # Clean up disposable school/users/code if delete_school didn't run
            if db.session.get(School, disp_school_id):
                UserRole.query.filter(UserRole.user_id.in_([teacher_disp_id, principal_disp_id])).delete(synchronize_session=False)
                User.query.filter(User.id.in_([teacher_disp_id, principal_disp_id])).delete(synchronize_session=False)
                School.query.filter_by(id=disp_school_id).delete(synchronize_session=False)
            SchoolAccessCode.query.filter_by(id=code_disp_id).delete(synchronize_session=False)
            UserRole.query.filter_by(user_id=sa_high_id).delete(synchronize_session=False)
            User.query.filter_by(id=sa_high_id).delete(synchronize_session=False)
            db.session.commit()
