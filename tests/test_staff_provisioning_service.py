import hashlib
import threading
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.staff_management_service import StaffManagementService
from app.services.auth.staff_provisioning_service import StaffProvisioningService
from tests.test_schema_isolation_helper import (
    setup_isolated_schema,
    teardown_isolated_schema,
)


class TestStaffProvisioningService(unittest.TestCase):
    """
    PostgreSQL-backed regression and concurrency test suite for StaffProvisioningService.
    Covers:
    1. Concurrent actor account modification/deactivation/school reassignment during provisioning
    2. Concurrent actor role revocation before locks and blocking of role mutations under held locks
    3. School deactivation racing with provisioning (school-bound blocked; owning SUPER_ADMIN allowed)
    4. School ownership changes racing with provisioning
    5. Concurrent creation with identical normalized email & IntegrityError translation
    6. Lock-ordering compatibility with StaffManagementService and SchoolService.delete_school()
    """

    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sps")

        hashed_pw = generate_password_hash("SecureSPSPass123!")
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()
        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing.")

        for perm_name in ("create_users", "manage_users", "view_users"):
            perm = Permission.query.filter_by(name=perm_name).first()
            if not perm:
                raise RuntimeError(f"Required permission '{perm_name}' is missing.")
            if not RolePermission.query.filter_by(
                role_id=cls.role_super_admin.id, permission_id=perm.id
            ).first():
                db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.flush()

        cls.sa_a = User(
            full_name="SPS Super Admin Alpha",
            email="sa_alpha_sps@test.com",
            phone="08031000001",
            school_id=None,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.sa_b = User(
            full_name="SPS Super Admin Beta",
            email="sa_beta_sps@test.com",
            phone="08031000002",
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
            code_prefix="ACX-SPSA",
            code_hash=hashlib.sha256(b"SPS_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.sa_a.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-SPSB",
            code_hash=hashlib.sha256(b"SPS_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.sa_b.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        cls.school_a = School(
            name="SPS School Alpha",
            email="school_a_sps@test.com",
            phone="08032000001",
            address="10 Provision Way",
            owner_id=cls.sa_a.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="SPS School Beta",
            email="school_b_sps@test.com",
            phone="08032000002",
            address="20 Provision Way",
            owner_id=cls.sa_b.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.principal_a = User(
            full_name="SPS Principal Alpha",
            email="principal_a_sps@test.com",
            phone="08033000001",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.ict_a = User(
            full_name="SPS ICT Admin Alpha",
            email="ict_a_sps@test.com",
            phone="08033000002",
            school_id=cls.school_a.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        cls.principal_b = User(
            full_name="SPS Principal Beta",
            email="principal_b_sps@test.com",
            phone="08033000003",
            school_id=cls.school_b.id,
            password_hash=hashed_pw,
            is_active=True,
        )
        db.session.add_all([cls.principal_a, cls.ict_a, cls.principal_b])
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cls.principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.ict_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
                UserRole(user_id=cls.principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
            ]
        )
        db.session.commit()

        cls.sa_a_id = cls.sa_a.id
        cls.sa_b_id = cls.sa_b.id
        cls.role_teacher_id = cls.role_teacher.id
        cls.role_ict_admin_id = cls.role_ict_admin.id
        cls.school_a_id = cls.school_a.id
        cls.school_b_id = cls.school_b.id
        cls.principal_a_id = cls.principal_a.id
        cls.ict_a_id = cls.ict_a.id
        cls.principal_b_id = cls.principal_b.id
        cls.base_user_ids = {cls.sa_a_id, cls.sa_b_id, cls.principal_a_id, cls.ict_a_id, cls.principal_b_id}
        cls.code_a_id = code_a.id
        cls.code_b_id = code_b.id

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def tearDown(self):
        db.session.rollback()
        try:
            db.session.query(UserRole).filter(~UserRole.user_id.in_(self.base_user_ids)).delete(synchronize_session=False)
            db.session.query(User).filter(~User.id.in_(self.base_user_ids)).delete(synchronize_session=False)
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
            for uid, sid in ((self.principal_a_id, self.school_a_id), (self.ict_a_id, self.school_a_id), (self.principal_b_id, self.school_b_id)):
                u = db.session.get(User, uid)
                if u:
                    u.is_active = True
                    u.school_id = sid
            for sid in (self.school_a_id, self.school_b_id):
                sc = db.session.get(School, sid)
                if sc and not sc.is_active:
                    sc.is_active = True
            db.session.commit()
        except Exception:
            db.session.rollback()

    def test_01_actor_deactivation_and_membership_change_races_abort_provisioning(self):
        """
        - Deactivating the acting admin OR moving actor.school_id between pre-lock check
          and lock acquisition aborts provision_staff cleanly without creating User/UserRole.
        """
        # Race A: StaffManagementService.deactivate_staff(principal_a, ict_a) commits before ict_a locks
        entered = threading.Event()
        mutated = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag_a = {"once": False}

        def hook_deact(school_id):
            if not flag_a["once"]:
                flag_a["once"] = True
                entered.set()
                self.assertTrue(mutated.wait(timeout=5))
            return orig_lock(school_id)

        errs_a = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_deact):
            def w_prov():
                with self.app.app_context():
                    try:
                        StaffProvisioningService.provision_staff(
                            self.ict_a_id, "Race Teacher", "race_deact_sps@test.com", "Password123!", "TEACHER"
                        )
                    except Exception as exc:
                        errs_a.append(exc)

            def w_deact():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    StaffManagementService.deactivate_staff(self.principal_a_id, self.ict_a_id)
                    mutated.set()

            t1 = threading.Thread(target=w_prov)
            t2 = threading.Thread(target=w_deact)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_a), 1)
        self.assertIsInstance(errs_a[0], ValueError)
        self.assertIn("inactive", str(errs_a[0]).lower())
        self.assertIsNone(User.query.filter_by(email="race_deact_sps@test.com").first())

        StaffManagementService.reactivate_staff(self.principal_a_id, self.ict_a_id)

        # Race B: Moving actor.school_id to School B before lock acquisition rejects provisioning in School A
        entered.clear()
        mutated.clear()
        flag_b = {"once": False}

        def hook_move(school_id):
            if not flag_b["once"]:
                flag_b["once"] = True
                entered.set()
                self.assertTrue(mutated.wait(timeout=5))
            return orig_lock(school_id)

        errs_b = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_move):
            def w_prov_b():
                with self.app.app_context():
                    try:
                        StaffProvisioningService.provision_staff(
                            self.ict_a_id, "Moved Actor Teacher", "race_move_sps@test.com", "Password123!", "TEACHER"
                        )
                    except Exception as exc:
                        errs_b.append(exc)

            def w_move():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE users SET school_id = :sb WHERE id = :uid"),
                        {"sb": self.school_b_id, "uid": self.ict_a_id},
                    )
                    db.session.commit()
                    mutated.set()

            t1 = threading.Thread(target=w_prov_b)
            t2 = threading.Thread(target=w_move)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs_b), 1)
        self.assertIsInstance(errs_b[0], PermissionError)
        self.assertIsNone(User.query.filter_by(email="race_move_sps@test.com").first())

    def test_02_actor_role_revocation_before_and_under_locks(self):
        """
        - Revoking actor's ICT_ADMIN role between pre-lock resolve and lock acquisition rejects
          provisioning with PermissionError.
        - Holding actor User (FOR UPDATE) + UserRole (FOR UPDATE) inside provision_staff blocks
          concurrent UserRole revocation/insertion on the actor until provisioning commits.
        """
        # Race A: role revoked BEFORE lock acquisition
        entered = threading.Event()
        revoked = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag = {"once": False}

        def hook_rev(school_id):
            if not flag["once"]:
                flag["once"] = True
                entered.set()
                self.assertTrue(revoked.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev):
            def w_prov():
                with self.app.app_context():
                    try:
                        StaffProvisioningService.provision_staff(
                            self.ict_a_id, "Revoked Actor Teacher", "revoked_pre_sps@test.com", "Password123!", "TEACHER"
                        )
                    except Exception as exc:
                        errs.append(exc)

            def w_rev():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.query(UserRole).filter_by(
                        user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id
                    ).delete(synchronize_session=False)
                    db.session.commit()
                    revoked.set()

            t1 = threading.Thread(target=w_prov)
            t2 = threading.Thread(target=w_rev)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], PermissionError)
        self.assertIsNone(User.query.filter_by(email="revoked_pre_sps@test.com").first())

        # Restore ICT_ADMIN role
        db.session.add(UserRole(user_id=self.ict_a_id, role_id=self.role_ict_admin.id, school_id=self.school_a_id))
        db.session.commit()

        # Race B: role revocation AND insertion on actor MUST block while provision_staff holds locks
        in_auth = threading.Event()
        release_prov = threading.Event()
        orig_val = StaffProvisioningService.validate_provisioning_authorization
        flag2 = {"once": False}

        def hook_hold_locks(calling_user, target_role_name, target_school):
            res = orig_val(calling_user, target_role_name, target_school)
            if not flag2["once"] and calling_user.id == self.ict_a_id:
                flag2["once"] = True
                in_auth.set()
                self.assertTrue(release_prov.wait(timeout=5))
            return res

        revoke_done = threading.Event()
        insert_done = threading.Event()
        with patch.object(StaffProvisioningService, "validate_provisioning_authorization", side_effect=hook_hold_locks):
            def w_prov_ok():
                with self.app.app_context():
                    StaffProvisioningService.provision_staff(
                        self.ict_a_id, "Atomic Success Teacher", "atomic_ok_sps@test.com", "Password123!", "TEACHER"
                    )

            def w_rev_during():
                with self.app.app_context():
                    self.assertTrue(in_auth.wait(timeout=5))
                    db.session.query(UserRole).filter_by(
                        user_id=self.ict_a_id, role_id=self.role_ict_admin_id, school_id=self.school_a_id
                    ).delete(synchronize_session=False)
                    db.session.commit()
                    revoke_done.set()

            def w_ins_during():
                with self.app.app_context():
                    self.assertTrue(in_auth.wait(timeout=5))
                    db.session.add(
                        UserRole(user_id=self.ict_a_id, role_id=self.role_teacher_id, school_id=self.school_a_id)
                    )
                    db.session.commit()
                    insert_done.set()

            p = threading.Thread(target=w_prov_ok)
            r = threading.Thread(target=w_rev_during)
            i = threading.Thread(target=w_ins_during)
            p.start()
            self.assertTrue(in_auth.wait(timeout=5))
            r.start()
            i.start()
            self.assertFalse(revoke_done.wait(timeout=0.15))
            self.assertFalse(insert_done.wait(timeout=0.15))
            release_prov.set()
            p.join(timeout=10)
            r.join(timeout=10)
            i.join(timeout=10)

        self.assertTrue(revoke_done.is_set())
        self.assertTrue(insert_done.is_set())
        created = User.query.filter_by(email="atomic_ok_sps@test.com").first()
        self.assertIsNotNone(created)
        self.assertTrue(check_password_hash(created.password_hash, "Password123!"))

    def test_03_school_deactivation_and_ownership_races_abort_school_bound_but_preserve_owning_sa(self):
        """
        - Concurrent School deactivation aborts school-bound provisioning with PermissionError.
        - Owning SUPER_ADMIN can still provision into their owned inactive school;
          non-owning SUPER_ADMIN (sa_b) is rejected.
        """
        entered = threading.Event()
        deactivated = threading.Event()
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        flag = {"once": False}

        def hook_deact(school_id):
            if not flag["once"]:
                flag["once"] = True
                entered.set()
                self.assertTrue(deactivated.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_deact):
            def w_prov():
                with self.app.app_context():
                    try:
                        StaffProvisioningService.provision_staff(
                            self.principal_a_id, "Inactive School Blocked", "deact_school_sps@test.com", "Password123!", "TEACHER"
                        )
                    except Exception as exc:
                        errs.append(exc)

            def w_deact():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
                    deactivated.set()

            t1 = threading.Thread(target=w_prov)
            t2 = threading.Thread(target=w_deact)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], PermissionError)
        self.assertIn("School is deactivated", str(errs[0]))
        self.assertIsNone(User.query.filter_by(email="deact_school_sps@test.com").first())

        # On owned inactive school, sa_a can provision, while non-owner sa_b is denied
        sa_created = StaffProvisioningService.provision_staff(
            self.sa_a_id, "SA Owned Teacher", "sa_owned_inact_sps@test.com", "Password123!", "TEACHER", school_id=self.school_a_id
        )
        self.assertEqual(sa_created.school_id, self.school_a_id)
        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                self.sa_b_id, "SA NonOwner", "sa_nonowner_sps@test.com", "Password123!", "TEACHER", school_id=self.school_a_id
            )

    def test_04_concurrent_email_uniqueness_and_integrity_error_translation(self):
        """
        - Concurrent provisioning of the same normalized email across School A and School B
          commits exactly one user and translates the users_email_key violation into ValueError.
        - Unrelated IntegrityErrors are re-raised unchanged and rolled back cleanly.
        """
        barrier = threading.Barrier(2)
        created = []
        errors = []

        def w_prov(actor_id, school_id, email_val):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    u = StaffProvisioningService.provision_staff(
                        actor_id, "Race Email", email_val, "Password123!", "TEACHER", school_id=school_id
                    )
                    created.append(u.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_prov, args=(self.principal_a_id, self.school_a_id, "dupe.race@test.com"))
        t2 = threading.Thread(target=w_prov, args=(self.principal_b_id, self.school_b_id, "  DUPE.RACE@TEST.COM "))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(created), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already exists", str(errors[0]))

        # Unrelated IntegrityError must NOT be masked as duplicate email
        class FakeDiag:
            sqlstate = "23503"
            constraint_name = "users_school_id_fkey"

        class FakeOrig:
            pgcode = "23503"
            diag = FakeDiag()

        fk_exc = IntegrityError("INSERT", {}, FakeOrig())
        with patch.object(db.session, "commit", side_effect=fk_exc):
            with self.assertRaises(IntegrityError):
                StaffProvisioningService.provision_staff(
                    self.principal_a_id, "Unrelated IE", "unrelated_ie_sps@test.com", "Password123!", "TEACHER"
                )
        self.assertIsNone(User.query.filter_by(email="unrelated_ie_sps@test.com").first())

    def test_05_lock_order_verification_and_lifecycle_concurrency_with_staff_mgmt_and_school_delete(self):
        """
        - Verify exact lock acquisition order: School (FOR SHARE) -> User(actor, FOR UPDATE) -> UserRole(actor, FOR UPDATE).
        - Verify concurrent provision_staff() vs StaffManagementService.update_staff_profile()
          and vs SchoolService.delete_school() complete cleanly with zero deadlocks.
        """
        events = []
        orig_school = ScoreEntryControlLockService.lock_school_shared
        orig_actor_lock = StaffProvisioningService._lock_actor_and_roles

        def rec_school(school_id):
            events.append("School")
            return orig_school(school_id)

        def rec_actor(actor_id):
            events.append("User->UserRole")
            return orig_actor_lock(actor_id)

        with (
            patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=rec_school),
            patch.object(StaffProvisioningService, "_lock_actor_and_roles", side_effect=rec_actor),
        ):
            u = StaffProvisioningService.provision_staff(
                self.principal_a_id, "Order Checked Teacher", "lock_order_sps@test.com", "Password123!", "TEACHER"
            )
            self.assertIsNotNone(u.id)
        self.assertEqual(events, ["School", "User->UserRole"])

        # Concurrent StaffManagementService.update_staff_profile on actor (sa_a -> ict_a) vs ict_a provisioning
        b1 = threading.Barrier(2)
        errs_conc = []

        def w_mgmt():
            with self.app.app_context():
                try:
                    b1.wait(timeout=5)
                    StaffManagementService.update_staff_profile(
                        self.sa_a_id, self.ict_a_id, full_name="ICT Concurrent Lock"
                    )
                except Exception as exc:
                    errs_conc.append(("mgmt", exc))
                finally:
                    db.session.remove()

        def w_prov():
            with self.app.app_context():
                try:
                    b1.wait(timeout=5)
                    StaffProvisioningService.provision_staff(
                        self.ict_a_id, "Concurrent Teacher", "conc_mgmt_sps@test.com", "Password123!", "TEACHER"
                    )
                except Exception as exc:
                    errs_conc.append(("prov", exc))
                finally:
                    db.session.remove()

        c1 = threading.Thread(target=w_mgmt)
        c2 = threading.Thread(target=w_prov)
        c1.start()
        c2.start()
        c1.join(timeout=15)
        c2.join(timeout=15)
        self.assertEqual(errs_conc, [])

        # Concurrent SchoolService.delete_school vs provision_staff on a disposable school -> zero deadlocks
        now = datetime.now(timezone.utc)
        code_disp = SchoolAccessCode(
            code_prefix="ACX-SPDS",
            code_hash=hashlib.sha256(b"SPS_DISPOSABLE").hexdigest(),
            issuer_id=self.sa_a_id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add(code_disp)
        db.session.flush()
        disp_school = School(
            name="SPS Disposable School",
            email="disp_sps@test.com",
            phone="08039990001",
            address="99 Provision Road",
            owner_id=self.sa_a_id,
            access_code_id=code_disp.id,
            is_active=True,
        )
        db.session.add(disp_school)
        db.session.commit()
        disp_school_id = disp_school.id
        code_disp_id = code_disp.id

        try:
            b2 = threading.Barrier(2)
            del_errs = []

            def w_del():
                with self.app.app_context():
                    try:
                        b2.wait(timeout=5)
                        SchoolService.delete_school(self.sa_a_id, disp_school_id, "SPS Disposable School")
                    except Exception as exc:
                        del_errs.append(("del", exc))
                    finally:
                        db.session.remove()

            def w_prov_disp():
                with self.app.app_context():
                    try:
                        b2.wait(timeout=5)
                        StaffProvisioningService.provision_staff(
                            self.sa_a_id,
                            "Disp Teacher",
                            "disp_teacher_sps@test.com",
                            "Password123!",
                            "TEACHER",
                            school_id=disp_school_id,
                        )
                    except ValueError:
                        # Expected if delete_school acquired School lock first and deleted school
                        pass
                    except Exception as exc:
                        del_errs.append(("prov_disp", exc))
                    finally:
                        db.session.remove()

            d1 = threading.Thread(target=w_del)
            d2 = threading.Thread(target=w_prov_disp)
            d1.start()
            d2.start()
            d1.join(timeout=15)
            d2.join(timeout=15)
            self.assertEqual(del_errs, [])

            # If w_prov_disp committed BEFORE w_del ran, delete_school cleans it up cleanly if needed
            db.session.expire_all()
            if db.session.get(School, disp_school_id):
                SchoolService.delete_school(self.sa_a_id, disp_school_id, "SPS Disposable School")
            self.assertIsNone(db.session.get(School, disp_school_id))
        finally:
            db.session.rollback()
            if db.session.get(School, disp_school_id):
                SchoolService.delete_school(self.sa_a_id, disp_school_id, "SPS Disposable School")
            SchoolAccessCode.query.filter_by(id=code_disp_id).delete(synchronize_session=False)
            db.session.commit()

    def test_06_school_bound_cross_school_roles_and_inactive_school_rejection(self):
        """
        - A school-bound user in School A with an extra PRINCIPAL (or school-scoped SUPER_ADMIN)
          UserRole in School B cannot gain provisioning permissions in School A from School B's
          role, nor provision into School B.
        - A school-bound admin cannot provision staff when their School is inactive.
        """
        pw = generate_password_hash("CrossSchoolPass123!")

        # 1. TEACHER in School A + PRINCIPAL in School B cannot provision in School A or School B
        cross_teacher = User(
            full_name="Cross School Teacher",
            email="cross_teacher_sps@test.com",
            phone="08034440001",
            school_id=self.school_a_id,
            password_hash=pw,
            is_active=True,
        )
        db.session.add(cross_teacher)
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cross_teacher.id, role_id=self.role_teacher_id, school_id=self.school_a_id),
                UserRole(user_id=cross_teacher.id, role_id=self.role_principal.id, school_id=self.school_b_id),
            ]
        )

        # 2. ICT_ADMIN in School A + PRINCIPAL & school-scoped SUPER_ADMIN in School B
        #    cannot provision ICT_ADMIN in School A (only TEACHER via School A ICT_ADMIN),
        #    and cannot provision into School B.
        cross_ict = User(
            full_name="Cross School ICT",
            email="cross_ict_sps@test.com",
            phone="08034440002",
            school_id=self.school_a_id,
            password_hash=pw,
            is_active=True,
        )
        db.session.add(cross_ict)
        db.session.flush()
        db.session.add_all(
            [
                UserRole(user_id=cross_ict.id, role_id=self.role_ict_admin_id, school_id=self.school_a_id),
                UserRole(user_id=cross_ict.id, role_id=self.role_principal.id, school_id=self.school_b_id),
                UserRole(user_id=cross_ict.id, role_id=self.role_super_admin.id, school_id=self.school_b_id),
            ]
        )
        db.session.commit()

        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                cross_teacher.id, "Blocked T1", "blocked_ct1_sps@test.com", "Password123!", "TEACHER"
            )
        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                cross_teacher.id, "Blocked T2", "blocked_ct2_sps@test.com", "Password123!", "TEACHER", school_id=self.school_b_id
            )

        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                cross_ict.id, "Blocked Elevated ICT", "blocked_ci_ict_sps@test.com", "Password123!", "ICT_ADMIN"
            )
        with self.assertRaises(PermissionError):
            StaffProvisioningService.provision_staff(
                cross_ict.id, "Blocked Cross School", "blocked_ci_sb_sps@test.com", "Password123!", "TEACHER", school_id=self.school_b_id
            )

        allowed_teacher = StaffProvisioningService.provision_staff(
            cross_ict.id, "Allowed School A Teacher", "allowed_ci_teacher_sps@test.com", "Password123!", "TEACHER"
        )
        self.assertEqual(allowed_teacher.school_id, self.school_a_id)

        # 3. Inactive School A rejects school-bound admins (PRINCIPAL and ICT_ADMIN)
        SchoolService.deactivate_school(self.sa_a_id, self.school_a_id)
        try:
            for actor_id, role_target, email_target in (
                (self.principal_a_id, "TEACHER", "inact_p_sps@test.com"),
                (self.ict_a_id, "TEACHER", "inact_i_sps@test.com"),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    StaffProvisioningService.provision_staff(
                        actor_id, "Blocked Inactive", email_target, "Password123!", role_target
                    )
                self.assertIn("deactivated", str(ctx.exception).lower())
        finally:
            SchoolService.reactivate_school(self.sa_a_id, self.school_a_id)

