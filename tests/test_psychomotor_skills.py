import hashlib
import threading
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from tests.test_schema_isolation_helper import setup_isolated_schema, teardown_isolated_schema
import unittest
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.permission import Permission
from app.models.psychomotor_skill import PsychomotorSkill
from app.models.result_grading_band import ResultGradingBand
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_access_code import SchoolAccessCode
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.user import User
from app.models.user_role import UserRole
from app.services.academic.school_service import SchoolService
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.auth_service import AuthService
from app.services.auth.staff_management_service import StaffManagementService
from app.services.result.psychomotor_skill_service import PsychomotorSkillService
from app.services.result.result_configuration_service import ResultConfigurationService


class TestPsychomotorSkillAuthorization(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_psychomotor")

        cls.test_password = "SecurePassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([cls.role_super_admin, cls.role_principal, cls.role_ict_admin, cls.role_teacher]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure manage_psychomotor_skills permission exists (dynamically for test if migration not yet applied)
        cls.perm_manage = Permission.query.filter_by(name="manage_psychomotor_skills").first()
        cls.created_perm = False
        if not cls.perm_manage:
            cls.perm_manage = Permission(
                name="manage_psychomotor_skills",
                description="Create, update, and manage the school's psychomotor skill catalog.",
            )
            db.session.add(cls.perm_manage)
            db.session.flush()
            cls.created_perm = True

        cls.created_rp_ids = []
        for role in [cls.role_principal, cls.role_ict_admin]:
            rp = RolePermission.query.filter_by(role_id=role.id, permission_id=cls.perm_manage.id).first()
            if not rp:
                rp = RolePermission(role_id=role.id, permission_id=cls.perm_manage.id)
                db.session.add(rp)
                db.session.flush()
                cls.created_rp_ids.append(rp.id)

        # Verify enter_psychomotor_scores exists and is assigned to TEACHER
        cls.perm_enter = Permission.query.filter_by(name="enter_psychomotor_scores").first()
        if not cls.perm_enter:
            raise RuntimeError("Required permission 'enter_psychomotor_scores' is missing from database.")
        rp_teacher = RolePermission.query.filter_by(role_id=cls.role_teacher.id, permission_id=cls.perm_enter.id).first()
        if not rp_teacher:
            rp_t = RolePermission(role_id=cls.role_teacher.id, permission_id=cls.perm_enter.id)
            db.session.add(rp_t)
            db.session.flush()
            cls.created_rp_ids.append(rp_t.id)

        cls.created_user_ids = []

        # SUPER_ADMIN (owner for test schools)
        cls.user_super_admin = User(
            full_name="Psy Super Admin",
            email="superadmin_psy@test.com",
            phone="08099990001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_other_super_admin = User(
            full_name="Psy Other Super Admin",
            email="other_superadmin_psy@test.com",
            phone="08099990099",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_admin, cls.user_other_super_admin])
        db.session.flush()
        cls.created_user_ids.extend([cls.user_super_admin.id, cls.user_other_super_admin.id])
        db.session.add_all(
            [
                UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
                UserRole(user_id=cls.user_other_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            ]
        )

        now = datetime.now(timezone.utc)
        code_a = SchoolAccessCode(
            code_prefix="ACX-PSYA",
            code_hash=hashlib.sha256(b"PSY_SCHOOL_A_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        code_b = SchoolAccessCode(
            code_prefix="ACX-PSYB",
            code_hash=hashlib.sha256(b"PSY_SCHOOL_B_CODE").hexdigest(),
            issuer_id=cls.user_super_admin.id,
            status=SchoolAccessCode.STATUS_REDEEMED,
            redeemed_at=now,
        )
        db.session.add_all([code_a, code_b])
        db.session.flush()

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Psychomotor Test School A",
            email="psy_school_a@test.com",
            phone="08091111111",
            address="1 School A Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_a.id,
            is_active=True,
        )
        cls.school_b = School(
            name="Psychomotor Test School B",
            email="psy_school_b@test.com",
            phone="08092222222",
            address="2 School B Way",
            owner_id=cls.user_super_admin.id,
            access_code_id=code_b.id,
            is_active=True,
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create remaining test users

        # PRINCIPAL School A
        cls.user_principal_a = User(
            full_name="Psy Principal School A",
            email="principal_a_psy@test.com",
            phone="08099990002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_a)
        db.session.flush()
        cls.school_a.owner_id = cls.user_super_admin.id
        cls.school_b.owner_id = cls.user_super_admin.id
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_a.id)
        db.session.add(UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id))

        # ICT_ADMIN School A
        cls.user_ict_admin_a = User(
            full_name="Psy ICT Admin School A",
            email="ictadmin_a_psy@test.com",
            phone="08099990003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_ict_admin_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_ict_admin_a.id)
        db.session.add(UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id))

        # TEACHER School A
        cls.user_teacher_a = User(
            full_name="Psy Teacher School A",
            email="teacher_a_psy@test.com",
            phone="08099990004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_teacher_a)
        db.session.flush()
        cls.created_user_ids.append(cls.user_teacher_a.id)
        db.session.add(UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id))

        # PRINCIPAL School B (Cross-school user)
        cls.user_principal_b = User(
            full_name="Psy Principal School B",
            email="principal_b_psy@test.com",
            phone="08099990005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_principal_b)
        db.session.flush()
        cls.created_user_ids.append(cls.user_principal_b.id)
        db.session.add(UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id))

        # Unauthorized user (User with no roles)
        cls.user_unauthorized = User(
            full_name="Psy Unauthorized User",
            email="unauthorized_psy@test.com",
            phone="08099990006",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_unauthorized)
        db.session.flush()
        cls.created_user_ids.append(cls.user_unauthorized.id)

        db.session.commit()

        # Auth tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)
        cls.token_unauthorized = AuthService.create_access_token(user=cls.user_unauthorized)

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    def setUp(self):
        # Clean up any psychomotor skills created during individual tests
        PsychomotorSkill.query.filter(PsychomotorSkill.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)
        db.session.commit()

    # =========================================================================
    # A. Management Authorization Tests
    # =========================================================================

    def test_01_super_admin_can_manage_psychomotor_skills(self):
        """SUPER_ADMIN can create, update, and delete psychomotor skills with explicit school_id."""
        # Create
        res = self.client.post(
            f"/api/academic/psychomotor-skills?school_id={self.school_a.id}",
            headers=self._auth_header(self.token_super_admin),
            json={"name": "Handwriting", "is_active": True},
        )
        self.assertEqual(res.status_code, 201)
        skill_id = res.get_json()["id"]

        # Update
        res_up = self.client.patch(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_super_admin),
            json={"name": "Handwriting & Penmanship"},
        )
        self.assertEqual(res_up.status_code, 200)
        self.assertEqual(res_up.get_json()["name"], "Handwriting & Penmanship")

        # Delete
        res_del = self.client.delete(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_del.status_code, 204)

    def test_02_principal_can_manage_psychomotor_skills(self):
        """PRINCIPAL can create, update, and delete psychomotor skills for own school."""
        # Create
        res = self.client.post(
            "/api/academic/psychomotor-skills",
            headers=self._auth_header(self.token_principal_a),
            json={"name": "Drawing & Painting", "is_active": True},
        )
        self.assertEqual(res.status_code, 201)
        skill_id = res.get_json()["id"]

        # Update
        res_up = self.client.patch(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_principal_a),
            json={"is_active": False},
        )
        self.assertEqual(res_up.status_code, 200)
        self.assertFalse(res_up.get_json()["is_active"])

        # Delete
        res_del = self.client.delete(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_del.status_code, 204)

    def test_03_ict_admin_can_manage_psychomotor_skills(self):
        """ICT_ADMIN can create, update, and delete psychomotor skills for own school."""
        # Create
        res = self.client.post(
            "/api/academic/psychomotor-skills",
            headers=self._auth_header(self.token_ict_admin_a),
            json={"name": "Musical Ability", "is_active": True},
        )
        self.assertEqual(res.status_code, 201)
        skill_id = res.get_json()["id"]

        # Update
        res_up = self.client.patch(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_ict_admin_a),
            json={"name": "Musical Performance"},
        )
        self.assertEqual(res_up.status_code, 200)
        self.assertEqual(res_up.get_json()["name"], "Musical Performance")

        # Delete
        res_del = self.client.delete(
            f"/api/academic/psychomotor-skills/{skill_id}",
            headers=self._auth_header(self.token_ict_admin_a),
        )
        self.assertEqual(res_del.status_code, 204)

    def test_04_teacher_cannot_create_update_or_delete_psychomotor_skills(self):
        """TEACHER is denied create, update, and delete psychomotor skills with 403."""
        # Create attempt
        res_create = self.client.post(
            "/api/academic/psychomotor-skills",
            headers=self._auth_header(self.token_teacher_a),
            json={"name": "Sports & Athletics", "is_active": True},
        )
        self.assertEqual(res_create.status_code, 403)
        self.assertIn("manage psychomotor skills", res_create.get_json()["error"])

        # Create a skill as Principal first to test update/delete denial
        skill = PsychomotorSkillService.create_psychomotor_skill(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            name="Physical Coordination",
            is_active=True,
        )

        # Update attempt by Teacher
        res_update = self.client.patch(
            f"/api/academic/psychomotor-skills/{skill.id}",
            headers=self._auth_header(self.token_teacher_a),
            json={"name": "Hacked Name"},
        )
        self.assertEqual(res_update.status_code, 403)
        self.assertIn("manage psychomotor skills", res_update.get_json()["error"])

        # Delete attempt by Teacher
        res_delete = self.client.delete(
            f"/api/academic/psychomotor-skills/{skill.id}",
            headers=self._auth_header(self.token_teacher_a),
        )
        self.assertEqual(res_delete.status_code, 403)
        self.assertIn("manage psychomotor skills", res_delete.get_json()["error"])

        # Confirm skill was not modified or deleted
        refreshed = db.session.get(PsychomotorSkill, skill.id)
        self.assertIsNotNone(refreshed)
        self.assertEqual(refreshed.name, "Physical Coordination")

    # =========================================================================
    # B. Catalog Read Authorization Tests
    # =========================================================================

    def test_05_principal_and_ict_admin_can_list_skills(self):
        """PRINCIPAL and ICT_ADMIN can list skills including inactive ones."""
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a, self.school_a.id, "Active Skill 1", True)
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a, self.school_a.id, "Inactive Skill 2", False)

        # Principal
        res_p = self.client.get("/api/academic/psychomotor-skills", headers=self._auth_header(self.token_principal_a))
        self.assertEqual(res_p.status_code, 200)
        names_p = [s["name"] for s in res_p.get_json()]
        self.assertIn("Active Skill 1", names_p)
        self.assertIn("Inactive Skill 2", names_p)

        # ICT Admin
        res_ict = self.client.get("/api/academic/psychomotor-skills", headers=self._auth_header(self.token_ict_admin_a))
        self.assertEqual(res_ict.status_code, 200)
        names_ict = [s["name"] for s in res_ict.get_json()]
        self.assertIn("Active Skill 1", names_ict)
        self.assertIn("Inactive Skill 2", names_ict)

    def test_06_teacher_with_enter_psychomotor_scores_can_list_only_active_skills(self):
        """TEACHER with enter_psychomotor_scores can list skills, receiving ONLY active skills."""
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a, self.school_a.id, "Active Skill", True)
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a, self.school_a.id, "Inactive Skill", False)

        # Teacher default listing
        res = self.client.get("/api/academic/psychomotor-skills", headers=self._auth_header(self.token_teacher_a))
        self.assertEqual(res.status_code, 200)
        skills = res.get_json()
        names = [s["name"] for s in skills]

        self.assertIn("Active Skill", names)
        self.assertNotIn("Inactive Skill", names)
        for s in skills:
            self.assertTrue(s["is_active"])

        # Teacher explicitly querying is_active=false must NOT receive inactive skills
        res_inactive = self.client.get("/api/academic/psychomotor-skills?is_active=false", headers=self._auth_header(self.token_teacher_a))
        self.assertEqual(res_inactive.status_code, 200)
        self.assertEqual(res_inactive.get_json(), [])

    def test_07_unauthorized_user_cannot_list_skills(self):
        """User without manage_psychomotor_skills or enter_psychomotor_scores is denied with 403."""
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a, self.school_a.id, "Skill 1", True)

        res = self.client.get("/api/academic/psychomotor-skills", headers=self._auth_header(self.token_unauthorized))
        self.assertEqual(res.status_code, 403)
        self.assertIn("view psychomotor skills", res.get_json()["error"])

    # =========================================================================
    # C. Permission Separation Tests
    # =========================================================================

    def test_08_permission_separation_manage_result_settings_intact(self):
        """Verify that manage_result_settings still protects Result Configuration and was not broken."""
        # Principal (has manage_result_settings) can get result configuration
        config, bands = ResultConfigurationService.get_result_configuration(self.user_principal_a, self.school_a.id)
        # Succeeded without PermissionError

        # Teacher lacks manage_result_settings and is denied on Result Configuration
        with self.assertRaises(PermissionError):
            ResultConfigurationService.get_result_configuration(
                calling_user=self.user_teacher_a,
                school_id=self.school_a.id,
            )

    # =========================================================================
    # D. School Isolation Tests
    # =========================================================================

    def test_09_school_isolation_tenant_cannot_access_other_school(self):
        """Principal B cannot view or modify School A's psychomotor skills."""
        skill_a = PsychomotorSkillService.create_psychomotor_skill(
            self.user_principal_a,
            self.school_a.id,
            "School A Exclusive Skill",
            True,
        )

        # Principal B attempts to list School A's skills via explicit school_id query parameter
        res_list = self.client.get(
            f"/api/academic/psychomotor-skills?school_id={self.school_a.id}",
            headers=self._auth_header(self.token_principal_b),
        )
        self.assertEqual(res_list.status_code, 403)

        # Principal B attempts to update School A's skill
        res_update = self.client.patch(
            f"/api/academic/psychomotor-skills/{skill_a.id}",
            headers=self._auth_header(self.token_principal_b),
            json={"name": "Hacked by School B"},
        )
        self.assertEqual(res_update.status_code, 403)

        # Principal B attempts to delete School A's skill
        res_delete = self.client.delete(
            f"/api/academic/psychomotor-skills/{skill_a.id}",
            headers=self._auth_header(self.token_principal_b),
        )
        self.assertEqual(res_delete.status_code, 403)

    # =========================================================================
    # E. Transactional Revalidation, Concurrency & Error Handling Tests
    # =========================================================================

    def _restore_base_state(self):
        db.session.rollback()
        for uid, sid in (
            (self.user_super_admin.id, None),
            (self.user_other_super_admin.id, None),
            (self.user_principal_a.id, self.school_a.id),
            (self.user_ict_admin_a.id, self.school_a.id),
            (self.user_teacher_a.id, self.school_a.id),
            (self.user_principal_b.id, self.school_b.id),
        ):
            u = db.session.get(User, uid)
            if u:
                u.is_active = True
                u.school_id = sid
        for role_obj, uid, sid in (
            (self.role_ict_admin, self.user_ict_admin_a.id, self.school_a.id),
            (self.role_principal, self.user_principal_a.id, self.school_a.id),
        ):
            if not UserRole.query.filter_by(user_id=uid, role_id=role_obj.id, school_id=sid).first():
                db.session.add(UserRole(user_id=uid, role_id=role_obj.id, school_id=sid))
        db.session.query(UserRole).filter(
            UserRole.user_id == self.user_ict_admin_a.id,
            UserRole.school_id == self.school_b.id,
        ).delete(synchronize_session=False)
        for sid in self.created_school_ids:
            s = db.session.get(School, sid)
            if s:
                s.is_active = True
                s.owner_id = self.user_super_admin.id
        db.session.commit()

    def test_10_actor_deactivation_before_transactional_revalidation(self):
        """Deactivating actor before lock acquisition aborts create, update, and delete cleanly."""
        skill = PsychomotorSkillService.create_psychomotor_skill(
            self.user_principal_a.id, self.school_a.id, "Deactivation Target", True
        )
        orig_lock = ScoreEntryControlLockService.lock_school_shared

        try:
            for op_name, fn in (
                ("create", lambda: PsychomotorSkillService.create_psychomotor_skill(
                    self.user_ict_admin_a.id, self.school_a.id, "Deact Created", True
                )),
                ("update", lambda: PsychomotorSkillService.update_psychomotor_skill(
                    self.user_ict_admin_a.id, skill.id, name="Deact Updated"
                )),
                ("delete", lambda: PsychomotorSkillService.delete_psychomotor_skill(
                    self.user_ict_admin_a.id, skill.id
                )),
            ):
                entered = threading.Event()
                mutated = threading.Event()
                once = {"flag": False}

                def hook_lock(school_id):
                    if not once["flag"]:
                        once["flag"] = True
                        entered.set()
                        self.assertTrue(mutated.wait(timeout=5))
                    return orig_lock(school_id)

                errs = []
                with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_lock):
                    def w_op():
                        with self.app.app_context():
                            try:
                                fn()
                            except Exception as exc:
                                errs.append(exc)
                            finally:
                                db.session.remove()

                    def w_deact():
                        with self.app.app_context():
                            self.assertTrue(entered.wait(timeout=5))
                            StaffManagementService.deactivate_staff(
                                self.user_principal_a.id, self.user_ict_admin_a.id
                            )
                            mutated.set()
                            db.session.remove()

                    t1 = threading.Thread(target=w_op)
                    t2 = threading.Thread(target=w_deact)
                    t1.start()
                    t2.start()
                    t1.join(timeout=10)
                    t2.join(timeout=10)

                self.assertEqual(len(errs), 1, f"Expected failure for {op_name}")
                self.assertIsInstance(errs[0], ValueError)
                self.assertIn("inactive", str(errs[0]).lower())
                StaffManagementService.reactivate_staff(self.user_principal_a.id, self.user_ict_admin_a.id)

            self.assertIsNone(PsychomotorSkill.query.filter_by(name="Deact Created").first())
            self.assertEqual(db.session.get(PsychomotorSkill, skill.id).name, "Deactivation Target")
        finally:
            self._restore_base_state()

    def test_11_concurrent_actor_role_revocation_and_scope_change(self):
        """
        - Role revocation OR role-scope change before lock acquisition rejects mutations with PermissionError.
        - Holding Actor User + UserRole FOR UPDATE locks blocks concurrent UserRole deletion until commit.
        """
        skill = PsychomotorSkillService.create_psychomotor_skill(
            self.user_principal_a.id, self.school_a.id, "Role Race Skill", True
        )
        orig_lock = ScoreEntryControlLockService.lock_school_shared

        try:
            # Case A: Revoke role between pre-lock check and locks
            entered = threading.Event()
            revoked = threading.Event()
            flag_a = {"once": False}

            def hook_rev(school_id):
                if not flag_a["once"]:
                    flag_a["once"] = True
                    entered.set()
                    self.assertTrue(revoked.wait(timeout=5))
                return orig_lock(school_id)

            errs_rev = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_rev):
                def w_create():
                    with self.app.app_context():
                        try:
                            PsychomotorSkillService.create_psychomotor_skill(
                                self.user_ict_admin_a.id, self.school_a.id, "Revoked Skill", True
                            )
                        except Exception as exc:
                            errs_rev.append(exc)
                        finally:
                            db.session.remove()

                def w_revoke():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        UserRole.query.filter_by(
                            user_id=self.user_ict_admin_a.id,
                            role_id=self.role_ict_admin.id,
                            school_id=self.school_a.id,
                        ).delete(synchronize_session=False)
                        db.session.commit()
                        revoked.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_create)
                t2 = threading.Thread(target=w_revoke)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_rev), 1)
            self.assertIsInstance(errs_rev[0], PermissionError)
            self.assertIsNone(PsychomotorSkill.query.filter_by(name="Revoked Skill").first())

            self._restore_base_state()

            # Case B: Re-scope actor's role to School B before locks
            entered.clear()
            rescoped = threading.Event()
            flag_b = {"once": False}

            def hook_scope(school_id):
                if not flag_b["once"]:
                    flag_b["once"] = True
                    entered.set()
                    self.assertTrue(rescoped.wait(timeout=5))
                return orig_lock(school_id)

            errs_scope = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_scope):
                def w_update():
                    with self.app.app_context():
                        try:
                            PsychomotorSkillService.update_psychomotor_skill(
                                self.user_ict_admin_a.id, skill.id, name="Rescoped Update"
                            )
                        except Exception as exc:
                            errs_scope.append(exc)
                        finally:
                            db.session.remove()

                def w_rescope():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        db.session.execute(
                            text("UPDATE user_roles SET school_id = :sb WHERE user_id = :uid AND school_id = :sa"),
                            {"sb": self.school_b.id, "uid": self.user_ict_admin_a.id, "sa": self.school_a.id},
                        )
                        db.session.commit()
                        rescoped.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_update)
                t2 = threading.Thread(target=w_rescope)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs_scope), 1)
            self.assertIsInstance(errs_scope[0], PermissionError)
            self.assertEqual(db.session.get(PsychomotorSkill, skill.id).name, "Role Race Skill")

            self._restore_base_state()

            # Case C: Verify lock acquisition blocks concurrent UserRole deletion while locks held
            in_reval = threading.Event()
            release_create = threading.Event()
            orig_has_perm = PsychomotorSkillService._enforce_school_access
            flag_c = {"once": False}

            def hook_hold(user, school):
                orig_has_perm(user, school)
                if not flag_c["once"] and user.id == self.user_ict_admin_a.id:
                    flag_c["once"] = True
                    in_reval.set()
                    self.assertTrue(release_create.wait(timeout=5))

            del_finished = threading.Event()
            with patch.object(PsychomotorSkillService, "_enforce_school_access", side_effect=hook_hold):
                def w_create_ok():
                    with self.app.app_context():
                        PsychomotorSkillService.create_psychomotor_skill(
                            self.user_ict_admin_a.id, self.school_a.id, "Locked Atomic Skill", True
                        )
                        db.session.remove()

                def w_del_role():
                    with self.app.app_context():
                        self.assertTrue(in_reval.wait(timeout=5))
                        UserRole.query.filter_by(
                            user_id=self.user_ict_admin_a.id,
                            role_id=self.role_ict_admin.id,
                            school_id=self.school_a.id,
                        ).delete(synchronize_session=False)
                        db.session.commit()
                        del_finished.set()
                        db.session.remove()

                p = threading.Thread(target=w_create_ok)
                r = threading.Thread(target=w_del_role)
                p.start()
                self.assertTrue(in_reval.wait(timeout=5))
                r.start()
                self.assertFalse(del_finished.wait(timeout=0.15))
                release_create.set()
                p.join(timeout=10)
                r.join(timeout=10)

            self.assertTrue(del_finished.is_set())
            self.assertIsNotNone(PsychomotorSkill.query.filter_by(name="Locked Atomic Skill").first())
        finally:
            self._restore_base_state()

    def test_12_school_deactivation_and_ownership_change_races(self):
        """
        - Concurrent school deactivation rejects school-bound admins cleanly with PermissionError.
        - Owning SUPER_ADMIN retains access to owned inactive school;
          non-owning SUPER_ADMIN or SUPER_ADMIN after ownership change is denied.
        """
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        entered = threading.Event()
        deactivated = threading.Event()
        once = {"flag": False}

        def hook_deact(school_id):
            if not once["flag"]:
                once["flag"] = True
                entered.set()
                self.assertTrue(deactivated.wait(timeout=5))
            return orig_lock(school_id)

        try:
            errs = []
            with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_deact):
                def w_create():
                    with self.app.app_context():
                        try:
                            PsychomotorSkillService.create_psychomotor_skill(
                                self.user_principal_a.id, self.school_a.id, "Blocked Inactive Skill", True
                            )
                        except Exception as exc:
                            errs.append(exc)
                        finally:
                            db.session.remove()

                def w_deact():
                    with self.app.app_context():
                        self.assertTrue(entered.wait(timeout=5))
                        SchoolService.deactivate_school(self.user_super_admin.id, self.school_a.id)
                        deactivated.set()
                        db.session.remove()

                t1 = threading.Thread(target=w_create)
                t2 = threading.Thread(target=w_deact)
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            self.assertEqual(len(errs), 1)
            self.assertIsInstance(errs[0], PermissionError)
            self.assertIn("deactivated", str(errs[0]).lower())

            # Owning SUPER_ADMIN succeeds even when school is inactive
            sa_skill = PsychomotorSkillService.create_psychomotor_skill(
                self.user_super_admin.id, self.school_a.id, "SA Inactive School Skill", True
            )
            self.assertEqual(sa_skill.school_id, self.school_a.id)

            # Non-owning SUPER_ADMIN is denied
            with self.assertRaises(PermissionError):
                PsychomotorSkillService.update_psychomotor_skill(
                    self.user_other_super_admin.id, sa_skill.id, name="Other SA"
                )

            # Ownership transfer race aborts original SUPER_ADMIN
            code_xfer = SchoolAccessCode(
                code_prefix="ACX-PSYX",
                code_hash=hashlib.sha256(b"PSY_XFER_CODE").hexdigest(),
                issuer_id=self.user_other_super_admin.id,
                status=SchoolAccessCode.STATUS_REDEEMED,
                redeemed_at=datetime.now(timezone.utc),
            )
            db.session.add(code_xfer)
            db.session.commit()
            code_a_orig_id = self.school_a.access_code_id
            code_xfer_id = code_xfer.id

            entered2 = threading.Event()
            transferred = threading.Event()
            once2 = {"flag": False}

            def hook_owner(school_id):
                if not once2["flag"]:
                    once2["flag"] = True
                    entered2.set()
                    self.assertTrue(transferred.wait(timeout=5))
                return orig_lock(school_id)

            errs_owner = []
            try:
                with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_owner):
                    def w_del():
                        with self.app.app_context():
                            try:
                                PsychomotorSkillService.delete_psychomotor_skill(
                                    self.user_super_admin.id, sa_skill.id
                                )
                            except Exception as exc:
                                errs_owner.append(exc)
                            finally:
                                db.session.remove()

                    def w_xfer():
                        with self.app.app_context():
                            self.assertTrue(entered2.wait(timeout=5))
                            db.session.execute(
                                text(
                                    "UPDATE schools SET owner_id = :new_owner, access_code_id = :new_code WHERE id = :sid"
                                ),
                                {
                                    "new_owner": self.user_other_super_admin.id,
                                    "new_code": code_xfer_id,
                                    "sid": self.school_a.id,
                                },
                            )
                            db.session.commit()
                            transferred.set()
                            db.session.remove()

                    t1 = threading.Thread(target=w_del)
                    t2 = threading.Thread(target=w_xfer)
                    t1.start()
                    t2.start()
                    t1.join(timeout=10)
                    t2.join(timeout=10)

                self.assertEqual(len(errs_owner), 1)
                self.assertIsInstance(errs_owner[0], PermissionError)
                self.assertIn("own", str(errs_owner[0]).lower())
            finally:
                db.session.execute(
                    text("UPDATE schools SET owner_id = :orig_owner, access_code_id = :orig_code WHERE id = :sid"),
                    {"orig_owner": self.user_super_admin.id, "orig_code": code_a_orig_id, "sid": self.school_a.id},
                )
                SchoolAccessCode.query.filter_by(id=code_xfer_id).delete(synchronize_session=False)
                db.session.commit()
        finally:
            self._restore_base_state()

    def test_13_skill_ownership_revalidation_and_lock_order(self):
        """
        - If a skill's school_id changes concurrently between pre-lock lookup and PsychomotorSkill
          FOR UPDATE lock, update and delete reject cleanly without modifying the skill.
        - Verifies canonical lock order: School -> Actor User -> Actor UserRole -> PsychomotorSkill.
        """
        skill = PsychomotorSkillService.create_psychomotor_skill(
            self.user_principal_a.id, self.school_a.id, "Ownership Reval Skill", True
        )

        # Lock-order verification
        events = []
        orig_school_lock = ScoreEntryControlLockService.lock_school_shared
        orig_actor_lock = PsychomotorSkillService._lock_actor_and_roles

        def rec_school(sid):
            events.append("School")
            return orig_school_lock(sid)

        def rec_actor(aid):
            events.append("User->UserRole")
            return orig_actor_lock(aid)

        with (
            patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=rec_school),
            patch.object(PsychomotorSkillService, "_lock_actor_and_roles", side_effect=rec_actor),
        ):
            updated = PsychomotorSkillService.update_psychomotor_skill(
                self.user_principal_a.id, skill.id, name="Order Checked Skill"
            )
            self.assertEqual(updated.name, "Order Checked Skill")
        self.assertEqual(events, ["School", "User->UserRole"])

        # Ownership change race during delete
        orig_lock = ScoreEntryControlLockService.lock_school_shared
        entered = threading.Event()
        moved = threading.Event()
        once = {"flag": False}

        def hook_move(school_id):
            if not once["flag"]:
                once["flag"] = True
                entered.set()
                self.assertTrue(moved.wait(timeout=5))
            return orig_lock(school_id)

        errs = []
        with patch.object(ScoreEntryControlLockService, "lock_school_shared", side_effect=hook_move):
            def w_del():
                with self.app.app_context():
                    try:
                        PsychomotorSkillService.delete_psychomotor_skill(self.user_principal_a.id, skill.id)
                    except Exception as exc:
                        errs.append(exc)
                    finally:
                        db.session.remove()

            def w_move():
                with self.app.app_context():
                    self.assertTrue(entered.wait(timeout=5))
                    db.session.execute(
                        text("UPDATE psychomotor_skills SET school_id = :sb WHERE id = :id"),
                        {"sb": self.school_b.id, "id": skill.id},
                    )
                    db.session.commit()
                    moved.set()
                    db.session.remove()

            t1 = threading.Thread(target=w_del)
            t2 = threading.Thread(target=w_move)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], ValueError)
        self.assertIn("no longer belongs", str(errs[0]).lower())
        db.session.expire_all()
        still_there = db.session.get(PsychomotorSkill, skill.id)
        self.assertIsNotNone(still_there)
        self.assertEqual(still_there.school_id, self.school_b.id)

    def test_14_concurrent_case_insensitive_duplicate_and_error_translation(self):
        """
        - Concurrent creation of 'Handwriting' and '  handwriting ' under the same school
          commits exactly once and translates uq_psychomotor_skill_school_name_lower into ValueError.
        - Exact _is_unique_name_violation check translates only SQLSTATE 23505 on the skill index,
          while unrelated IntegrityErrors and unexpected exceptions roll back and propagate unchanged.
        """
        barrier = threading.Barrier(2)
        created = []
        errors = []

        def w_create(actor_id, raw_name):
            with self.app.app_context():
                try:
                    barrier.wait(timeout=5)
                    s = PsychomotorSkillService.create_psychomotor_skill(
                        actor_id, self.school_a.id, raw_name, True
                    )
                    created.append(s.id)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    db.session.remove()

        t1 = threading.Thread(target=w_create, args=(self.user_principal_a.id, "Handwriting"))
        t2 = threading.Thread(target=w_create, args=(self.user_super_admin.id, "  handwriting "))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        self.assertEqual(len(created), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("already exists", str(errors[0]).lower())

        # Direct exact-index 23505 translation vs unrelated IntegrityError propagation
        class DupDiag:
            sqlstate = "23505"
            constraint_name = "uq_psychomotor_skill_school_name_lower"

        class DupOrig:
            sqlstate = "23505"
            diag = DupDiag()

        with patch.object(db.session, "commit", side_effect=IntegrityError("INSERT", {}, DupOrig())):
            with self.assertRaises(ValueError) as dup_ctx:
                PsychomotorSkillService.create_psychomotor_skill(
                    self.user_principal_a.id, self.school_a.id, "Exact Index Test", True
                )
            self.assertIn("already exists", str(dup_ctx.exception).lower())
        self.assertIsNone(PsychomotorSkill.query.filter_by(name="Exact Index Test").first())

        # Non-matching constraint name (even on 23505) must propagate IntegrityError
        class OtherDiag:
            sqlstate = "23505"
            constraint_name = "some_other_unique_constraint"

        class OtherOrig:
            sqlstate = "23505"
            diag = OtherDiag()

        with patch.object(db.session, "commit", side_effect=IntegrityError("INSERT", {}, OtherOrig())):
            with self.assertRaises(IntegrityError):
                PsychomotorSkillService.create_psychomotor_skill(
                    self.user_principal_a.id, self.school_a.id, "Other IE Test", True
                )
        self.assertIsNone(PsychomotorSkill.query.filter_by(name="Other IE Test").first())

        # Unexpected exception must roll back and propagate (never wrapped in generic ValueError)
        with patch.object(db.session, "commit", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                PsychomotorSkillService.create_psychomotor_skill(
                    self.user_principal_a.id, self.school_a.id, "RuntimeErr Test", True
                )
        self.assertIsNone(PsychomotorSkill.query.filter_by(name="RuntimeErr Test").first())

        existing = PsychomotorSkill.query.filter_by(school_id=self.school_a.id).first()
        with patch.object(db.session, "commit", side_effect=RuntimeError("boom_upd")):
            with self.assertRaises(RuntimeError):
                PsychomotorSkillService.update_psychomotor_skill(
                    self.user_principal_a.id, existing.id, name="Rollback Name Check"
                )
        db.session.expire_all()
        self.assertNotEqual(db.session.get(PsychomotorSkill, existing.id).name, "Rollback Name Check")

        with patch.object(db.session, "commit", side_effect=RuntimeError("boom_del")):
            with self.assertRaises(RuntimeError):
                PsychomotorSkillService.delete_psychomotor_skill(self.user_principal_a.id, existing.id)
        db.session.expire_all()
        self.assertIsNotNone(db.session.get(PsychomotorSkill, existing.id))

    def test_15_list_filter_validation_and_visibility_rules(self):
        """
        - list_psychomotor_skills accepts only is_active in {None, True, False}; rejects others.
        - Managers see active/inactive/all per filter; evaluators see active only.
        """
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a.id, self.school_a.id, "Visible Active", True)
        PsychomotorSkillService.create_psychomotor_skill(self.user_principal_a.id, self.school_a.id, "Hidden Inactive", False)

        for invalid_filter in ("true", "false", 1, 0, [], {}):
            with self.assertRaises(ValueError):
                PsychomotorSkillService.list_psychomotor_skills(
                    self.user_principal_a.id, self.school_a.id, is_active=invalid_filter
                )

        all_mgr = PsychomotorSkillService.list_psychomotor_skills(self.user_principal_a.id, self.school_a.id, None)
        self.assertEqual([s.name for s in all_mgr], ["Hidden Inactive", "Visible Active"])

        inactive_mgr = PsychomotorSkillService.list_psychomotor_skills(self.user_principal_a.id, self.school_a.id, False)
        self.assertEqual([s.name for s in inactive_mgr], ["Hidden Inactive"])

        active_mgr = PsychomotorSkillService.list_psychomotor_skills(self.user_principal_a.id, self.school_a.id, True)
        self.assertEqual([s.name for s in active_mgr], ["Visible Active"])

        eval_all = PsychomotorSkillService.list_psychomotor_skills(self.user_teacher_a.id, self.school_a.id, None)
        self.assertEqual([s.name for s in eval_all], ["Visible Active"])

        eval_false = PsychomotorSkillService.list_psychomotor_skills(self.user_teacher_a.id, self.school_a.id, False)
        self.assertEqual(eval_false, [])


if __name__ == "__main__":
    unittest.main()
