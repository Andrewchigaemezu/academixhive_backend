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
from app.models.school_result_configuration import SchoolResultConfiguration
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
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

        # 2. Create isolated test schools
        cls.school_a = School(
            name="Psychomotor Test School A",
            email="psy_school_a@test.com",
            phone="08091111111",
            address="1 School A Way",
        )
        cls.school_b = School(
            name="Psychomotor Test School B",
            email="psy_school_b@test.com",
            phone="08092222222",
            address="2 School B Way",
        )
        db.session.add_all([cls.school_a, cls.school_b])
        db.session.flush()

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]
        cls.created_user_ids = []

        # 3. Create test users
        # SUPER_ADMIN
        cls.user_super_admin = User(
            full_name="Psy Super Admin",
            email="superadmin_psy@test.com",
            phone="08099990001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()
        cls.created_user_ids.append(cls.user_super_admin.id)
        db.session.add(UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None))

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


if __name__ == "__main__":
    unittest.main()
