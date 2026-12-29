from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.extensions import db
from app.models.academic_session import AcademicSession
from app.models.academic_term import AcademicTerm
from app.models.permission import Permission
from app.models.role import Role
from app.models.role_permission import RolePermission
from app.models.school import School
from app.models.school_class import SchoolClass
from app.models.scratch_card import ScratchCard
from app.models.student import Student
from app.models.student_enrollment import StudentEnrollment
from app.models.student_term_placement import StudentTermPlacement
from app.models.user import User
from app.models.user_role import UserRole
from app.services.auth.auth_service import AuthService
from app.services.result.scratch_card_service import ScratchCardService


class TestScratchCardRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_routes")

        cls.test_hmac_secret = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "ScratchCardPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        if not all([
            cls.role_super_admin,
            cls.role_principal,
            cls.role_ict_admin,
            cls.role_teacher,
        ]):
            raise RuntimeError("Required system roles are missing from the test database.")

        # Ensure print_scratch_cards permission exists and is assigned
        cls.created_rp_ids = []
        perm = Permission.query.filter_by(name=ScratchCardService.PERMISSION_NAME).first()
        if not perm:
            perm = Permission(
                name=ScratchCardService.PERMISSION_NAME,
                description="Generate or print scratch-card result PINs.",
            )
            db.session.add(perm)
            db.session.flush()

        for role in [cls.role_principal, cls.role_ict_admin]:
            rp = RolePermission.query.filter_by(
                role_id=role.id, permission_id=perm.id
            ).first()
            if not rp:
                new_rp = RolePermission(role_id=role.id, permission_id=perm.id)
                db.session.add(new_rp)
                db.session.flush()
                cls.created_rp_ids.append(new_rp.id)

        # 2. Create platform SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="SC Route Super Admin",
            email="superadmin_sc_routes@test.com",
            phone="08091110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Scratch Card Route School A",
            email="sc_route_school_a@test.com",
            phone="08031110001",
            address="1 School Road A, Lagos",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Scratch Card Route School B",
            email="sc_route_school_b@test.com",
            phone="08031110002",
            address="2 School Road B, Abuja",
        )

        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound test users
        cls.user_principal_a = User(
            full_name="SC Route Principal School A",
            email="principal_a_sc_routes@test.com",
            phone="08091110002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_a = User(
            full_name="SC Route ICT Admin School A",
            email="ictadmin_a_sc_routes@test.com",
            phone="08091110003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="SC Route Teacher School A",
            email="teacher_a_sc_routes@test.com",
            phone="08091110004",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="SC Route Principal School B",
            email="principal_b_sc_routes@test.com",
            phone="08091110005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )

        db.session.add_all([
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_a,
            cls.user_principal_b,
        ])
        db.session.flush()

        cls.created_user_ids = [
            cls.user_super_admin.id,
            cls.user_principal_a.id,
            cls.user_ict_admin_a.id,
            cls.user_teacher_a.id,
            cls.user_principal_b.id,
        ]

        # Assign user roles
        db.session.add_all([
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
        ])
        db.session.flush()

        # 4. Generate JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)

        # 5. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_a)
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 19),
            is_active=True,
        )
        cls.class_a_1a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="A",
        )
        cls.class_a_1b = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="B",
        )
        db.session.add_all([cls.term_a1, cls.class_a_1a, cls.class_a_1b])
        db.session.flush()

        # 6. Academic Structure for School B
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        db.session.add(cls.session_b)
        db.session.flush()

        cls.term_b1 = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 19),
            is_active=True,
        )
        cls.class_b_1a = SchoolClass(
            school_id=cls.school_b.id,
            academic_session_id=cls.session_b.id,
            level="JSS 1",
            arm="A",
        )
        db.session.add_all([cls.term_b1, cls.class_b_1a])
        db.session.flush()

        # 7. Students in School A
        cls.student_a1 = Student(
            school_id=cls.school_a.id,
            registration_number="SCR/A/001",
            surname="Adeyemi",
            first_name="Bimbo",
            gender="Female",
            date_of_birth=date(2011, 4, 12),
            is_active=True,
        )
        cls.student_a2 = Student(
            school_id=cls.school_a.id,
            registration_number="SCR/A/002",
            surname="Chukwuma",
            first_name="Emeka",
            gender="Male",
            date_of_birth=date(2011, 8, 20),
            is_active=True,
        )
        cls.student_a3_inactive = Student(
            school_id=cls.school_a.id,
            registration_number="SCR/A/003",
            surname="Okonkwo",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 3, 15),
            is_active=False,
        )
        # Student in School B
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="SCR/B/001",
            surname="Bello",
            first_name="Fatima",
            gender="Female",
            date_of_birth=date(2011, 1, 15),
            is_active=True,
        )
        db.session.add_all([cls.student_a1, cls.student_a2, cls.student_a3_inactive, cls.student_b1])
        db.session.flush()

        # Enrollments and placements for class roster testing
        cls.enrollment_a1 = StudentEnrollment(
            student_id=cls.student_a1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enrollment_a2 = StudentEnrollment(
            student_id=cls.student_a2.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        cls.enrollment_b1 = StudentEnrollment(
            student_id=cls.student_b1.id,
            academic_session_id=cls.session_b.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([cls.enrollment_a1, cls.enrollment_a2, cls.enrollment_b1])
        db.session.flush()

        cls.placement_a1 = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_a1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        cls.placement_a2 = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_a2.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.placement_a1, cls.placement_a2])
        db.session.commit()

        cls.created_student_ids = [cls.student_a1.id, cls.student_a2.id, cls.student_a3_inactive.id, cls.student_b1.id]

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        # Clean scratch cards between tests
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)
        db.session.commit()

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. Authentication & Role Enforcement Tests (401 & 403)
    # =========================================================================

    def test_01_unauthenticated_requests_return_401(self):
        endpoints = [
            ("post", "/api/scratch-cards", {"student_id": self.student_a1.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("post", "/api/scratch-cards/bulk", {"student_ids": [self.student_a1.id], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("post", "/api/scratch-cards/roster", {"school_class_id": self.class_a_1a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("get", "/api/scratch-cards", None),
            ("get", "/api/scratch-cards/1", None),
            ("post", "/api/scratch-cards/1/replace", None),
            ("post", "/api/scratch-cards/1/revoke", None),
        ]
        for method, url, data in endpoints:
            with self.subTest(method=method, url=url):
                if method == "post":
                    res = self.client.post(url, json=data)
                else:
                    res = self.client.get(url)
                self.assertEqual(res.status_code, 401, f"{method.upper()} {url} should return 401")
                self.assertIn("error", res.get_json())

    def test_02_teacher_cannot_perform_scratch_card_operations_returns_403(self):
        headers = self._auth_header(self.token_teacher_a)

        # POST single
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=headers,
        )
        self.assertEqual(res.status_code, 403)

        # POST bulk
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_a1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=headers,
        )
        self.assertEqual(res.status_code, 403)

        # POST roster
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=headers,
        )
        self.assertEqual(res.status_code, 403)

        # GET list
        res = self.client.get("/api/scratch-cards", headers=headers)
        self.assertEqual(res.status_code, 403)

    # =========================================================================
    # 2. Multi-Tenant School Scoping Tests
    # =========================================================================

    def test_03_principal_cannot_generate_for_different_school_returns_403(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_b.id,
                "student_id": self.student_b1.id,
                "academic_session_id": self.session_b.id,
                "academic_term_id": self.term_b1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)

    def test_04_principal_cannot_list_different_school_returns_403(self):
        res = self.client.get(
            f"/api/scratch-cards?school_id={self.school_b.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)

    def test_05_super_admin_without_explicit_school_id_returns_400(self):
        # Single generate
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Target school_id is required", res.get_json()["error"])

        # List
        res = self.client.get(
            "/api/scratch-cards",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Target school_id is required", res.get_json()["error"])

    def test_06_super_admin_with_explicit_school_id_succeeds(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["card"]["school_id"], self.school_a.id)
        self.assertIn("pin", data)

    # =========================================================================
    # 3. Payload & Parameter Validation Tests (400)
    # =========================================================================

    def test_07_invalid_content_type_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            data="not json",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "text/plain"},
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("application/json", res.get_json()["error"])

    def test_08_malformed_json_body_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            data="{invalid_json}",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "application/json"},
        )
        self.assertEqual(res.status_code, 400)

    def test_09_json_array_instead_of_dict_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            json=[1, 2, 3],
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("valid JSON object", res.get_json()["error"])

    def test_10_unknown_fields_rejected_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "unknown_extra_field": "disallowed",
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed", res.get_json()["error"])

    def test_11_query_params_disallowed_on_post_endpoints_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards?extra=1",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

    def test_12_non_positive_or_boolean_integer_fields_return_400(self):
        # Boolean passed as integer
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": True,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

        # Zero student_id
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": 0,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

        # Negative session_id
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": -1,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

    # =========================================================================
    # 4. Bulk Generation Validation Tests
    # =========================================================================

    def test_13_bulk_empty_student_ids_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("student_ids must be a non-empty list", res.get_json()["error"])

    def test_14_bulk_duplicate_student_ids_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_a1.id, self.student_a1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Duplicate student IDs", res.get_json()["error"])

    def test_15_bulk_invalid_student_id_types_returns_400(self):
        invalid_batches = [
            [self.student_a1.id, True],
            [self.student_a1.id, "105"],
            [self.student_a1.id, 10.5],
            [self.student_a1.id, None],
            [self.student_a1.id, 0],
            [self.student_a1.id, -1],
        ]
        for batch in invalid_batches:
            with self.subTest(batch=batch):
                res = self.client.post(
                    "/api/scratch-cards/bulk",
                    json={
                        "student_ids": batch,
                        "academic_session_id": self.session_a.id,
                        "academic_term_id": self.term_a1.id,
                    },
                    headers=self._auth_header(self.token_principal_a),
                )
                self.assertEqual(res.status_code, 400)

    # =========================================================================
    # 5. Roster Generation Validation Tests
    # =========================================================================

    def test_16_roster_ambiguous_selectors_both_provided_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "level": "JSS 1",
                "arm": "A",
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("not both", res.get_json()["error"])

    def test_17_roster_missing_selectors_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Either school_class_id or both level and arm", res.get_json()["error"])

    def test_18_roster_incomplete_level_arm_pair_returns_400(self):
        # level without arm
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "level": "JSS 1",
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

        # arm without level
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "arm": "A",
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

    # =========================================================================
    # 6. Successful Generation Endpoints
    # =========================================================================

    def test_19_generate_single_card_success(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("card", data)
        self.assertIn("pin", data)
        self.assertEqual(len(data["pin"]), 12)
        self.assertTrue(data["pin"].isdigit())

        card = data["card"]
        self.assertEqual(card["student_id"], self.student_a1.id)
        self.assertEqual(card["school_id"], self.school_a.id)
        self.assertEqual(card["academic_session_id"], self.session_a.id)
        self.assertEqual(card["academic_term_id"], self.term_a1.id)
        self.assertEqual(card["status"], ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card["created_by"], self.user_principal_a.id)
        self.assertIsNone(card["used_at"])
        self.assertIsNone(card["revoked_at"])

        # Verify sensitive hashes/fingerprints are NOT in card or response
        self.assertNotIn("pin_hash", card)
        self.assertNotIn("pin_fingerprint", card)
        self.assertNotIn("pin_hash", data)
        self.assertNotIn("pin_fingerprint", data)

    def test_20_generate_single_card_by_ict_admin_success(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a2.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_ict_admin_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["card"]["created_by"], self.user_ict_admin_a.id)

    def test_21_generate_bulk_cards_success(self):
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_a1.id, self.student_a2.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(len(data["items"]), 2)

        pins = [item["pin"] for item in data["items"]]
        self.assertEqual(len(pins), 2)
        self.assertNotEqual(pins[0], pins[1])
        for p in pins:
            self.assertEqual(len(p), 12)
            self.assertTrue(p.isdigit())

    def test_22_generate_roster_using_class_id_success(self):
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(len(data["items"]), 2)

    def test_23_generate_roster_using_level_and_arm_success(self):
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "level": "JSS 1",
                "arm": "A",
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["count"], 2)

    def test_23a_roster_generation_rejects_existing_active_cards(self):
        # 1. Generate an active card for student_a1
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)

        # 2. Roster request for class_a_1a (which includes student_a1) must be rejected with 400
        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        data2 = res2.get_json()
        self.assertIn("already have an active scratch card", data2["error"])
        # Ensure PIN is not exposed in error response
        self.assertNotIn("pin", str(data2))

        # 3. Verify total cards created in school A remains exactly 1 (no partial generation)
        res_list = self.client.get("/api/scratch-cards", headers=self._auth_header(self.token_principal_a))
        self.assertEqual(len(res_list.get_json()), 1)

    def test_23b_roster_generation_repeated_submission_rejected(self):
        # First roster generation succeeds with 2 cards
        res1 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)
        self.assertEqual(res1.get_json()["count"], 2)

        # Second submission rejected with 400
        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already have an active scratch card", res2.get_json()["error"])

        # Total cards remains exactly 2 (no duplicate cards created)
        res_list = self.client.get("/api/scratch-cards", headers=self._auth_header(self.token_principal_a))
        self.assertEqual(len(res_list.get_json()), 2)

    def test_23c_bulk_generation_rejects_existing_active_cards(self):
        # 1. Generate an active card for student_a1
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)

        # 2. Bulk request including student_a1 and student_a2 must be rejected with 400
        res2 = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_a1.id, self.student_a2.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already have an active scratch card", res2.get_json()["error"])

        # Total cards remains 1: no card was created for student_a2
        res_list = self.client.get("/api/scratch-cards", headers=self._auth_header(self.token_principal_a))
        self.assertEqual(len(res_list.get_json()), 1)

    # =========================================================================
    # 7. Listing & Detail Retrieval Endpoints
    # =========================================================================

    def test_24_list_cards_with_filters_and_pagination(self):
        # Generate two cards first
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card2, pin2 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # List all for School A
        res = self.client.get(
            "/api/scratch-cards",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        items = res.get_json()
        self.assertIsInstance(items, list)
        self.assertEqual(len(items), 2)

        # Verify NO pin or hashes in any item
        for item in items:
            self.assertNotIn("pin", item)
            self.assertNotIn("pin_hash", item)
            self.assertNotIn("pin_fingerprint", item)

        # Filter by student_id
        res_filtered = self.client.get(
            f"/api/scratch-cards?student_id={self.student_a1.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_filtered.status_code, 200)
        filtered_items = res_filtered.get_json()
        self.assertEqual(len(filtered_items), 1)
        self.assertEqual(filtered_items[0]["student_id"], self.student_a1.id)

        # Filter by status
        res_status = self.client.get(
            "/api/scratch-cards?status=ACTIVE",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_status.status_code, 200)
        self.assertEqual(len(res_status.get_json()), 2)

        # Pagination test: per_page=1
        res_page = self.client.get(
            "/api/scratch-cards?page=1&per_page=1",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_page.status_code, 200)
        self.assertEqual(len(res_page.get_json()), 1)

    def test_25_list_cards_invalid_status_returns_400(self):
        res = self.client.get(
            "/api/scratch-cards?status=INVALID_STATUS",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid status", res.get_json()["error"])

    def test_26_list_cards_unknown_query_param_returns_400(self):
        res = self.client.get(
            "/api/scratch-cards?unknown_param=1",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Invalid query parameters", res.get_json()["error"])

    def test_27_get_card_detail_success(self):
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res = self.client.get(
            f"/api/scratch-cards/{card.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["id"], card.id)
        self.assertEqual(data["status"], ScratchCard.STATUS_ACTIVE)
        # CRITICAL: Detail must never contain PIN or hashes
        self.assertNotIn("pin", data)
        self.assertNotIn("pin_hash", data)
        self.assertNotIn("pin_fingerprint", data)

    def test_28_get_card_detail_different_school_returns_403(self):
        card_b, pin_b = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_b,
            school_id=self.school_b.id,
            student_id=self.student_b1.id,
            academic_session_id=self.session_b.id,
            academic_term_id=self.term_b1.id,
        )

        # Principal A trying to get Principal B's card
        res = self.client.get(
            f"/api/scratch-cards/{card_b.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)

    def test_29_get_card_detail_invalid_id_returns_400(self):
        res = self.client.get(
            "/api/scratch-cards/0",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

        # Nonexistent card
        res = self.client.get(
            "/api/scratch-cards/999999",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("not found", res.get_json()["error"])

    # =========================================================================
    # 8. Replacement & Revocation Endpoints
    # =========================================================================

    def test_30_replace_scratch_card_success(self):
        old_card, old_pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # Replace with empty body
        res = self.client.post(
            f"/api/scratch-cards/{old_card.id}/replace",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertIn("card", data)
        self.assertIn("pin", data)

        new_card = data["card"]
        self.assertNotEqual(new_card["id"], old_card.id)
        self.assertEqual(new_card["status"], ScratchCard.STATUS_ACTIVE)
        self.assertNotEqual(data["pin"], old_pin)

        # Old card must now be REVOKED in DB
        db.session.expire_all()
        refreshed_old = db.session.get(ScratchCard, old_card.id)
        self.assertEqual(refreshed_old.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(refreshed_old.revoked_at)

    def test_31_replace_scratch_card_accepts_empty_json_dict(self):
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res = self.client.post(
            f"/api/scratch-cards/{card.id}/replace",
            json={},
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 201)

    def test_32_replace_scratch_card_unexpected_body_returns_400(self):
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res = self.client.post(
            f"/api/scratch-cards/{card.id}/replace",
            json={"unexpected": "field"},
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed", res.get_json()["error"])

    def test_33_replace_card_different_school_returns_403(self):
        card_b, pin_b = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_b,
            school_id=self.school_b.id,
            student_id=self.student_b1.id,
            academic_session_id=self.session_b.id,
            academic_term_id=self.term_b1.id,
        )

        res = self.client.post(
            f"/api/scratch-cards/{card_b.id}/replace",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)

    def test_34_revoke_scratch_card_success(self):
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["id"], card.id)
        self.assertEqual(data["status"], ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(data["revoked_at"])
        # CRITICAL: Revocation must never return a PIN
        self.assertNotIn("pin", data)
        self.assertNotIn("pin_hash", data)
        self.assertNotIn("pin_fingerprint", data)

    def test_35_revoke_already_revoked_card_returns_400(self):
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # Revoke first time
        ScratchCardService.revoke_scratch_card(calling_user=self.user_principal_a, card_id=card.id)

        # Attempt to revoke again
        res = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Only ACTIVE cards can be revoked", res.get_json()["error"])

    def test_36_revoke_card_different_school_returns_403(self):
        card_b, pin_b = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_b,
            school_id=self.school_b.id,
            student_id=self.student_b1.id,
            academic_session_id=self.session_b.id,
            academic_term_id=self.term_b1.id,
        )

        res = self.client.post(
            f"/api/scratch-cards/{card_b.id}/revoke",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 403)

    # =========================================================================
    # 9. Inactive Student and Hierarchy Failure Tests
    # =========================================================================

    def test_37_generate_for_inactive_student_returns_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a3_inactive.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("inactive student", res.get_json()["error"])

    def test_38_generate_with_mismatched_session_returns_400(self):
        # Passing session from School B with school A student
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_b.id,
                "academic_term_id": self.term_b1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)

    # =========================================================================
    # 10. Runtime Failure Translation (500)
    # =========================================================================

    def test_39_runtime_error_translated_to_500(self):
        with patch.object(
            ScratchCardService,
            "generate_scratch_card",
            side_effect=RuntimeError("Cryptographic PIN generation collision exhaustion."),
        ):
            res = self.client.post(
                "/api/scratch-cards",
                json={
                    "student_id": self.student_a1.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res.status_code, 500)
            data = res.get_json()
            self.assertEqual(data["error"], "An unexpected error occurred while processing the request.")
            # Ensure no internal/cryptographic details leaked
            self.assertNotIn("Cryptographic", data["error"])
            self.assertNotIn("collision", data["error"])

    # =========================================================================
    # 11. Explicit school_id: null & Invalid Types Validation
    # =========================================================================

    def test_40_explicit_school_id_null_rejected_returns_400(self):
        # Single generate
        res_single = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": None,
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_single.status_code, 400)
        self.assertIn("school_id must be a positive integer", res_single.get_json()["error"])

        # Bulk generate
        res_bulk = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "school_id": None,
                "student_ids": [self.student_a1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_bulk.status_code, 400)
        self.assertIn("school_id must be a positive integer", res_bulk.get_json()["error"])

        # Roster generate
        res_roster = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_id": None,
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_roster.status_code, 400)
        self.assertIn("school_id must be a positive integer", res_roster.get_json()["error"])

    def test_41_explicit_school_id_invalid_types_rejected_returns_400(self):
        invalid_values = [True, False, "1", 1.5, 0, -1]
        for val in invalid_values:
            with self.subTest(val=val):
                res = self.client.post(
                    "/api/scratch-cards",
                    json={
                        "school_id": val,
                        "student_id": self.student_a1.id,
                        "academic_session_id": self.session_a.id,
                        "academic_term_id": self.term_a1.id,
                    },
                    headers=self._auth_header(self.token_principal_a),
                )
                self.assertEqual(res.status_code, 400)
                self.assertIn("school_id must be a positive integer", res.get_json()["error"])

    # =========================================================================
    # 12. Repeated and Ambiguous Query Parameters
    # =========================================================================

    def test_42_repeated_query_parameters_on_list_rejected_returns_400(self):
        res = self.client.get(
            "/api/scratch-cards?page=1&page=2",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Repeated query parameters are not allowed", res.get_json()["error"])

        res_status = self.client.get(
            "/api/scratch-cards?status=ACTIVE&status=USED",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_status.status_code, 400)
        self.assertIn("Repeated query parameters are not allowed", res_status.get_json()["error"])

    def test_43_blank_or_invalid_numeric_query_params_returns_400(self):
        invalid_queries = [
            "/api/scratch-cards?page=",
            "/api/scratch-cards?page=0",
            "/api/scratch-cards?page=-1",
            "/api/scratch-cards?per_page=",
            "/api/scratch-cards?per_page=0",
            "/api/scratch-cards?school_id=abc",
            "/api/scratch-cards?student_id=0",
        ]
        for q in invalid_queries:
            with self.subTest(query=q):
                res = self.client.get(q, headers=self._auth_header(self.token_principal_a))
                self.assertEqual(res.status_code, 400)

    def test_44_repeated_query_parameters_on_mutation_endpoints_rejected_returns_400(self):
        endpoints = [
            "/api/scratch-cards?foo=1&foo=2",
            "/api/scratch-cards/bulk?foo=1&foo=2",
            "/api/scratch-cards/roster?foo=1&foo=2",
            "/api/scratch-cards/1?foo=1&foo=2",
            "/api/scratch-cards/1/replace?foo=1&foo=2",
            "/api/scratch-cards/1/revoke?foo=1&foo=2",
        ]
        for url in endpoints:
            with self.subTest(url=url):
                if "replace" in url or "revoke" in url or "bulk" in url or "roster" in url or url == "/api/scratch-cards?foo=1&foo=2":
                    res = self.client.post(url, headers=self._auth_header(self.token_principal_a))
                else:
                    res = self.client.get(url, headers=self._auth_header(self.token_principal_a))
                self.assertEqual(res.status_code, 400)
                self.assertIn("Invalid query parameters", res.get_json()["error"])

    # =========================================================================
    # 13. Comprehensive Empty-Body Handling for Replacement and Revocation
    # =========================================================================

    def test_45_empty_body_variations_for_replace_and_revoke(self):
        # 1. Whitespace body on replace succeeds
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_ws = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            data="   \n   ",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_ws.status_code, 201)

        # 2. JSON array on replace returns 400
        res_arr = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            data="[]",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "application/json"},
        )
        self.assertEqual(res_arr.status_code, 400)
        self.assertIn("valid JSON object", res_arr.get_json()["error"])

        # 3. Malformed JSON on replace returns 400
        res_mal = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            data="{malformed_json",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "application/json"},
        )
        self.assertEqual(res_mal.status_code, 400)

        # 4. Non-JSON body with content on replace returns 400
        res_non_json = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            data="plain text body",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "text/plain"},
        )
        self.assertEqual(res_non_json.status_code, 400)
        self.assertIn("application/json", res_non_json.get_json()["error"])

        # 5. Whitespace body on revoke succeeds
        card2, pin2 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_revoke_ws = self.client.post(
            f"/api/scratch-cards/{card2.id}/revoke",
            data="   \n",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_revoke_ws.status_code, 200)

        # 6. Non-JSON body with content on revoke returns 400
        card3, pin3 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_revoke_non_json = self.client.post(
            f"/api/scratch-cards/{card3.id}/revoke",
            data="text data",
            headers={**self._auth_header(self.token_principal_a), "Content-Type": "text/plain"},
        )
        self.assertEqual(res_revoke_non_json.status_code, 400)

    # =========================================================================
    # 13. Route Hardening: Cache-Control & Database Error Translation
    # =========================================================================

    def test_46_plaintext_pin_routes_return_no_store_cache_control(self):
        """All five PIN-bearing routes must return Cache-Control: no-store on success."""
        # 1. Single card generation
        res_single = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_single.status_code, 201)
        self.assertEqual(res_single.headers.get("Cache-Control"), "no-store")
        card_id = res_single.get_json()["card"]["id"]

        # 2. Card replacement
        res_replace = self.client.post(
            f"/api/scratch-cards/{card_id}/replace",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_replace.status_code, 201)
        self.assertEqual(res_replace.headers.get("Cache-Control"), "no-store")
        replaced_card_id = res_replace.get_json()["card"]["id"]

        # Clean up active card for student_a1 before next generations
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)

        # 3. Bulk generation
        res_bulk = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_a1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_bulk.status_code, 201)
        self.assertEqual(res_bulk.headers.get("Cache-Control"), "no-store")
        bulk_card_id = res_bulk.get_json()["items"][0]["card"]["id"]

        # Clean up before roster generation
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)

        # 4. Class roster generation
        res_roster = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a_1a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_roster.status_code, 201)
        self.assertEqual(res_roster.headers.get("Cache-Control"), "no-store")
        roster_card_id = res_roster.get_json()["items"][0]["card"]["id"]

        # 5. Reprint endpoint
        res_reprint = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [roster_card_id]},
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_reprint.status_code, 200)
        self.assertEqual(res_reprint.headers.get("Cache-Control"), "no-store")

    def test_47_unexpected_database_error_returns_generic_500(self):
        """Unexpected database errors are logged and return generic JSON 500 without leaking internals."""
        from sqlalchemy.exc import SQLAlchemyError, OperationalError

        # Database error during single generate
        with patch.object(
            ScratchCardService,
            "generate_scratch_card",
            side_effect=OperationalError("SELECT 1", {}, Exception("Database connection lost")),
        ):
            res_gen = self.client.post(
                "/api/scratch-cards",
                json={
                    "student_id": self.student_a1.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res_gen.status_code, 500)
            self.assertEqual(
                res_gen.get_json()["error"],
                "An unexpected error occurred while processing the request.",
            )

        # Database error during listing
        with patch.object(
            ScratchCardService,
            "list_scratch_cards",
            side_effect=SQLAlchemyError("Table is locked"),
        ):
            res_list = self.client.get(
                "/api/scratch-cards",
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res_list.status_code, 500)
            self.assertEqual(
                res_list.get_json()["error"],
                "An unexpected error occurred while processing the request.",
            )

        # Database error during reprint
        with patch.object(
            ScratchCardService,
            "reprint_scratch_cards",
            side_effect=SQLAlchemyError("Corrupted index block"),
        ):
            res_rep = self.client.post(
                "/api/scratch-cards/reprint",
                json={"card_ids": [1]},
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res_rep.status_code, 500)
            self.assertEqual(
                res_rep.get_json()["error"],
                "An unexpected error occurred while processing the request.",
            )

    def test_48_metadata_endpoints_strictly_exclude_credentials(self):
        """Listing and detail endpoints never expose pin, pin_hash, or pin_fingerprint."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # List endpoint
        res_list = self.client.get(
            "/api/scratch-cards",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_list.status_code, 200)
        for item in res_list.get_json():
            self.assertNotIn("pin", item)
            self.assertNotIn("pin_hash", item)
            self.assertNotIn("pin_fingerprint", item)

        # Detail endpoint
        res_detail = self.client.get(
            f"/api/scratch-cards/{card.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_detail.status_code, 200)
        detail_data = res_detail.get_json()
        self.assertNotIn("pin", detail_data)
        self.assertNotIn("pin_hash", detail_data)
        self.assertNotIn("pin_fingerprint", detail_data)

        # Revoke endpoint
        res_revoke = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_revoke.status_code, 200)
        revoke_data = res_revoke.get_json()
        self.assertNotIn("pin", revoke_data)
        self.assertNotIn("pin_hash", revoke_data)
        self.assertNotIn("pin_fingerprint", revoke_data)

    def test_49_card_metadata_includes_issuer_display_name_and_preserves_numeric_id(self):
        """Listing and detail responses include created_by_name alongside created_by numeric ID."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # 1. Detail endpoint
        res_detail = self.client.get(
            f"/api/scratch-cards/{card.id}",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_detail.status_code, 200)
        detail_data = res_detail.get_json()
        self.assertEqual(detail_data["created_by"], self.user_principal_a.id)
        self.assertEqual(detail_data["created_by_name"], self.user_principal_a.full_name)

        # 2. List endpoint
        res_list = self.client.get(
            "/api/scratch-cards",
            headers=self._auth_header(self.token_principal_a),
        )
        self.assertEqual(res_list.status_code, 200)
        items = res_list.get_json()
        target_item = next((item for item in items if item["id"] == card.id), None)
        self.assertIsNotNone(target_item)
        self.assertEqual(target_item["created_by"], self.user_principal_a.id)
        self.assertEqual(target_item["created_by_name"], self.user_principal_a.full_name)

    def test_50_card_metadata_missing_issuer_fallback(self):
        """When card created_by_user relationship is None or missing, created_by_name falls back to 'School Administration'."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # Normal serialization includes issuer full name
        serialized = ScratchCardService.serialize_card_metadata(card)
        self.assertEqual(serialized["created_by_name"], self.user_principal_a.full_name)

        # Unpersisted card instance with created_by_user = None
        fallback_card = ScratchCard(
            id=9999,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin_fingerprint="a" * 64,
            status="ACTIVE",
            created_by=999999,
        )
        fallback_card.created_by_user = None
        serialized_fallback = ScratchCardService.serialize_card_metadata(fallback_card)
        self.assertEqual(serialized_fallback["created_by_name"], "School Administration")

    def test_51_listing_cards_avoids_n_plus_one_issuer_queries(self):
        """Listing scratch cards uses eager loading (joinedload) to avoid N+1 queries for issuer users."""
        from sqlalchemy import event

        # Clean up any cards for student_a1 to avoid active card conflict
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)

        # Generate cards for multiple students
        students = [self.student_a1, self.student_a2]
        for st in students:
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_principal_a,
                school_id=self.school_a.id,
                student_id=st.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )

        executed_queries = []

        def query_listener(conn, cursor, statement, parameters, context, executemany):
            executed_queries.append(statement)

        event.listen(db.engine, "before_cursor_execute", query_listener)
        try:
            res = self.client.get(
                "/api/scratch-cards",
                headers=self._auth_header(self.token_principal_a),
            )
            self.assertEqual(res.status_code, 200)
            items = res.get_json()
            self.assertGreaterEqual(len(items), 2)
            # Ensure no secondary N+1 SELECT queries per card on the users table
            separate_user_queries = [
                q for q in executed_queries
                if "FROM users" in q
                and "JOIN users" not in q
                and "scratch_cards" not in q
                and "FOR SHARE" not in q
                and "FOR UPDATE" not in q
            ]
            self.assertLessEqual(len(separate_user_queries), 1)
        finally:
            event.remove(db.engine, "before_cursor_execute", query_listener)


if __name__ == "__main__":
    unittest.main()
