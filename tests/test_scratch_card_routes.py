from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import unittest
from datetime import date
from unittest.mock import patch
from werkzeug.security import generate_password_hash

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

        # Ensure SUPER_ADMIN has print_scratch_cards and school roles do not
        perm = Permission.query.filter_by(name=ScratchCardService.PERMISSION_NAME).first()
        if not perm:
            perm = Permission(
                name=ScratchCardService.PERMISSION_NAME,
                description="Generate or print scratch-card result PINs.",
            )
            db.session.add(perm)
            db.session.flush()

        for non_sa_role in (cls.role_principal, cls.role_ict_admin, cls.role_teacher):
            RolePermission.query.filter_by(role_id=non_sa_role.id, permission_id=perm.id).delete(
                synchronize_session=False
            )
        if not RolePermission.query.filter_by(
            role_id=cls.role_super_admin.id, permission_id=perm.id
        ).first():
            db.session.add(RolePermission(role_id=cls.role_super_admin.id, permission_id=perm.id))
        db.session.flush()

        # 2. Create owning and non-owning platform SUPER_ADMIN users
        cls.user_super_admin = User(
            full_name="SC Route Super Admin Owner",
            email="superadmin_sc_routes@test.com",
            phone="08091110001",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_other_super_admin = User(
            full_name="SC Route Other Super Admin",
            email="other_superadmin_sc_routes@test.com",
            phone="08091110009",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_admin, cls.user_other_super_admin])
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Scratch Card Route School A",
            email="sc_route_school_a@test.com",
            phone="08031110001",
            address="1 School Road A, Lagos",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_other_super_admin.id,
            name="Scratch Card Route School B",
            email="sc_route_school_b@test.com",
            phone="08031110002",
            address="2 School Road B, Abuja",
        )
        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 3. Create school-bound test users + malformed school-scoped SUPER_ADMIN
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
        cls.user_malformed_sa_a = User(
            full_name="SC Route Malformed SA",
            email="malformed_sa_sc_routes@test.com",
            phone="08091110008",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_ict_admin_a,
            cls.user_teacher_a,
            cls.user_malformed_sa_a,
        ])
        db.session.flush()

        db.session.add_all([
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_other_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_malformed_sa_a.id, role_id=cls.role_super_admin.id, school_id=cls.school_a.id),
        ])
        db.session.flush()

        # 4. Generate JWT tokens
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_other_super_admin = AuthService.create_access_token(user=cls.user_other_super_admin)
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_malformed_sa_a = AuthService.create_access_token(user=cls.user_malformed_sa_a)

        # 5. Academic Structure for School A
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
            is_active=True,
        )
        cls.session_a_prev = AcademicSession(
            school_id=cls.school_a.id,
            name="2024/2025",
            start_date=date(2024, 9, 1),
            end_date=date(2025, 7, 31),
            is_active=False,
        )
        db.session.add_all([cls.session_a, cls.session_a_prev])
        db.session.flush()

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 19),
            is_active=True,
        )
        cls.term_a2 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Second Term",
            term_number=2,
            start_date=date(2026, 1, 10),
            end_date=date(2026, 4, 15),
            is_active=False,
        )
        cls.term_a3 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="Third Term",
            term_number=3,
            start_date=date(2026, 4, 25),
            end_date=date(2026, 7, 25),
            is_active=False,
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
        db.session.add_all([cls.term_a1, cls.term_a2, cls.term_a3, cls.class_a_1a, cls.class_a_1b])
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

        # 7. Students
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
        cls.placement_b1 = StudentTermPlacement(
            student_enrollment_id=cls.enrollment_b1.id,
            academic_term_id=cls.term_b1.id,
            school_class_id=cls.class_b_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([cls.placement_a1, cls.placement_a2, cls.placement_b1])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)
        db.session.commit()

    def _auth_header(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. Authentication & SUPER_ADMIN-Only Enforcement Tests (401 & 403)
    # =========================================================================

    def test_01_unauthenticated_requests_return_401(self):
        endpoints = [
            ("post", "/api/scratch-cards", {"school_id": self.school_a.id, "student_id": self.student_a1.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("post", "/api/scratch-cards/bulk", {"school_id": self.school_a.id, "student_ids": [self.student_a1.id], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("post", "/api/scratch-cards/roster", {"school_id": self.school_a.id, "school_class_id": self.class_a_1a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("post", "/api/scratch-cards/school", {"school_id": self.school_a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("get", f"/api/scratch-cards?school_id={self.school_a.id}", None),
            ("get", "/api/scratch-cards/1", None),
            ("post", "/api/scratch-cards/1/replace", None),
            ("post", "/api/scratch-cards/1/revoke", None),
            ("post", "/api/scratch-cards/reprint", {"school_id": self.school_a.id, "card_ids": [1]}),
        ]
        for method, url, data in endpoints:
            with self.subTest(method=method, url=url):
                res = self.client.post(url, json=data) if method == "post" else self.client.get(url)
                self.assertEqual(res.status_code, 401, f"{method.upper()} {url} should return 401")
                self.assertIn("error", res.get_json())

    def test_02_non_owning_and_school_roles_denied_across_all_endpoints(self):
        """PRINCIPAL, ICT_ADMIN, TEACHER, malformed school SUPER_ADMIN, and non-owner SUPER_ADMIN return 403 everywhere."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        denied_tokens = [
            ("PRINCIPAL", self.token_principal_a),
            ("ICT_ADMIN", self.token_ict_admin_a),
            ("TEACHER", self.token_teacher_a),
            ("MALFORMED_SCHOOL_SA", self.token_malformed_sa_a),
            ("NON_OWNER_SA", self.token_other_super_admin),
        ]

        for role_label, tok in denied_tokens:
            headers = self._auth_header(tok)
            with self.subTest(role=role_label):
                self.assertEqual(
                    self.client.post(
                        "/api/scratch-cards",
                        json={"school_id": self.school_a.id, "student_id": self.student_a2.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
                        headers=headers,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        "/api/scratch-cards/bulk",
                        json={"school_id": self.school_a.id, "student_ids": [self.student_a2.id], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
                        headers=headers,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        "/api/scratch-cards/roster",
                        json={"school_id": self.school_a.id, "school_class_id": self.class_a_1a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
                        headers=headers,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        "/api/scratch-cards/school",
                        json={"school_id": self.school_a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
                        headers=headers,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.get(f"/api/scratch-cards?school_id={self.school_a.id}", headers=headers).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.get(f"/api/scratch-cards/{card.id}", headers=headers).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(f"/api/scratch-cards/{card.id}/replace", headers=headers).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(f"/api/scratch-cards/{card.id}/revoke", headers=headers).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.post(
                        "/api/scratch-cards/reprint",
                        json={"school_id": self.school_a.id, "card_ids": [card.id]},
                        headers=headers,
                    ).status_code,
                    403,
                )

    def test_03_super_admin_without_explicit_school_id_returns_400(self):
        for url, payload in (
            ("/api/scratch-cards", {"student_id": self.student_a1.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
            ("/api/scratch-cards/school", {"academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id}),
        ):
            res = self.client.post(url, json=payload, headers=self._auth_header(self.token_super_admin))
            self.assertEqual(res.status_code, 400)
            self.assertIn("Target school_id is required", res.get_json()["error"])

        res_list = self.client.get("/api/scratch-cards", headers=self._auth_header(self.token_super_admin))
        self.assertEqual(res_list.status_code, 400)
        self.assertIn("Target school_id is required", res_list.get_json()["error"])

    # =========================================================================
    # 2. Payload & Parameter Validation Tests (400)
    # =========================================================================

    def test_04_invalid_content_type_and_malformed_json_return_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            data="not json",
            headers={**self._auth_header(self.token_super_admin), "Content-Type": "text/plain"},
        )
        self.assertEqual(res.status_code, 400)

        res2 = self.client.post(
            "/api/scratch-cards",
            data="{invalid_json}",
            headers={**self._auth_header(self.token_super_admin), "Content-Type": "application/json"},
        )
        self.assertEqual(res2.status_code, 400)

        res3 = self.client.post(
            "/api/scratch-cards",
            json=[1, 2, 3],
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res3.status_code, 400)

    def test_05_unknown_fields_query_params_and_invalid_ids_return_400(self):
        res = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "unknown_extra_field": "disallowed",
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Fields not allowed", res.get_json()["error"])

        res_q = self.client.post(
            "/api/scratch-cards?extra=1",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_q.status_code, 400)

        for bad_sid in (True, 0, -1, None, "1"):
            res_bad = self.client.post(
                "/api/scratch-cards",
                json={
                    "school_id": self.school_a.id,
                    "student_id": bad_sid,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth_header(self.token_super_admin),
            )
            self.assertEqual(res_bad.status_code, 400)

    def test_06_bulk_and_roster_validation_errors(self):
        for payload in (
            {"school_id": self.school_a.id, "student_ids": [], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
            {"school_id": self.school_a.id, "student_ids": [self.student_a1.id, self.student_a1.id], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
            {"school_id": self.school_a.id, "student_ids": [self.student_a1.id, True], "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
        ):
            self.assertEqual(
                self.client.post("/api/scratch-cards/bulk", json=payload, headers=self._auth_header(self.token_super_admin)).status_code,
                400,
            )

        for payload in (
            {"school_id": self.school_a.id, "school_class_id": self.class_a_1a.id, "level": "JSS 1", "arm": "A", "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
            {"school_id": self.school_a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
            {"school_id": self.school_a.id, "level": "JSS 1", "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
        ):
            self.assertEqual(
                self.client.post("/api/scratch-cards/roster", json=payload, headers=self._auth_header(self.token_super_admin)).status_code,
                400,
            )

    # =========================================================================
    # 3. Successful Generation Endpoints (Single, Bulk, Roster, Whole-School)
    # =========================================================================

    def test_07_generate_single_card_success(self):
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
        self.assertEqual(len(data["pin"]), 12)
        self.assertTrue(data["pin"].isdigit())

        card = data["card"]
        self.assertEqual(card["student_id"], self.student_a1.id)
        self.assertEqual(card["school_id"], self.school_a.id)
        self.assertEqual(card["school_class_id"], self.class_a_1a.id)
        self.assertEqual(card["academic_session_id"], self.session_a.id)
        self.assertEqual(card["academic_term_id"], self.term_a1.id)
        self.assertEqual(card["status"], ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card["created_by"], self.user_super_admin.id)
        self.assertEqual(card["usage_count"], 0)
        self.assertIsNone(card["first_used_at"])
        self.assertIsNone(card["last_used_at"])
        self.assertIsNone(card["revoked_at"])
        self.assertNotIn("used_at", card)
        self.assertNotIn("pin_fingerprint", card)

    def test_08_generate_bulk_and_roster_success(self):
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "school_id": self.school_a.id,
                "student_ids": [self.student_a1.id, self.student_a2.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["items"][0]["card"]["school_class_id"], self.class_a_1a.id)

        ScratchCard.query.filter_by(school_id=self.school_a.id).delete(synchronize_session=False)
        db.session.commit()

        res_r = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_id": self.school_a.id,
                "level": "JSS 1",
                "arm": "A",
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_r.status_code, 201)
        self.assertEqual(res_r.get_json()["count"], 2)

    def test_09_generate_whole_school_skips_existing_active_and_reports_summary(self):
        """POST /api/scratch-cards/school generates per-student class cards, skips exact-context active cards."""
        # Move student_a2 to class_a_1b to verify multi-class assignment across whole school
        self.placement_a2.school_class_id = self.class_a_1b.id
        db.session.commit()

        try:
            # Generate an ACTIVE card only for student_a1 in term_a1
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_a.id,
                student_id=self.student_a1.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )

            # Whole-school generation for term_a1 skips student_a1 & student_a3_inactive, generates student_a2 in class_a_1b
            res = self.client.post(
                "/api/scratch-cards/school",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth_header(self.token_super_admin),
            )
            self.assertEqual(res.status_code, 201)
            self.assertEqual(res.headers.get("Cache-Control"), "no-store")
            data = res.get_json()
            self.assertEqual(data["generated_count"], 1)
            self.assertEqual(data["skipped_existing_count"], 1)
            self.assertEqual(data["skipped_existing"][0]["student_id"], self.student_a1.id)
            self.assertEqual(data["skipped_ineligible_count"], 1)
            self.assertEqual(data["skipped_ineligible"][0]["student_id"], self.student_a3_inactive.id)
            self.assertEqual(len(data["items"]), 1)
            self.assertEqual(data["items"][0]["card"]["student_id"], self.student_a2.id)
            self.assertEqual(data["items"][0]["card"]["school_class_id"], self.class_a_1b.id)

            # Repeat whole-school call returns 200 with generated_count=0 and skipped_existing_count=2
            res2 = self.client.post(
                "/api/scratch-cards/school",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth_header(self.token_super_admin),
            )
            self.assertEqual(res2.status_code, 200)
            data2 = res2.get_json()
            self.assertEqual(data2["generated_count"], 0)
            self.assertEqual(data2["skipped_existing_count"], 2)
            self.assertEqual(data2["items"], [])
        finally:
            self.placement_a2.school_class_id = self.class_a_1a.id
            db.session.commit()

    # =========================================================================
    # 4. Listing, Filtering (including school_class_id), Detail, Replace & Revoke
    # =========================================================================

    def test_10_list_cards_filters_by_school_class_and_excludes_credentials(self):
        self.placement_a2.school_class_id = self.class_a_1b.id
        db.session.commit()
        try:
            card1, _ = ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_a.id,
                student_id=self.student_a1.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )
            ScratchCardService.generate_scratch_card(
                calling_user=self.user_super_admin,
                school_id=self.school_a.id,
                student_id=self.student_a2.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )

            res = self.client.get(
                f"/api/scratch-cards?school_id={self.school_a.id}&school_class_id={self.class_a_1a.id}",
                headers=self._auth_header(self.token_super_admin),
            )
            self.assertEqual(res.status_code, 200)
            items = res.get_json()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["id"], card1.id)
            self.assertEqual(items[0]["school_class_id"], self.class_a_1a.id)
            self.assertNotIn("pin", items[0])
            self.assertNotIn("pin_fingerprint", items[0])
        finally:
            self.placement_a2.school_class_id = self.class_a_1a.id
            db.session.commit()

    def test_11_list_rejects_used_status_and_invalid_params(self):
        res_used = self.client.get(
            f"/api/scratch-cards?school_id={self.school_a.id}&status=USED",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_used.status_code, 400)
        self.assertIn("Invalid status", res_used.get_json()["error"])

        res_rep = self.client.get(
            f"/api/scratch-cards?school_id={self.school_a.id}&status=ACTIVE&status=REVOKED",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_rep.status_code, 400)

    def test_12_get_replace_and_revoke_routes(self):
        old_card, old_pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_a1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # Detail
        res_det = self.client.get(
            f"/api/scratch-cards/{old_card.id}",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_det.status_code, 200)
        self.assertEqual(res_det.get_json()["created_by_name"], self.user_super_admin.full_name)

        # Replace
        res_rep = self.client.post(
            f"/api/scratch-cards/{old_card.id}/replace",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_rep.status_code, 201)
        self.assertEqual(res_rep.headers.get("Cache-Control"), "no-store")
        new_id = res_rep.get_json()["card"]["id"]
        self.assertNotEqual(res_rep.get_json()["pin"], old_pin)

        # Revoke new card
        res_rev = self.client.post(
            f"/api/scratch-cards/{new_id}/revoke",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_rev.status_code, 200)
        self.assertEqual(res_rev.get_json()["status"], ScratchCard.STATUS_REVOKED)

        # Revoke again -> 400
        res_rev2 = self.client.post(
            f"/api/scratch-cards/{new_id}/revoke",
            headers=self._auth_header(self.token_super_admin),
        )
        self.assertEqual(res_rev2.status_code, 400)

    def test_13_cache_control_no_store_on_all_credential_routes(self):
        headers = self._auth_header(self.token_super_admin)

        r1 = self.client.post(
            "/api/scratch-cards",
            json={"school_id": self.school_a.id, "student_id": self.student_a1.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
            headers=headers,
        )
        self.assertEqual(r1.headers.get("Cache-Control"), "no-store")
        cid = r1.get_json()["card"]["id"]

        r2 = self.client.post(f"/api/scratch-cards/{cid}/replace", headers=headers)
        self.assertEqual(r2.headers.get("Cache-Control"), "no-store")
        new_cid = r2.get_json()["card"]["id"]

        r3 = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [new_cid]},
            headers=headers,
        )
        self.assertEqual(r3.headers.get("Cache-Control"), "no-store")

    def test_14_unexpected_database_error_returns_generic_500(self):
        from sqlalchemy.exc import SQLAlchemyError

        with patch.object(
            ScratchCardService,
            "generate_scratch_cards_for_school",
            side_effect=SQLAlchemyError("DB error"),
        ):
            res = self.client.post(
                "/api/scratch-cards/school",
                json={"school_id": self.school_a.id, "academic_session_id": self.session_a.id, "academic_term_id": self.term_a1.id},
                headers=self._auth_header(self.token_super_admin),
            )
            self.assertEqual(res.status_code, 500)
            self.assertEqual(
                res.get_json()["error"],
                "An unexpected error occurred while processing the request.",
            )

    # =========================================================================
    # 5. Registration-Number Presence Across All Authorized Contracts & RBAC
    # =========================================================================

    def test_15_registration_number_and_metadata_contracts_across_all_routes(self):
        """
        Verifies student registration_number, class/session/term labels, and PIN exposure
        rules across generation, bulk, roster, school, list, detail, replace, revoke, and
        both reprint modes (including similar-name students with distinct registration numbers).
        """
        headers = self._auth_header(self.token_super_admin)

        sim_s1 = Student(
            school_id=self.school_a.id,
            registration_number="SCR/SIM/001",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 2, 10),
            is_active=True,
        )
        sim_s2 = Student(
            school_id=self.school_a.id,
            registration_number="SCR/SIM/002",
            surname="Okafor",
            first_name="Chidi",
            gender="Male",
            date_of_birth=date(2011, 2, 11),
            is_active=True,
        )
        db.session.add_all([sim_s1, sim_s2])
        db.session.flush()

        sim_e1 = StudentEnrollment(
            student_id=sim_s1.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        sim_e2 = StudentEnrollment(
            student_id=sim_s2.id,
            academic_session_id=self.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([sim_e1, sim_e2])
        db.session.flush()

        sim_p1 = StudentTermPlacement(
            student_enrollment_id=sim_e1.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a_1a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        sim_p2 = StudentTermPlacement(
            student_enrollment_id=sim_e2.id,
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a_1b.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([sim_p1, sim_p2])
        db.session.commit()

        sim_s1_id, sim_s2_id = sim_s1.id, sim_s2.id
        expected_regs = {
            self.student_a1.id: self.student_a1.registration_number,
            self.student_a2.id: self.student_a2.registration_number,
            sim_s1_id: "SCR/SIM/001",
            sim_s2_id: "SCR/SIM/002",
        }

        try:
            # 1. Individual generation
            r_single = self.client.post(
                "/api/scratch-cards",
                json={
                    "school_id": self.school_a.id,
                    "student_id": sim_s1_id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=headers,
            )
            self.assertEqual(r_single.status_code, 201)
            single_body = r_single.get_json()
            self.assertEqual(single_body["card"]["registration_number"], "SCR/SIM/001")
            self.assertEqual(single_body["card"]["student_name"], "Okafor Chidi")
            self.assertEqual(single_body["card"]["school_name"], self.school_a.name)
            self.assertEqual(single_body["card"]["class_name"], "JSS 1 A")
            self.assertEqual(single_body["card"]["session_name"], "2025/2026")
            self.assertEqual(single_body["card"]["term_name"], "First Term")
            self.assertEqual(len(single_body["pin"]), 12)
            self.assertNotIn("pin_fingerprint", single_body["card"])

            ScratchCard.query.filter_by(school_id=self.school_a.id).delete(synchronize_session=False)
            db.session.commit()

            # 2. Bulk generation (requested order + exact registration_number per similar-name student)
            r_bulk = self.client.post(
                "/api/scratch-cards/bulk",
                json={
                    "school_id": self.school_a.id,
                    "student_ids": [sim_s2_id, self.student_a1.id, sim_s1_id],
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=headers,
            )
            self.assertEqual(r_bulk.status_code, 201)
            bulk_items = r_bulk.get_json()["items"]
            self.assertEqual(
                [(it["card"]["student_id"], it["card"]["registration_number"]) for it in bulk_items],
                [
                    (sim_s2_id, "SCR/SIM/002"),
                    (self.student_a1.id, "SCR/A/001"),
                    (sim_s1_id, "SCR/SIM/001"),
                ],
            )
            for it in bulk_items:
                self.assertEqual(len(it["pin"]), 12)
                self.assertNotIn("pin_fingerprint", it["card"])

            ScratchCard.query.filter_by(school_id=self.school_a.id).delete(synchronize_session=False)
            db.session.commit()

            # 3. Class-roster generation (JSS 1 A -> student_a1, student_a2, sim_s1)
            r_roster = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_id": self.school_a.id,
                    "school_class_id": self.class_a_1a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=headers,
            )
            self.assertEqual(r_roster.status_code, 201)
            roster_items = r_roster.get_json()["items"]
            self.assertEqual(len(roster_items), 3)
            for it in roster_items:
                sid = it["card"]["student_id"]
                self.assertEqual(it["card"]["registration_number"], expected_regs[sid])
                self.assertEqual(it["card"]["school_class_id"], self.class_a_1a.id)
                self.assertEqual(len(it["pin"]), 12)

            # 4. Whole-school generation (generates remaining eligible sim_s2 in JSS 1 B)
            r_school = self.client.post(
                "/api/scratch-cards/school",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=headers,
            )
            self.assertEqual(r_school.status_code, 201)
            school_items = r_school.get_json()["items"]
            self.assertEqual(len(school_items), 1)
            self.assertEqual(school_items[0]["card"]["student_id"], sim_s2_id)
            self.assertEqual(school_items[0]["card"]["registration_number"], "SCR/SIM/002")
            self.assertEqual(school_items[0]["card"]["class_name"], "JSS 1 B")
            self.assertEqual(len(school_items[0]["pin"]), 12)

            # 5. Listing preserves registration_number and excludes PIN/fingerprint
            r_list = self.client.get(
                f"/api/scratch-cards?school_id={self.school_a.id}",
                headers=headers,
            )
            self.assertEqual(r_list.status_code, 200)
            listed = r_list.get_json()
            self.assertEqual(len(listed), 4)
            for c_meta in listed:
                self.assertEqual(c_meta["registration_number"], expected_regs[c_meta["student_id"]])
                self.assertIn("created_by_name", c_meta)
                self.assertNotIn("pin", c_meta)
                self.assertNotIn("pin_fingerprint", c_meta)

            # 6. Detail preserves registration_number and excludes PIN/fingerprint
            sim_s2_card_id = school_items[0]["card"]["id"]
            r_det = self.client.get(f"/api/scratch-cards/{sim_s2_card_id}", headers=headers)
            self.assertEqual(r_det.status_code, 200)
            det = r_det.get_json()
            self.assertEqual(det["registration_number"], "SCR/SIM/002")
            self.assertNotIn("pin", det)
            self.assertNotIn("pin_fingerprint", det)

            # 7. Reprint Mode A (explicit reversed card_ids ordering preserved)
            all_ids = [c["id"] for c in listed]
            reversed_ids = list(reversed(all_ids))
            r_reprint_a = self.client.post(
                "/api/scratch-cards/reprint",
                json={"school_id": self.school_a.id, "card_ids": reversed_ids},
                headers=headers,
            )
            self.assertEqual(r_reprint_a.status_code, 200)
            rep_a_items = r_reprint_a.get_json()["items"]
            self.assertEqual([it["card"]["id"] for it in rep_a_items], reversed_ids)
            for it in rep_a_items:
                self.assertEqual(
                    it["card"]["registration_number"],
                    expected_regs[it["card"]["student_id"]],
                )
                self.assertEqual(len(it["pin"]), 12)
                self.assertNotIn("pin_fingerprint", it)
                self.assertNotIn("pin_fingerprint", it["card"])

            # 8. Reprint Mode B (session/term + class filter + pagination)
            r_reprint_b = self.client.post(
                "/api/scratch-cards/reprint",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                    "school_class_id": self.class_a_1a.id,
                    "page": 1,
                    "per_page": 2,
                },
                headers=headers,
            )
            self.assertEqual(r_reprint_b.status_code, 200)
            rep_b_p1 = r_reprint_b.get_json()["items"]
            self.assertEqual(len(rep_b_p1), 2)
            # Expected surname, first_name order for JSS 1 A: Adeyemi Bimbo, Chukwuma Emeka
            self.assertEqual(
                [it["card"]["registration_number"] for it in rep_b_p1],
                ["SCR/A/001", "SCR/A/002"],
            )

            r_reprint_b2 = self.client.post(
                "/api/scratch-cards/reprint",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                    "school_class_id": self.class_a_1a.id,
                    "page": 2,
                    "per_page": 2,
                },
                headers=headers,
            )
            self.assertEqual(r_reprint_b2.status_code, 200)
            rep_b_p2 = r_reprint_b2.get_json()["items"]
            self.assertEqual(len(rep_b_p2), 1)
            self.assertEqual(rep_b_p2[0]["card"]["registration_number"], "SCR/SIM/001")

            # 9. Replace returns new replacement card ID + registration_number
            r_replace = self.client.post(f"/api/scratch-cards/{sim_s2_card_id}/replace", headers=headers)
            self.assertEqual(r_replace.status_code, 201)
            rep_body = r_replace.get_json()
            new_sim_s2_card_id = rep_body["card"]["id"]
            self.assertNotEqual(new_sim_s2_card_id, sim_s2_card_id)
            self.assertEqual(rep_body["card"]["registration_number"], "SCR/SIM/002")
            self.assertEqual(rep_body["card"]["status"], ScratchCard.STATUS_ACTIVE)
            self.assertEqual(len(rep_body["pin"]), 12)

            # 10. Revoke returns registration_number without PIN
            r_revoke = self.client.post(f"/api/scratch-cards/{new_sim_s2_card_id}/revoke", headers=headers)
            self.assertEqual(r_revoke.status_code, 200)
            rev_body = r_revoke.get_json()
            self.assertEqual(rev_body["status"], ScratchCard.STATUS_REVOKED)
            self.assertEqual(rev_body["registration_number"], "SCR/SIM/002")
            self.assertNotIn("pin", rev_body)
            self.assertNotIn("pin_fingerprint", rev_body)
        finally:
            db.session.rollback()
            ScratchCard.query.filter_by(school_id=self.school_a.id).delete(synchronize_session=False)
            StudentTermPlacement.query.filter(
                StudentTermPlacement.student_enrollment_id.in_([sim_e1.id, sim_e2.id])
            ).delete(synchronize_session=False)
            StudentEnrollment.query.filter(
                StudentEnrollment.id.in_([sim_e1.id, sim_e2.id])
            ).delete(synchronize_session=False)
            Student.query.filter(Student.id.in_([sim_s1_id, sim_s2_id])).delete(
                synchronize_session=False
            )
            db.session.commit()

    def test_16_authorization_matrix_preserved_after_eager_loading_changes(self):
        """
        Verifies owning platform SUPER_ADMIN succeeds while non-owning SUPER_ADMIN,
        school-scoped malformed SUPER_ADMIN, PRINCIPAL, and ICT_ADMIN remain denied.
        """
        own_headers = self._auth_header(self.token_super_admin)
        gen = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_a1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=own_headers,
        )
        self.assertEqual(gen.status_code, 201)
        card_id = gen.get_json()["card"]["id"]

        for bad_tok in (
            self.token_other_super_admin,
            self.token_malformed_sa_a,
            self.token_principal_a,
            self.token_ict_admin_a,
        ):
            bad_h = self._auth_header(bad_tok)
            self.assertEqual(
                self.client.get(f"/api/scratch-cards?school_id={self.school_a.id}", headers=bad_h).status_code,
                403,
            )
            self.assertEqual(
                self.client.get(f"/api/scratch-cards/{card_id}", headers=bad_h).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    "/api/scratch-cards/reprint",
                    json={"school_id": self.school_a.id, "card_ids": [card_id]},
                    headers=bad_h,
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    "/api/scratch-cards/school",
                    json={
                        "school_id": self.school_a.id,
                        "academic_session_id": self.session_a.id,
                        "academic_term_id": self.term_a1.id,
                    },
                    headers=bad_h,
                ).status_code,
                403,
            )


if __name__ == "__main__":
    unittest.main()
