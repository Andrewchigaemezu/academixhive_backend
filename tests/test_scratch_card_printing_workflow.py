from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import re
import unittest
from datetime import date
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


class TestScratchCardPrintingWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        setup_isolated_schema(cls, prefix="test_sc_print")

        cls.test_hmac_secret = "test_scratch_card_hmac_secret_32_bytes_long_min!"
        cls.app.config["SCRATCH_CARD_HMAC_SECRET"] = cls.test_hmac_secret

        cls.test_password = "SecurePrintingTestPassword123!"
        hashed_password = generate_password_hash(cls.test_password)

        # 1. Fetch system roles
        cls.role_super_admin = Role.query.filter_by(name="SUPER_ADMIN").first()
        cls.role_principal = Role.query.filter_by(name="PRINCIPAL").first()
        cls.role_ict_admin = Role.query.filter_by(name="ICT_ADMIN").first()
        cls.role_teacher = Role.query.filter_by(name="TEACHER").first()

        # 2. Ensure print_scratch_cards permission exists and is assigned
        cls.created_rp_ids = []
        perm = Permission.query.filter_by(name=ScratchCardService.PERMISSION_NAME).first()
        if not perm:
            perm = Permission(
                name=ScratchCardService.PERMISSION_NAME,
                description="Generate or print scratch-card result PINs.",
            )
            db.session.add(perm)
            db.session.flush()

        for r in [cls.role_principal, cls.role_ict_admin]:
            rp = RolePermission.query.filter_by(role_id=r.id, permission_id=perm.id).first()
            if not rp:
                new_rp = RolePermission(role_id=r.id, permission_id=perm.id)
                db.session.add(new_rp)
                db.session.flush()
                cls.created_rp_ids.append(new_rp.id)

        # 3. Create platform SUPER_ADMIN owner and isolated test schools
        cls.user_super_admin = User(
            full_name="Print Super Admin",
            email="superadmin_print@test.com",
            phone="08079999004",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add(cls.user_super_admin)
        db.session.flush()

        cls.school_a = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Print Workflow School A",
            email="print_a@test.com",
            phone="08070000001",
            address="1 Print Way A",
        )
        cls.school_b = create_test_school(
            owner_id=cls.user_super_admin.id,
            name="Print Workflow School B",
            email="print_b@test.com",
            phone="08070000002",
            address="2 Print Way B",
        )
        cls.created_school_ids = [cls.school_a.id, cls.school_b.id]

        # 4. Create school-bound test users
        cls.user_principal_a = User(
            full_name="Print Principal A",
            email="principal_print_a@test.com",
            phone="08079999001",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_teacher_a = User(
            full_name="Print Teacher A",
            email="teacher_print_a@test.com",
            phone="08079999002",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_ict_admin_a = User(
            full_name="Print ICT Admin A",
            email="ictadmin_print_a@test.com",
            phone="08079999003",
            school_id=cls.school_a.id,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_principal_b = User(
            full_name="Print Principal B",
            email="principal_print_b@test.com",
            phone="08079999005",
            school_id=cls.school_b.id,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([
            cls.user_principal_a,
            cls.user_teacher_a,
            cls.user_ict_admin_a,
            cls.user_principal_b,
        ])
        db.session.flush()
        cls.created_user_ids = [
            cls.user_principal_a.id,
            cls.user_teacher_a.id,
            cls.user_ict_admin_a.id,
            cls.user_super_admin.id,
            cls.user_principal_b.id,
        ]

        # Assign roles
        ur1 = UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id)
        ur2 = UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id)
        ur3 = UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id)
        ur4 = UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None)
        ur5 = UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id)
        db.session.add_all([ur1, ur2, ur3, ur4, ur5])
        db.session.flush()

        # Generate tokens
        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_principal_b = AuthService.create_access_token(user=cls.user_principal_b)

        # 5. Academic Sessions & Terms
        cls.session_a = AcademicSession(
            school_id=cls.school_a.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
        )
        cls.session_b = AcademicSession(
            school_id=cls.school_b.id,
            name="2025/2026",
            start_date=date(2025, 9, 1),
            end_date=date(2026, 7, 31),
        )
        db.session.add_all([cls.session_a, cls.session_b])
        db.session.flush()
        cls.created_session_ids = [cls.session_a.id, cls.session_b.id]

        cls.term_a1 = AcademicTerm(
            academic_session_id=cls.session_a.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 20),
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
        cls.term_b1 = AcademicTerm(
            academic_session_id=cls.session_b.id,
            name="First Term",
            term_number=1,
            start_date=date(2025, 9, 1),
            end_date=date(2025, 12, 20),
            is_active=True,
        )
        db.session.add_all([cls.term_a1, cls.term_a2, cls.term_b1])
        db.session.flush()
        cls.created_term_ids = [cls.term_a1.id, cls.term_a2.id, cls.term_b1.id]

        # 6. Students
        cls.student_1 = Student(
            school_id=cls.school_a.id,
            registration_number="PRINT/001",
            surname="Ade",
            first_name="Bola",
            gender="Female",
            date_of_birth=date(2010, 5, 5),
            is_active=True,
        )
        cls.student_2 = Student(
            school_id=cls.school_a.id,
            registration_number="PRINT/002",
            surname="Chidi",
            first_name="Emeka",
            gender="Male",
            date_of_birth=date(2010, 6, 6),
            is_active=True,
        )
        cls.student_b1 = Student(
            school_id=cls.school_b.id,
            registration_number="PRINT/B001",
            surname="Bello",
            first_name="Zainab",
            gender="Female",
            date_of_birth=date(2010, 8, 8),
            is_active=True,
        )
        db.session.add_all([cls.student_1, cls.student_2, cls.student_b1])
        db.session.flush()
        cls.created_student_ids = [cls.student_1.id, cls.student_2.id, cls.student_b1.id]

        # 7. School Class, Enrollment, Placement
        cls.class_a = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="Gold",
        )
        cls.class_a2 = SchoolClass(
            school_id=cls.school_a.id,
            academic_session_id=cls.session_a.id,
            level="JSS 1",
            arm="Silver",
        )
        db.session.add_all([cls.class_a, cls.class_a2])
        db.session.flush()
        cls.created_class_ids = [cls.class_a.id, cls.class_a2.id]

        enr1 = StudentEnrollment(
            student_id=cls.student_1.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        enr2 = StudentEnrollment(
            student_id=cls.student_2.id,
            academic_session_id=cls.session_a.id,
            enrollment_date=date(2025, 9, 1),
            status="active",
        )
        db.session.add_all([enr1, enr2])
        db.session.flush()

        p1 = StudentTermPlacement(
            student_enrollment_id=enr1.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        p2 = StudentTermPlacement(
            student_enrollment_id=enr2.id,
            academic_term_id=cls.term_a1.id,
            school_class_id=cls.class_a.id,
            placement_date=date(2025, 9, 1),
            is_current=True,
        )
        db.session.add_all([p1, p2])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        teardown_isolated_schema(cls)

    def setUp(self):
        db.session.rollback()
        ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)
        db.session.commit()

    def _auth(self, token: str) -> dict:
        return {"Authorization": f"Bearer {token}"}

    # =========================================================================
    # 1. Roster Duplicate Prevention
    # =========================================================================

    def test_roster_generation_rejects_existing_active_cards(self):
        """When any student in a requested class roster already has an ACTIVE card, reject entire request."""
        # Provision an initial card for student_1
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)

        # Roster generation for class_a containing student_1 and student_2 must fail
        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        data = res2.get_json()
        self.assertIn("already have an active scratch card", data["error"])
        self.assertIn(str(self.student_1.id), data["error"])

        # Total cards in database remains 1: atomic rollback guaranteed
        count = ScratchCard.query.filter_by(school_id=self.school_a.id).count()
        self.assertEqual(count, 1)

    def test_repeated_roster_submission_creates_no_duplicates(self):
        """Submitting roster generation twice cannot create duplicate active cards."""
        # First submission succeeds with 2 cards
        res1 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)
        self.assertEqual(res1.get_json()["count"], 2)

        # Immediate repeated submission is rejected with 400
        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already have an active scratch card", res2.get_json()["error"])

        # Count remains exactly 2
        count = ScratchCard.query.filter_by(school_id=self.school_a.id).count()
        self.assertEqual(count, 2)

    def test_bulk_generation_rejects_duplicate_active_cards(self):
        """Bulk generation rejects entire request if any student has an active card."""
        # Initial card for student_1
        ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # Bulk request for [student_1, student_2]
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_1.id, self.student_2.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("already have an active scratch card", res.get_json()["error"])
        # student_2 did not receive an orphan card
        count = ScratchCard.query.filter_by(school_id=self.school_a.id).count()
        self.assertEqual(count, 1)

    # =========================================================================
    # 2. Replacement Lifecycle
    # =========================================================================

    def test_replacement_revokes_old_card_and_issues_new_pin(self):
        """Replacing an active card revokes it and issues a fresh 12-digit PIN."""
        res_create = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_create.status_code, 201)
        old_data = res_create.get_json()
        old_card_id = old_data["card"]["id"]
        old_pin = old_data["pin"]

        # Call replace
        res_replace = self.client.post(
            f"/api/scratch-cards/{old_card_id}/replace",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_replace.status_code, 201)
        new_data = res_replace.get_json()
        new_card = new_data["card"]
        new_pin = new_data["pin"]

        self.assertNotEqual(old_card_id, new_card["id"])
        self.assertNotEqual(old_pin, new_pin)
        self.assertEqual(len(new_pin), 12)
        self.assertTrue(new_pin.isdigit())
        self.assertEqual(new_card["status"], ScratchCard.STATUS_ACTIVE)

        # Verify old card in DB is REVOKED
        old_db_card = db.session.get(ScratchCard, old_card_id)
        self.assertEqual(old_db_card.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(old_db_card.revoked_at)

    # =========================================================================
    # 3. Security Boundary: Plaintext PIN Exclusion from Metadata
    # =========================================================================

    def test_list_detail_revoke_strictly_exclude_credentials(self):
        """Ordinary metadata queries never expose pin, pin_hash, or pin_fingerprint."""
        res_create = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        card_id = res_create.get_json()["card"]["id"]

        # 1. GET /api/scratch-cards (list)
        res_list = self.client.get("/api/scratch-cards", headers=self._auth(self.token_principal_a))
        self.assertEqual(res_list.status_code, 200)
        for card_meta in res_list.get_json():
            self.assertNotIn("pin", card_meta)
            self.assertNotIn("pin_hash", card_meta)
            self.assertNotIn("pin_fingerprint", card_meta)

        # 2. GET /api/scratch-cards/<id> (detail)
        res_detail = self.client.get(f"/api/scratch-cards/{card_id}", headers=self._auth(self.token_principal_a))
        self.assertEqual(res_detail.status_code, 200)
        detail_meta = res_detail.get_json()
        self.assertNotIn("pin", detail_meta)
        self.assertNotIn("pin_hash", detail_meta)
        self.assertNotIn("pin_fingerprint", detail_meta)

        # 3. POST /api/scratch-cards/<id>/revoke
        res_revoke = self.client.post(f"/api/scratch-cards/{card_id}/revoke", headers=self._auth(self.token_principal_a))
        self.assertEqual(res_revoke.status_code, 200)
        revoke_meta = res_revoke.get_json()
        self.assertNotIn("pin", revoke_meta)
        self.assertNotIn("pin_hash", revoke_meta)
        self.assertNotIn("pin_fingerprint", revoke_meta)
        self.assertEqual(revoke_meta["status"], ScratchCard.STATUS_REVOKED)

    # =========================================================================
    # 4. PIN Format & Leading Zeros
    # =========================================================================

    def test_pin_preserves_leading_zeros(self):
        """PINs with leading zeros are valid, preserved, and verify correctly."""
        pin_with_zero = "001234567890"
        card = ScratchCard(
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=pin_with_zero,
            pin_hash=None,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin_with_zero),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal_a.id,
        )
        db.session.add(card)
        db.session.commit()

        # Reload from DB
        db.session.refresh(card)
        self.assertEqual(card.pin, pin_with_zero)
        self.assertTrue(card.pin.startswith("00"))
        self.assertEqual(len(card.pin), 12)
        self.assertTrue(re.fullmatch(r"^[0-9]{12}$", card.pin))

        # Verify through verify_pin
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin_with_zero,
                stored_pin=card.pin,
                pin_hash=card.pin_hash,
            )
        )

    # =========================================================================
    # 5. Authorization & Cross-School Restrictions
    # =========================================================================

    def test_unauthorized_role_denied(self):
        """Teacher without print_scratch_cards permission cannot generate roster cards."""
        res = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_teacher_a),
        )
        self.assertEqual(res.status_code, 403)

    def test_duplicate_single_card_generation_rejected(self):
        """Single card endpoint rejects generation when student already has an active card."""
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res1.status_code, 201)

        res2 = self.client.post(
            "/api/scratch-cards",
            json={
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already exists", res2.get_json()["error"])

    def test_replacement_rejected_when_another_card_is_active(self):
        """Cannot replace an old card if another card is already active for the student and term."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card1.mark_used()
        db.session.commit()

        # Generate a new active card directly
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        # Replacing card1 must now fail because card2 is ACTIVE
        res = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("another active scratch card", res.get_json()["error"])

    def test_legacy_hash_verification_and_no_fallback_on_mismatch(self):
        """Legacy hash-only cards verify correctly; plaintext mismatch never falls back to hash."""
        from werkzeug.security import generate_password_hash

        valid_pin = "123456789012"
        wrong_pin = "999999999999"
        p_hash = generate_password_hash(valid_pin)

        # Legacy hash-only verification succeeds
        self.assertTrue(ScratchCardService.verify_pin(pin=valid_pin, pin_hash=p_hash, stored_pin=None))
        self.assertFalse(ScratchCardService.verify_pin(pin=wrong_pin, pin_hash=p_hash, stored_pin=None))

        # Plaintext stored mismatch NEVER falls back to hash even if hash matches
        self.assertFalse(
            ScratchCardService.verify_pin(
                pin=wrong_pin,
                stored_pin="000000000000",
                pin_hash=generate_password_hash(wrong_pin),
            )
        )

    # =========================================================================
    # Authorized Card PIN Viewing & Reprinting Tests
    # =========================================================================

    def test_reprint_authorized_single_active_card_pin(self):
        """1. Authorized retrieval of an existing ACTIVE card PIN via reprint endpoint."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(len(data["items"]), 1)
        item = data["items"][0]
        self.assertEqual(item["card"]["id"], card.id)
        self.assertEqual(item["card"]["card_id"], card.id)
        self.assertEqual(item["card"]["status"], ScratchCard.STATUS_ACTIVE)
        self.assertEqual(item["pin"], pin)

    def test_reprint_metadata_associations_and_credential_exclusion(self):
        """2. Correct student name, registration number, card reference and PIN association without hash/secrets."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        item = res.get_json()["items"][0]
        card_meta = item["card"]

        # Validate student display metadata
        self.assertEqual(card_meta["student_id"], self.student_1.id)
        self.assertEqual(card_meta["student_name"], f"{self.student_1.surname} {self.student_1.first_name}")
        self.assertEqual(card_meta["student_surname"], self.student_1.surname)
        self.assertEqual(card_meta["student_first_name"], self.student_1.first_name)
        self.assertEqual(card_meta["registration_number"], self.student_1.registration_number)

        # Validate school & academic metadata
        self.assertEqual(card_meta["school_id"], self.school_a.id)
        self.assertEqual(card_meta["school_name"], self.school_a.name)
        self.assertEqual(card_meta["academic_session_id"], self.session_a.id)
        self.assertEqual(card_meta["session_name"], self.session_a.name)
        self.assertEqual(card_meta["academic_term_id"], self.term_a1.id)
        self.assertEqual(card_meta["term_name"], self.term_a1.name)

        # Confirm strict exclusion of security secrets / hashes / fingerprints
        self.assertNotIn("pin_hash", card_meta)
        self.assertNotIn("pin_fingerprint", card_meta)
        self.assertNotIn("pin_hash", item)
        self.assertNotIn("pin_fingerprint", item)
        self.assertNotIn("secret", card_meta)

    def test_reprint_preserves_leading_zero_pins(self):
        """3. Plaintext PIN preserves all 12 digits and leading zeros."""
        leading_zero_pin = "001234567890"
        fp = ScratchCardService.generate_pin_fingerprint(leading_zero_pin)
        card = ScratchCard(
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=leading_zero_pin,
            pin_hash=None,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal_a.id,
        )
        db.session.add(card)
        db.session.commit()

        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        item = res.get_json()["items"][0]
        self.assertEqual(item["pin"], "001234567890")
        self.assertTrue(item["pin"].startswith("00"))
        self.assertEqual(len(item["pin"]), 12)

    def test_reprint_multiple_cards_and_exact_association(self):
        """4. Retrieval of multiple cards with exact per-card PIN and student associations."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card2, pin2 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card1.id, card2.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        items = res.get_json()["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["card"]["id"], card1.id)
        self.assertEqual(items[0]["card"]["student_id"], self.student_1.id)
        self.assertEqual(items[0]["pin"], pin1)

        self.assertEqual(items[1]["card"]["id"], card2.id)
        self.assertEqual(items[1]["card"]["student_id"], self.student_2.id)
        self.assertEqual(items[1]["pin"], pin2)

    def test_reprint_deterministic_ordering(self):
        """5. Deterministic ordering: preserves requested card_ids order, and orders criteria by student name."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,  # Surname "Ade"
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card2, pin2 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_2.id,  # Surname "Chidi"
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # Reverse order requested
        res_reverse = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card2.id, card1.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_reverse.status_code, 200)
        items_rev = res_reverse.get_json()["items"]
        self.assertEqual(items_rev[0]["card"]["id"], card2.id)
        self.assertEqual(items_rev[1]["card"]["id"], card1.id)

        # Criteria query: ordered by Ade then Chidi
        res_criteria = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_criteria.status_code, 200)
        items_crit = res_criteria.get_json()["items"]
        self.assertEqual(items_crit[0]["card"]["id"], card1.id)
        self.assertEqual(items_crit[1]["card"]["id"], card2.id)

    def test_reprint_role_access_principal_and_ict_admin_and_denial_for_teacher(self):
        """6. PRINCIPAL and ICT_ADMIN access within their own school; TEACHER denied."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # ICT_ADMIN can reprint
        res_ict = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_ict_admin_a),
        )
        self.assertEqual(res_ict.status_code, 200)

        # PRINCIPAL can reprint
        res_p = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_p.status_code, 200)

        # TEACHER is denied with 403
        res_t = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_teacher_a),
        )
        self.assertEqual(res_t.status_code, 403)

    def test_reprint_super_admin_requires_explicit_school(self):
        """7. SUPER_ADMIN requires an explicit school_id."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # SUPER_ADMIN without school_id -> 400
        res_no_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_no_school.status_code, 400)
        self.assertIn("school_id is required", res_no_school.get_json()["error"])

        # SUPER_ADMIN with explicit school_id -> 200
        res_with_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_with_school.status_code, 200)

    def test_reprint_cross_school_access_rejected_safely(self):
        """8. Cross-school requests are rejected without leaking whether target card exists."""
        card_a, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # Principal B tries to specify School A's ID
        res_cross_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card_a.id]},
            headers=self._auth(self.token_principal_b),
        )
        self.assertEqual(res_cross_school.status_code, 403)

        # Principal B tries to request card_a.id without specifying school_id (caller scoped to School B)
        res_cross_card = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card_a.id]},
            headers=self._auth(self.token_principal_b),
        )
        self.assertEqual(res_cross_card.status_code, 400)
        self.assertIn("not found", res_cross_card.get_json()["error"])

    def test_reprint_missing_invalid_card_ids_handled_safely(self):
        """9. Missing, invalid or duplicate card IDs are handled safely."""
        # Non-existent card ID
        res_missing = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [9999999]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("not found", res_missing.get_json()["error"])

        # Invalid non-integer ID
        res_invalid = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [0]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_invalid.status_code, 400)

        # Duplicate IDs in request
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_dup = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id, card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_dup.status_code, 400)
        self.assertIn("Duplicate", res_dup.get_json()["error"])

    def test_reprint_excludes_and_rejects_used_and_revoked_cards(self):
        """10. USED and REVOKED cards are excluded from criteria and rejected when explicitly requested."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card.mark_used()
        db.session.commit()

        # Explicit request for USED card fails
        res_used = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_used.status_code, 400)
        self.assertIn("Only ACTIVE cards can be reprinted", res_used.get_json()["error"])

        # Criteria query returns 0 cards because the card is USED
        res_crit = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_crit.status_code, 200)
        self.assertEqual(res_crit.get_json()["count"], 0)

    def test_reprint_rejects_legacy_hash_only_card_with_replacement_guidance(self):
        """11. Legacy cards with only pin_hash and no plaintext pin cannot be reprinted."""
        legacy_fp = ScratchCardService.generate_pin_fingerprint("123456789012")
        legacy_card = ScratchCard(
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=None,
            pin_hash=generate_password_hash("123456789012"),
            pin_fingerprint=legacy_fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_principal_a.id,
        )
        db.session.add(legacy_card)
        db.session.commit()

        # Explicit reprint request gives replacement guidance
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [legacy_card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        error_msg = res.get_json()["error"]
        self.assertIn("legacy hashing", error_msg)
        self.assertIn("replacement workflow", error_msg)

        # In criteria query, legacy card without plaintext PIN is excluded
        res_crit = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_crit.status_code, 200)
        self.assertEqual(res_crit.get_json()["count"], 0)

    def test_ordinary_endpoints_still_exclude_credentials(self):
        """12. Ordinary list, detail, and revoke endpoints never expose PINs, hashes, or fingerprints."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # Ordinary list endpoint
        res_list = self.client.get(
            "/api/scratch-cards",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_list.status_code, 200)
        list_cards = res_list.get_json()
        self.assertTrue(len(list_cards) > 0)
        for c in list_cards:
            self.assertNotIn("pin", c)
            self.assertNotIn("pin_hash", c)
            self.assertNotIn("pin_fingerprint", c)

        # Ordinary detail endpoint
        res_detail = self.client.get(
            f"/api/scratch-cards/{card.id}",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_detail.status_code, 200)
        detail_card = res_detail.get_json()
        self.assertNotIn("pin", detail_card)
        self.assertNotIn("pin_hash", detail_card)
        self.assertNotIn("pin_fingerprint", detail_card)

        # Revoke endpoint
        res_revoke = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_revoke.status_code, 200)
        revoked_card = res_revoke.get_json()
        self.assertNotIn("pin", revoked_card)
        self.assertNotIn("pin_hash", revoked_card)
        self.assertNotIn("pin_fingerprint", revoked_card)

    def test_reprint_is_read_only_and_preserves_card_state(self):
        """13. Reprinting does not modify card status, used_at, revoked_at, pin, or fingerprint."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        orig_status = card.status
        orig_created_at = card.created_at
        orig_used_at = card.used_at
        orig_revoked_at = card.revoked_at
        orig_pin = card.pin
        orig_fp = card.pin_fingerprint

        # Perform reprint
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)

        # Re-fetch from DB and verify immutability
        reloaded_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(reloaded_card.status, orig_status)
        self.assertEqual(reloaded_card.created_at, orig_created_at)
        self.assertEqual(reloaded_card.used_at, orig_used_at)
        self.assertEqual(reloaded_card.revoked_at, orig_revoked_at)
        self.assertEqual(reloaded_card.pin, orig_pin)
        self.assertEqual(reloaded_card.pin_fingerprint, orig_fp)

    def test_reprint_rejects_excessive_batch_sizes_and_invalid_filters(self):
        """14. Invalid filters and excessive batch sizes (>100) are rejected with 400."""
        # card_ids > 100
        res_large_ids = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": list(range(1, 102))},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_large_ids.status_code, 400)
        self.assertIn("cannot exceed 100", res_large_ids.get_json()["error"])

        # per_page > 100
        res_large_per_page = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "per_page": 101,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_large_per_page.status_code, 400)
        self.assertIn("cannot exceed 100", res_large_per_page.get_json()["error"])

        # Disallowed query parameters
        res_disallowed_query = self.client.post(
            "/api/scratch-cards/reprint?foo=bar",
            json={"card_ids": [1]},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_disallowed_query.status_code, 400)

        # Disallowed body field
        res_disallowed_body = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [1], "disallowed_field": 123},
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_disallowed_body.status_code, 400)

    def test_reprint_criteria_based_with_class_filter(self):
        """15. Criteria-based reprint correctly filters by school_class_id."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["items"][0]["card"]["id"], card1.id)
        self.assertEqual(data["items"][0]["pin"], pin1)

    def test_reprint_card_ids_combined_with_session_term_and_class_filters_success_and_rejection(self):
        """16. Explicit card_ids combined with session, term, and class filters enforces all filters."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # Success when all supplied filters match
        res_ok = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "card_ids": [card1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.get_json()["count"], 1)

        # Rejection when academic_term_id does not match
        res_bad_term = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "card_ids": [card1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a2.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_bad_term.status_code, 400)
        self.assertIn("does not match the requested academic term", res_bad_term.get_json()["error"])

        # Rejection when school_class_id does not match (student_1 is in class_a, not class_a2)
        res_bad_class = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "card_ids": [card1.id],
                "school_class_id": self.class_a2.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_bad_class.status_code, 400)
        self.assertIn("does not match the requested school class", res_bad_class.get_json()["error"])

    def test_reprint_criteria_requires_active_enrollment_and_current_placement_and_no_duplicates(self):
        """17. Criteria-based reprint strictly requires active enrollment and current placement, with no duplicates."""
        # Provision an active card for student_1
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        # 1. Normal criteria query returns card1
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["count"], 1)

        # 2. If student placement is marked is_current=False, student is excluded
        placement = StudentTermPlacement.query.filter_by(
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a.id,
        ).first()
        placement.is_current = False
        db.session.commit()

        res_not_current = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_not_current.status_code, 200)
        self.assertEqual(res_not_current.get_json()["count"], 0)

        # Restore placement
        placement.is_current = True
        db.session.commit()

        # 3. If student enrollment is inactive, student is excluded
        enr = StudentEnrollment.query.filter_by(
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
        ).first()
        enr.status = "inactive"
        db.session.commit()

        res_inactive_enr = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_inactive_enr.status_code, 200)
        self.assertEqual(res_inactive_enr.get_json()["count"], 0)

        # Restore enrollment
        enr.status = "active"
        db.session.commit()

    def test_roster_generation_excludes_inactive_enrollments(self):
        """18. Class roster generation excludes students with inactive enrollment status."""
        enr1 = StudentEnrollment.query.filter_by(
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
        ).first()
        enr2 = StudentEnrollment.query.filter_by(
            student_id=self.student_2.id,
            academic_session_id=self.session_a.id,
        ).first()

        try:
            # Set student_1 enrollment inactive
            enr1.status = "inactive"
            db.session.commit()

            # Roster generation should only generate card for student_2
            res = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_class_id": self.class_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth(self.token_principal_a),
            )
            self.assertEqual(res.status_code, 201)
            data = res.get_json()
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["items"][0]["card"]["student_id"], self.student_2.id)

            # Clean up generated cards before second check
            ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)

            # Set student_2 enrollment inactive as well -> now 0 eligible students
            enr2.status = "inactive"
            db.session.commit()

            res_empty = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_class_id": self.class_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth(self.token_principal_a),
            )
            self.assertEqual(res_empty.status_code, 400)
            self.assertIn("No eligible students found", res_empty.get_json()["error"])
        finally:
            enr1.status = "active"
            enr2.status = "active"
            db.session.commit()

    def test_malformed_stored_pin_rejection(self):
        """19. serialize_card_for_printing and reprint reject malformed stored PINs."""
        dummy_card = ScratchCard(
            id=99991,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin="123456789012",
            pin_fingerprint="a" * 64,
            status=ScratchCard.STATUS_ACTIVE,
        )
        # 1. Non-12 digit string (e.g. 5 digits)
        dummy_card.__dict__["pin"] = "12345"
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx.exception))

        # 2. Non-numeric 12 character string
        dummy_card.__dict__["pin"] = "12345678901A"
        with self.assertRaises(ValueError) as ctx2:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx2.exception))

        # 3. Boolean value
        dummy_card.__dict__["pin"] = True
        with self.assertRaises(ValueError) as ctx3:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx3.exception))

    def test_revoke_scratch_card_rejects_used_and_already_revoked_with_populate_existing(self):
        """20. Revoking a USED or already REVOKED card is rejected."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        # Mark card as USED
        card.mark_used()
        db.session.commit()

        # Attempting to revoke a USED card fails
        res_used = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_used.status_code, 400)
        self.assertIn("current status is 'USED'", res_used.get_json()["error"])

        # Generate a new card for student_2 and revoke it
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_principal_a,
            school_id=self.school_a.id,
            student_id=self.student_2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_revoke = self.client.post(
            f"/api/scratch-cards/{card2.id}/revoke",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_revoke.status_code, 200)

        # Attempting to revoke already REVOKED card fails
        res_revoke_again = self.client.post(
            f"/api/scratch-cards/{card2.id}/revoke",
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res_revoke_again.status_code, 400)
        self.assertIn("current status is 'REVOKED'", res_revoke_again.get_json()["error"])

    def test_bulk_generation_atomic_rollback_on_failure(self):
        """21. Bulk generation rolls back atomically if any student in the batch fails."""
        initial_count = ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).count()

        # Request bulk generation where student_1 is valid, but 9999999 is non-existent
        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "student_ids": [self.student_1.id, 9999999],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_principal_a),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Student with ID 9999999 not found", res.get_json()["error"])

        # Verify NO cards were persisted (atomic all-or-nothing rollback)
        final_count = ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).count()
        self.assertEqual(final_count, initial_count)


if __name__ == "__main__":
    unittest.main()


