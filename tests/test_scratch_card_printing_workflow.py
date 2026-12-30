from tests.test_schema_isolation_helper import (
    create_test_school,
    setup_isolated_schema,
    teardown_isolated_schema,
)
import re
import unittest
from datetime import date
from contextlib import contextmanager
from sqlalchemy import event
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

        # 2. Ensure SUPER_ADMIN has print_scratch_cards and school roles do not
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

        # 3. Create owning & non-owning platform SUPER_ADMIN accounts and schools
        cls.user_super_admin = User(
            full_name="Print Super Admin Owner",
            email="superadmin_print@test.com",
            phone="08079999004",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        cls.user_other_super_admin = User(
            full_name="Print Other Super Admin",
            email="other_superadmin_print@test.com",
            phone="08079999006",
            school_id=None,
            password_hash=hashed_password,
            is_active=True,
        )
        db.session.add_all([cls.user_super_admin, cls.user_other_super_admin])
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

        # 4. Create school-bound test users (all denied scratch-card operations)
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

        db.session.add_all([
            UserRole(user_id=cls.user_principal_a.id, role_id=cls.role_principal.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_teacher_a.id, role_id=cls.role_teacher.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_ict_admin_a.id, role_id=cls.role_ict_admin.id, school_id=cls.school_a.id),
            UserRole(user_id=cls.user_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_other_super_admin.id, role_id=cls.role_super_admin.id, school_id=None),
            UserRole(user_id=cls.user_principal_b.id, role_id=cls.role_principal.id, school_id=cls.school_b.id),
        ])
        db.session.flush()

        cls.token_principal_a = AuthService.create_access_token(user=cls.user_principal_a)
        cls.token_teacher_a = AuthService.create_access_token(user=cls.user_teacher_a)
        cls.token_ict_admin_a = AuthService.create_access_token(user=cls.user_ict_admin_a)
        cls.token_super_admin = AuthService.create_access_token(user=cls.user_super_admin)
        cls.token_other_super_admin = AuthService.create_access_token(user=cls.user_other_super_admin)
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
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res1.status_code, 201)

        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_id": self.school_a.id,
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res2.status_code, 400)
        data = res2.get_json()
        self.assertIn("already have an active scratch card", data["error"])
        self.assertIn(str(self.student_1.id), data["error"])
        self.assertEqual(ScratchCard.query.filter_by(school_id=self.school_a.id).count(), 1)

    def test_repeated_roster_submission_creates_no_duplicates(self):
        """Submitting roster generation twice cannot create duplicate active cards."""
        res1 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_id": self.school_a.id,
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res1.status_code, 201)
        self.assertEqual(res1.get_json()["count"], 2)

        res2 = self.client.post(
            "/api/scratch-cards/roster",
            json={
                "school_id": self.school_a.id,
                "school_class_id": self.class_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already have an active scratch card", res2.get_json()["error"])
        self.assertEqual(ScratchCard.query.filter_by(school_id=self.school_a.id).count(), 2)

    def test_bulk_generation_rejects_duplicate_active_cards(self):
        """Bulk generation rejects entire request if any student has an active card."""
        ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "school_id": self.school_a.id,
                "student_ids": [self.student_1.id, self.student_2.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("already have an active scratch card", res.get_json()["error"])
        self.assertEqual(ScratchCard.query.filter_by(school_id=self.school_a.id).count(), 1)

    # =========================================================================
    # 2. Replacement Lifecycle
    # =========================================================================

    def test_replacement_revokes_old_card_and_issues_new_pin(self):
        """Replacing an active card revokes it and issues a fresh 12-digit PIN bound to placement class."""
        res_create = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_create.status_code, 201)
        old_data = res_create.get_json()
        old_card_id = old_data["card"]["id"]
        old_pin = old_data["pin"]

        res_replace = self.client.post(
            f"/api/scratch-cards/{old_card_id}/replace",
            headers=self._auth(self.token_super_admin),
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
        self.assertEqual(new_card["school_class_id"], self.class_a.id)

        old_db_card = db.session.get(ScratchCard, old_card_id)
        self.assertEqual(old_db_card.status, ScratchCard.STATUS_REVOKED)
        self.assertIsNotNone(old_db_card.revoked_at)

    # =========================================================================
    # 3. Security Boundary: Plaintext PIN Exclusion from Metadata
    # =========================================================================

    def test_list_detail_revoke_strictly_exclude_credentials(self):
        """Ordinary metadata queries expose class & usage metrics, never pin or pin_fingerprint."""
        res_create = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        card_id = res_create.get_json()["card"]["id"]

        res_list = self.client.get(
            f"/api/scratch-cards?school_id={self.school_a.id}",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_list.status_code, 200)
        for card_meta in res_list.get_json():
            self.assertNotIn("pin", card_meta)
            self.assertNotIn("pin_fingerprint", card_meta)
            self.assertEqual(card_meta["school_class_id"], self.class_a.id)
            self.assertIn("usage_count", card_meta)

        res_detail = self.client.get(
            f"/api/scratch-cards/{card_id}",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_detail.status_code, 200)
        detail_meta = res_detail.get_json()
        self.assertNotIn("pin", detail_meta)
        self.assertNotIn("pin_fingerprint", detail_meta)

        res_revoke = self.client.post(
            f"/api/scratch-cards/{card_id}/revoke",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_revoke.status_code, 200)
        revoke_meta = res_revoke.get_json()
        self.assertNotIn("pin", revoke_meta)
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
            school_class_id=self.class_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=pin_with_zero,
            pin_fingerprint=ScratchCardService.generate_pin_fingerprint(pin_with_zero),
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_super_admin.id,
        )
        db.session.add(card)
        db.session.commit()

        db.session.refresh(card)
        self.assertEqual(card.pin, pin_with_zero)
        self.assertTrue(card.pin.startswith("00"))
        self.assertEqual(len(card.pin), 12)
        self.assertTrue(re.fullmatch(r"^[0-9]{12}$", card.pin))
        self.assertTrue(
            ScratchCardService.verify_pin(
                pin=pin_with_zero,
                stored_pin=card.pin,
            )
        )

    # =========================================================================
    # 5. Authorization & Cross-School Restrictions
    # =========================================================================

    def test_unauthorized_roles_denied(self):
        """PRINCIPAL, ICT_ADMIN, TEACHER, and non-owning SUPER_ADMIN cannot access scratch cards."""
        for token in (
            self.token_principal_a,
            self.token_ict_admin_a,
            self.token_teacher_a,
            self.token_other_super_admin,
        ):
            res = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_id": self.school_a.id,
                    "school_class_id": self.class_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth(token),
            )
            self.assertEqual(res.status_code, 403)

    def test_duplicate_single_card_generation_rejected(self):
        """Single card endpoint rejects generation when student already has an active card."""
        res1 = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res1.status_code, 201)

        res2 = self.client.post(
            "/api/scratch-cards",
            json={
                "school_id": self.school_a.id,
                "student_id": self.student_1.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already exists", res2.get_json()["error"])

    def test_replacement_rejected_when_another_card_is_active(self):
        """Cannot replace a revoked old card if another card is already active for the student and term."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card1.revoke()
        db.session.commit()

        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        self.assertEqual(card2.status, ScratchCard.STATUS_ACTIVE)

        res = self.client.post(
            f"/api/scratch-cards/{card1.id}/replace",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("another active scratch card", res.get_json()["error"])

    def test_verify_pin_rejects_mismatches_and_malformed_stored_pins(self):
        """Plaintext mismatch or missing stored_pin strictly returns False."""
        valid_pin = "123456789012"
        wrong_pin = "999999999999"

        self.assertTrue(ScratchCardService.verify_pin(pin=valid_pin, stored_pin=valid_pin))
        self.assertFalse(ScratchCardService.verify_pin(pin=wrong_pin, stored_pin=valid_pin))
        self.assertFalse(ScratchCardService.verify_pin(pin=wrong_pin, stored_pin=None))

    # =========================================================================
    # Authorized Card PIN Viewing & Reprinting Tests
    # =========================================================================

    def test_reprint_authorized_single_active_card_pin(self):
        """1. Authorized retrieval of an existing ACTIVE card PIN via reprint endpoint."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["count"], 1)
        item = data["items"][0]
        self.assertEqual(item["card"]["id"], card.id)
        self.assertEqual(item["card"]["school_class_id"], self.class_a.id)
        self.assertEqual(item["card"]["status"], ScratchCard.STATUS_ACTIVE)
        self.assertEqual(item["pin"], pin)

    def test_reprint_metadata_associations_and_credential_exclusion(self):
        """2. Correct student/class/session/term display metadata without hash/secrets."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        item = res.get_json()["items"][0]
        card_meta = item["card"]

        self.assertEqual(card_meta["student_id"], self.student_1.id)
        self.assertEqual(card_meta["student_name"], f"{self.student_1.surname} {self.student_1.first_name}")
        self.assertEqual(card_meta["registration_number"], self.student_1.registration_number)
        self.assertEqual(card_meta["school_id"], self.school_a.id)
        self.assertEqual(card_meta["school_class_id"], self.class_a.id)
        self.assertEqual(card_meta["class_level"], self.class_a.level)
        self.assertEqual(card_meta["class_arm"], self.class_a.arm)
        self.assertEqual(card_meta["academic_session_id"], self.session_a.id)
        self.assertEqual(card_meta["academic_term_id"], self.term_a1.id)
        self.assertNotIn("pin_fingerprint", card_meta)
        self.assertNotIn("pin_fingerprint", item)

    def test_reprint_preserves_leading_zero_pins(self):
        """3. Plaintext PIN preserves all 12 digits and leading zeros."""
        leading_zero_pin = "001234567890"
        fp = ScratchCardService.generate_pin_fingerprint(leading_zero_pin)
        card = ScratchCard(
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            school_class_id=self.class_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin=leading_zero_pin,
            pin_fingerprint=fp,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=self.user_super_admin.id,
        )
        db.session.add(card)
        db.session.commit()

        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        item = res.get_json()["items"][0]
        self.assertEqual(item["pin"], "001234567890")
        self.assertEqual(len(item["pin"]), 12)

    def test_reprint_multiple_cards_and_exact_association(self):
        """4. Retrieval of multiple cards with exact per-card PIN and student associations."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card2, pin2 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card1.id, card2.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        items = res.get_json()["items"]
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["card"]["id"], card1.id)
        self.assertEqual(items[0]["pin"], pin1)
        self.assertEqual(items[1]["card"]["id"], card2.id)
        self.assertEqual(items[1]["pin"], pin2)

    def test_reprint_deterministic_ordering(self):
        """5. Deterministic ordering: preserves requested card_ids order, and orders criteria by student name."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card2, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_2.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_reverse = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card2.id, card1.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_reverse.status_code, 200)
        items_rev = res_reverse.get_json()["items"]
        self.assertEqual([i["card"]["id"] for i in items_rev], [card2.id, card1.id])

        res_criteria = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_criteria.status_code, 200)
        items_crit = res_criteria.get_json()["items"]
        self.assertEqual([i["card"]["id"] for i in items_crit], [card1.id, card2.id])

    def test_reprint_super_admin_only_role_access(self):
        """6. Only owning platform SUPER_ADMIN can reprint; PRINCIPAL, ICT_ADMIN, TEACHER, and non-owner denied."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_sa = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_sa.status_code, 200)

        for denied_token in (
            self.token_ict_admin_a,
            self.token_principal_a,
            self.token_teacher_a,
            self.token_other_super_admin,
        ):
            res_denied = self.client.post(
                "/api/scratch-cards/reprint",
                json={"school_id": self.school_a.id, "card_ids": [card.id]},
                headers=self._auth(denied_token),
            )
            self.assertEqual(res_denied.status_code, 403)

    def test_reprint_super_admin_requires_explicit_school(self):
        """7. SUPER_ADMIN requires an explicit school_id."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_no_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_no_school.status_code, 400)
        self.assertIn("school_id is required", res_no_school.get_json()["error"])

        res_with_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_with_school.status_code, 200)

    def test_reprint_cross_school_access_rejected_safely(self):
        """8. Cross-school card IDs in School B context do not leak School A cards."""
        card_a, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_cross_school = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_b.id, "card_ids": [card_a.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_cross_school.status_code, 400)
        self.assertIn("not found", res_cross_school.get_json()["error"])

    def test_reprint_missing_invalid_card_ids_handled_safely(self):
        """9. Missing, invalid or duplicate card IDs are handled safely."""
        res_missing = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [9999999]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("not found", res_missing.get_json()["error"])

        res_invalid = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [0]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_invalid.status_code, 400)

        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_dup = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id, card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_dup.status_code, 400)
        self.assertIn("Duplicate", res_dup.get_json()["error"])

    def test_reprint_allows_previously_checked_active_card_and_rejects_revoked_cards(self):
        """10. Reusable ACTIVE cards (even with usage_count > 0) can reprint; REVOKED cards are excluded and rejected."""
        card, pin = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card.record_use()
        db.session.commit()

        # Previously checked ACTIVE card remains printable
        res_used_active = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_used_active.status_code, 200)
        self.assertEqual(res_used_active.get_json()["items"][0]["pin"], pin)

        # Revoke card -> explicit request fails, criteria excludes it
        card.revoke()
        db.session.commit()

        res_revoked = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_revoked.status_code, 400)
        self.assertIn("Only ACTIVE cards can be reprinted", res_revoked.get_json()["error"])

        res_crit = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_crit.status_code, 200)
        self.assertEqual(res_crit.get_json()["count"], 0)

    def test_ordinary_endpoints_still_exclude_credentials(self):
        """12. Ordinary list, detail, and revoke endpoints never expose PINs or fingerprints."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res_list = self.client.get(
            f"/api/scratch-cards?school_id={self.school_a.id}",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_list.status_code, 200)
        for c in res_list.get_json():
            self.assertNotIn("pin", c)
            self.assertNotIn("pin_fingerprint", c)

        res_detail = self.client.get(
            f"/api/scratch-cards/{card.id}",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_detail.status_code, 200)
        detail_card = res_detail.get_json()
        self.assertNotIn("pin", detail_card)
        self.assertNotIn("pin_fingerprint", detail_card)

        res_revoke = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_revoke.status_code, 200)
        revoked_card = res_revoke.get_json()
        self.assertNotIn("pin", revoked_card)
        self.assertNotIn("pin_fingerprint", revoked_card)

    def test_reprint_is_read_only_and_preserves_card_state(self):
        """13. Reprinting does not modify card status, usage stats, revoked_at, pin, or fingerprint."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        orig_status = card.status
        orig_created_at = card.created_at
        orig_usage_count = card.usage_count
        orig_first_used = card.first_used_at
        orig_last_used = card.last_used_at
        orig_revoked_at = card.revoked_at
        orig_pin = card.pin
        orig_fp = card.pin_fingerprint

        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [card.id]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)

        reloaded_card = db.session.get(ScratchCard, card.id)
        self.assertEqual(reloaded_card.status, orig_status)
        self.assertEqual(reloaded_card.created_at, orig_created_at)
        self.assertEqual(reloaded_card.usage_count, orig_usage_count)
        self.assertEqual(reloaded_card.first_used_at, orig_first_used)
        self.assertEqual(reloaded_card.last_used_at, orig_last_used)
        self.assertEqual(reloaded_card.revoked_at, orig_revoked_at)
        self.assertEqual(reloaded_card.pin, orig_pin)
        self.assertEqual(reloaded_card.pin_fingerprint, orig_fp)

    def test_reprint_rejects_excessive_batch_sizes_and_invalid_filters(self):
        """14. Invalid filters and excessive batch sizes (>100) are rejected with 400."""
        res_large_ids = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": list(range(1, 102))},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_large_ids.status_code, 400)
        self.assertIn("cannot exceed 100", res_large_ids.get_json()["error"])

        res_large_per_page = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "per_page": 101,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_large_per_page.status_code, 400)
        self.assertIn("cannot exceed 100", res_large_per_page.get_json()["error"])

        res_disallowed_query = self.client.post(
            "/api/scratch-cards/reprint?foo=bar",
            json={"school_id": self.school_a.id, "card_ids": [1]},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_disallowed_query.status_code, 400)

        res_disallowed_body = self.client.post(
            "/api/scratch-cards/reprint",
            json={"school_id": self.school_a.id, "card_ids": [1], "disallowed_field": 123},
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_disallowed_body.status_code, 400)

    def test_reprint_criteria_based_with_stored_class_filter(self):
        """15. Criteria-based reprint filters using stored ScratchCard.school_class_id."""
        card1, pin1 = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        res = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["items"][0]["card"]["id"], card1.id)
        self.assertEqual(data["items"][0]["card"]["school_class_id"], self.class_a.id)
        self.assertEqual(data["items"][0]["pin"], pin1)

    def test_reprint_card_ids_combined_with_session_term_and_class_filters_success_and_rejection(self):
        """16. Explicit card_ids combined with session, term, and class filters enforces stored card scope."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        res_ok = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "card_ids": [card1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
                "school_class_id": self.class_a.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.get_json()["count"], 1)

        res_bad_term = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "card_ids": [card1.id],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a2.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_bad_term.status_code, 400)
        self.assertIn("does not match the requested academic term", res_bad_term.get_json()["error"])

        res_bad_class = self.client.post(
            "/api/scratch-cards/reprint",
            json={
                "school_id": self.school_a.id,
                "card_ids": [card1.id],
                "school_class_id": self.class_a2.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_bad_class.status_code, 400)
        self.assertIn("does not match the requested school class", res_bad_class.get_json()["error"])

    def test_reprint_uses_stored_original_class_even_if_placement_changes(self):
        """17. Reprint uses immutable ScratchCard.school_class_id even if placement.is_current flips."""
        card1, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )

        placement = StudentTermPlacement.query.filter_by(
            academic_term_id=self.term_a1.id,
            school_class_id=self.class_a.id,
        ).first()
        placement.is_current = False
        db.session.commit()

        try:
            res_orig_class = self.client.post(
                "/api/scratch-cards/reprint",
                json={
                    "school_id": self.school_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                    "school_class_id": self.class_a.id,
                },
                headers=self._auth(self.token_super_admin),
            )
            self.assertEqual(res_orig_class.status_code, 200)
            self.assertEqual(res_orig_class.get_json()["count"], 1)
            self.assertEqual(
                res_orig_class.get_json()["items"][0]["card"]["school_class_id"],
                self.class_a.id,
            )
        finally:
            placement.is_current = True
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
            enr1.status = "inactive"
            db.session.commit()

            res = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_id": self.school_a.id,
                    "school_class_id": self.class_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth(self.token_super_admin),
            )
            self.assertEqual(res.status_code, 201)
            data = res.get_json()
            self.assertEqual(data["count"], 1)
            self.assertEqual(data["items"][0]["card"]["student_id"], self.student_2.id)
            self.assertEqual(data["items"][0]["card"]["school_class_id"], self.class_a.id)

            ScratchCard.query.filter(ScratchCard.school_id.in_(self.created_school_ids)).delete(synchronize_session=False)

            enr2.status = "inactive"
            db.session.commit()

            res_empty = self.client.post(
                "/api/scratch-cards/roster",
                json={
                    "school_id": self.school_a.id,
                    "school_class_id": self.class_a.id,
                    "academic_session_id": self.session_a.id,
                    "academic_term_id": self.term_a1.id,
                },
                headers=self._auth(self.token_super_admin),
            )
            self.assertEqual(res_empty.status_code, 400)
            self.assertIn("No eligible students found", res_empty.get_json()["error"])
        finally:
            enr1.status = "active"
            enr2.status = "active"
            db.session.commit()

    def test_malformed_stored_pin_rejection(self):
        """19. serialize_card_for_printing rejects malformed stored PINs."""
        dummy_card = ScratchCard(
            id=99991,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            school_class_id=self.class_a.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
            pin="123456789012",
            pin_fingerprint="a" * 64,
            status=ScratchCard.STATUS_ACTIVE,
        )
        dummy_card.__dict__["pin"] = "12345"
        with self.assertRaises(ValueError) as ctx:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx.exception))

        dummy_card.__dict__["pin"] = "12345678901A"
        with self.assertRaises(ValueError) as ctx2:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx2.exception))

        dummy_card.__dict__["pin"] = True
        with self.assertRaises(ValueError) as ctx3:
            ScratchCardService.serialize_card_for_printing(dummy_card)
        self.assertIn("malformed stored PIN", str(ctx3.exception))

    def test_revoke_scratch_card_works_after_uses_and_rejects_already_revoked(self):
        """20. Revoking a previously used ACTIVE card succeeds; revoking an already REVOKED card fails."""
        card, _ = ScratchCardService.generate_scratch_card(
            calling_user=self.user_super_admin,
            school_id=self.school_a.id,
            student_id=self.student_1.id,
            academic_session_id=self.session_a.id,
            academic_term_id=self.term_a1.id,
        )
        card.record_use()
        db.session.commit()

        res_rev = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_rev.status_code, 200)
        self.assertEqual(res_rev.get_json()["status"], ScratchCard.STATUS_REVOKED)
        self.assertEqual(res_rev.get_json()["usage_count"], 1)

        res_rev_again = self.client.post(
            f"/api/scratch-cards/{card.id}/revoke",
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res_rev_again.status_code, 400)
        self.assertIn("current status is 'REVOKED'", res_rev_again.get_json()["error"])

    def test_bulk_generation_atomic_rollback_on_failure(self):
        """21. Bulk generation rolls back atomically if any student in the batch fails."""
        initial_count = ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).count()

        res = self.client.post(
            "/api/scratch-cards/bulk",
            json={
                "school_id": self.school_a.id,
                "student_ids": [self.student_1.id, 9999999],
                "academic_session_id": self.session_a.id,
                "academic_term_id": self.term_a1.id,
            },
            headers=self._auth(self.token_super_admin),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Student with ID 9999999 not found", res.get_json()["error"])
        self.assertEqual(
            ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).count(),
            initial_count,
        )

    @contextmanager
    def _capture_select_queries(self):
        selects = []

        def _before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
            normalized = " ".join((statement or "").strip().split())
            if normalized.upper().startswith("SELECT "):
                selects.append(normalized)

        event.listen(db.engine, "before_cursor_execute", _before_cursor_execute)
        try:
            yield selects
        finally:
            event.remove(db.engine, "before_cursor_execute", _before_cursor_execute)

    def _seed_batch_students_for_n1(self, count: int = 8):
        students = []
        enrollments = []
        placements = []
        for idx in range(count):
            cls_id = self.class_a.id if idx < (count // 2) else self.class_a2.id
            st = Student(
                school_id=self.school_a.id,
                registration_number=f"N1/REG/{idx + 1:03d}",
                surname="Okeke",
                first_name=f"Ada{idx + 1:02d}",
                gender="Female",
                date_of_birth=date(2011, 1, 1 + idx),
                is_active=True,
            )
            students.append(st)
        db.session.add_all(students)
        db.session.flush()

        for st in students:
            enrollments.append(
                StudentEnrollment(
                    student_id=st.id,
                    academic_session_id=self.session_a.id,
                    enrollment_date=date(2025, 9, 1),
                    status="active",
                )
            )
        db.session.add_all(enrollments)
        db.session.flush()

        for idx, enr in enumerate(enrollments):
            cls_id = self.class_a.id if idx < (count // 2) else self.class_a2.id
            placements.append(
                StudentTermPlacement(
                    student_enrollment_id=enr.id,
                    academic_term_id=self.term_a1.id,
                    school_class_id=cls_id,
                    placement_date=date(2025, 9, 1),
                    is_current=True,
                )
            )
        db.session.add_all(placements)
        db.session.commit()
        return (
            [s.id for s in students],
            [e.id for e in enrollments],
            [p.id for p in placements],
        )

    def _cleanup_batch_students_for_n1(self, student_ids, enrollment_ids, placement_ids):
        db.session.rollback()
        ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).delete(synchronize_session=False)
        if placement_ids:
            StudentTermPlacement.query.filter(
                StudentTermPlacement.id.in_(placement_ids)
            ).delete(synchronize_session=False)
        if enrollment_ids:
            StudentEnrollment.query.filter(
                StudentEnrollment.id.in_(enrollment_ids)
            ).delete(synchronize_session=False)
        if student_ids:
            Student.query.filter(Student.id.in_(student_ids)).delete(synchronize_session=False)
        db.session.commit()

    def test_22_generation_and_replace_serialize_without_lazy_queries(self):
        """
        Verifies bulk, roster, whole-school generation and replacement eagerly load all
        serializer relationships so serializing N cards performs zero per-card SELECTs.
        """
        student_ids, enrollment_ids, placement_ids = self._seed_batch_students_for_n1(count=8)
        expected_reg_by_sid = {sid: f"N1/REG/{i + 1:03d}" for i, sid in enumerate(student_ids)}

        try:
            # A. Bulk generation (8 cards) -> 0 SELECTs during metadata & printing serialization
            bulk_results = ScratchCardService.generate_scratch_cards_bulk(
                calling_user=self.user_super_admin.id,
                school_id=self.school_a.id,
                student_ids=student_ids,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )
            self.assertEqual(len(bulk_results), 8)
            with self._capture_select_queries() as ser_selects:
                meta_list = [ScratchCardService.serialize_card_metadata(c) for c, _ in bulk_results]
                print_list = [ScratchCardService.serialize_card_for_printing(c) for c, _ in bulk_results]
            self.assertEqual(
                ser_selects,
                [],
                f"Expected 0 lazy SELECTs serializing bulk generation cards, got: {ser_selects}",
            )
            self.assertEqual(
                [(m["student_id"], m["registration_number"]) for m in meta_list],
                [(sid, expected_reg_by_sid[sid]) for sid in student_ids],
            )
            self.assertEqual(
                [(p["card"]["student_id"], p["card"]["registration_number"]) for p in print_list],
                [(sid, expected_reg_by_sid[sid]) for sid in student_ids],
            )

            # B. Replacement returns reloaded replacement card -> 0 SELECTs during serialization
            first_card_id = bulk_results[0][0].id
            rep_card, rep_pin = ScratchCardService.replace_scratch_card(
                calling_user=self.user_super_admin.id,
                card_id=first_card_id,
            )
            self.assertNotEqual(rep_card.id, first_card_id)
            with self._capture_select_queries() as rep_ser_selects:
                rep_meta = ScratchCardService.serialize_card_metadata(rep_card)
                rep_print = ScratchCardService.serialize_card_for_printing(rep_card)
            self.assertEqual(rep_ser_selects, [])
            self.assertEqual(rep_meta["registration_number"], expected_reg_by_sid[rep_card.student_id])
            self.assertEqual(rep_print["card"]["registration_number"], expected_reg_by_sid[rep_card.student_id])
            self.assertEqual(rep_print["pin"], rep_pin)

            ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).delete(synchronize_session=False)
            db.session.commit()

            # C. Whole-school generation (10 active students across class_a & class_a2) -> 0 SELECTs during serialization
            school_res = ScratchCardService.generate_scratch_cards_for_school(
                calling_user=self.user_super_admin.id,
                school_id=self.school_a.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
            )
            self.assertEqual(school_res["generated_count"], 10)
            with self._capture_select_queries() as school_ser_selects:
                school_metas = [ScratchCardService.serialize_card_metadata(c) for c, _ in school_res["items"]]
                school_prints = [ScratchCardService.serialize_card_for_printing(c) for c, _ in school_res["items"]]
            self.assertEqual(school_ser_selects, [])
            for m, p in zip(school_metas, school_prints):
                if m["student_id"] in expected_reg_by_sid:
                    self.assertEqual(m["registration_number"], expected_reg_by_sid[m["student_id"]])
                    self.assertEqual(p["card"]["registration_number"], expected_reg_by_sid[m["student_id"]])

            ScratchCard.query.filter(ScratchCard.school_id == self.school_a.id).delete(synchronize_session=False)
            db.session.commit()

            # D. Class-roster generation (4 students in class_a2) -> 0 SELECTs during serialization
            roster_results = ScratchCardService.generate_scratch_cards_for_class_roster(
                calling_user=self.user_super_admin.id,
                school_id=self.school_a.id,
                academic_session_id=self.session_a.id,
                academic_term_id=self.term_a1.id,
                school_class_id=self.class_a2.id,
            )
            self.assertEqual(len(roster_results), 4)
            with self._capture_select_queries() as roster_ser_selects:
                roster_metas = [ScratchCardService.serialize_card_metadata(c) for c, _ in roster_results]
            self.assertEqual(roster_ser_selects, [])
            for m in roster_metas:
                self.assertEqual(m["registration_number"], expected_reg_by_sid[m["student_id"]])
                self.assertEqual(m["class_name"], "JSS 1 Silver")
        finally:
            self._cleanup_batch_students_for_n1(student_ids, enrollment_ids, placement_ids)

    def test_23_reprint_mode_a_and_b_use_bounded_queries_without_extra_table_locks(self):
        """
        With expired SQLAlchemy ORM state, verifies both Mode A (explicit card_ids) and
        Mode B (criteria + pagination) execute bounded constant queries independent of N
        and do not apply FOR SHARE / FOR UPDATE across joined relationship tables.
        """
        sa_id = self.user_super_admin.id
        school_id = self.school_a.id
        session_id = self.session_a.id
        term_id = self.term_a1.id

        student_ids, enrollment_ids, placement_ids = self._seed_batch_students_for_n1(count=8)
        expected_reg_by_sid = {sid: f"N1/REG/{i + 1:03d}" for i, sid in enumerate(student_ids)}

        try:
            bulk_results = ScratchCardService.generate_scratch_cards_bulk(
                calling_user=sa_id,
                school_id=school_id,
                student_ids=student_ids,
                academic_session_id=session_id,
                academic_term_id=term_id,
            )
            all_card_ids = [c.id for c, _ in bulk_results]
            two_ids = list(reversed(all_card_ids[:2]))
            eight_ids = list(reversed(all_card_ids))

            # Mode A: Expire entire identity map before N=2 vs N=8 -> bounded query count
            db.session.commit()
            db.session.expire_all()
            with self._capture_select_queries() as mode_a_small:
                res_a2 = ScratchCardService.reprint_scratch_cards(
                    calling_user=sa_id,
                    school_id=school_id,
                    card_ids=two_ids,
                )
            db.session.expire_all()
            with self._capture_select_queries() as mode_a_large:
                res_a8 = ScratchCardService.reprint_scratch_cards(
                    calling_user=sa_id,
                    school_id=school_id,
                    card_ids=eight_ids,
                )

            self.assertEqual([it["card"]["id"] for it in res_a2], two_ids)
            self.assertEqual([it["card"]["id"] for it in res_a8], eight_ids)
            for it in res_a8:
                self.assertEqual(
                    it["card"]["registration_number"],
                    expected_reg_by_sid[it["card"]["student_id"]],
                )
            self.assertEqual(
                len(mode_a_large),
                len(mode_a_small),
                f"Mode A query count grew with card count ({len(mode_a_small)} vs {len(mode_a_large)}): {mode_a_large}",
            )
            for sql in mode_a_large:
                if "FROM scratch_cards" in sql and ("FOR SHARE" in sql or "FOR UPDATE" in sql):
                    self.assertNotIn("JOIN ", sql.upper())

            # Mode B: Expire entire identity map before N=2 vs N=8 -> bounded query count
            db.session.expire_all()
            with self._capture_select_queries() as mode_b_small:
                res_b2 = ScratchCardService.reprint_scratch_cards(
                    calling_user=sa_id,
                    school_id=school_id,
                    academic_session_id=session_id,
                    academic_term_id=term_id,
                    page=1,
                    per_page=2,
                )
            db.session.expire_all()
            with self._capture_select_queries() as mode_b_large:
                res_b8 = ScratchCardService.reprint_scratch_cards(
                    calling_user=sa_id,
                    school_id=school_id,
                    academic_session_id=session_id,
                    academic_term_id=term_id,
                    page=1,
                    per_page=8,
                )

            self.assertEqual(len(res_b2), 2)
            self.assertEqual(len(res_b8), 8)
            self.assertEqual(
                [it["card"]["registration_number"] for it in res_b8],
                [f"N1/REG/{i + 1:03d}" for i in range(8)],
            )
            self.assertEqual(
                len(mode_b_large),
                len(mode_b_small),
                f"Mode B query count grew with card count ({len(mode_b_small)} vs {len(mode_b_large)}): {mode_b_large}",
            )
            for sql in mode_b_large:
                if "FROM scratch_cards" in sql and ("FOR SHARE" in sql or "FOR UPDATE" in sql):
                    self.assertNotIn("JOIN ", sql.upper())
        finally:
            self._cleanup_batch_students_for_n1(student_ids, enrollment_ids, placement_ids)


if __name__ == "__main__":
    unittest.main()
