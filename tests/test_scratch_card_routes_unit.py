from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from flask import g

from app import create_app
from app.models.scratch_card import ScratchCard
from app.routes.scratch_card_routes import (
    get_scratch_card,
    replace_scratch_card,
    revoke_scratch_card,
)
from app.services.auth import TargetSchoolResolver
from app.services.auth.auth_service import AuthService
from app.services.result.report_card_token_service import ReportCardTokenService
from app.services.result.scratch_card_service import ScratchCardService


class TestScratchCardRoutesUnit(unittest.TestCase):
    """
    Non-database unit tests for app/routes/scratch_card_routes.py:
    - Strict card_id validation (booleans, non-integers, non-positive values)
    - Unambiguous reprint request semantics & filter forwarding (no silent drops)
    - Revoked card exclusion in criteria-based reprint
    - Cache-Control: no-store on all plaintext PIN responses (and no PINs on metadata routes)
    - Authorization delegation to ScratchCardService and TargetSchoolResolver
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        self.sa_user = SimpleNamespace(
            id=1,
            full_name="Platform Super Admin",
            is_active=True,
            must_change_password=False,
            school_id=None,
            school=None,
        )
        self.school = SimpleNamespace(id=10, owner_id=1, is_active=True)
        with self.app.app_context():
            self.token = AuthService.create_access_token(1)
        self.headers = {"Authorization": f"Bearer {self.token}"}

    def _make_card_stub(self, card_id=50, status=ScratchCard.STATUS_ACTIVE, pin="123456789012"):
        card = ScratchCard(
            id=card_id,
            school_id=10,
            student_id=20,
            school_class_id=30,
            academic_session_id=40,
            academic_term_id=50,
            pin=pin,
            pin_fingerprint="a" * 64,
            status=status,
            created_by=1,
            created_at=datetime.now(timezone.utc),
            usage_count=0,
            first_used_at=None,
            last_used_at=None,
            revoked_at=datetime.now(timezone.utc) if status == ScratchCard.STATUS_REVOKED else None,
        )
        return card

    def test_strict_card_id_validation_on_detail_replace_and_revoke(self):
        # HTTP /0 paths return 400 from the route
        with patch("app.services.auth.decorators.db") as mock_auth_db, \
             patch.object(ScratchCardService, "get_scratch_card") as mock_get, \
             patch.object(ScratchCardService, "replace_scratch_card") as mock_rep, \
             patch.object(ScratchCardService, "revoke_scratch_card") as mock_rev:
            mock_auth_db.session.get.return_value = self.sa_user

            self.assertEqual(self.client.get("/api/scratch-cards/0", headers=self.headers).status_code, 400)
            self.assertEqual(self.client.post("/api/scratch-cards/0/replace", headers=self.headers).status_code, 400)
            self.assertEqual(self.client.post("/api/scratch-cards/0/revoke", headers=self.headers).status_code, 400)
            mock_get.assert_not_called()
            mock_rep.assert_not_called()
            mock_rev.assert_not_called()

        # Direct view invocation with booleans, strings, floats, None, and non-positive ints
        invalid_ids = (True, False, None, 0, -5, "1", 1.5)
        for view_fn, method, path in (
            (get_scratch_card.__wrapped__, "GET", "/api/scratch-cards/1"),
            (replace_scratch_card.__wrapped__, "POST", "/api/scratch-cards/1/replace"),
            (revoke_scratch_card.__wrapped__, "POST", "/api/scratch-cards/1/revoke"),
        ):
            for bad_id in invalid_ids:
                with self.subTest(fn=view_fn.__name__, bad_id=bad_id), \
                     self.app.test_request_context(path, method=method), \
                     patch.object(ScratchCardService, "get_scratch_card") as mock_get, \
                     patch.object(ScratchCardService, "replace_scratch_card") as mock_rep, \
                     patch.object(ScratchCardService, "revoke_scratch_card") as mock_rev:
                    g.current_user = self.sa_user
                    resp, status_code = view_fn(bad_id)
                    self.assertEqual(status_code, 400)
                    self.assertIn("card_id", resp.get_json()["error"])
                    mock_get.assert_not_called()
                    mock_rep.assert_not_called()
                    mock_rev.assert_not_called()

    def test_reprint_request_semantics_and_conflicting_criteria(self):
        invalid_payloads = (
            # Explicit card_ids combined with pagination -> 400
            ({"school_id": 10, "card_ids": [1, 2], "page": 1}, "Pagination parameters"),
            ({"school_id": 10, "card_ids": [1, 2], "per_page": 10}, "Pagination parameters"),
            # Missing both card_ids and session/term -> 400
            ({"school_id": 10}, "Either card_ids or both"),
            ({"school_id": 10, "school_class_id": 30}, "Either card_ids or both"),
            # Incomplete criteria mode -> 400
            ({"school_id": 10, "academic_session_id": 40}, "academic_term_id is required"),
            ({"school_id": 10, "academic_term_id": 50}, "academic_session_id is required"),
            # Duplicate / excessive / boolean card_ids -> 400
            ({"school_id": 10, "card_ids": [1, 1]}, "Duplicate card IDs"),
            ({"school_id": 10, "card_ids": list(range(1, 102))}, "cannot exceed 100"),
            ({"school_id": 10, "card_ids": [True]}, "card_ids[0]"),
            ({"school_id": 10, "card_ids": [1], "per_page": 101}, "per_page cannot exceed 100"),
        )

        for payload, expected_err in invalid_payloads:
            with self.subTest(payload=payload), \
                 patch("app.services.auth.decorators.db") as mock_auth_db, \
                 patch.object(TargetSchoolResolver, "resolve_target_school", return_value=self.school), \
                 patch.object(ScratchCardService, "reprint_scratch_cards") as mock_reprint:
                mock_auth_db.session.get.return_value = self.sa_user
                res = self.client.post("/api/scratch-cards/reprint", json=payload, headers=self.headers)
                self.assertEqual(res.status_code, 400, res.get_json())
                self.assertIn(expected_err, res.get_json()["error"])
                mock_reprint.assert_not_called()

        # Combining card_ids with session/term/class forwards ALL filters rather than silently dropping them
        with patch("app.services.auth.decorators.db") as mock_auth_db, \
             patch.object(TargetSchoolResolver, "resolve_target_school", return_value=self.school), \
             patch.object(ScratchCardService, "reprint_scratch_cards", return_value=[{"card": {"id": 1}, "pin": "012345678901"}]) as mock_reprint:
            mock_auth_db.session.get.return_value = self.sa_user
            res = self.client.post(
                "/api/scratch-cards/reprint",
                json={
                    "school_id": 10,
                    "card_ids": [1],
                    "academic_session_id": 40,
                    "academic_term_id": 50,
                    "school_class_id": 30,
                },
                headers=self.headers,
            )
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.headers.get("Cache-Control"), "no-store")
            mock_reprint.assert_called_once_with(
                calling_user=self.sa_user,
                school_id=10,
                card_ids=[1],
                academic_session_id=40,
                academic_term_id=50,
                school_class_id=30,
                page=None,
                per_page=None,
            )

        # Mismatched scope raised by service returns 400
        with patch("app.services.auth.decorators.db") as mock_auth_db, \
             patch.object(TargetSchoolResolver, "resolve_target_school", return_value=self.school), \
             patch.object(ScratchCardService, "reprint_scratch_cards", side_effect=ValueError("Scratch card with ID 1 does not match the requested school class.")):
            mock_auth_db.session.get.return_value = self.sa_user
            res = self.client.post(
                "/api/scratch-cards/reprint",
                json={"school_id": 10, "card_ids": [1], "school_class_id": 999},
                headers=self.headers,
            )
            self.assertEqual(res.status_code, 400)
            self.assertIn("does not match the requested school class", res.get_json()["error"])

    def test_criteria_reprint_excludes_revoked_cards_after_lock(self):
        """
        Verifies service-level criteria-based reprint excludes cards that become
        REVOKED concurrently before ScratchCard locks are acquired.
        """
        active_card = self._make_card_stub(card_id=11, status=ScratchCard.STATUS_ACTIVE, pin="001122334455")
        revoked_card = self._make_card_stub(card_id=12, status=ScratchCard.STATUS_REVOKED, pin="998877665544")

        session_obj = SimpleNamespace(id=40, school_id=10, name="2026/2027")
        term_obj = SimpleNamespace(id=50, academic_session_id=40, name="First Term", term_number=1)
        class_obj = SimpleNamespace(id=30, school_id=10, academic_session_id=40, level="SS1", arm="A")
        student_obj = SimpleNamespace(
            id=20, school_id=10, is_active=True, registration_number="REG-001",
            surname="Ade", first_name="Bola", other_name=None,
        )

        # Candidate query returns [(11, 20), (12, 20)]; locked cards include revoked card 12
        mock_cand_query = MagicMock()
        mock_cand_query.join.return_value.filter.return_value.order_by.return_value.limit.return_value.offset.return_value.all.return_value = [
            (11, 20),
            (12, 20),
        ]
        mock_student_query = MagicMock()
        mock_student_query.populate_existing.return_value.filter.return_value.order_by.return_value.with_for_update.return_value.all.return_value = [
            student_obj
        ]
        mock_card_lock_query = MagicMock()
        mock_card_lock_query.populate_existing.return_value.options.return_value = (
            mock_card_lock_query.populate_existing.return_value
        )
        mock_card_lock_query.populate_existing.return_value.filter.return_value.order_by.return_value.with_for_update.return_value.all.return_value = [
            active_card,
            revoked_card,
        ]

        with self.app.app_context(), \
             patch("app.services.result.scratch_card_service.db") as mock_db, \
             patch.object(ScratchCardService, "_authorize_caller", return_value=(self.sa_user, self.school)), \
             patch.object(ScratchCardService, "_authorize_and_lock_school_context", return_value=(self.sa_user, self.school)), \
             patch.object(ScratchCardService, "_lock_and_validate_session_term", return_value=(session_obj, term_obj)), \
             patch.object(ScratchCardService, "_lock_school_classes_for_session", return_value={30: class_obj}):
            mock_db.session.query.side_effect = [
                mock_cand_query,
                mock_student_query,
                mock_card_lock_query,
            ]
            items = ScratchCardService.reprint_scratch_cards(
                calling_user=self.sa_user,
                school_id=10,
                academic_session_id=40,
                academic_term_id=50,
            )

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["card"]["id"], 11)
        self.assertEqual(items[0]["pin"], "001122334455")

    def test_cache_control_no_store_on_all_credential_routes_and_metadata_exclusion(self):
        card_stub = self._make_card_stub(card_id=55, status=ScratchCard.STATUS_ACTIVE)
        revoked_stub = self._make_card_stub(card_id=55, status=ScratchCard.STATUS_REVOKED)
        reprint_item = {
            "card": ScratchCardService.serialize_card_metadata(card_stub),
            "pin": "123456789012",
        }

        with patch("app.services.auth.decorators.db") as mock_auth_db, \
             patch.object(TargetSchoolResolver, "resolve_target_school", return_value=self.school), \
             patch.object(ScratchCardService, "generate_scratch_card", return_value=(card_stub, "123456789012")), \
             patch.object(ScratchCardService, "generate_scratch_cards_bulk", return_value=[(card_stub, "123456789012")]), \
             patch.object(ScratchCardService, "generate_scratch_cards_for_class_roster", return_value=[(card_stub, "123456789012")]), \
             patch.object(
                 ScratchCardService,
                 "generate_scratch_cards_for_school",
                 return_value={
                     "school_id": 10,
                     "academic_session_id": 40,
                     "academic_term_id": 50,
                     "generated_count": 1,
                     "skipped_existing_count": 0,
                     "skipped_existing": [],
                     "skipped_ineligible_count": 0,
                     "skipped_ineligible": [],
                     "items": [(card_stub, "123456789012")],
                 },
             ), \
             patch.object(ScratchCardService, "replace_scratch_card", return_value=(card_stub, "987654321098")), \
             patch.object(ScratchCardService, "reprint_scratch_cards", return_value=[reprint_item]), \
             patch.object(ScratchCardService, "list_scratch_cards", return_value=[card_stub]), \
             patch.object(ScratchCardService, "get_scratch_card", return_value=card_stub), \
             patch.object(ScratchCardService, "revoke_scratch_card", return_value=revoked_stub):
            mock_auth_db.session.get.return_value = self.sa_user

            credential_requests = (
                ("POST", "/api/scratch-cards", {"school_id": 10, "student_id": 20, "academic_session_id": 40, "academic_term_id": 50}),
                ("POST", "/api/scratch-cards/bulk", {"school_id": 10, "student_ids": [20], "academic_session_id": 40, "academic_term_id": 50}),
                ("POST", "/api/scratch-cards/roster", {"school_id": 10, "school_class_id": 30, "academic_session_id": 40, "academic_term_id": 50}),
                ("POST", "/api/scratch-cards/school", {"school_id": 10, "academic_session_id": 40, "academic_term_id": 50}),
                ("POST", "/api/scratch-cards/55/replace", {}),
                ("POST", "/api/scratch-cards/reprint", {"school_id": 10, "card_ids": [55]}),
            )
            for method, path, body in credential_requests:
                with self.subTest(path=path):
                    res = self.client.open(path, method=method, json=body, headers=self.headers)
                    self.assertIn(res.status_code, (200, 201))
                    self.assertEqual(res.headers.get("Cache-Control"), "no-store")

            # Metadata endpoints do not expose plaintext PINs
            res_list = self.client.get("/api/scratch-cards?school_id=10", headers=self.headers)
            self.assertEqual(res_list.status_code, 200)
            self.assertNotIn("pin", res_list.get_json()[0])

            res_get = self.client.get("/api/scratch-cards/55", headers=self.headers)
            self.assertEqual(res_get.status_code, 200)
            self.assertNotIn("pin", res_get.get_json())

            res_rev = self.client.post("/api/scratch-cards/55/revoke", headers=self.headers)
            self.assertEqual(res_rev.status_code, 200)
            self.assertNotIn("pin", res_rev.get_json())

    def test_authorization_delegation_and_strict_query_int_parsing(self):
        # report_card_download token cannot authenticate to scratch-card routes
        with self.app.app_context():
            dl_token = ReportCardTokenService.create_download_token(
                school_id=10, student_id=20, school_class_id=30,
                academic_session_id=40, academic_term_id=50,
                student_term_result_id=60, scratch_card_id=55,
            )
        self.assertEqual(
            self.client.get("/api/scratch-cards?school_id=10", headers={"Authorization": f"Bearer {dl_token}"}).status_code,
            401,
        )

        # Non-ASCII / underscore / signed query params return 400
        with patch("app.services.auth.decorators.db") as mock_auth_db:
            mock_auth_db.session.get.return_value = self.sa_user
            for bad_q in ("1_0", "+1", "0", "-1", "abc"):
                res = self.client.get(f"/api/scratch-cards?school_id=10&page={bad_q}", headers=self.headers)
                self.assertEqual(res.status_code, 400)

        # Service PermissionError (e.g., school-scoped SUPER_ADMIN or non-owner) propagates as 403
        with patch("app.services.auth.decorators.db") as mock_auth_db, \
             patch.object(TargetSchoolResolver, "resolve_target_school", return_value=self.school), \
             patch.object(ScratchCardService, "list_scratch_cards", side_effect=PermissionError("Only owning platform SUPER_ADMIN accounts can access or manage scratch cards.")), \
             patch.object(ScratchCardService, "get_scratch_card", side_effect=PermissionError("Access denied.")), \
             patch.object(ScratchCardService, "revoke_scratch_card", side_effect=PermissionError("Access denied.")):
            mock_auth_db.session.get.return_value = self.sa_user
            self.assertEqual(self.client.get("/api/scratch-cards?school_id=10", headers=self.headers).status_code, 403)
            self.assertEqual(self.client.get("/api/scratch-cards/55", headers=self.headers).status_code, 403)
            self.assertEqual(self.client.post("/api/scratch-cards/55/revoke", headers=self.headers).status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
