from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from app import create_app
from app.models.result_computation_run import ResultComputationRun
from app.models.scratch_card import ScratchCard
from app.routes.public_result_routes import (
    GENERIC_DOWNLOAD_ERROR,
    MAX_PUBLIC_SCHOOLS_LIMIT,
    list_public_school_classes,
    list_public_school_terms,
)
from app.services.academic.score_entry_control_lock_service import ScoreEntryControlLockService
from app.services.auth.auth_service import AuthService
from app.services.result.public_result_service import PublicResultService
from app.services.result.report_card_token_service import ReportCardTokenService
from app.services.result.scratch_card_service import ScratchCardService


class TestPublicResultRoutesUnit(unittest.TestCase):
    """
    Non-database unit tests for app/routes/public_result_routes.py:
    - Redemption response Cache-Control & Pragma headers + preserved structure
    - Post-commit download-token creation failure and safe retry usage-count semantics
    - Strict school_id validation in public term & class discovery endpoints
    - Public school discovery search escaping, repeated-param rejection & result limit
    - Token-purpose enforcement & revoked-card download protection
    """

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def test_redeem_response_cache_headers_and_structure(self):
        redemption_result = {
            "report_card": {"student": {"registration_number": "REG-001"}, "subjects": []},
            "token_context": {
                "school_id": 1,
                "student_id": 2,
                "school_class_id": 3,
                "academic_session_id": 4,
                "academic_term_id": 5,
                "student_term_result_id": 6,
                "scratch_card_id": 7,
            },
        }
        payload = {
            "school_id": 1,
            "academic_term_id": 5,
            "school_class_id": 3,
            "registration_number": "REG-001",
            "pin": "012345678901",
        }

        with patch.object(PublicResultService, "redeem_scratch_card", return_value=redemption_result):
            resp = self.client.post("/api/public/results/redeem", json=payload)

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.headers.get("Cache-Control"),
            "no-store, no-cache, must-revalidate, max-age=0",
        )
        self.assertEqual(resp.headers.get("Pragma"), "no-cache")

        data = resp.get_json()
        self.assertEqual(set(data.keys()), {"report_card", "download_token", "download_url"})
        self.assertEqual(data["report_card"], redemption_result["report_card"])
        self.assertEqual(data["download_url"], "/api/public/results/report-cards/download")

        with self.app.app_context():
            claims = ReportCardTokenService.verify_download_token(data["download_token"])
        self.assertEqual(claims["scratch_card_id"], 7)
        self.assertEqual(claims["school_class_id"], 3)

    def test_post_commit_token_failure_and_retry_usage_semantics(self):
        """
        Verifies that PublicResultService.redeem_scratch_card() commits once (recording 1 use
        while keeping the card ACTIVE) before create_download_token() runs; a post-commit token
        failure returns 500 without rolling back committed card state, and retrying succeeds
        with 1 additional use (never duplicating usage inside a single redemption).
        """
        school = SimpleNamespace(id=1, name="Alpha School")
        session = SimpleNamespace(id=4, school_id=1, name="2026/2027")
        term = SimpleNamespace(id=5, academic_session_id=4, name="First Term", term_number=1)
        school_class = SimpleNamespace(id=3, school_id=1, academic_session_id=4, level="SS1", arm="A")
        student = SimpleNamespace(
            id=2, school_id=1, registration_number="REG-001", surname="Ade", first_name="Bola", other_name=None
        )
        enrollment = SimpleNamespace(id=11, student_id=2, academic_session_id=4, status="active")
        placement = SimpleNamespace(id=12, student_enrollment_id=11, academic_term_id=5, school_class_id=3)
        run = SimpleNamespace(
            id=13, school_id=1, academic_session_id=4, academic_term_id=5, school_class_id=3,
            is_active=True, status=ResultComputationRun.STATUS_PUBLISHED, divisor=5, student_count=1,
        )
        term_result = SimpleNamespace(
            id=6, computation_run_id=13, student_id=2, student_enrollment_id=11,
            student_term_placement_id=12, is_access_blocked=False,
        )

        card = ScratchCard(
            id=7,
            school_id=1,
            student_id=2,
            school_class_id=3,
            academic_session_id=4,
            academic_term_id=5,
            pin="012345678901",
            pin_fingerprint="b" * 64,
            status=ScratchCard.STATUS_ACTIVE,
            created_by=1,
            created_at=datetime.now(timezone.utc),
            usage_count=0,
        )

        def _make_query_mocks():
            q_pre_card = MagicMock()
            q_pre_card.filter.return_value.first.return_value = card
            q_sess = MagicMock()
            q_sess.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = session
            q_term = MagicMock()
            q_term.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = term
            q_cls = MagicMock()
            q_cls.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = school_class
            q_run = MagicMock()
            q_run.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = run
            q_student = MagicMock()
            q_student.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = student
            q_enr = MagicMock()
            q_enr.populate_existing.return_value.filter.return_value.order_by.return_value.with_for_update.return_value.first.return_value = enrollment
            q_place = MagicMock()
            q_place.populate_existing.return_value.filter.return_value.order_by.return_value.with_for_update.return_value.all.return_value = [placement]
            q_card = MagicMock()
            q_card.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = card
            q_res = MagicMock()
            q_res.populate_existing.return_value.filter.return_value.with_for_update.return_value.first.return_value = term_result
            return [q_pre_card, q_sess, q_term, q_cls, q_run, q_student, q_enr, q_place, q_card, q_res]

        payload = {
            "school_id": 1,
            "academic_term_id": 5,
            "school_class_id": 3,
            "registration_number": "REG-001",
            "pin": "012345678901",
        }
        fake_report = {"student": {"registration_number": "REG-001"}}

        # Attempt 1: redeem commits (usage_count 0 -> 1) before create_download_token raises
        with patch("app.services.result.public_result_service.db") as mock_db, \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=school), \
             patch.object(ScratchCardService, "generate_pin_fingerprint", return_value="b" * 64), \
             patch.object(ScratchCardService, "verify_pin", return_value=True), \
             patch.object(PublicResultService, "_assemble_report_card_payload", return_value=fake_report), \
             patch.object(ReportCardTokenService, "create_download_token", side_effect=RuntimeError("signing failure")):
            mock_db.session.query.side_effect = _make_query_mocks()
            resp1 = self.client.post("/api/public/results/redeem", json=payload)

        self.assertEqual(resp1.status_code, 500)
        mock_db.session.commit.assert_called_once()
        mock_db.session.rollback.assert_not_called()
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.usage_count, 1)

        # Attempt 2 (retry): reusable ACTIVE card succeeds and increments usage_count once (1 -> 2)
        with patch("app.services.result.public_result_service.db") as mock_db, \
             patch.object(ScoreEntryControlLockService, "lock_school_shared", return_value=school), \
             patch.object(ScratchCardService, "generate_pin_fingerprint", return_value="b" * 64), \
             patch.object(ScratchCardService, "verify_pin", return_value=True), \
             patch.object(PublicResultService, "_assemble_report_card_payload", return_value=fake_report):
            mock_db.session.query.side_effect = _make_query_mocks()
            resp2 = self.client.post("/api/public/results/redeem", json=payload)

        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(
            resp2.headers.get("Cache-Control"),
            "no-store, no-cache, must-revalidate, max-age=0",
        )
        self.assertEqual(card.status, ScratchCard.STATUS_ACTIVE)
        self.assertEqual(card.usage_count, 2)
        self.assertIn("download_token", resp2.get_json())

    def test_discovery_endpoints_strict_school_id_and_query_validation(self):
        with patch.object(PublicResultService, "list_published_terms") as mock_terms, \
             patch.object(PublicResultService, "list_published_classes") as mock_classes:
            self.assertEqual(self.client.get("/api/public/schools/0/terms").status_code, 400)
            self.assertEqual(
                self.client.get("/api/public/schools/0/classes?academic_term_id=1").status_code,
                400,
            )
            self.assertEqual(
                self.client.get("/api/public/schools/1/classes?academic_term_id=1&academic_term_id=2").status_code,
                400,
            )
            self.assertEqual(
                self.client.get("/api/public/schools/1/terms?unexpected=1").status_code,
                400,
            )
            mock_terms.assert_not_called()
            mock_classes.assert_not_called()

        for bad_id in (True, False, None, 0, -5, "1", 1.5):
            with self.subTest(bad_id=bad_id), \
                 patch.object(PublicResultService, "list_published_terms") as mock_terms, \
                 patch.object(PublicResultService, "list_published_classes") as mock_classes:
                with self.app.test_request_context("/api/public/schools/1/terms"):
                    resp_t, status_t = list_public_school_terms(bad_id)
                    self.assertEqual(status_t, 400)
                    self.assertIn("school_id", resp_t.get_json()["error"])

                with self.app.test_request_context("/api/public/schools/1/classes?academic_term_id=5"):
                    resp_c, status_c = list_public_school_classes(bad_id)
                    self.assertEqual(status_c, 400)
                    self.assertIn("school_id", resp_c.get_json()["error"])

                mock_terms.assert_not_called()
                mock_classes.assert_not_called()

    def test_list_public_schools_search_escaping_repeated_params_and_limit(self):
        # Repeated and unknown params rejected
        self.assertEqual(
            self.client.get("/api/public/schools?search=a&search=b").status_code, 400
        )
        self.assertEqual(
            self.client.get("/api/public/schools?limit=10").status_code, 400
        )
        self.assertEqual(
            self.client.get(f"/api/public/schools?search={'a' * 101}").status_code, 400
        )

        # Wildcard escaping & MAX_PUBLIC_SCHOOLS_LIMIT enforcement
        fake_schools = [SimpleNamespace(id=1, name="Alpha_100%\\School")]
        mock_query = MagicMock()
        mock_query.filter.return_value = mock_query
        mock_query.order_by.return_value = mock_query
        mock_query.limit.return_value = mock_query
        mock_query.all.return_value = fake_schools

        with patch("app.routes.public_result_routes.School") as mock_school_cls:
            mock_school_cls.query.filter.return_value = mock_query
            resp = self.client.get("/api/public/schools?search=100%25_%5C")

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), [{"id": 1, "name": "Alpha_100%\\School"}])
        mock_school_cls.name.ilike.assert_called_once_with(r"%100\%\_\\%", escape="\\")
        mock_query.limit.assert_called_once_with(MAX_PUBLIC_SCHOOLS_LIMIT)

    def test_download_token_purpose_and_revoked_card_protection_intact(self):
        # Standard staff user token rejected on download route with 401
        with self.app.app_context():
            staff_token = AuthService.create_access_token(1)
            dl_token = ReportCardTokenService.create_download_token(
                school_id=1,
                student_id=2,
                school_class_id=3,
                academic_session_id=4,
                academic_term_id=5,
                student_term_result_id=6,
                scratch_card_id=7,
            )

        res_staff = self.client.get(
            "/api/public/results/report-cards/download",
            headers={"Authorization": f"Bearer {staff_token}"},
        )
        self.assertEqual(res_staff.status_code, 401)

        # Revoked card / eligibility failure returns generic 400 error without exposing internal status
        with patch.object(
            PublicResultService,
            "get_report_card_for_download",
            side_effect=ValueError(PublicResultService.GENERIC_REDEMPTION_ERROR),
        ):
            res_revoked = self.client.get(
                "/api/public/results/report-cards/download",
                headers={"Authorization": f"Bearer {dl_token}"},
            )
        self.assertEqual(res_revoked.status_code, 400)
        self.assertEqual(res_revoked.get_json()["error"], GENERIC_DOWNLOAD_ERROR)


if __name__ == "__main__":
    unittest.main(verbosity=2)
