import unittest
from typing import Any, Dict

from app import create_app
from app.services.result.report_card_pdf_service import ReportCardPdfService


class TestReportCardPdfService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        self.valid_payload: Dict[str, Any] = {
            "school": {
                "name": "Federal Government College Lagos",
                "email": "info@fgclagos.edu.ng",
                "phone": "+234 803 123 4567",
                "address": "Victoria Island, Lagos State, Nigeria",
            },
            "student": {
                "registration_number": "FGC/2026/00142",
                "full_name": "Okonkwo Emeka Chinedu",
                "surname": "Okonkwo",
                "first_name": "Emeka",
                "other_name": "Chinedu",
            },
            "academic_session": {
                "name": "2025/2026 Academic Session",
            },
            "academic_term": {
                "name": "First Term",
                "term_number": 1,
            },
            "school_class": {
                "name": "SS 2 Science A",
                "level": "SS 2",
                "arm": "Science A",
            },
            "summary": {
                "total_score": 754,
                "divisor": 9,
                "final_average": 83.78,
                "position": 3,
                "class_size": 42,
                "subjects_offered": 9,
            },
            "subjects": [
                {
                    "subject_name": "Mathematics",
                    "ca_score": 18,
                    "test_score": 17,
                    "exam_score": 55,
                    "total_score": 90,
                    "ca_weight": 20,
                    "test_weight": 20,
                    "exam_weight": 60,
                    "grade": "A1",
                    "remark": "Excellent",
                    "is_score_missing": False,
                    "class_highest": 95,
                    "class_lowest": 42,
                    "class_average": 71.50,
                },
                {
                    "subject_name": "English Language",
                    "ca_score": 15,
                    "test_score": 16,
                    "exam_score": 50,
                    "total_score": 81,
                    "ca_weight": 20,
                    "test_weight": 20,
                    "exam_weight": 60,
                    "grade": "A1",
                    "remark": "Distinction",
                    "is_score_missing": False,
                    "class_highest": 88,
                    "class_lowest": 38,
                    "class_average": 65.20,
                },
            ],
            "psychomotor_evaluations": [
                {
                    "skill_name": "Punctuality",
                    "rating": 4,
                    "rating_label": "Excellent",
                },
                {
                    "skill_name": "Attentiveness",
                    "rating": 3,
                    "rating_label": "Good",
                },
            ],
            "grading_scale": [
                {"grade": "A1", "min_score": 75, "max_score": 100, "remark": "Excellent"},
                {"grade": "B2", "min_score": 70, "max_score": 74, "remark": "Very Good"},
                {"grade": "B3", "min_score": 65, "max_score": 69, "remark": "Good"},
                {"grade": "C4", "min_score": 60, "max_score": 64, "remark": "Credit"},
                {"grade": "C5", "min_score": 55, "max_score": 59, "remark": "Credit"},
                {"grade": "C6", "min_score": 50, "max_score": 54, "remark": "Credit"},
                {"grade": "D7", "min_score": 45, "max_score": 49, "remark": "Pass"},
                {"grade": "E8", "min_score": 40, "max_score": 44, "remark": "Pass"},
                {"grade": "F9", "min_score": 0, "max_score": 39, "remark": "Fail"},
            ],
            "metadata": {
                "published_at": "2026-03-28T14:30:00+00:00",
            },
        }

    # =========================================================================
    # PDF Compilation Tests
    # =========================================================================

    def test_generate_report_card_pdf_success(self):
        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(self.valid_payload)
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(len(pdf_bytes) > 1000)
        # Check standard PDF magic header
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        # Check standard PDF end marker in trailing bytes
        self.assertIn(b"%%EOF", pdf_bytes[-1024:])

    def test_generate_report_card_pdf_includes_academixhive_footer_branding(self):
        import base64
        import re
        import zlib

        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(self.valid_payload)
        extracted_chunks = []
        for match in re.finditer(rb"stream[\r\n]+(.*?)endstream", pdf_bytes, re.DOTALL):
            stream_data = match.group(1).strip()
            a85_payload = stream_data[:-2] if stream_data.endswith(b"~>") else stream_data
            try:
                decoded = base64.a85decode(a85_payload)
                extracted_chunks.append(zlib.decompress(decoded).decode("latin-1", errors="ignore"))
            except Exception:
                try:
                    extracted_chunks.append(zlib.decompress(stream_data).decode("latin-1", errors="ignore"))
                except Exception:
                    extracted_chunks.append(stream_data.decode("latin-1", errors="ignore"))
        full_content = "\n".join(extracted_chunks)
        self.assertIn("AcademixHive Student Term Report", full_content)

    def test_generate_report_card_pdf_multipage_handling(self):
        # Create 18 subjects to trigger multi-page layout
        large_payload = dict(self.valid_payload)
        base_subj = self.valid_payload["subjects"][0]
        large_payload["subjects"] = [
            dict(base_subj, subject_name=f"Subject {i}") for i in range(1, 19)
        ]
        large_payload["summary"] = dict(
            self.valid_payload["summary"], divisor=18, subjects_offered=18
        )

        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(large_payload)
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(len(pdf_bytes) > 2000)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

    def test_generate_report_card_pdf_null_optionals(self):
        payload = dict(self.valid_payload)
        payload["summary"] = dict(
            self.valid_payload["summary"],
            final_average=None,
            position=None,
        )
        payload["metadata"] = {"published_at": None}
        pdf_bytes = ReportCardPdfService.generate_report_card_pdf(payload)
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

    # =========================================================================
    # Payload Validation Tests
    # =========================================================================

    def test_generate_report_card_pdf_rejects_non_dict(self):
        for bad in [None, 123, "payload", [1, 2, 3], True]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ReportCardPdfService.generate_report_card_pdf(bad)

    def test_generate_report_card_pdf_rejects_missing_sections(self):
        required_sections = [
            "school",
            "student",
            "academic_session",
            "academic_term",
            "school_class",
            "summary",
            "subjects",
            "psychomotor_evaluations",
            "grading_scale",
            "metadata",
        ]
        for sec in required_sections:
            with self.subTest(sec=sec):
                payload = dict(self.valid_payload)
                del payload[sec]
                with self.assertRaises(ValueError):
                    ReportCardPdfService.generate_report_card_pdf(payload)

    def test_generate_report_card_pdf_rejects_invalid_divisor(self):
        for bad_divisor in [0, -1, -5, None, "9"]:
            with self.subTest(bad_divisor=bad_divisor):
                payload = dict(self.valid_payload)
                payload["summary"] = dict(self.valid_payload["summary"], divisor=bad_divisor)
                with self.assertRaises(ValueError):
                    ReportCardPdfService.generate_report_card_pdf(payload)

    def test_generate_report_card_pdf_rejects_invalid_psychomotor_rating(self):
        for bad_rating in [0, 5, -1, None, "3", True]:
            with self.subTest(bad_rating=bad_rating):
                payload = dict(self.valid_payload)
                payload["psychomotor_evaluations"] = [
                    {"skill_name": "Punctuality", "rating": bad_rating, "rating_label": "Bad"}
                ]
                with self.assertRaises(ValueError):
                    ReportCardPdfService.generate_report_card_pdf(payload)


if __name__ == "__main__":
    unittest.main()
