import copy
import csv
import io
import unittest
from decimal import Decimal

import openpyxl

from app.services.result.report_export_service import ReportExportService


class TestReportExportService(unittest.TestCase):
    """
    Pure in-memory serializer tests for ReportExportService.
    Requires no database connection.
    """

    def setUp(self):
        # Synthetic Master Sheet Report Data
        self.master_sheet_sample = {
            "school": {
                "id": 1,
                "name": "DONEC International Model College",
                "email": "info@donec-college.edu.ng",
                "phone": "+2348012345678",
                "address": "10 Education Boulevard, Victoria Island, Lagos",
            },
            "academic_session": {
                "id": 10,
                "name": "2024/2025",
            },
            "academic_term": {
                "id": 20,
                "name": "First Term",
            },
            "school_class": {
                "id": 100,
                "level": "SS 1",
                "arm": "Gold",
            },
            "run": {
                "run_id": 500,
                "computation_version": 1,
                "status": "APPROVED",
                "divisor": 2,
            },
            "subjects": [
                {
                    "subject_id": 101,
                    "name": "Mathematics",
                    "code": "MTH",
                    "order": 1,
                    "stats": {
                        "highest": 88.0,
                        "lowest": 0.0,
                        "average": 44.0,
                    },
                },
                {
                    "subject_id": 102,
                    "name": "English Language",
                    "code": "ENG",
                    "order": 2,
                    "stats": {
                        "highest": 74.5,
                        "lowest": 55.0,
                        "average": 64.75,
                    },
                },
            ],
            "students": [
                {
                    "student_id": 1001,
                    "registration_number": "REG/2024/001",
                    "full_name": "Adebayo Chukwudi Olúwafẹ́mi",
                    "gender": "Male",
                    "subject_results": [
                        {
                            "subject_id": 101,
                            "ca_score": 25.0,
                            "test_score": 18.0,
                            "exam_score": 45.0,
                            "total_score": 88.0,
                            "grade": "A1",
                            "remark": "EXCELLENT",
                            "is_score_missing": False,
                        },
                        {
                            "subject_id": 102,
                            "ca_score": 20.5,
                            "test_score": 14.0,
                            "exam_score": 40.0,
                            "total_score": 74.5,
                            "grade": "B2",
                            "remark": "VERY GOOD",
                            "is_score_missing": False,
                        },
                    ],
                    "total_score": 162.5,
                    "divisor": 2,
                    "final_average": 81.25,
                    "position": 1,
                },
                {
                    "student_id": 1002,
                    "registration_number": "REG/2024/002",
                    "full_name": "Fatima Zainab Al-Hassan",
                    "gender": "Female",
                    "subject_results": [
                        {
                            "subject_id": 101,
                            "ca_score": 0.0,
                            "test_score": 0.0,
                            "exam_score": 0.0,
                            "total_score": 0.0,
                            "grade": "F9",
                            "remark": "FAIL",
                            "is_score_missing": False,
                        },
                        {
                            "subject_id": 102,
                            "ca_score": None,
                            "test_score": None,
                            "exam_score": None,
                            "total_score": None,
                            "grade": None,
                            "remark": None,
                            "is_score_missing": True,
                        },
                    ],
                    "total_score": 0.0,
                    "divisor": 1,
                    "final_average": 0.0,
                    "position": 2,
                },
                {
                    "student_id": 1003,
                    "registration_number": "=SUM(A1:A10)",
                    "full_name": "@CMD_Injection",
                    "gender": "+Male",
                    "subject_results": [
                        {
                            "subject_id": 101,
                            "ca_score": None,
                            "test_score": None,
                            "exam_score": None,
                            "total_score": None,
                            "grade": "=1+1",
                            "remark": "@Malicious",
                            "is_score_missing": True,
                        },
                        {
                            "subject_id": 102,
                            "ca_score": 15.0,
                            "test_score": 10.0,
                            "exam_score": 30.0,
                            "total_score": 55.0,
                            "grade": "C4",
                            "remark": "@Malicious",
                            "is_score_missing": False,
                        },
                    ],
                    "total_score": 55.0,
                    "divisor": None,
                    "final_average": None,
                    "position": None,
                },
            ],
        }

        # Synthetic Broadsheet Report Data (Summary)
        self.broadsheet_summary_sample = {
            "school": self.master_sheet_sample["school"],
            "academic_session": self.master_sheet_sample["academic_session"],
            "academic_term": self.master_sheet_sample["academic_term"],
            "school_class": self.master_sheet_sample["school_class"],
            "run": self.master_sheet_sample["run"],
            "detail_level": "summary",
            "columns": [
                {
                    "subject_id": 101,
                    "name": "Mathematics",
                    "code": "MTH",
                    "order": 1,
                    "stats": {
                        "highest": 88.0,
                        "lowest": 0.0,
                        "average": 44.0,
                    },
                },
                {
                    "subject_id": 102,
                    "name": "English Language",
                    "code": "ENG",
                    "order": 2,
                    "stats": {
                        "highest": 74.5,
                        "lowest": 55.0,
                        "average": 64.75,
                    },
                },
            ],
            "rows": [
                {
                    "student_id": 1001,
                    "registration_number": "REG/2024/001",
                    "full_name": "Adebayo Chukwudi Olúwafẹ́mi",
                    "gender": "Male",
                    "scores": {
                        "101": {
                            "total_score": 88.0,
                            "grade": "A1",
                            "is_score_missing": False,
                        },
                        "102": {
                            "total_score": 74.5,
                            "grade": "B2",
                            "is_score_missing": False,
                        },
                    },
                    "total_score": 162.5,
                    "divisor": 2,
                    "final_average": 81.25,
                    "position": 1,
                },
                {
                    "student_id": 1002,
                    "registration_number": "REG/2024/002",
                    "full_name": "Fatima Zainab Al-Hassan",
                    "gender": "Female",
                    "scores": {
                        "101": {
                            "total_score": 0.0,
                            "grade": "F9",
                            "is_score_missing": False,
                        },
                        "102": {
                            "total_score": None,
                            "grade": None,
                            "is_score_missing": True,
                        },
                    },
                    "total_score": 0.0,
                    "divisor": 1,
                    "final_average": 0.0,
                    "position": 2,
                },
                {
                    "student_id": 1003,
                    "registration_number": "=SUM(A1:A10)",
                    "full_name": "@CMD_Injection",
                    "gender": "+Male",
                    "scores": {
                        "101": {
                            "total_score": None,
                            "grade": "=1+1",
                            "is_score_missing": True,
                        },
                        "102": {
                            "total_score": 55.0,
                            "grade": "C4",
                            "is_score_missing": False,
                        },
                    },
                    "total_score": 55.0,
                    "divisor": None,
                    "final_average": None,
                    "position": None,
                },
            ],
            "summary": {
                "class_average": 40.63,
            },
        }

        # Synthetic Broadsheet Report Data (Full)
        self.broadsheet_full_sample = copy.deepcopy(self.broadsheet_summary_sample)
        self.broadsheet_full_sample["detail_level"] = "full"
        # In full detail, each scores entry includes ca_score, test_score, exam_score, total_score, grade, remark
        self.broadsheet_full_sample["rows"][0]["scores"]["101"].update({
            "ca_score": 25.0,
            "test_score": 18.0,
            "exam_score": 45.0,
            "remark": "EXCELLENT",
        })
        self.broadsheet_full_sample["rows"][0]["scores"]["102"].update({
            "ca_score": 20.5,
            "test_score": 14.0,
            "exam_score": 40.0,
            "remark": "VERY GOOD",
        })
        self.broadsheet_full_sample["rows"][1]["scores"]["101"].update({
            "ca_score": 0.0,
            "test_score": 0.0,
            "exam_score": 0.0,
            "remark": "FAIL",
        })
        self.broadsheet_full_sample["rows"][1]["scores"]["102"].update({
            "ca_score": None,
            "test_score": None,
            "exam_score": None,
            "remark": None,
        })
        self.broadsheet_full_sample["rows"][2]["scores"]["101"].update({
            "ca_score": None,
            "test_score": None,
            "exam_score": None,
            "remark": "@Malicious",
        })
        self.broadsheet_full_sample["rows"][2]["scores"]["102"].update({
            "ca_score": 15.0,
            "test_score": 10.0,
            "exam_score": 30.0,
            "remark": "CREDIT",
        })

    # =========================================================================
    # 1. XLSX output is valid OpenXML and begins with expected ZIP signature
    # =========================================================================

    def test_master_sheet_xlsx_valid_openxml(self):
        raw_bytes = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        self.assertIsInstance(raw_bytes, bytes)
        self.assertTrue(raw_bytes.startswith(b"PK\x03\x04"), "XLSX must begin with ZIP PK signature")

        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        self.assertIn("Master Sheet", wb.sheetnames)
        ws = wb["Master Sheet"]
        self.assertEqual(ws.cell(row=1, column=1).value, "DONEC INTERNATIONAL MODEL COLLEGE")

    def test_broadsheet_xlsx_valid_openxml(self):
        raw_bytes = ReportExportService.generate_broadsheet_xlsx(self.broadsheet_summary_sample)
        self.assertIsInstance(raw_bytes, bytes)
        self.assertTrue(raw_bytes.startswith(b"PK\x03\x04"), "XLSX must begin with ZIP PK signature")

        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        self.assertIn("Broadsheet", wb.sheetnames)
        ws = wb["Broadsheet"]
        self.assertEqual(ws.cell(row=1, column=1).value, "DONEC INTERNATIONAL MODEL COLLEGE")

    # =========================================================================
    # 2. CSV output has UTF-8 BOM and valid content
    # =========================================================================

    def test_master_sheet_csv_utf8_bom_and_content(self):
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        self.assertTrue(csv_bytes.startswith(b"\xef\xbb\xbf"), "CSV must start with UTF-8 BOM")

        # Decode using utf-8-sig
        text = csv_bytes.decode("utf-8-sig")
        self.assertIn("# Report Type: Master Sheet", text)
        self.assertIn("# School: DONEC International Model College", text)
        self.assertIn("Adebayo Chukwudi Olúwafẹ́mi", text)

    def test_broadsheet_csv_utf8_bom_and_content(self):
        csv_bytes = ReportExportService.generate_broadsheet_csv(self.broadsheet_summary_sample)
        self.assertTrue(csv_bytes.startswith(b"\xef\xbb\xbf"), "CSV must start with UTF-8 BOM")

        text = csv_bytes.decode("utf-8-sig")
        self.assertIn("# Report Type: Broadsheet (SUMMARY)", text)
        self.assertIn("Adebayo Chukwudi Olúwafẹ́mi", text)

    # =========================================================================
    # 3. Correct columns and subject ordering
    # =========================================================================

    def test_master_sheet_columns_and_subject_ordering(self):
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        rows = [r for r in reader if r and not r[0].startswith("#")]
        header = rows[0]

        # Check standard prefix columns
        self.assertEqual(header[:4], ["S/N", "Registration Number", "Full Name", "Gender"])

        # Mathematics is order 1, English Language is order 2
        mth_idx = header.index("Mathematics (MTH) CA")
        eng_idx = header.index("English Language (ENG) CA")
        self.assertLess(mth_idx, eng_idx, "Mathematics must precede English Language")

        # Check summary suffix columns
        self.assertEqual(header[-4:], ["Total Score", "Divisor", "Final Average", "Position"])

    def test_broadsheet_columns_and_subject_ordering(self):
        csv_bytes = ReportExportService.generate_broadsheet_csv(self.broadsheet_summary_sample)
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        rows = [r for r in reader if r and not r[0].startswith("#")]
        header = rows[0]

        self.assertEqual(header[:4], ["S/N", "Registration Number", "Full Name", "Gender"])
        mth_idx = header.index("Mathematics (MTH) Total")
        eng_idx = header.index("English Language (ENG) Total")
        self.assertLess(mth_idx, eng_idx, "Mathematics must precede English Language")
        self.assertEqual(header[-4:], ["Total Score", "Divisor", "Final Average", "Position"])

    # =========================================================================
    # 4. Correct Master Sheet score components & Broadsheet summary vs full
    # =========================================================================

    def test_master_sheet_score_components(self):
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        rows = [r for r in reader if r and not r[0].startswith("#")]
        header = rows[0]

        # Check that Mathematics has all 6 components
        expected_mth = [
            "Mathematics (MTH) CA",
            "Mathematics (MTH) Test",
            "Mathematics (MTH) Exam",
            "Mathematics (MTH) Total",
            "Mathematics (MTH) Grade",
            "Mathematics (MTH) Remark",
        ]
        for col in expected_mth:
            self.assertIn(col, header)

    def test_broadsheet_summary_vs_full_columns(self):
        # Summary
        summary_csv = ReportExportService.generate_broadsheet_csv(self.broadsheet_summary_sample).decode("utf-8-sig")
        r_sum = [r for r in csv.reader(io.StringIO(summary_csv)) if r and not r[0].startswith("#")]
        header_sum = r_sum[0]
        self.assertIn("Mathematics (MTH) Total", header_sum)
        self.assertIn("Mathematics (MTH) Grade", header_sum)
        self.assertNotIn("Mathematics (MTH) CA", header_sum)
        self.assertNotIn("Mathematics (MTH) Exam", header_sum)

        # Full
        full_csv = ReportExportService.generate_broadsheet_csv(self.broadsheet_full_sample).decode("utf-8-sig")
        r_full = [r for r in csv.reader(io.StringIO(full_csv)) if r and not r[0].startswith("#")]
        header_full = r_full[0]
        self.assertIn("Mathematics (MTH) CA", header_full)
        self.assertIn("Mathematics (MTH) Test", header_full)
        self.assertIn("Mathematics (MTH) Exam", header_full)
        self.assertIn("Mathematics (MTH) Total", header_full)
        self.assertIn("Mathematics (MTH) Grade", header_full)
        self.assertIn("Mathematics (MTH) Remark", header_full)

    # =========================================================================
    # 5. Missing score (blank) versus genuine zero (0)
    # =========================================================================

    def test_missing_score_versus_genuine_zero_csv(self):
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        rows = [r for r in reader if r and not r[0].startswith("#")]
        # row 1 is header, row 2 is student 1, row 3 is student 2 (Fatima Zainab Al-Hassan)
        stu2_row = rows[2]
        self.assertEqual(stu2_row[2], "Fatima Zainab Al-Hassan")

        # Student 2 has 0.0 in Mathematics (genuine zero score)
        # Header: S/N(0), Reg(1), Name(2), Gender(3), MTH CA(4), Test(5), Exam(6), Total(7), Grade(8), Remark(9)
        self.assertEqual(stu2_row[4], "0.0")  # CA
        self.assertEqual(stu2_row[5], "0.0")  # Test
        self.assertEqual(stu2_row[6], "0.0")  # Exam
        self.assertEqual(stu2_row[7], "0.0")  # Total
        self.assertEqual(stu2_row[8], "F9")

        # Student 2 has missing score in English Language
        # ENG CA(10), Test(11), Exam(12), Total(13), Grade(14), Remark(15)
        self.assertEqual(stu2_row[10], "", "Missing score CA must be blank")
        self.assertEqual(stu2_row[11], "", "Missing score Test must be blank")
        self.assertEqual(stu2_row[12], "", "Missing score Exam must be blank")
        self.assertEqual(stu2_row[13], "", "Missing score Total must be blank")
        self.assertEqual(stu2_row[14], "", "Missing score Grade must be blank")
        self.assertEqual(stu2_row[15], "", "Missing score Remark must be blank")

    def test_missing_score_versus_genuine_zero_xlsx(self):
        raw_bytes = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        ws = wb["Master Sheet"]

        # Row 8 is student 1, Row 9 is student 2
        # Student 2 Mathematics (col 5 CA, col 6 Test, col 7 Exam, col 8 Total)
        self.assertEqual(ws.cell(row=9, column=5).value, 0.0)
        self.assertEqual(ws.cell(row=9, column=8).value, 0.0)

        # Student 2 English Language (col 11 CA, col 12 Test, col 13 Exam, col 14 Total)
        self.assertIsNone(ws.cell(row=9, column=11).value, "Missing score CA must be None in openpyxl")
        self.assertIsNone(ws.cell(row=9, column=14).value, "Missing score Total must be None in openpyxl")

    # =========================================================================
    # 6. Null Final Average and null position preservation
    # =========================================================================

    def test_null_final_average_and_position_preservation(self):
        # Student 3 has final_average: None, position: None
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        text = csv_bytes.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
        stu3_row = rows[3]

        # Total(idx -4), Divisor(idx -3), Final Average(idx -2), Position(idx -1)
        self.assertEqual(stu3_row[-3], "", "Null divisor must be blank")
        self.assertEqual(stu3_row[-2], "", "Null final average must be blank")
        self.assertEqual(stu3_row[-1], "", "Null position must be blank")

        # In XLSX
        raw_bytes = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        ws = wb["Master Sheet"]
        # Row 10 is student 3
        # Summary cols: Total (col 17), Divisor (col 18), Final Avg (col 19), Position (col 20)
        self.assertIsNone(ws.cell(row=10, column=18).value)
        self.assertIsNone(ws.cell(row=10, column=19).value)
        self.assertIsNone(ws.cell(row=10, column=20).value)

    # =========================================================================
    # 7. Stored positions are not recalculated
    # =========================================================================

    def test_stored_positions_not_recalculated(self):
        # Create data with unconventional positions (e.g. tied 1st, or arbitrary 99)
        custom_data = copy.deepcopy(self.master_sheet_sample)
        custom_data["students"][0]["position"] = 99
        custom_data["students"][1]["position"] = 12

        csv_bytes = ReportExportService.generate_master_sheet_csv(custom_data)
        text = csv_bytes.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
        self.assertEqual(rows[1][-1], "99", "Student 1 position must remain exactly 99")
        self.assertEqual(rows[2][-1], "12", "Student 2 position must remain exactly 12")

    # =========================================================================
    # 8. Fixed assessment values exported unchanged
    # =========================================================================

    def test_fixed_assessment_values_exported_unchanged(self):
        raw_bytes = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        ws = wb["Master Sheet"]

        # Check sub-headers on row 7 for subject 1 (cols 5 to 10)
        self.assertEqual(ws.cell(row=7, column=5).value, "CA (30)")
        self.assertEqual(ws.cell(row=7, column=6).value, "Test (20)")
        self.assertEqual(ws.cell(row=7, column=7).value, "Exam (50)")
        self.assertEqual(ws.cell(row=7, column=8).value, "Total (100)")

    # =========================================================================
    # 9. Formula-injection protection for CSV text
    # =========================================================================

    def test_csv_formula_injection_protection(self):
        csv_bytes = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        text = csv_bytes.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
        stu3_row = rows[3]

        # registration_number was "=SUM(A1:A10)" -> escaped to "'=SUM(A1:A10)"
        self.assertEqual(stu3_row[1], "'=SUM(A1:A10)")
        # full_name was "@CMD_Injection" -> escaped to "'@CMD_Injection"
        self.assertEqual(stu3_row[2], "'@CMD_Injection")
        # gender was "+Male" -> escaped to "'+Male"
        self.assertEqual(stu3_row[3], "'+Male")
        # remark was "@Malicious" -> escaped to "'@Malicious"
        self.assertIn("'@Malicious", stu3_row)

        # Legitimate numeric scores must NOT be quote-escaped
        self.assertEqual(stu3_row[16], "55.0")  # Total score
        self.assertNotIn("'55.0", stu3_row)

    # =========================================================================
    # 10. Formula-injection protection for XLSX text
    # =========================================================================

    def test_xlsx_formula_injection_protection(self):
        raw_bytes = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=False)
        ws = wb["Master Sheet"]

        # Row 10 is student 3
        cell_reg = ws.cell(row=10, column=2)
        cell_name = ws.cell(row=10, column=3)
        cell_gender = ws.cell(row=10, column=4)

        # Must not have cell data_type "f" (formula)
        self.assertNotEqual(cell_reg.data_type, "f", "Untrusted text must not be typed as formula")
        self.assertEqual(cell_reg.data_type, "s", "Untrusted text must be typed as string")
        self.assertTrue(cell_reg.value.startswith("'="), "Formula trigger must be prepended with quote")

        self.assertNotEqual(cell_name.data_type, "f")
        self.assertTrue(cell_name.value.startswith("'@"))

        self.assertNotEqual(cell_gender.data_type, "f")
        self.assertTrue(cell_gender.value.startswith("'+"))

    # =========================================================================
    # 11. Source report dictionaries remain unchanged after export
    # =========================================================================

    def test_source_data_immutability(self):
        ms_copy = copy.deepcopy(self.master_sheet_sample)
        ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        ReportExportService.generate_master_sheet_csv(self.master_sheet_sample)
        self.assertEqual(self.master_sheet_sample, ms_copy, "Master Sheet data must not be mutated")

        bs_copy = copy.deepcopy(self.broadsheet_summary_sample)
        ReportExportService.generate_broadsheet_xlsx(self.broadsheet_summary_sample)
        ReportExportService.generate_broadsheet_csv(self.broadsheet_summary_sample)
        self.assertEqual(self.broadsheet_summary_sample, bs_copy, "Broadsheet data must not be mutated")

    # =========================================================================
    # 12. Empty rosters and null summary values handled safely
    # =========================================================================

    def test_empty_roster_handling(self):
        empty_ms = copy.deepcopy(self.master_sheet_sample)
        empty_ms["students"] = []
        empty_ms["subjects"][0]["stats"] = {"highest": None, "lowest": None, "average": None}
        empty_ms["subjects"][1]["stats"] = {"highest": None, "lowest": None, "average": None}

        # Should not raise exception
        xlsx_bytes = ReportExportService.generate_master_sheet_xlsx(empty_ms)
        self.assertTrue(xlsx_bytes.startswith(b"PK\x03\x04"))

        csv_bytes = ReportExportService.generate_master_sheet_csv(empty_ms)
        self.assertTrue(csv_bytes.startswith(b"\xef\xbb\xbf"))

        empty_bs = copy.deepcopy(self.broadsheet_summary_sample)
        empty_bs["rows"] = []
        empty_bs["summary"] = {"class_average": None}
        bs_xlsx = ReportExportService.generate_broadsheet_xlsx(empty_bs)
        self.assertTrue(bs_xlsx.startswith(b"PK\x03\x04"))

        bs_csv = ReportExportService.generate_broadsheet_csv(empty_bs)
        self.assertTrue(bs_csv.startswith(b"\xef\xbb\xbf"))

    # =========================================================================
    # 13. Nigerian names, punctuation, and Unicode handled correctly
    # =========================================================================

    def test_nigerian_names_and_unicode_handling(self):
        unicode_ms = copy.deepcopy(self.master_sheet_sample)
        unicode_ms["students"][0]["full_name"] = "Nnamdi Ọkọ́nkwo-Chukwu (Jnr.)"
        unicode_ms["students"][1]["full_name"] = "Àbíkẹ́ Fatima Mohammed"

        csv_bytes = ReportExportService.generate_master_sheet_csv(unicode_ms)
        decoded = csv_bytes.decode("utf-8-sig")
        self.assertIn("Nnamdi Ọkọ́nkwo-Chukwu (Jnr.)", decoded)
        self.assertIn("Àbíkẹ́ Fatima Mohammed", decoded)

        xlsx_bytes = ReportExportService.generate_master_sheet_xlsx(unicode_ms)
        wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
        ws = wb["Master Sheet"]
        self.assertEqual(ws.cell(row=8, column=3).value, "Nnamdi Ọkọ́nkwo-Chukwu (Jnr.)")
        self.assertEqual(ws.cell(row=9, column=3).value, "Àbíkẹ́ Fatima Mohammed")

    # =========================================================================
    # 14. CSV injection through subject names and subject codes
    # =========================================================================

    def test_csv_injection_through_subject_names_and_codes(self):
        injected_ms = copy.deepcopy(self.master_sheet_sample)
        injected_ms["subjects"][0]["name"] = "=SUM(A1:A10)"
        injected_ms["subjects"][0]["code"] = "@MTH_CODE"
        injected_ms["subjects"][1]["name"] = "+English"
        injected_ms["subjects"][1]["code"] = "-ENG"

        csv_bytes = ReportExportService.generate_master_sheet_csv(injected_ms)
        text = csv_bytes.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
        header = rows[0]

        # Check that header component from subject 1 and 2 is escaped with single quote
        mth_ca_header = [h for h in header if "CA" in h][0]
        self.assertTrue(mth_ca_header.startswith("'="), f"Header must be escaped with quote: {mth_ca_header}")
        self.assertIn("SUM(A1:A10)", mth_ca_header)

        eng_ca_header = [h for h in header if "CA" in h][1]
        self.assertTrue(eng_ca_header.startswith("'+"), f"Header must be escaped with quote: {eng_ca_header}")

        # Test broadsheet headers as well
        injected_bs = copy.deepcopy(self.broadsheet_summary_sample)
        injected_bs["columns"][0]["name"] = "@MaliciousSubject"
        injected_bs["columns"][1]["name"] = "=CMD()Subject"
        bs_csv = ReportExportService.generate_broadsheet_csv(injected_bs).decode("utf-8-sig")
        bs_rows = [r for r in csv.reader(io.StringIO(bs_csv)) if r and not r[0].startswith("#")]
        bs_header = bs_rows[0]
        self.assertTrue(bs_header[4].startswith("'@"), f"Broadsheet header must be escaped: {bs_header[4]}")
        self.assertTrue(bs_header[6].startswith("'="), f"Broadsheet header must be escaped: {bs_header[6]}")

    # =========================================================================
    # 15. Leading whitespace and control-character formula injection
    # =========================================================================

    def test_leading_whitespace_and_control_character_injection(self):
        ws_test_cases = [
            ("  =SUM(A1:A10)", "'  =SUM(A1:A10)"),
            ("   @CMD", "'   @CMD"),
            ("\t=1+1", "'\t=1+1"),
            ("\r=CALC()", "'\r=CALC()"),
            ("\r\n+EXPLAIN", "'\r\n+EXPLAIN"),
            (" \t  -SECRET", "' \t  -SECRET"),
        ]
        for raw, expected in ws_test_cases:
            sanitized = ReportExportService._sanitize_csv_cell(raw)
            self.assertEqual(sanitized, expected, f"Failed for {repr(raw)}")
            sanitized_xl = ReportExportService._sanitize_excel_cell(raw)
            self.assertEqual(sanitized_xl, expected, f"Failed for Excel {repr(raw)}")

    # =========================================================================
    # 16. Numeric zero and legitimate negative numbers remain numeric
    # =========================================================================

    def test_numeric_zero_and_legitimate_negative_numbers(self):
        numeric_test_cases = [
            0,
            0.0,
            -5,
            -12.75,
            Decimal("0"),
            Decimal("-8.50"),
        ]
        for num in numeric_test_cases:
            csv_result = ReportExportService._sanitize_csv_cell(num)
            self.assertEqual(type(csv_result), type(num), f"Type changed for {num}")
            self.assertEqual(csv_result, num)

            xl_result = ReportExportService._sanitize_excel_cell(num)
            self.assertEqual(type(xl_result), type(num), f"Type changed for Excel {num}")
            self.assertEqual(xl_result, num)

        # Contrast: arbitrary string text starting with '-' MUST be escaped
        text_num = "-5"
        self.assertEqual(ReportExportService._sanitize_csv_cell(text_num), "'-5")
        self.assertEqual(ReportExportService._sanitize_excel_cell(text_num), "'-5")

    # =========================================================================
    # 17. XLSX malicious text in subject headers remains literal text
    # =========================================================================

    def test_xlsx_malicious_subject_header_remains_literal_text(self):
        injected_ms = copy.deepcopy(self.master_sheet_sample)
        injected_ms["subjects"][0]["name"] = "=SUM(1,2)"
        injected_ms["subjects"][0]["code"] = "@MTH"
        injected_ms["subjects"][1]["name"] = "  +LeadingSpaceFormula"

        raw_bytes = ReportExportService.generate_master_sheet_xlsx(injected_ms)
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=False)
        ws = wb["Master Sheet"]

        # Subject 1 header is at row 6, col 5
        cell_subj1 = ws.cell(row=6, column=5)
        self.assertNotEqual(cell_subj1.data_type, "f", "Header cell must not be formula type")
        self.assertEqual(cell_subj1.data_type, "s", "Header cell must be string type")
        self.assertTrue(cell_subj1.value.startswith("'="), "Header must be prepended with quote")

        # Subject 2 header is at row 6, col 11
        cell_subj2 = ws.cell(row=6, column=11)
        self.assertNotEqual(cell_subj2.data_type, "f")
        self.assertEqual(cell_subj2.data_type, "s")
        self.assertTrue(cell_subj2.value.startswith("'+") or cell_subj2.value.startswith("'  +"))

    # =========================================================================
    # 18. Final Average Formatting (Decimal precision, 82.50, 82.00, and null)
    # =========================================================================

    def test_final_average_two_decimal_formatting_and_null_preservation(self):
        # Direct helper verification
        self.assertEqual(ReportExportService._format_average_for_csv(Decimal("82.50")), "82.50")
        self.assertEqual(ReportExportService._format_average_for_csv(Decimal("82.00")), "82.00")
        self.assertEqual(ReportExportService._format_average_for_csv(82.5), "82.50")
        self.assertEqual(ReportExportService._format_average_for_csv(82.0), "82.00")
        self.assertEqual(ReportExportService._format_average_for_csv(82), "82.00")
        self.assertEqual(ReportExportService._format_average_for_csv(0.0), "0.00")
        self.assertEqual(ReportExportService._format_average_for_csv(None), "")
        self.assertEqual(ReportExportService._format_average_for_csv(""), "")

        # CSV generation with explicit Decimal final averages
        custom_ms = copy.deepcopy(self.master_sheet_sample)
        custom_ms["students"][0]["final_average"] = Decimal("82.50")
        custom_ms["students"][1]["final_average"] = Decimal("82.00")
        custom_ms["students"][2]["final_average"] = None

        csv_bytes = ReportExportService.generate_master_sheet_csv(custom_ms)
        text = csv_bytes.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]

        # Header: row 0. Student 1: row 1. Student 2: row 2. Student 3: row 3.
        # Final Average is at index -2
        self.assertEqual(rows[1][-2], "82.50", "Student 1 Decimal 82.50 must serialize as 82.50")
        self.assertEqual(rows[2][-2], "82.00", "Student 2 Decimal 82.00 must serialize as 82.00")
        self.assertEqual(rows[3][-2], "", "Student 3 null final average must serialize as empty string")

        # Broadsheet CSV verification as well
        custom_bs = copy.deepcopy(self.broadsheet_summary_sample)
        custom_bs["rows"][0]["final_average"] = Decimal("82.50")
        custom_bs["rows"][1]["final_average"] = Decimal("82.00")
        custom_bs["rows"][2]["final_average"] = None

        bs_csv = ReportExportService.generate_broadsheet_csv(custom_bs).decode("utf-8-sig")
        bs_rows = [r for r in csv.reader(io.StringIO(bs_csv)) if r and not r[0].startswith("#")]
        self.assertEqual(bs_rows[1][-2], "82.50")
        self.assertEqual(bs_rows[2][-2], "82.00")
        self.assertEqual(bs_rows[3][-2], "")

    # =========================================================================
    # 19. CSV Summary Statistics Consistency (Highest, Lowest, Average, Class Avg)
    # =========================================================================

    def test_csv_summary_statistics_rows_consistency(self):
        # 1. Master Sheet CSV summary rows
        ms_csv = ReportExportService.generate_master_sheet_csv(self.master_sheet_sample).decode("utf-8-sig")
        ms_rows = [r for r in csv.reader(io.StringIO(ms_csv)) if r and not r[0].startswith("#")]

        # Rows:
        # row 0: header
        # row 1..3: students 1, 2, 3
        # row 4: Subject Highest
        # row 5: Subject Lowest
        # row 6: Subject Average
        self.assertEqual(len(ms_rows), 7)

        row_highest = ms_rows[4]
        self.assertEqual(row_highest[0], "", "S/N must be empty in summary row")
        self.assertEqual(row_highest[2], "Subject Highest")
        # In subject 1 (MTH, cols 4-9: CA, Test, Exam, Total, Grade, Remark), Total is at col 7
        self.assertEqual(row_highest[7], "88.0")
        # In subject 2 (ENG, cols 10-15), Total is at col 13
        self.assertEqual(row_highest[13], "74.5")

        row_lowest = ms_rows[5]
        self.assertEqual(row_lowest[2], "Subject Lowest")
        self.assertEqual(row_lowest[7], "0.0")
        self.assertEqual(row_lowest[13], "55.0")

        row_avg = ms_rows[6]
        self.assertEqual(row_avg[2], "Subject Average")
        self.assertEqual(row_avg[7], "44.00")
        self.assertEqual(row_avg[13], "64.75")

        # 2. Broadsheet Summary CSV (Total, Grade)
        bs_sum_csv = ReportExportService.generate_broadsheet_csv(self.broadsheet_summary_sample).decode("utf-8-sig")
        bs_sum_rows = [r for r in csv.reader(io.StringIO(bs_sum_csv)) if r and not r[0].startswith("#")]
        # row 0: header
        # row 1..3: students
        # row 4: Subject Highest
        # row 5: Subject Lowest
        # row 6: Subject Average
        # row 7: Cohort Class Average
        self.assertEqual(len(bs_sum_rows), 8)

        # Subject 1 Total is at col 4, Subject 2 Total is at col 6
        # Final Average is at index -2
        self.assertEqual(bs_sum_rows[4][2], "Subject Highest")
        self.assertEqual(bs_sum_rows[4][4], "88.0")
        self.assertEqual(bs_sum_rows[4][6], "74.5")

        self.assertEqual(bs_sum_rows[5][2], "Subject Lowest")
        self.assertEqual(bs_sum_rows[5][4], "0.0")
        self.assertEqual(bs_sum_rows[5][6], "55.0")

        self.assertEqual(bs_sum_rows[6][2], "Subject Average")
        self.assertEqual(bs_sum_rows[6][4], "44.00")
        self.assertEqual(bs_sum_rows[6][6], "64.75")

        # Cohort Class Average row
        self.assertEqual(bs_sum_rows[7][2], "Cohort Class Average")
        self.assertEqual(bs_sum_rows[7][-2], "40.63")

        # 3. Broadsheet Full Detail CSV (CA, Test, Exam, Total, Grade, Remark)
        bs_full_csv = ReportExportService.generate_broadsheet_csv(self.broadsheet_full_sample).decode("utf-8-sig")
        bs_full_rows = [r for r in csv.reader(io.StringIO(bs_full_csv)) if r and not r[0].startswith("#")]
        self.assertEqual(len(bs_full_rows), 8)
        # In full detail: Subject 1 Total is at col 7, Subject 2 Total is at col 13
        self.assertEqual(bs_full_rows[4][7], "88.0")
        self.assertEqual(bs_full_rows[4][13], "74.5")
        self.assertEqual(bs_full_rows[7][-2], "40.63")

    # =========================================================================
    # 20. Empty roster summary statistics in CSV
    # =========================================================================

    def test_empty_roster_summary_statistics_in_csv(self):
        empty_ms = copy.deepcopy(self.master_sheet_sample)
        empty_ms["students"] = []
        empty_ms["subjects"][0]["stats"] = {"highest": None, "lowest": None, "average": None}
        empty_ms["subjects"][1]["stats"] = {"highest": None, "lowest": None, "average": None}

        csv_text = ReportExportService.generate_master_sheet_csv(empty_ms).decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(csv_text)) if r and not r[0].startswith("#")]
        # row 0 is header, rows 1, 2, 3 are Subject Highest, Lowest, Average with empty stats
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[1][2], "Subject Highest")
        self.assertEqual(rows[1][7], "")
        self.assertEqual(rows[2][2], "Subject Lowest")
        self.assertEqual(rows[2][7], "")
        self.assertEqual(rows[3][2], "Subject Average")
        self.assertEqual(rows[3][7], "")

    # =========================================================================
    # 21. Metadata Normalization Helper
    # =========================================================================

    def test_metadata_normalization_helper(self):
        # 1. None and empty defaults
        self.assertEqual(ReportExportService._normalize_metadata_str(None, default="School"), "School")
        self.assertEqual(ReportExportService._normalize_metadata_str("", default="Fallback"), "Fallback")
        self.assertEqual(ReportExportService._normalize_metadata_str("   \r\n\t  ", default="Default"), "Default")

        # 2. Multiline, carriage return, and tab normalization
        raw = "  DONEC\r\nInternational  \t College \r Lagos  "
        self.assertEqual(ReportExportService._normalize_metadata_str(raw), "DONEC International College Lagos")

        # 3. Numeric input (e.g. version = 1)
        self.assertEqual(ReportExportService._normalize_metadata_str(1), "1")

        # 4. Unicode preservation
        unicode_raw = "  Ọ̀yọ́ \n High \t School, Ìbàdàn  "
        self.assertEqual(ReportExportService._normalize_metadata_str(unicode_raw), "Ọ̀yọ́ High School, Ìbàdàn")

    # =========================================================================
    # 22. Metadata Normalization Across All Four Serializers
    # =========================================================================

    def test_metadata_normalization_across_all_four_serializers(self):
        dirty_ms = copy.deepcopy(self.master_sheet_sample)
        dirty_ms["school"]["name"] = "DONEC \r\nModel\tCollege\nLagos"
        dirty_ms["academic_session"]["name"] = "2024 /\r\n2025"
        dirty_ms["academic_term"]["name"] = "First\t\nTerm"
        dirty_ms["school_class"]["level"] = "SS 1\r"
        dirty_ms["school_class"]["arm"] = "\nGold"
        dirty_ms["run"]["status"] = "APPROVED\r\n"
        dirty_ms["run"]["computation_version"] = "1\n"

        # 1. Master Sheet XLSX
        ms_xlsx_bytes = ReportExportService.generate_master_sheet_xlsx(dirty_ms)
        ms_wb = openpyxl.load_workbook(io.BytesIO(ms_xlsx_bytes))
        ms_ws = ms_wb["Master Sheet"]
        self.assertEqual(ms_ws.cell(row=1, column=1).value, "DONEC MODEL COLLEGE LAGOS")
        self.assertIn("Academic Session: 2024 / 2025", ms_ws.cell(row=3, column=1).value)
        self.assertIn("Academic Term: First Term", ms_ws.cell(row=3, column=1).value)
        self.assertIn("Class: SS 1 Gold", ms_ws.cell(row=3, column=1).value)
        self.assertIn("Computation Run Version: 1", ms_ws.cell(row=4, column=1).value)
        self.assertIn("Status: APPROVED", ms_ws.cell(row=4, column=1).value)

        # 2. Broadsheet XLSX
        dirty_bs = copy.deepcopy(self.broadsheet_summary_sample)
        dirty_bs["school"]["name"] = "DONEC \r\nModel\tCollege\nLagos"
        dirty_bs["academic_session"]["name"] = "2024 /\r\n2025"
        dirty_bs["academic_term"]["name"] = "First\t\nTerm"
        dirty_bs["school_class"]["level"] = "SS 1\r"
        dirty_bs["school_class"]["arm"] = "\nGold"
        dirty_bs["run"]["status"] = "APPROVED\r\n"
        dirty_bs["run"]["computation_version"] = "1\n"

        bs_xlsx_bytes = ReportExportService.generate_broadsheet_xlsx(dirty_bs)
        bs_wb = openpyxl.load_workbook(io.BytesIO(bs_xlsx_bytes))
        bs_ws = bs_wb["Broadsheet"]
        self.assertEqual(bs_ws.cell(row=1, column=1).value, "DONEC MODEL COLLEGE LAGOS")
        self.assertIn("Academic Session: 2024 / 2025", bs_ws.cell(row=3, column=1).value)
        self.assertIn("Academic Term: First Term", bs_ws.cell(row=3, column=1).value)
        self.assertIn("Class: SS 1 Gold", bs_ws.cell(row=3, column=1).value)
        self.assertIn("Computation Run Version: 1", bs_ws.cell(row=4, column=1).value)
        self.assertIn("Status: APPROVED", bs_ws.cell(row=4, column=1).value)

        # 3. Master Sheet CSV
        ms_csv_text = ReportExportService.generate_master_sheet_csv(dirty_ms).decode("utf-8-sig")
        ms_lines = ms_csv_text.splitlines()
        self.assertEqual(ms_lines[1], "# School: DONEC Model College Lagos")
        self.assertEqual(ms_lines[2], "# Academic Session: 2024 / 2025")
        self.assertEqual(ms_lines[3], "# Academic Term: First Term")
        self.assertEqual(ms_lines[4], "# School Class: SS 1 Gold")
        self.assertEqual(ms_lines[5], "# Computation Run: Version 1 (APPROVED)")

        # 4. Broadsheet CSV
        bs_csv_text = ReportExportService.generate_broadsheet_csv(dirty_bs).decode("utf-8-sig")
        bs_lines = bs_csv_text.splitlines()
        self.assertEqual(bs_lines[1], "# School: DONEC Model College Lagos")
        self.assertEqual(bs_lines[2], "# Academic Session: 2024 / 2025")
        self.assertEqual(bs_lines[3], "# Academic Term: First Term")
        self.assertEqual(bs_lines[4], "# School Class: SS 1 Gold")
        self.assertEqual(bs_lines[5], "# Computation Run: Version 1 (APPROVED)")

    # =========================================================================
    # 23. CSV Structural Validity with Commas, Quotes, and Newlines
    # =========================================================================

    def test_csv_structural_validity_with_commas_quotes_and_newlines(self):
        special_ms = copy.deepcopy(self.master_sheet_sample)
        special_ms["students"][0]["full_name"] = 'Doe, John "The Scholar"'
        special_ms["students"][0]["registration_number"] = "REG,2024/001"
        special_ms["students"][0]["subject_results"][0]["remark"] = "Pass with credit,\nHighly Recommended"

        csv_bytes = ReportExportService.generate_master_sheet_csv(special_ms)
        text = csv_bytes.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text))
        rows = [r for r in reader if r and not r[0].startswith("#")]

        expected_col_count = len(rows[0])
        self.assertGreater(expected_col_count, 10)

        # Student row must have the exact same number of columns despite commas, quotes, and newlines
        student_row = rows[1]
        self.assertEqual(len(student_row), expected_col_count)
        self.assertEqual(student_row[1], "REG,2024/001")
        self.assertEqual(student_row[2], 'Doe, John "The Scholar"')
        # Remark is at col 9 (S/N, Reg, Name, Gender, CA, Test, Exam, Total, Grade, Remark)
        self.assertEqual(student_row[9], "Pass with credit,\nHighly Recommended")

    # =========================================================================
    # 24. Excel Numeric Averages Retain Two-Decimal Number Format (0.00)
    # =========================================================================

    def test_excel_numeric_averages_retain_two_decimal_number_format(self):
        ms_xlsx = ReportExportService.generate_master_sheet_xlsx(self.master_sheet_sample)
        wb = openpyxl.load_workbook(io.BytesIO(ms_xlsx))
        ws = wb["Master Sheet"]

        header_cells = [ws.cell(row=7, column=c).value for c in range(1, 25)]
        avg_col = header_cells.index("Final Average (%)") + 1

        # Student 1 final average
        cell_avg1 = ws.cell(row=8, column=avg_col)
        self.assertEqual(cell_avg1.number_format, "0.00")
        self.assertEqual(cell_avg1.value, 81.25)

        # Subject Average row (row 13) for subject 1 (MTH Total col = 8)
        cell_stat_avg = ws.cell(row=13, column=8)
        self.assertEqual(cell_stat_avg.number_format, "0.00")
        self.assertEqual(cell_stat_avg.value, 44.0)

        # Broadsheet XLSX
        bs_xlsx = ReportExportService.generate_broadsheet_xlsx(self.broadsheet_summary_sample)
        bs_wb = openpyxl.load_workbook(io.BytesIO(bs_xlsx))
        bs_ws = bs_wb["Broadsheet"]
        bs_header = [bs_ws.cell(row=7, column=c).value for c in range(1, 20)]
        bs_avg_col = bs_header.index("Final Average (%)") + 1

        cell_bs_avg = bs_ws.cell(row=8, column=bs_avg_col)
        self.assertEqual(cell_bs_avg.number_format, "0.00")

        # Class average row (row 14) at final average column
        cell_class_avg = bs_ws.cell(row=14, column=bs_avg_col)
        self.assertEqual(cell_class_avg.number_format, "0.00")
        self.assertEqual(cell_class_avg.value, 40.63)


if __name__ == "__main__":
    unittest.main()


