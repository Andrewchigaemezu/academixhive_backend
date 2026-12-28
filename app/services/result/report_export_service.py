import csv
import io
import re
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple, Union

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter


from openpyxl.cell.cell import MergedCell


class ReportExportService:
    """
    In-memory serializer service for exporting authoritative Master Sheet and
    Broadsheet reports to Microsoft Excel (.xlsx) and CSV (.csv) formats.

    Operates strictly on pre-computed, verified report dictionaries produced by
    MasterSheetService and BroadsheetService, preserving authoritative result semantics,
    fixed assessment weight caps, stored student positions, and missing-score distinctions
    without recalculating or mutating source data.
    """

    # Formula injection trigger characters (CWE-1236)
    FORMULA_TRIGGERS: Tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
    # Leading whitespace and control characters that can precede a formula trigger
    STRIP_CHARS: str = " \t\r\n\x00\x0b\x0c"

    # Styling Constants for Excel Workbooks
    FONT_FAMILY = "Calibri"
    COLOR_NAVY = "1E3A8A"
    COLOR_SLATE_DARK = "0F172A"
    COLOR_SLATE_MID = "334155"
    COLOR_SLATE_MUTED = "475569"
    COLOR_SLATE_LIGHT = "64748B"
    COLOR_BORDER = "CBD5E1"
    COLOR_ZEBRA_FILL = "F8FAFC"
    COLOR_WHITE = "FFFFFF"

    # =========================================================================
    # Sanitization Helpers
    # =========================================================================

    @classmethod
    def _is_formula_trigger(cls, text: str) -> bool:
        """
        Determines whether a string begins with a formula trigger character
        ('=', '+', '-', '@', '\\t', '\\r'), even if preceded by leading
        whitespace or control characters.
        """
        if not text:
            return False
        if text.startswith(cls.FORMULA_TRIGGERS):
            return True
        stripped = text.lstrip(cls.STRIP_CHARS)
        return bool(stripped and stripped.startswith(cls.FORMULA_TRIGGERS))

    @classmethod
    def _sanitize_csv_cell(cls, val: Any) -> Any:
        """
        Escapes untrusted text values for CSV output:
        - If value is a string beginning with formula-trigger characters (=, +, -, @, \\t, \\r),
          or if leading whitespace/control characters precede a trigger character,
          prepends a single quote (') to force spreadsheet software to treat it as literal text.
        - Preserves genuine numeric types (int, float, Decimal) without text conversions,
          including legitimate numeric zero (0, 0.0) and negative numeric values (-5, -12.5).
        - Arbitrary text fields that happen to look like numbers (e.g. string "-001") are
          strictly treated as text and escaped if they start with a trigger.
        - Converts None to empty string.
        """
        if val is None:
            return ""
        if isinstance(val, (int, float, Decimal)):
            return val
        if isinstance(val, str):
            if cls._is_formula_trigger(val):
                return f"'{val}"
            return val
        return val

    @classmethod
    def _sanitize_excel_cell(cls, val: Any) -> Any:
        """
        Sanitizes untrusted text values for Excel output:
        - If value is a string beginning with formula triggers (directly or after
          leading whitespace/control characters), prepends a single quote (').
        - Preserves genuine numeric types (int, float, Decimal) without modification.
        - Preserves None as None.
        """
        if val is None:
            return None
        if isinstance(val, (int, float, Decimal)):
            return val
        if isinstance(val, str):
            if cls._is_formula_trigger(val):
                return f"'{val}"
            return val
        return val

    @classmethod
    def _write_excel_cell(
        cls,
        ws,
        row: int,
        col: int,
        val: Any,
        font: Optional[Font] = None,
        fill: Optional[PatternFill] = None,
        alignment: Optional[Alignment] = None,
        border: Optional[Border] = None,
        number_format: Optional[str] = None,
        is_text: bool = False,
    ):
        """
        Safely writes a value to an openpyxl worksheet cell, ensuring formula-injection
        protection for text fields while allowing genuine numeric formatting.
        Handles MergedCell gracefully if encountered.
        """
        cell = ws.cell(row=row, column=col)
        if not isinstance(cell, MergedCell):
            if val is None:
                cell.value = None
            elif is_text:
                sanitized = cls._sanitize_excel_cell(str(val))
                cell.value = sanitized
                cell.data_type = "s"
            elif isinstance(val, (int, float, Decimal)):
                cell.value = float(val) if isinstance(val, Decimal) else val
                if number_format:
                    cell.number_format = number_format
            elif isinstance(val, str):
                sanitized = cls._sanitize_excel_cell(val)
                cell.value = sanitized
                cell.data_type = "s"
            else:
                cell.value = str(val)
                cell.data_type = "s"

        if font:
            cell.font = font
        if fill:
            cell.fill = fill
        if alignment:
            cell.alignment = alignment
        if border:
            cell.border = border
        return cell

    @classmethod
    def _normalize_metadata_str(cls, val: Any, default: str = "") -> str:
        """
        Normalizes untrusted metadata text values consistently across XLSX and CSV exports:
        - Converts None or empty to default.
        - Replaces carriage returns (\r), newlines (\n), and tabs (\t) with single spaces.
        - Collapses consecutive whitespace characters.
        - Strips leading/trailing whitespace while preserving meaningful text and Unicode.
        """
        if val is None:
            return default
        s = str(val).strip()
        if not s:
            return default
        cleaned = re.sub(r"[\r\n\t]+", " ", s)
        cleaned = re.sub(r" {2,}", " ", cleaned).strip()
        return cleaned or default

    @classmethod
    def _resolve_weights(cls, report_data: Dict[str, Any]) -> Tuple[int, int]:
        """
        Extracts stored CA and Exam weight snapshots from report_data
        (falling back to system defaults 40/60 only when absent).
        """
        run = report_data.get("run") or {}
        if run.get("ca_weight") is not None and run.get("exam_weight") is not None:
            return int(run["ca_weight"]), int(run["exam_weight"])

        for stu in report_data.get("students", []):
            for sr in stu.get("subject_results", []):
                if sr.get("ca_weight") is not None and sr.get("exam_weight") is not None:
                    return int(sr["ca_weight"]), int(sr["exam_weight"])

        for row in report_data.get("rows", []):
            for entry in (row.get("scores") or {}).values():
                if entry.get("ca_weight") is not None and entry.get("exam_weight") is not None:
                    return int(entry["ca_weight"]), int(entry["exam_weight"])

        return 40, 60

    # =========================================================================
    # Master Sheet — Excel (.xlsx)
    # =========================================================================

    @classmethod
    def generate_master_sheet_xlsx(cls, report_data: Dict[str, Any]) -> bytes:
        """
        Generates an authoritative Master Sheet workbook (.xlsx) entirely in memory.
        """
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Master Sheet"
        ws.views.sheetView[0].showGridLines = True

        # Styles
        font_title = Font(name=cls.FONT_FAMILY, size=14, bold=True, color=cls.COLOR_NAVY)
        font_subtitle = Font(name=cls.FONT_FAMILY, size=11, bold=True, color=cls.COLOR_SLATE_DARK)
        font_meta = Font(name=cls.FONT_FAMILY, size=9.5, color=cls.COLOR_SLATE_MUTED)
        font_run = Font(name=cls.FONT_FAMILY, size=9, italic=True, color=cls.COLOR_SLATE_LIGHT)

        fill_subject_group = PatternFill("solid", fgColor=cls.COLOR_NAVY)
        fill_summary_group = PatternFill("solid", fgColor=cls.COLOR_SLATE_DARK)
        fill_sub_header = PatternFill("solid", fgColor=cls.COLOR_SLATE_MID)
        fill_zebra = PatternFill("solid", fgColor=cls.COLOR_ZEBRA_FILL)

        font_header_white = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_WHITE)
        font_sub_header = Font(name=cls.FONT_FAMILY, size=8.5, bold=True, color=cls.COLOR_WHITE)

        font_data = Font(name=cls.FONT_FAMILY, size=9, color=cls.COLOR_SLATE_DARK)
        font_data_bold = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_SLATE_DARK)
        font_stat_label = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_NAVY)

        thin_side = Side(style="thin", color=cls.COLOR_BORDER)
        cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

        align_center = Alignment(horizontal="center", vertical="center", wrap_text=True)
        align_left = Alignment(horizontal="left", vertical="center")
        align_right = Alignment(horizontal="right", vertical="center")

        # 1. Scope & Metadata
        school = report_data.get("school", {})
        session = report_data.get("academic_session", {})
        term = report_data.get("academic_term", {})
        school_class = report_data.get("school_class", {})
        run = report_data.get("run", {})
        subjects = report_data.get("subjects", [])
        students = report_data.get("students", [])

        school_name = cls._normalize_metadata_str(school.get("name"), default="School")
        session_name = cls._normalize_metadata_str(session.get("name"), default="Session")
        term_name = cls._normalize_metadata_str(term.get("name"), default="Term")
        raw_class = f"{school_class.get('level', '')} {school_class.get('arm', '')}".strip()
        class_name = cls._normalize_metadata_str(raw_class, default="")
        run_status = cls._normalize_metadata_str(run.get("status"), default="")
        run_version = cls._normalize_metadata_str(run.get("computation_version"), default="")
        divisor = run.get("divisor", 1)
        ca_weight, exam_weight = cls._resolve_weights(report_data)

        # Header Banner
        cls._write_excel_cell(ws, 1, 1, school_name.upper(), font=font_title, is_text=True)
        cls._write_excel_cell(ws, 2, 1, "MASTER SHEET REPORT — AUTHORITATIVE ASSESSMENT LEDGER", font=font_subtitle, is_text=True)
        cls._write_excel_cell(
            ws, 3, 1,
            f"Academic Session: {session_name}   |   Academic Term: {term_name}   |   Class: {class_name}",
            font=font_meta,
            is_text=True,
        )
        cls._write_excel_cell(
            ws, 4, 1,
            f"Computation Run Version: {run_version}   |   Status: {run_status}   |   Default Divisor: {divisor}",
            font=font_run,
            is_text=True,
        )

        # Row 6: Group Headers
        # Col 1-4: Student Info
        current_col = 1
        ws.merge_cells(start_row=6, start_column=1, end_row=6, end_column=4)
        cls._write_excel_cell(ws, 6, 1, "STUDENT INFORMATION", font=font_header_white, fill=fill_subject_group, alignment=align_center, is_text=True)
        for c in range(2, 5):
            cls._write_excel_cell(ws, 6, c, None, fill=fill_subject_group)

        # Sub-headers for Col 1-4 on Row 7
        cls._write_excel_cell(ws, 7, 1, "S/N", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 2, "Admission / Reg No", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 3, "Student Full Name", font=font_sub_header, fill=fill_sub_header, alignment=align_left, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 4, "Gender", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        current_col = 5

        # Subject Columns
        subject_col_map = {}
        for subj in subjects:
            s_name = subj.get("name", "Subject")
            s_code = subj.get("code")
            header_label = f"{s_name} ({s_code})" if s_code else s_name

            start_c = current_col
            end_c = current_col + 4
            ws.merge_cells(start_row=6, start_column=start_c, end_row=6, end_column=end_c)
            cls._write_excel_cell(ws, 6, start_c, header_label, font=font_header_white, fill=fill_subject_group, alignment=align_center, is_text=True)
            for c in range(start_c + 1, end_c + 1):
                cls._write_excel_cell(ws, 6, c, None, fill=fill_subject_group)

            cls._write_excel_cell(ws, 7, start_c, f"CA ({ca_weight})", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, 7, start_c + 1, f"Exam ({exam_weight})", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, 7, start_c + 2, "Total (100)", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, 7, start_c + 3, "Grade", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, 7, start_c + 4, "Remark", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)

            subject_col_map[subj["subject_id"]] = start_c
            current_col += 5

        # Summary Group
        summary_start_col = current_col
        ws.merge_cells(start_row=6, start_column=summary_start_col, end_row=6, end_column=summary_start_col + 3)
        cls._write_excel_cell(ws, 6, summary_start_col, "PERFORMANCE SUMMARY", font=font_header_white, fill=fill_summary_group, alignment=align_center, is_text=True)
        for c in range(summary_start_col + 1, summary_start_col + 4):
            cls._write_excel_cell(ws, 6, c, None, fill=fill_summary_group)

        cls._write_excel_cell(ws, 7, summary_start_col, "Total Score", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 1, "Divisor", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 2, "Final Average (%)", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 3, "Position", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)

        # Student Rows
        start_row = 8
        for idx, stu in enumerate(students, start=1):
            row_num = start_row + idx - 1
            row_fill = fill_zebra if idx % 2 == 0 else None

            cls._write_excel_cell(ws, row_num, 1, idx, font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, 2, stu.get("registration_number", ""), font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, row_num, 3, stu.get("full_name", ""), font=font_data_bold, fill=row_fill, alignment=align_left, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, row_num, 4, stu.get("gender") or "—", font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)

            # Map student subject results
            sr_map = {sr["subject_id"]: sr for sr in stu.get("subject_results", [])}
            for subj in subjects:
                s_id = subj["subject_id"]
                c_idx = subject_col_map[s_id]
                sr = sr_map.get(s_id)

                if sr is None or sr.get("is_score_missing", False):
                    # Missing scores are blank cells, never numeric 0
                    for c_off in range(5):
                        cls._write_excel_cell(ws, row_num, c_idx + c_off, None, font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                else:
                    cls._write_excel_cell(ws, row_num, c_idx, sr.get("ca_score"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                    cls._write_excel_cell(ws, row_num, c_idx + 1, sr.get("exam_score"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                    cls._write_excel_cell(ws, row_num, c_idx + 2, sr.get("total_score"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)
                    cls._write_excel_cell(ws, row_num, c_idx + 3, sr.get("grade") or "", font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)
                    cls._write_excel_cell(ws, row_num, c_idx + 4, sr.get("remark") or "", font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)

            # Student totals
            cls._write_excel_cell(ws, row_num, summary_start_col, stu.get("total_score"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, summary_start_col + 1, stu.get("divisor"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, summary_start_col + 2, stu.get("final_average"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border, number_format="0.00")
            cls._write_excel_cell(ws, row_num, summary_start_col + 3, stu.get("position"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)

        # Bottom Statistics Rows
        current_stat_row = start_row + len(students)
        stat_rows = [
            ("Subject Highest", "highest"),
            ("Subject Lowest", "lowest"),
            ("Subject Average", "average"),
        ]
        for label, stat_key in stat_rows:
            cls._write_excel_cell(ws, current_stat_row, 3, label, font=font_stat_label, alignment=align_right, border=cell_border, is_text=True)
            for subj in subjects:
                c_idx = subject_col_map[subj["subject_id"]]
                stat_val = subj.get("stats", {}).get(stat_key)
                num_fmt = "0.00" if stat_key == "average" else None
                cls._write_excel_cell(ws, current_stat_row, c_idx + 2, stat_val, font=font_data_bold, alignment=align_center, border=cell_border, number_format=num_fmt)
            current_stat_row += 1

        # Adjust column widths
        cls._adjust_column_widths(ws)

        buffer = io.BytesIO()
        wb.save(buffer)
        buffer.seek(0)
        return buffer.getvalue()

    # =========================================================================
    # Broadsheet — Excel (.xlsx)
    # =========================================================================

    @classmethod
    def generate_broadsheet_xlsx(cls, report_data: Dict[str, Any]) -> bytes:
        """
        Generates a tabular Broadsheet matrix workbook (.xlsx) supporting configurable
        detail levels ('summary' or 'full') entirely in memory.
        """
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Broadsheet"
        ws.views.sheetView[0].showGridLines = True

        detail_level = report_data.get("detail_level", "summary")
        is_full = (detail_level == "full")

        # Styles
        font_title = Font(name=cls.FONT_FAMILY, size=14, bold=True, color=cls.COLOR_NAVY)
        font_subtitle = Font(name=cls.FONT_FAMILY, size=11, bold=True, color=cls.COLOR_SLATE_DARK)
        font_meta = Font(name=cls.FONT_FAMILY, size=9.5, color=cls.COLOR_SLATE_MUTED)
        font_run = Font(name=cls.FONT_FAMILY, size=9, italic=True, color=cls.COLOR_SLATE_LIGHT)

        fill_subject_group = PatternFill("solid", fgColor=cls.COLOR_NAVY)
        fill_summary_group = PatternFill("solid", fgColor=cls.COLOR_SLATE_DARK)
        fill_sub_header = PatternFill("solid", fgColor=cls.COLOR_SLATE_MID)
        fill_zebra = PatternFill("solid", fgColor=cls.COLOR_ZEBRA_FILL)

        font_header_white = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_WHITE)
        font_sub_header = Font(name=cls.FONT_FAMILY, size=8.5, bold=True, color=cls.COLOR_WHITE)

        font_data = Font(name=cls.FONT_FAMILY, size=9, color=cls.COLOR_SLATE_DARK)
        font_data_bold = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_SLATE_DARK)
        font_stat_label = Font(name=cls.FONT_FAMILY, size=9, bold=True, color=cls.COLOR_NAVY)

        thin_side = Side(style="thin", color=cls.COLOR_BORDER)
        cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

        align_center = Alignment(horizontal="center", vertical="center", wrap_text=True)
        align_left = Alignment(horizontal="left", vertical="center")
        align_right = Alignment(horizontal="right", vertical="center")

        school = report_data.get("school", {})
        session = report_data.get("academic_session", {})
        term = report_data.get("academic_term", {})
        school_class = report_data.get("school_class", {})
        run = report_data.get("run", {})
        columns = report_data.get("columns", [])
        rows = report_data.get("rows", [])
        summary = report_data.get("summary", {})

        school_name = cls._normalize_metadata_str(school.get("name"), default="School")
        session_name = cls._normalize_metadata_str(session.get("name"), default="Session")
        term_name = cls._normalize_metadata_str(term.get("name"), default="Term")
        raw_class = f"{school_class.get('level', '')} {school_class.get('arm', '')}".strip()
        class_name = cls._normalize_metadata_str(raw_class, default="")
        run_status = cls._normalize_metadata_str(run.get("status"), default="")
        run_version = cls._normalize_metadata_str(run.get("computation_version"), default="")
        cols_per_subject = 5 if is_full else 2
        ca_weight, exam_weight = cls._resolve_weights(report_data)

        # Header Banner
        cls._write_excel_cell(ws, 1, 1, school_name.upper(), font=font_title, is_text=True)
        cls._write_excel_cell(
            ws, 2, 1,
            f"TABULAR BROADSHEET MATRIX — ({detail_level.upper()} DETAIL)",
            font=font_subtitle,
            is_text=True,
        )
        cls._write_excel_cell(
            ws, 3, 1,
            f"Academic Session: {session_name}   |   Academic Term: {term_name}   |   Class: {class_name}",
            font=font_meta,
            is_text=True,
        )
        cls._write_excel_cell(
            ws, 4, 1,
            f"Computation Run Version: {run_version}   |   Status: {run_status}   |   Class Size: {len(rows)}",
            font=font_run,
            is_text=True,
        )

        # Row 6: Group Headers
        ws.merge_cells(start_row=6, start_column=1, end_row=6, end_column=4)
        cls._write_excel_cell(ws, 6, 1, "STUDENT INFORMATION", font=font_header_white, fill=fill_subject_group, alignment=align_center, is_text=True)
        for c in range(2, 5):
            cls._write_excel_cell(ws, 6, c, None, fill=fill_subject_group)

        cls._write_excel_cell(ws, 7, 1, "S/N", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 2, "Admission / Reg No", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 3, "Student Full Name", font=font_sub_header, fill=fill_sub_header, alignment=align_left, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, 4, "Gender", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        current_col = 5

        # Subject Columns
        subject_col_map = {}
        for col_def in columns:
            s_name = col_def.get("name", "Subject")
            s_code = col_def.get("code")
            header_label = f"{s_name} ({s_code})" if s_code else s_name

            start_c = current_col
            end_c = current_col + cols_per_subject - 1

            if cols_per_subject > 1:
                ws.merge_cells(start_row=6, start_column=start_c, end_row=6, end_column=end_c)
            cls._write_excel_cell(ws, 6, start_c, header_label, font=font_header_white, fill=fill_subject_group, alignment=align_center, is_text=True)
            for c in range(start_c + 1, end_c + 1):
                cls._write_excel_cell(ws, 6, c, None, fill=fill_subject_group)

            if is_full:
                cls._write_excel_cell(ws, 7, start_c, f"CA ({ca_weight})", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
                cls._write_excel_cell(ws, 7, start_c + 1, f"Exam ({exam_weight})", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
                cls._write_excel_cell(ws, 7, start_c + 2, "Total (100)", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
                cls._write_excel_cell(ws, 7, start_c + 3, "Grade", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
                cls._write_excel_cell(ws, 7, start_c + 4, "Remark", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
            else:
                cls._write_excel_cell(ws, 7, start_c, "Total (100)", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
                cls._write_excel_cell(ws, 7, start_c + 1, "Grade", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)

            subject_col_map[col_def["subject_id"]] = start_c
            current_col += cols_per_subject

        # Performance Summary Group
        summary_start_col = current_col
        ws.merge_cells(start_row=6, start_column=summary_start_col, end_row=6, end_column=summary_start_col + 3)
        cls._write_excel_cell(ws, 6, summary_start_col, "PERFORMANCE SUMMARY", font=font_header_white, fill=fill_summary_group, alignment=align_center, is_text=True)
        for c in range(summary_start_col + 1, summary_start_col + 4):
            cls._write_excel_cell(ws, 6, c, None, fill=fill_summary_group)

        cls._write_excel_cell(ws, 7, summary_start_col, "Total Score", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 1, "Divisor", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 2, "Final Average (%)", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, 7, summary_start_col + 3, "Position", font=font_sub_header, fill=fill_sub_header, alignment=align_center, border=cell_border, is_text=True)

        # Student Rows
        start_row = 8
        for idx, row_data in enumerate(rows, start=1):
            row_num = start_row + idx - 1
            row_fill = fill_zebra if idx % 2 == 0 else None

            cls._write_excel_cell(ws, row_num, 1, idx, font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, 2, row_data.get("registration_number", ""), font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, row_num, 3, row_data.get("full_name", ""), font=font_data_bold, fill=row_fill, alignment=align_left, border=cell_border, is_text=True)
            cls._write_excel_cell(ws, row_num, 4, row_data.get("gender") or "—", font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)

            score_map = row_data.get("scores", {})
            for col_def in columns:
                s_id = col_def["subject_id"]
                c_idx = subject_col_map[s_id]
                score_entry = score_map.get(str(s_id))

                if score_entry is None or score_entry.get("is_score_missing", False):
                    for c_off in range(cols_per_subject):
                        cls._write_excel_cell(ws, row_num, c_idx + c_off, None, font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                else:
                    if is_full:
                        cls._write_excel_cell(ws, row_num, c_idx, score_entry.get("ca_score"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                        cls._write_excel_cell(ws, row_num, c_idx + 1, score_entry.get("exam_score"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
                        cls._write_excel_cell(ws, row_num, c_idx + 2, score_entry.get("total_score"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)
                        cls._write_excel_cell(ws, row_num, c_idx + 3, score_entry.get("grade") or "", font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)
                        cls._write_excel_cell(ws, row_num, c_idx + 4, score_entry.get("remark") or "", font=font_data, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)
                    else:
                        cls._write_excel_cell(ws, row_num, c_idx, score_entry.get("total_score"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)
                        cls._write_excel_cell(ws, row_num, c_idx + 1, score_entry.get("grade") or "", font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border, is_text=True)

            cls._write_excel_cell(ws, row_num, summary_start_col, row_data.get("total_score"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, summary_start_col + 1, row_data.get("divisor"), font=font_data, fill=row_fill, alignment=align_center, border=cell_border)
            cls._write_excel_cell(ws, row_num, summary_start_col + 2, row_data.get("final_average"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border, number_format="0.00")
            cls._write_excel_cell(ws, row_num, summary_start_col + 3, row_data.get("position"), font=font_data_bold, fill=row_fill, alignment=align_center, border=cell_border)

        # Bottom Statistics Rows
        current_stat_row = start_row + len(rows)
        stat_rows = [
            ("Subject Highest", "highest"),
            ("Subject Lowest", "lowest"),
            ("Subject Average", "average"),
        ]
        for label, stat_key in stat_rows:
            cls._write_excel_cell(ws, current_stat_row, 3, label, font=font_stat_label, alignment=align_right, border=cell_border, is_text=True)
            for col_def in columns:
                c_idx = subject_col_map[col_def["subject_id"]]
                stat_val = col_def.get("stats", {}).get(stat_key)
                total_target_col = c_idx + 2 if is_full else c_idx
                num_fmt = "0.00" if stat_key == "average" else None
                cls._write_excel_cell(ws, current_stat_row, total_target_col, stat_val, font=font_data_bold, alignment=align_center, border=cell_border, number_format=num_fmt)
            current_stat_row += 1

        # Class Average Row
        class_avg = summary.get("class_average")
        cls._write_excel_cell(ws, current_stat_row, 3, "Cohort Class Average", font=font_stat_label, alignment=align_right, border=cell_border, is_text=True)
        cls._write_excel_cell(ws, current_stat_row, summary_start_col + 2, class_avg, font=font_data_bold, alignment=align_center, border=cell_border, number_format="0.00")

        cls._adjust_column_widths(ws)

        buffer = io.BytesIO()
        wb.save(buffer)
        buffer.seek(0)
        return buffer.getvalue()

    # =========================================================================
    # Master Sheet — CSV (.csv)
    # =========================================================================

    @classmethod
    def generate_master_sheet_csv(cls, report_data: Dict[str, Any]) -> bytes:
        """
        Generates an authoritative Master Sheet CSV encoded as UTF-8 with BOM (utf-8-sig)
        with deterministic single-row header and metadata comment lines.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        school = report_data.get("school", {})
        session = report_data.get("academic_session", {})
        term = report_data.get("academic_term", {})
        school_class = report_data.get("school_class", {})
        run = report_data.get("run", {})
        subjects = report_data.get("subjects", [])
        students = report_data.get("students", [])

        school_name = cls._normalize_metadata_str(school.get("name"), default="School")
        session_name = cls._normalize_metadata_str(session.get("name"), default="Session")
        term_name = cls._normalize_metadata_str(term.get("name"), default="Term")
        raw_class = f"{school_class.get('level', '')} {school_class.get('arm', '')}".strip()
        class_name = cls._normalize_metadata_str(raw_class, default="")
        run_status = cls._normalize_metadata_str(run.get("status"), default="")
        run_version = cls._normalize_metadata_str(run.get("computation_version"), default="")
        ca_weight, exam_weight = cls._resolve_weights(report_data)

        # 1. Metadata lines prefixed with #
        writer.writerow([f"# Report Type: Master Sheet"])
        writer.writerow([f"# School: {school_name}"])
        writer.writerow([f"# Academic Session: {session_name}"])
        writer.writerow([f"# Academic Term: {term_name}"])
        writer.writerow([f"# School Class: {class_name}"])
        writer.writerow([f"# Computation Run: Version {run_version} ({run_status})"])

        # 2. Single-row deterministic header
        header = ["S/N", "Registration Number", "Full Name", "Gender"]
        for subj in subjects:
            s_name = subj.get("name", "Subject")
            s_code = subj.get("code")
            pfx = f"{s_name} ({s_code})" if s_code else s_name
            header.extend([
                f"{pfx} CA ({ca_weight})",
                f"{pfx} Exam ({exam_weight})",
                f"{pfx} Total",
                f"{pfx} Grade",
                f"{pfx} Remark",
            ])
        header.extend(["Total Score", "Divisor", "Final Average", "Position"])
        writer.writerow([cls._sanitize_csv_cell(col) for col in header])

        # 3. Student Data Rows
        for idx, stu in enumerate(students, start=1):
            row = [
                idx,
                cls._sanitize_csv_cell(stu.get("registration_number", "")),
                cls._sanitize_csv_cell(stu.get("full_name", "")),
                cls._sanitize_csv_cell(stu.get("gender") or "—"),
            ]

            sr_map = {sr["subject_id"]: sr for sr in stu.get("subject_results", [])}
            for subj in subjects:
                sr = sr_map.get(subj["subject_id"])
                if sr is None or sr.get("is_score_missing", False):
                    row.extend(["", "", "", "", ""])
                else:
                    row.extend([
                        cls._format_num_for_csv(sr.get("ca_score")),
                        cls._format_num_for_csv(sr.get("exam_score")),
                        cls._format_num_for_csv(sr.get("total_score")),
                        cls._sanitize_csv_cell(sr.get("grade") or ""),
                        cls._sanitize_csv_cell(sr.get("remark") or ""),
                    ])

            row.extend([
                cls._format_num_for_csv(stu.get("total_score")),
                cls._sanitize_csv_cell(stu.get("divisor")) if stu.get("divisor") is not None else "",
                cls._format_average_for_csv(stu.get("final_average")),
                cls._sanitize_csv_cell(stu.get("position")) if stu.get("position") is not None else "",
            ])
            writer.writerow(row)

        # 4. Summary Statistics Rows (Subject Highest, Lowest, Average)
        stat_rows = [
            ("Subject Highest", "highest"),
            ("Subject Lowest", "lowest"),
            ("Subject Average", "average"),
        ]
        for label, stat_key in stat_rows:
            stat_row = ["", "", label, ""]
            for subj in subjects:
                stat_val = subj.get("stats", {}).get(stat_key)
                if stat_val is None:
                    stat_formatted = ""
                elif stat_key == "average":
                    stat_formatted = cls._format_average_for_csv(stat_val)
                else:
                    stat_formatted = cls._format_num_for_csv(stat_val)
                stat_row.extend(["", "", stat_formatted, "", ""])
            stat_row.extend(["", "", "", ""])
            writer.writerow(stat_row)

        return output.getvalue().encode("utf-8-sig")

    # =========================================================================
    # Broadsheet — CSV (.csv)
    # =========================================================================

    @classmethod
    def generate_broadsheet_csv(cls, report_data: Dict[str, Any]) -> bytes:
        """
        Generates a Broadsheet matrix CSV encoded as UTF-8 with BOM (utf-8-sig)
        supporting summary and full detail levels with single-row deterministic headers
        and clearly distinguished performance and subject statistics summary rows.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        detail_level = report_data.get("detail_level", "summary")
        is_full = (detail_level == "full")

        school = report_data.get("school", {})
        session = report_data.get("academic_session", {})
        term = report_data.get("academic_term", {})
        school_class = report_data.get("school_class", {})
        run = report_data.get("run", {})
        columns = report_data.get("columns", [])
        rows = report_data.get("rows", [])
        summary = report_data.get("summary", {})

        school_name = cls._normalize_metadata_str(school.get("name"), default="School")
        session_name = cls._normalize_metadata_str(session.get("name"), default="Session")
        term_name = cls._normalize_metadata_str(term.get("name"), default="Term")
        raw_class = f"{school_class.get('level', '')} {school_class.get('arm', '')}".strip()
        class_name = cls._normalize_metadata_str(raw_class, default="")
        run_status = cls._normalize_metadata_str(run.get("status"), default="")
        run_version = cls._normalize_metadata_str(run.get("computation_version"), default="")
        ca_weight, exam_weight = cls._resolve_weights(report_data)

        writer.writerow([f"# Report Type: Broadsheet ({detail_level.upper()})"])
        writer.writerow([f"# School: {school_name}"])
        writer.writerow([f"# Academic Session: {session_name}"])
        writer.writerow([f"# Academic Term: {term_name}"])
        writer.writerow([f"# School Class: {class_name}"])
        writer.writerow([f"# Computation Run: Version {run_version} ({run_status})"])

        header = ["S/N", "Registration Number", "Full Name", "Gender"]
        for col_def in columns:
            s_name = col_def.get("name", "Subject")
            s_code = col_def.get("code")
            pfx = f"{s_name} ({s_code})" if s_code else s_name
            if is_full:
                header.extend([
                    f"{pfx} CA ({ca_weight})",
                    f"{pfx} Exam ({exam_weight})",
                    f"{pfx} Total",
                    f"{pfx} Grade",
                    f"{pfx} Remark",
                ])
            else:
                header.extend([
                    f"{pfx} Total",
                    f"{pfx} Grade",
                ])
        header.extend(["Total Score", "Divisor", "Final Average", "Position"])
        writer.writerow([cls._sanitize_csv_cell(col) for col in header])

        for idx, row_data in enumerate(rows, start=1):
            row = [
                idx,
                cls._sanitize_csv_cell(row_data.get("registration_number", "")),
                cls._sanitize_csv_cell(row_data.get("full_name", "")),
                cls._sanitize_csv_cell(row_data.get("gender") or "—"),
            ]

            score_map = row_data.get("scores", {})
            for col_def in columns:
                s_id = col_def["subject_id"]
                score_entry = score_map.get(str(s_id))

                if score_entry is None or score_entry.get("is_score_missing", False):
                    row.extend(["", "", "", "", ""] if is_full else ["", ""])
                else:
                    if is_full:
                        row.extend([
                            cls._format_num_for_csv(score_entry.get("ca_score")),
                            cls._format_num_for_csv(score_entry.get("exam_score")),
                            cls._format_num_for_csv(score_entry.get("total_score")),
                            cls._sanitize_csv_cell(score_entry.get("grade") or ""),
                            cls._sanitize_csv_cell(score_entry.get("remark") or ""),
                        ])
                    else:
                        row.extend([
                            cls._format_num_for_csv(score_entry.get("total_score")),
                            cls._sanitize_csv_cell(score_entry.get("grade") or ""),
                        ])

            row.extend([
                cls._format_num_for_csv(row_data.get("total_score")),
                cls._sanitize_csv_cell(row_data.get("divisor")) if row_data.get("divisor") is not None else "",
                cls._format_average_for_csv(row_data.get("final_average")),
                cls._sanitize_csv_cell(row_data.get("position")) if row_data.get("position") is not None else "",
            ])
            writer.writerow(row)

        # 4. Summary Statistics Rows (Subject Highest, Lowest, Average)
        stat_rows = [
            ("Subject Highest", "highest"),
            ("Subject Lowest", "lowest"),
            ("Subject Average", "average"),
        ]
        for label, stat_key in stat_rows:
            stat_row = ["", "", label, ""]
            for col_def in columns:
                stat_val = col_def.get("stats", {}).get(stat_key)
                if stat_val is None:
                    stat_formatted = ""
                elif stat_key == "average":
                    stat_formatted = cls._format_average_for_csv(stat_val)
                else:
                    stat_formatted = cls._format_num_for_csv(stat_val)

                if is_full:
                    stat_row.extend(["", "", stat_formatted, "", ""])
                else:
                    stat_row.extend([stat_formatted, ""])
            stat_row.extend(["", "", "", ""])
            writer.writerow(stat_row)

        # 5. Cohort Class Average Row
        class_avg = summary.get("class_average")
        class_avg_formatted = cls._format_average_for_csv(class_avg)
        class_avg_row = ["", "", "Cohort Class Average", ""]
        for col_def in columns:
            if is_full:
                class_avg_row.extend(["", "", "", "", ""])
            else:
                class_avg_row.extend(["", ""])
        class_avg_row.extend(["", "", class_avg_formatted, ""])
        writer.writerow(class_avg_row)

        return output.getvalue().encode("utf-8-sig")

    # =========================================================================
    # Helpers
    # =========================================================================

    @classmethod
    def _format_num_for_csv(cls, val: Any) -> Any:
        if val is None:
            return ""
        if isinstance(val, (int, float, Decimal)):
            return val
        return cls._sanitize_csv_cell(val)

    @classmethod
    def _format_average_for_csv(cls, val: Any) -> str:
        """
        Formats an average value (final average, subject average, class average)
        for CSV output strictly to two decimal places, preserving authoritative Decimal
        values without unnecessary float conversion, and rendering None as empty string.
        """
        if val is None or val == "":
            return ""
        if isinstance(val, Decimal):
            return f"{val:.2f}"
        if isinstance(val, (int, float)):
            return f"{float(val):.2f}"
        try:
            dec = Decimal(str(val))
            return f"{dec:.2f}"
        except Exception:
            return str(cls._sanitize_csv_cell(val))

    @classmethod
    def _adjust_column_widths(cls, ws):
        """
        Calculates and applies proportional column widths based on maximum cell text lengths.
        """
        for col in ws.columns:
            max_len = 0
            col_letter = get_column_letter(col[0].column)
            # Skip checking rows 1-5 which contain merged banners
            for cell in col[5:]:
                if not isinstance(cell, MergedCell) and getattr(cell, "value", None) is not None:
                    s_val = str(cell.value)
                    max_len = max(max_len, len(s_val))
            ws.column_dimensions[col_letter].width = max(max_len + 3, 10)

