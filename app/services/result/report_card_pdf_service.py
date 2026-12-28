import html
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


class _NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas to compute total page count and draw running header/footer
    on every page without hardcoding page totals.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[Dict[str, Any]] = []

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def _draw_page_decorations(self, page_count: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 7.5)
        self.setFillColor(colors.HexColor("#64748B"))

        # Footer divider line
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(12 * mm, 12 * mm, A4[0] - 12 * mm, 12 * mm)

        # Footer text
        left_text = "AcademixHive Student Term Report"
        right_text = f"Page {self._pageNumber} of {page_count}"
        self.drawString(12 * mm, 8 * mm, left_text)
        self.drawRightString(A4[0] - 12 * mm, 8 * mm, right_text)
        self.restoreState()


class ReportCardPdfService:
    """
    Domain service responsible for rendering verified student report card payloads
    into high-fidelity, printable in-memory PDF documents (A4 size).
    """

    PRIMARY_COLOR = colors.HexColor("#1E3A8A")  # Deep Navy Blue
    HEADER_BG = colors.HexColor("#0F172A")      # Slate 900
    ACCENT_BG = colors.HexColor("#F1F5F9")      # Slate 100
    LIGHT_BG = colors.HexColor("#F8FAFC")       # Slate 50
    BORDER_COLOR = colors.HexColor("#CBD5E1")   # Slate 300
    TEXT_MAIN = colors.HexColor("#0F172A")      # Slate 900
    TEXT_MUTED = colors.HexColor("#475569")     # Slate 600
    TEXT_LIGHT = colors.HexColor("#64748B")     # Slate 500

    PAGE_WIDTH, PAGE_HEIGHT = A4
    MARGIN_LEFT = 12 * mm
    MARGIN_RIGHT = 12 * mm
    MARGIN_TOP = 12 * mm
    MARGIN_BOTTOM = 16 * mm
    USABLE_WIDTH = PAGE_WIDTH - MARGIN_LEFT - MARGIN_RIGHT  # ~527.27 pt

    # =========================================================================
    # Payload Validation
    # =========================================================================

    @classmethod
    def _validate_payload(cls, payload: Any) -> None:
        if not isinstance(payload, dict):
            raise ValueError("Report card payload must be a non-empty dictionary.")

        required_sections = (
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
        )
        for sec in required_sections:
            if sec not in payload or payload[sec] is None:
                raise ValueError(f"Missing required report payload section: '{sec}'.")

        # 1. Validate School
        school = payload["school"]
        if not isinstance(school, dict) or not school.get("name"):
            raise ValueError("school.name is required and must be a non-empty string.")

        # 2. Validate Student
        student = payload["student"]
        if not isinstance(student, dict):
            raise ValueError("student section must be a dictionary.")
        if not student.get("registration_number"):
            raise ValueError("student.registration_number is required.")
        if not student.get("full_name"):
            raise ValueError("student.full_name is required.")

        # 3. Validate Session & Term & Class
        session = payload["academic_session"]
        if not isinstance(session, dict) or not session.get("name"):
            raise ValueError("academic_session.name is required.")

        term = payload["academic_term"]
        if not isinstance(term, dict) or not term.get("name"):
            raise ValueError("academic_term.name is required.")
        if "term_number" not in term or isinstance(term["term_number"], bool) or not isinstance(term["term_number"], int):
            raise ValueError("academic_term.term_number must be an integer.")

        school_class = payload["school_class"]
        if not isinstance(school_class, dict) or not school_class.get("name"):
            raise ValueError("school_class.name is required.")

        # 4. Validate Summary
        summary = payload["summary"]
        if not isinstance(summary, dict):
            raise ValueError("summary section must be a dictionary.")

        for int_field in ("total_score", "divisor", "class_size", "subjects_offered"):
            val = summary.get(int_field)
            if val is None or isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"summary.{int_field} must be a non-negative integer.")

        if summary["divisor"] <= 0:
            raise ValueError("summary.divisor must be a positive integer.")

        final_avg = summary.get("final_average")
        if final_avg is not None and (isinstance(final_avg, bool) or not isinstance(final_avg, (int, float))):
            raise ValueError("summary.final_average must be a numeric value or null.")

        position = summary.get("position")
        if position is not None and (isinstance(position, bool) or not isinstance(position, int) or position <= 0):
            raise ValueError("summary.position must be a positive integer or null.")

        # 5. Validate Subjects
        subjects = payload["subjects"]
        if not isinstance(subjects, list):
            raise ValueError("subjects must be a list of subject result objects.")

        for idx, subj in enumerate(subjects):
            if not isinstance(subj, dict):
                raise ValueError(f"Subject result at index {idx} must be a dictionary.")
            if not subj.get("subject_name"):
                raise ValueError(f"subject_name is required for subject at index {idx}.")
            if "is_score_missing" not in subj or not isinstance(subj["is_score_missing"], bool):
                raise ValueError(f"is_score_missing boolean is required for subject at index {idx}.")

            for score_field in ("ca_score", "exam_score", "total_score", "ca_weight", "exam_weight"):
                s_val = subj.get(score_field)
                if s_val is None or isinstance(s_val, bool) or not isinstance(s_val, int) or s_val < 0:
                    raise ValueError(f"{score_field} must be a non-negative integer for subject at index {idx}.")

            if subj["ca_weight"] < 1 or subj["ca_weight"] > 99:
                raise ValueError(f"ca_weight must be between 1 and 99 for subject at index {idx}.")
            if subj["exam_weight"] < 1 or subj["exam_weight"] > 99:
                raise ValueError(f"exam_weight must be between 1 and 99 for subject at index {idx}.")
            if subj["ca_weight"] + subj["exam_weight"] != 100:
                raise ValueError(f"ca_weight + exam_weight must equal 100 for subject at index {idx}.")

            for bench_field in ("class_highest", "class_lowest"):
                b_val = subj.get(bench_field)
                if b_val is not None and (isinstance(b_val, bool) or not isinstance(b_val, int) or b_val < 0):
                    raise ValueError(f"{bench_field} must be a non-negative integer or null at index {idx}.")

            avg_val = subj.get("class_average")
            if avg_val is not None and (isinstance(avg_val, bool) or not isinstance(avg_val, (int, float)) or avg_val < 0):
                raise ValueError(f"class_average must be a non-negative number or null at index {idx}.")

        # 6. Validate Psychomotor
        psychomotor = payload["psychomotor_evaluations"]
        if not isinstance(psychomotor, list):
            raise ValueError("psychomotor_evaluations must be a list.")
        for idx, item in enumerate(psychomotor):
            if not isinstance(item, dict):
                raise ValueError(f"Psychomotor evaluation item at index {idx} must be a dictionary.")
            if not item.get("skill_name"):
                raise ValueError(f"skill_name is required for psychomotor item at index {idx}.")
            r_val = item.get("rating")
            if r_val is None or isinstance(r_val, bool) or not isinstance(r_val, int) or r_val < 1 or r_val > 4:
                raise ValueError(f"rating must be an integer between 1 and 4 for psychomotor item at index {idx}.")

        # 7. Validate Grading Scale
        grading_scale = payload["grading_scale"]
        if not isinstance(grading_scale, list):
            raise ValueError("grading_scale must be a list.")
        for idx, band in enumerate(grading_scale):
            if not isinstance(band, dict):
                raise ValueError(f"Grading band at index {idx} must be a dictionary.")
            if not band.get("grade"):
                raise ValueError(f"grade is required for grading band at index {idx}.")
            if "min_score" not in band or isinstance(band["min_score"], bool) or not isinstance(band["min_score"], int):
                raise ValueError(f"min_score must be an integer for grading band at index {idx}.")
            if "max_score" not in band or isinstance(band["max_score"], bool) or not isinstance(band["max_score"], int):
                raise ValueError(f"max_score must be an integer for grading band at index {idx}.")

        # 8. Validate Metadata
        metadata = payload["metadata"]
        if not isinstance(metadata, dict):
            raise ValueError("metadata section must be a dictionary.")
        published_at = metadata.get("published_at")
        if published_at is not None and not isinstance(published_at, str):
            raise ValueError("metadata.published_at must be a string or null.")

    # =========================================================================
    # Escape & Text Helpers
    # =========================================================================

    @staticmethod
    def _esc(value: Any) -> str:
        """Safely escapes dynamic text strings for ReportLab Paragraph markup."""
        if value is None:
            return ""
        return html.escape(str(value).strip())

    @staticmethod
    def _format_timestamp(ts_str: Optional[str]) -> str:
        if not ts_str or not isinstance(ts_str, str) or not ts_str.strip():
            return "N/A"
        cleaned = ts_str.strip()
        try:
            # Normalize 'Z' to '+00:00' for universal ISO-8601 parsing compatibility
            iso_str = cleaned.replace("Z", "+00:00") if cleaned.endswith("Z") else cleaned
            dt = datetime.fromisoformat(iso_str)
            if dt.tzinfo is not None:
                dt_utc = dt.astimezone(timezone.utc)
                return dt_utc.strftime("%d %B %Y, %H:%M:%S UTC")
            # Naive timestamp: preserve source time without inventing a timezone label
            return dt.strftime("%d %B %Y, %H:%M:%S")
        except Exception:
            return html.escape(cleaned)

    # =========================================================================
    # PDF Document Construction
    # =========================================================================

    @classmethod
    def generate_report_card_pdf(cls, payload: Dict[str, Any]) -> bytes:
        """
        Generates a verified, printable student report card PDF entirely in memory.

        Parameters:
            payload (dict): Structured report card data produced by PublicResultService.

        Returns:
            bytes: Binary content of the compiled PDF document.
        """
        cls._validate_payload(payload)

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            leftMargin=cls.MARGIN_LEFT,
            rightMargin=cls.MARGIN_RIGHT,
            topMargin=cls.MARGIN_TOP,
            bottomMargin=cls.MARGIN_BOTTOM,
        )

        styles = getSampleStyleSheet()

        # Custom Paragraph Styles
        styles.add(ParagraphStyle(
            name="SchoolTitle",
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=18,
            alignment=1,  # Center
            textColor=cls.TEXT_MAIN,
        ))
        styles.add(ParagraphStyle(
            name="SchoolContact",
            fontName="Helvetica",
            fontSize=8,
            leading=11,
            alignment=1,  # Center
            textColor=cls.TEXT_MUTED,
        ))
        styles.add(ParagraphStyle(
            name="BannerTitle",
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            alignment=1,  # Center
            textColor=colors.white,
        ))
        styles.add(ParagraphStyle(
            name="MetaLabel",
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=cls.TEXT_MUTED,
        ))
        styles.add(ParagraphStyle(
            name="MetaValue",
            fontName="Helvetica",
            fontSize=8.5,
            leading=11,
            textColor=cls.TEXT_MAIN,
        ))
        styles.add(ParagraphStyle(
            name="MetricLabel",
            fontName="Helvetica-Bold",
            fontSize=7.5,
            leading=9.5,
            alignment=1,  # Center
            textColor=cls.TEXT_MUTED,
        ))
        styles.add(ParagraphStyle(
            name="MetricValue",
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=14,
            alignment=1,  # Center
            textColor=cls.PRIMARY_COLOR,
        ))
        styles.add(ParagraphStyle(
            name="SectionHeading",
            fontName="Helvetica-Bold",
            fontSize=9.5,
            leading=12,
            textColor=cls.PRIMARY_COLOR,
            spaceAfter=1.5 * mm,
            keepWithNext=True,
        ))
        styles.add(ParagraphStyle(
            name="TableHeader",
            fontName="Helvetica-Bold",
            fontSize=7.5,
            leading=9.5,
            alignment=1,  # Center
            textColor=colors.white,
        ))
        styles.add(ParagraphStyle(
            name="TableCell",
            fontName="Helvetica",
            fontSize=7.5,
            leading=9.5,
            alignment=0,  # Left
            textColor=cls.TEXT_MAIN,
        ))
        styles.add(ParagraphStyle(
            name="TableCellCenter",
            fontName="Helvetica",
            fontSize=7.5,
            leading=9.5,
            alignment=1,  # Center
            textColor=cls.TEXT_MAIN,
        ))
        styles.add(ParagraphStyle(
            name="TableCellBoldCenter",
            fontName="Helvetica-Bold",
            fontSize=7.5,
            leading=9.5,
            alignment=1,  # Center
            textColor=cls.TEXT_MAIN,
        ))
        styles.add(ParagraphStyle(
            name="EmptyNotice",
            fontName="Helvetica-Oblique",
            fontSize=8,
            leading=10,
            alignment=1,  # Center
            textColor=cls.TEXT_LIGHT,
        ))
        styles.add(ParagraphStyle(
            name="FooterText",
            fontName="Helvetica",
            fontSize=7.5,
            leading=9.5,
            textColor=cls.TEXT_LIGHT,
        ))

        story: List[Any] = []

        school_data = payload["school"]
        student_data = payload["student"]
        session_data = payload["academic_session"]
        term_data = payload["academic_term"]
        class_data = payload["school_class"]
        summary_data = payload["summary"]
        subjects_data = payload["subjects"]
        psychomotor_data = payload["psychomotor_evaluations"]
        grading_data = payload["grading_scale"]
        meta_data = payload["metadata"]

        # =====================================================================
        # Section A: School Header & Document Title
        # =====================================================================
        school_name = cls._esc(school_data.get("name", "School Report"))
        story.append(Paragraph(school_name.upper(), styles["SchoolTitle"]))

        contact_parts = []
        if school_data.get("address"):
            contact_parts.append(cls._esc(school_data["address"]))
        if school_data.get("phone"):
            contact_parts.append(f"Tel: {cls._esc(school_data['phone'])}")
        if school_data.get("email"):
            contact_parts.append(f"Email: {cls._esc(school_data['email'])}")

        if contact_parts:
            contact_line = "  •  ".join(contact_parts)
            story.append(Spacer(1, 1.5 * mm))
            story.append(Paragraph(contact_line, styles["SchoolContact"]))

        story.append(Spacer(1, 2.5 * mm))

        banner_text = f"STUDENT TERM REPORT — {cls._esc(term_data.get('name', 'Term')).upper()} {cls._esc(session_data.get('name', 'Session'))}"
        banner_table = Table(
            [[Paragraph(banner_text, styles["BannerTitle"])]],
            colWidths=[cls.USABLE_WIDTH],
        )
        banner_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cls.PRIMARY_COLOR),
            ("TOPPADDING", (0, 0), (-1, -1), 3 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3 * mm),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(banner_table)
        story.append(Spacer(1, 2.5 * mm))

        # =====================================================================
        # Section B: Student Profile & Academic Scope Box
        # =====================================================================
        col_w = (cls.USABLE_WIDTH - 6 * mm) / 2
        student_info_data = [
            [
                Paragraph("<b>STUDENT NAME:</b>", styles["MetaLabel"]),
                Paragraph(cls._esc(student_data.get("full_name", "—")), styles["MetaValue"]),
                Paragraph("<b>ACADEMIC SESSION:</b>", styles["MetaLabel"]),
                Paragraph(cls._esc(session_data.get("name", "—")), styles["MetaValue"]),
            ],
            [
                Paragraph("<b>REGISTRATION NO:</b>", styles["MetaLabel"]),
                Paragraph(cls._esc(student_data.get("registration_number", "—")), styles["MetaValue"]),
                Paragraph("<b>ACADEMIC TERM:</b>", styles["MetaLabel"]),
                Paragraph(f"{cls._esc(term_data.get('name', '—'))} (Term {term_data.get('term_number', '—')})", styles["MetaValue"]),
            ],
            [
                Paragraph("<b>CLASS & ARM:</b>", styles["MetaLabel"]),
                Paragraph(cls._esc(class_data.get("name", "—")), styles["MetaValue"]),
                Paragraph("<b>STUDENT STATUS:</b>", styles["MetaLabel"]),
                Paragraph("Active Enrollment", styles["MetaValue"]),
            ],
        ]

        meta_col_widths = [28 * mm, 58 * mm, 32 * mm, 68 * mm]
        # Adjust to exact usable width
        scale_factor = cls.USABLE_WIDTH / sum(meta_col_widths)
        scaled_meta_widths = [w * scale_factor for w in meta_col_widths]

        student_info_table = Table(student_info_data, colWidths=scaled_meta_widths)
        student_info_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), cls.LIGHT_BG),
            ("BOX", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, cls.BORDER_COLOR),
            ("TOPPADDING", (0, 0), (-1, -1), 2 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2 * mm),
            ("LEFTPADDING", (0, 0), (-1, -1), 2.5 * mm),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2.5 * mm),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(student_info_table)
        story.append(Spacer(1, 2.5 * mm))

        # =====================================================================
        # Section C: Overall Performance Summary Cards
        # =====================================================================
        pos_display = str(summary_data["position"]) if summary_data.get("position") is not None else "—"
        avg_display = f"{summary_data['final_average']:.2f}%" if summary_data.get("final_average") is not None else "—"

        summary_cells = [
            [
                Paragraph("TOTAL SCORE", styles["MetricLabel"]),
                Paragraph("SUBJECTS", styles["MetricLabel"]),
                Paragraph("FINAL AVERAGE", styles["MetricLabel"]),
                Paragraph("POSITION", styles["MetricLabel"]),
                Paragraph("CLASS SIZE", styles["MetricLabel"]),
            ],
            [
                Paragraph(str(summary_data["total_score"]), styles["MetricValue"]),
                Paragraph(str(summary_data["subjects_offered"]), styles["MetricValue"]),
                Paragraph(avg_display, styles["MetricValue"]),
                Paragraph(pos_display, styles["MetricValue"]),
                Paragraph(str(summary_data["class_size"]), styles["MetricValue"]),
            ],
        ]

        metric_w = cls.USABLE_WIDTH / 5
        summary_table = Table(summary_cells, colWidths=[metric_w] * 5)
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), cls.ACCENT_BG),
            ("BACKGROUND", (0, 1), (-1, 1), colors.white),
            ("BOX", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("TOPPADDING", (0, 0), (-1, 0), 1.5 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 1.5 * mm),
            ("TOPPADDING", (0, 1), (-1, 1), 2 * mm),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 2 * mm),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 3.5 * mm))

        # =====================================================================
        # Section D: Subject Results & Cohort Benchmarks Table
        # =====================================================================
        story.append(Paragraph("SUBJECT ASSESSMENT & COHORT BENCHMARKS", styles["SectionHeading"]))

        ca_weight_hdr = subjects_data[0].get("ca_weight", 40) if subjects_data else 40
        exam_weight_hdr = subjects_data[0].get("exam_weight", 60) if subjects_data else 60

        subj_headers = [
            Paragraph("SUBJECT", styles["TableHeader"]),
            Paragraph(f"CA<br/>({ca_weight_hdr})", styles["TableHeader"]),
            Paragraph(f"EXAM<br/>({exam_weight_hdr})", styles["TableHeader"]),
            Paragraph("TOTAL<br/>(100)", styles["TableHeader"]),
            Paragraph("GRADE", styles["TableHeader"]),
            Paragraph("REMARK", styles["TableHeader"]),
            Paragraph("CLASS<br/>HIGH", styles["TableHeader"]),
            Paragraph("CLASS<br/>LOW", styles["TableHeader"]),
            Paragraph("CLASS<br/>AVG", styles["TableHeader"]),
        ]

        subj_rows = [subj_headers]
        for sr in subjects_data:
            s_name = cls._esc(sr.get("subject_name", "Subject"))
            is_missing = sr.get("is_score_missing", False)

            if is_missing:
                ca_str = "—"
                exam_str = "—"
                tot_str = "—"
                grade_str = cls._esc(sr.get("grade")) if sr.get("grade") else "—"
                remark_str = cls._esc(sr.get("remark")) if sr.get("remark") else "Missing"
            else:
                ca_str = str(sr.get("ca_score", 0))
                exam_str = str(sr.get("exam_score", 0))
                tot_str = str(sr.get("total_score", 0))
                grade_str = cls._esc(sr.get("grade", "—"))
                remark_str = cls._esc(sr.get("remark", "—"))

            c_high = str(sr["class_highest"]) if sr.get("class_highest") is not None else "—"
            c_low = str(sr["class_lowest"]) if sr.get("class_lowest") is not None else "—"
            c_avg = f"{sr['class_average']:.2f}" if sr.get("class_average") is not None else "—"

            subj_rows.append([
                Paragraph(s_name, styles["TableCell"]),
                Paragraph(ca_str, styles["TableCellCenter"]),
                Paragraph(exam_str, styles["TableCellCenter"]),
                Paragraph(tot_str, styles["TableCellBoldCenter"]),
                Paragraph(grade_str, styles["TableCellBoldCenter"]),
                Paragraph(remark_str, styles["TableCell"]),
                Paragraph(c_high, styles["TableCellCenter"]),
                Paragraph(c_low, styles["TableCellCenter"]),
                Paragraph(c_avg, styles["TableCellCenter"]),
            ])

        if len(subjects_data) == 0:
            subj_rows.append([
                Paragraph("No subject results recorded for this term.", styles["EmptyNotice"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
            ])

        # Width distribution across 527.27 pt total
        subj_col_widths = [
            148 * scale_factor,  # Subject
            42 * scale_factor,   # CA
            42 * scale_factor,   # Exam
            42 * scale_factor,   # Total
            36 * scale_factor,   # Grade
            77 * scale_factor,   # Remark
            45 * scale_factor,   # High
            45 * scale_factor,   # Low
            50 * scale_factor,   # Avg
        ]

        subj_table = Table(subj_rows, colWidths=subj_col_widths, repeatRows=1)
        subj_tstyle = [
            ("BACKGROUND", (0, 0), (-1, 0), cls.PRIMARY_COLOR),
            ("BOX", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, cls.BORDER_COLOR),
            ("TOPPADDING", (0, 0), (-1, -1), 1.8 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.8 * mm),
            ("LEFTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("RIGHTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]

        # Alternating row colors
        for r_idx in range(1, len(subj_rows)):
            bg = cls.LIGHT_BG if r_idx % 2 == 1 else colors.white
            subj_tstyle.append(("BACKGROUND", (0, r_idx), (-1, r_idx), bg))

        subj_table.setStyle(TableStyle(subj_tstyle))
        story.append(subj_table)
        story.append(Spacer(1, 3.5 * mm))

        # =====================================================================
        # Section E: Psychomotor Evaluations
        # =====================================================================
        story.append(Paragraph("PSYCHOMOTOR EVALUATION", styles["SectionHeading"]))

        psycho_rows = [
            [
                Paragraph("SKILL / BEHAVIOUR", styles["TableHeader"]),
                Paragraph("RATING", styles["TableHeader"]),
                Paragraph("ASSESSMENT", styles["TableHeader"]),
            ]
        ]
        for p_idx, pe in enumerate(psychomotor_data):
            p_name = cls._esc(pe.get("skill_name", "Skill"))
            p_rate = str(pe.get("rating", "—"))
            p_label = cls._esc(pe.get("rating_label", "—"))
            psycho_rows.append([
                Paragraph(p_name, styles["TableCell"]),
                Paragraph(p_rate, styles["TableCellCenter"]),
                Paragraph(p_label, styles["TableCell"]),
            ])

        if len(psychomotor_data) == 0:
            psycho_rows.append([
                Paragraph("No psychomotor evaluations recorded.", styles["EmptyNotice"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
            ])

        psycho_table = Table(
            psycho_rows,
            colWidths=[cls.USABLE_WIDTH * 0.45, cls.USABLE_WIDTH * 0.20, cls.USABLE_WIDTH * 0.35],
            repeatRows=1,
        )
        psycho_tstyle = [
            ("BACKGROUND", (0, 0), (-1, 0), cls.PRIMARY_COLOR),
            ("BOX", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, cls.BORDER_COLOR),
            ("TOPPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("LEFTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("RIGHTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]
        for r_idx in range(1, len(psycho_rows)):
            bg = cls.LIGHT_BG if r_idx % 2 == 1 else colors.white
            psycho_tstyle.append(("BACKGROUND", (0, r_idx), (-1, r_idx), bg))
        psycho_table.setStyle(TableStyle(psycho_tstyle))
        story.append(psycho_table)
        story.append(Spacer(1, 3.5 * mm))

        # =====================================================================
        # Section F: Grading Scale
        # =====================================================================
        story.append(Paragraph("GRADING SCALE", styles["SectionHeading"]))

        grade_rows = [
            [
                Paragraph("GRADE", styles["TableHeader"]),
                Paragraph("SCORE RANGE", styles["TableHeader"]),
                Paragraph("REMARK", styles["TableHeader"]),
            ]
        ]
        for g_idx, band in enumerate(grading_data):
            g_code = cls._esc(band.get("grade", "—"))
            g_range = f"{band.get('min_score', 0)} – {band.get('max_score', 0)}"
            g_rem = cls._esc(band.get("remark", "—"))
            grade_rows.append([
                Paragraph(g_code, styles["TableCellBoldCenter"]),
                Paragraph(g_range, styles["TableCellCenter"]),
                Paragraph(g_rem, styles["TableCell"]),
            ])

        if len(grading_data) == 0:
            grade_rows.append([
                Paragraph("No grading scale configured.", styles["EmptyNotice"]),
                Paragraph("—", styles["TableCellCenter"]),
                Paragraph("—", styles["TableCellCenter"]),
            ])

        grade_table = Table(
            grade_rows,
            colWidths=[cls.USABLE_WIDTH * 0.20, cls.USABLE_WIDTH * 0.35, cls.USABLE_WIDTH * 0.45],
            repeatRows=1,
        )
        grade_tstyle = [
            ("BACKGROUND", (0, 0), (-1, 0), cls.PRIMARY_COLOR),
            ("BOX", (0, 0), (-1, -1), 0.5, cls.BORDER_COLOR),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, cls.BORDER_COLOR),
            ("TOPPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("LEFTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("RIGHTPADDING", (0, 0), (-1, -1), 1.5 * mm),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]
        for r_idx in range(1, len(grade_rows)):
            bg = cls.LIGHT_BG if r_idx % 2 == 1 else colors.white
            grade_tstyle.append(("BACKGROUND", (0, r_idx), (-1, r_idx), bg))
        grade_table.setStyle(TableStyle(grade_tstyle))
        story.append(grade_table)
        story.append(Spacer(1, 3 * mm))

        # =====================================================================
        # Section G: Metadata & Notice
        # =====================================================================
        pub_formatted = cls._format_timestamp(meta_data.get("published_at"))
        gen_time = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M:%S UTC")
        footer_parts = [
            f"<b>Result Publication Timestamp:</b> {pub_formatted}",
            f"<b>Generated On:</b> {gen_time}",
        ]
        footer_paragraph = Paragraph("  •  ".join(footer_parts), styles["FooterText"])
        story.append(KeepTogether([
            HRFlowable(width="100%", thickness=0.5, color=cls.BORDER_COLOR, spaceBefore=1 * mm, spaceAfter=2 * mm),
            footer_paragraph,
        ]))

        # Build PDF using custom NumberedCanvas
        doc.build(story, canvasmaker=_NumberedCanvas)

        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
