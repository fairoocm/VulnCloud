"""Professional PDF report generation for VulnCloud assessments."""

from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


# Report palette
NAVY = colors.HexColor("#17365D")
BLUE = colors.HexColor("#2F6690")
PALE_BLUE = colors.HexColor("#EAF1F7")
LIGHT_GREY = colors.HexColor("#F3F5F7")
MID_GREY = colors.HexColor("#687684")
DARK = colors.HexColor("#202A35")
GRID = colors.HexColor("#D6DEE6")
WHITE = colors.white


def _safe(value):
    """Escape dynamic values before inserting them into ReportLab paragraphs."""
    return escape(str(value if value is not None else "N/A"))


def _make_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="VCReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=21,
        leading=25,
        alignment=TA_LEFT,
        textColor=NAVY,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="VCSubtitle",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=MID_GREY,
        spaceAfter=12,
    ))
    styles.add(ParagraphStyle(
        name="VCSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=NAVY,
        spaceBefore=13,
        spaceAfter=7,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="VCSubHeading",
        parent=styles["Heading3"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        leading=12,
        textColor=BLUE,
        spaceBefore=8,
        spaceAfter=4,
        keepWithNext=True,
    ))
    styles.add(ParagraphStyle(
        name="VCBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=8.6,
        leading=12,
        textColor=DARK,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="VCSmall",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=7.4,
        leading=10,
        textColor=MID_GREY,
        spaceAfter=3,
    ))
    styles.add(ParagraphStyle(
        name="VCMetaLabel",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=6.8,
        leading=9,
        textColor=MID_GREY,
        spaceAfter=2,
    ))
    styles.add(ParagraphStyle(
        name="VCMetaValue",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=8.2,
        leading=11,
        textColor=DARK,
    ))
    styles.add(ParagraphStyle(
        name="VCTableHeader",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        leading=9,
        textColor=WHITE,
    ))
    styles.add(ParagraphStyle(
        name="VCTableCell",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=7.5,
        leading=10,
        textColor=DARK,
    ))
    styles.add(ParagraphStyle(
        name="VCScore",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=23,
        textColor=NAVY,
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="VCScoreLabel",
        parent=styles["BodyText"],
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=9,
        textColor=MID_GREY,
        alignment=TA_CENTER,
    ))
    return styles


def _draw_page_chrome(canvas, doc):
    """Draw consistent report header and footer on every page."""
    canvas.saveState()
    page_width, page_height = A4

    # Header
    canvas.setFont("Helvetica-Bold", 8)
    canvas.setFillColor(NAVY)
    canvas.drawString(18 * mm, page_height - 10 * mm, "VULNCLOUD")
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MID_GREY)
    canvas.drawRightString(
        page_width - 18 * mm,
        page_height - 10 * mm,
        "WEB SECURITY ASSESSMENT REPORT",
    )
    canvas.setStrokeColor(GRID)
    canvas.setLineWidth(0.6)
    canvas.line(18 * mm, page_height - 14 * mm, page_width - 18 * mm, page_height - 14 * mm)

    # Footer
    canvas.setStrokeColor(GRID)
    canvas.line(18 * mm, 12 * mm, page_width - 18 * mm, 12 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MID_GREY)
    canvas.drawString(18 * mm, 7.5 * mm, "VulnCloud | Security Assessment")
    canvas.drawRightString(page_width - 18 * mm, 7.5 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _metadata_cell(label, value, styles):
    return [
        Paragraph(_safe(label.upper()), styles["VCMetaLabel"]),
        Paragraph(_safe(value), styles["VCMetaValue"]),
    ]


def _section_heading(text, styles):
    return Paragraph(_safe(text), styles["VCSection"])


def create_pdf_report(scan_result, output):
    """Write a professional assessment PDF to a file-like output object."""
    styles = _make_styles()

    doc = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title="VulnCloud Web Security Assessment Report",
        author="VulnCloud",
        subject="Automated web security configuration assessment",
        keywords="VulnCloud, web security, HTTP headers, TLS, assessment",
    )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    score = scan_result.get("score") or {}
    score_value = score.get("score")
    score_display = f"{_safe(score_value)}/100" if score_value is not None else "N/A"
    rating = score.get("rating") or "Not available"
    status_code = scan_result.get("status_code")
    status_display = status_code if status_code is not None else "N/A"

    story = [
        Paragraph("Web Security Assessment Report", styles["VCReportTitle"]),
        Paragraph(
            "Automated security configuration analysis and remediation guidance",
            styles["VCSubtitle"],
        ),
    ]

    # Assessment metadata
    metadata_rows = [
        [
            _metadata_cell("Target", scan_result.get("target"), styles),
            _metadata_cell("Report generated", generated_at, styles),
        ],
        [
            _metadata_cell("HTTP response status", status_display, styles),
            _metadata_cell("Assessment", "HTTP headers and TLS/SSL configuration", styles),
        ],
    ]
    metadata_table = Table(
        metadata_rows,
        colWidths=[87 * mm, 87 * mm],
        hAlign="LEFT",
    )
    metadata_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREY),
        ("BOX", (0, 0), (-1, -1), 0.6, GRID),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([metadata_table, Spacer(1, 7)])

    # Executive assessment and score
    story.append(_section_heading("Executive Assessment Summary", styles))
    score_table = Table([[
        [
            Paragraph(score_display, styles["VCScore"]),
            Paragraph("SECURITY SCORE", styles["VCScoreLabel"]),
        ],
        [
            Paragraph("SECURITY POSTURE", styles["VCScoreLabel"]),
            Paragraph(_safe(rating), styles["VCMetaValue"]),
        ],
        [
            Paragraph("ASSESSMENT RESULT", styles["VCScoreLabel"]),
            Paragraph(_safe(score.get("message") or "No score summary available."), styles["VCTableCell"]),
        ],
    ]], colWidths=[48 * mm, 53 * mm, 73 * mm], hAlign="LEFT")
    score_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALE_BLUE),
        ("BOX", (0, 0), (-1, -1), 0.7, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([score_table, Spacer(1, 4)])

    # HTTP header analysis
    story.append(_section_heading("HTTP Security Header Analysis", styles))
    header_rows = [[
        Paragraph("SECURITY HEADER", styles["VCTableHeader"]),
        Paragraph("STATUS", styles["VCTableHeader"]),
        Paragraph("DESCRIPTION", styles["VCTableHeader"]),
    ]]
    for item in scan_result.get("headers", []):
        header_rows.append([
            Paragraph(_safe(item.get("name")), styles["VCTableCell"]),
            Paragraph(_safe(item.get("status")), styles["VCTableCell"]),
            Paragraph(_safe(item.get("recommendation")), styles["VCTableCell"]),
        ])
    if len(header_rows) == 1:
        header_rows.append([
            Paragraph("No header results available.", styles["VCTableCell"]),
            Paragraph("N/A", styles["VCTableCell"]),
            Paragraph("No HTTP header data was recorded.", styles["VCTableCell"]),
        ])
    header_table = Table(
        header_rows,
        colWidths=[48 * mm, 27 * mm, 99 * mm],
        repeatRows=1,
        hAlign="LEFT",
    )
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT_GREY]),
        ("GRID", (0, 0), (-1, -1), 0.45, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(header_table)

    # TLS / SSL assessment
    story.append(_section_heading("TLS / SSL Certificate Assessment", styles))
    tls = scan_result.get("tls")
    if tls is None:
        story.append(Paragraph(
            "Not applicable: the assessed target uses HTTP rather than HTTPS; TLS certificate details were therefore not available.",
            styles["VCBody"],
        ))
    elif tls.get("success"):
        tls_rows = []
        for label, key in [
            ("Certificate verification", "verification"),
            ("TLS version", "tls_version"),
            ("Certificate issuer", "issuer"),
            ("Expiry date", "expiry_date"),
            ("Days remaining", "days_remaining"),
        ]:
            tls_rows.append([
                Paragraph(_safe(label), styles["VCTableCell"]),
                Paragraph(_safe(tls.get(key)), styles["VCTableCell"]),
            ])
        tls_table = Table(tls_rows, colWidths=[58 * mm, 116 * mm], hAlign="LEFT")
        tls_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), LIGHT_GREY),
            ("GRID", (0, 0), (-1, -1), 0.4, GRID),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(tls_table)
    else:
        story.append(Paragraph(
            f"TLS analysis could not be completed: {_safe(tls.get('error'))}",
            styles["VCBody"],
        ))

    # Scanner-generated findings and remediation
    story.append(_section_heading("Security Findings & Remediation", styles))
    recommendations = scan_result.get("recommendations", [])
    if recommendations:
        for rec in recommendations:
            story.append(KeepTogether([
                Paragraph(_safe(rec.get("title")), styles["VCSubHeading"]),
                Paragraph(f"<b>Finding:</b> {_safe(rec.get('finding'))}", styles["VCBody"]),
                Paragraph(f"<b>Why it matters:</b> {_safe(rec.get('why'))}", styles["VCBody"]),
                Paragraph(f"<b>Recommended remediation:</b> {_safe(rec.get('fix'))}", styles["VCBody"]),
                Spacer(1, 5),
            ]))
    else:
        story.append(Paragraph(
            "No recommendations were generated from the available assessment checks.",
            styles["VCBody"],
        ))

    # AI-assisted interpretation
    ai_result = scan_result.get("ai_analysis")
    story.append(_section_heading("AI-Assisted Security Analysis", styles))
    if isinstance(ai_result, dict) and ai_result.get("success"):
        ai_analysis = ai_result.get("analysis", {})
        provider_model = (
            f"{_safe(ai_result.get('provider'))} | {_safe(ai_result.get('model'))}"
        )
        story.append(Paragraph(f"<b>Analysis engine:</b> {provider_model}", styles["VCSmall"]))
        story.append(Paragraph("AI Assessment Summary", styles["VCSubHeading"]))
        story.append(Paragraph(_safe(ai_analysis.get("summary")), styles["VCBody"]))

        story.append(Paragraph("Prioritized Remediation Actions", styles["VCSubHeading"]))
        actions = ai_analysis.get("actions", [])
        if actions:
            for action in actions:
                story.append(KeepTogether([
                    Paragraph(
                        f"<b>{_safe(action.get('priority'))} priority:</b> {_safe(action.get('finding'))}",
                        styles["VCBody"],
                    ),
                    Paragraph(f"<b>Analysis:</b> {_safe(action.get('explanation'))}", styles["VCBody"]),
                    Paragraph(f"<b>Recommended action:</b> {_safe(action.get('suggested_action'))}", styles["VCBody"]),
                    Spacer(1, 5),
                ]))
        else:
            story.append(Paragraph("No AI remediation actions were returned.", styles["VCBody"]))
    else:
        story.append(Paragraph(
            "AI-assisted analysis was not available for this assessment. The scanner findings and recommendations above remain the recorded assessment results.",
            styles["VCBody"],
        ))

    # Scope, coverage, and assessment notes
    story.append(_section_heading("Assessment Scope & Methodology", styles))
    story.append(Paragraph(
        "VulnCloud evaluates the HTTP security response headers represented in this report and, where applicable, "
        "the target's TLS/SSL certificate configuration. Findings are based on the response data collected during "
        "the assessment. AI-assisted analysis, when available, interprets the recorded scanner findings and provides "
        "prioritized remediation guidance.",
        styles["VCBody"],
    ))

    ai_limitations = []
    if isinstance(ai_result, dict) and ai_result.get("success"):
        ai_limitations = (ai_result.get("analysis") or {}).get("limitations", [])

    if ai_limitations:
        story.append(Paragraph("Coverage Notes", styles["VCSubHeading"]))
        for limitation in ai_limitations:
            story.append(Paragraph(
                f"- {_safe(limitation)}",
                styles["VCSmall"],
            ))

    story.append(Paragraph(
        "<b>Report notes:</b> This report records the results available at the time it was generated and covers "
        "only the checks implemented and executed by VulnCloud for this assessment. It is not a comprehensive "
        "application security review or penetration test. The score reflects the configured checks, not a CVSS "
        "rating or proof of exploitability. Validate remediation guidance against the target environment before "
        "implementation.",
        styles["VCSmall"],
    ))

    doc.build(
        story,
        onFirstPage=_draw_page_chrome,
        onLaterPages=_draw_page_chrome,
    )
