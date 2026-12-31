"""PDF (ReportLab), Markdown, and JSON report generator for Hackend security scans."""
from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#e11d48"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#059669"),
    "Info": colors.HexColor("#0284c7"),
}


def build_json_report(scan: dict[str, Any]) -> dict[str, Any]:
    """Return a clean, self-contained JSON report object."""
    return {
        "project": "Hackend Security Intelligence",
        "scan_id": scan.get("id"),
        "scan_type": scan.get("scan_type", "website"),
        "target": scan.get("target"),
        "created_at": scan.get("created_at"),
        "summary": scan.get("summary", {}),
        "checks": scan.get("checks"),
        "findings": scan.get("findings", []),
        "intelligence": scan.get("intelligence"),
        "dependency_manifests": scan.get("dependency_manifests"),
        "scanned_files": scan.get("scanned_files"),
        "ai_model": scan.get("ai_model", ""),
        "ai_analysis": scan.get("ai_analysis", ""),
        "disclaimer": "Advisory passive/static security assessment only. Findings require manual verification.",
    }


def build_markdown_report(scan: dict[str, Any]) -> str:
    """Render a report separating direct observations from unverified vulnerability candidates."""
    summary = scan.get("summary") or {}
    findings = scan.get("findings") or []
    scan_type = str(scan.get("scan_type", "website")).upper()

    lines: list[str] = [
        "# Hackend Security Assessment Report",
        "",
        f"- **Scan ID**: #{scan.get('id', 'N/A')}",
        f"- **Scan Type**: {scan_type}",
        f"- **Target**: {scan.get('target', 'Unknown')}",
        f"- **Generated**: {scan.get('created_at', '')}",
        f"- **Total Findings**: {summary.get('total', len(findings))}",
        (
            f"- **Severity Breakdown**: Critical ({summary.get('critical', 0)}) | "
            f"High ({summary.get('high', 0)}) | Medium ({summary.get('medium', 0)}) | "
            f"Low ({summary.get('low', 0)}) | Info ({summary.get('info', 0)})"
        ),
        "",
        "> Classification Notice: Confirmed observations describe evidence directly seen by the scanner; "
        "they do not prove exploitability. Potential vulnerabilities are static/heuristic candidates requiring manual verification.",
        "",
    ]

    if scan.get("checks"):
        lines.append("## Security Posture Checks")
        for k, v in scan["checks"].items():
            lines.append(f"- **{k.upper()}**: {'Detected' if v else 'Not detected'}")
        lines.append("")

    if scan.get("dependency_manifests"):
        lines.append("## Discovered Dependency Manifests")
        for m in scan["dependency_manifests"]:
            lines.append(f"- `{m.get('file')}` ({m.get('type')})")
        lines.append("")

    if not findings:
        lines.append("## Findings")
        lines.append("No issues matched the active checks. A clean scan does not prove the target is secure.")
    else:
        groups = [
            (
                "Confirmed observations",
                "Directly observed response/configuration evidence; security impact may still depend on context.",
                [f for f in findings if f.get("assessment_status") != "potential_vulnerability"],
                "confirmed_observation",
            ),
            (
                "Potential vulnerabilities (unverified)",
                "Static or heuristic matches only; review the code and runtime behavior before treating these as vulnerabilities.",
                [f for f in findings if f.get("assessment_status") == "potential_vulnerability"],
                "potential_vulnerability",
            ),
        ]
        for heading, explanation, group, classification in groups:
            lines.append(f"## {heading}")
            lines.append(explanation)
            if not group:
                lines.append("")
                lines.append("None recorded.")
                lines.append("")
                continue
            lines.append("")
            for idx, f in enumerate(group, start=1):
                loc = f"{f.get('asset', '')}"
                if f.get("line_number"):
                    loc = f"{loc}:{f['line_number']}"
                lines.append(f"### {idx}. [{f.get('severity', 'Info')}] {f.get('title', 'Observation')}")
                lines.append(
                    f"- **Classification**: {'Potential vulnerability — unverified' if classification == 'potential_vulnerability' else 'Confirmed observation — exploitability not established'}"
                )
                lines.append(f"- **Rule ID**: `{f.get('rule_id', '')}` · **Source**: {f.get('source', '')} · **Status**: {f.get('status', 'Open')}")
                lines.append(f"- **Asset**: `{loc}`")
                lines.append(f"- **Detail**: {f.get('detail', '')}")
                if f.get("evidence"):
                    lines.append(f"- **Evidence**: `{f['evidence']}`")
                lines.append(f"- **Recommended Fix**: {f.get('fix', '')}")
                if f.get("ai_hypothesis"):
                    hyp = f["ai_hypothesis"]
                    lines.append(f"- **AI Hypothesis ({hyp.get('analyzed_by_model', '')})**: {hyp.get('summary', '')}")
                lines.append("")

    if scan.get("ai_analysis"):
        lines.append(f"## Local Ollama Analysis ({scan.get('ai_model') or 'Ollama'})")
        lines.append(scan["ai_analysis"])
        lines.append("")

    return "\n".join(lines)


def _on_page(canvas_obj: Any, doc: Any) -> None:
    canvas_obj.saveState()
    canvas_obj.setFont("Helvetica-Oblique", 8)
    canvas_obj.setFillColor(colors.HexColor("#64748b"))
    canvas_obj.drawString(
        18 * mm,
        12 * mm,
        "Hackend Security Assessment · Passive/static checks only. Findings require manual verification.",
    )
    canvas_obj.drawRightString(A4[0] - 18 * mm, 12 * mm, f"Page {doc.page}")
    canvas_obj.restoreState()


def build_pdf_report(scan: dict[str, Any]) -> bytes:
    """Generate a wrapped multi-page PDF report using ReportLab Platypus."""
    buff = BytesIO()
    doc = SimpleDocTemplate(
        buff,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=f"Hackend Security Report - {scan.get('target', 'Assessment')}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "HackendTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "HackendH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "HackendBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    meta_style = ParagraphStyle(
        "HackendMeta",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#475569"),
    )

    story: list[Any] = [
        Paragraph("HACKEND | Unified Security Assessment Report", title_style),
        Paragraph(
            f"<b>Target:</b> {escape(str(scan.get('target', 'N/A')))}<br/>"
            f"<b>Scan Type:</b> {escape(str(scan.get('scan_type', 'website')).upper())} &nbsp;|&nbsp; "
            f"<b>Scan ID:</b> #{escape(str(scan.get('id', 'N/A')))}<br/>"
            f"<b>Generated:</b> {escape(str(scan.get('created_at', '')))}",
            meta_style,
        ),
        Spacer(1, 10),
    ]

    summary = scan.get("summary") or {}
    summary_table = Table(
        [
            ["Total", "Critical", "High", "Medium", "Low", "Info"],
            [
                str(summary.get("total", 0)),
                str(summary.get("critical", 0)),
                str(summary.get("high", 0)),
                str(summary.get("medium", 0)),
                str(summary.get("low", 0)),
                str(summary.get("info", 0)),
            ],
        ],
        colWidths=[28 * mm] * 6,
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f8fafc")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.extend([Paragraph("Executive Severity Summary", h2_style), summary_table, Spacer(1, 8)])

    if scan.get("checks"):
        checks_rows = [[k.upper().replace("_", " "), "Detected" if v else "Missing / Off"] for k, v in scan["checks"].items()]
        checks_tbl = Table([["Posture Control", "Observed Status"], *checks_rows], colWidths=[70 * mm, 98 * mm])
        checks_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.extend([Paragraph("Website Intelligence Posture", h2_style), checks_tbl, Spacer(1, 8)])

    if scan.get("dependency_manifests"):
        manifest_text = ", ".join(escape(str(m.get("file"))) for m in scan["dependency_manifests"][:25])
        story.extend(
            [
                Paragraph("Discovered Dependency Manifests", h2_style),
                Paragraph(manifest_text, body_style),
            ]
        )

    findings = scan.get("findings") or []
    story.append(Paragraph(f"Findings ({len(findings)})", h2_style))
    if not findings:
        story.append(Paragraph("No findings recorded for the active checks.", body_style))
    else:
        for idx, f in enumerate(findings, start=1):
            sev = str(f.get("severity", "Info"))
            sev_hex = SEVERITY_COLORS.get(sev, colors.HexColor("#0284c7")).hexval()
            asset = escape(str(f.get("asset", "")))
            if f.get("line_number"):
                asset += f":{f['line_number']}"
            block = (
                f"<b>{idx}. <font color='#{sev_hex[2:]}'>[{escape(sev)}]</font> "
                f"{escape(str(f.get('title', '')))}</b><br/>"
                f"<font size='8' color='#475569'>Rule: {escape(str(f.get('rule_id', '')))} | "
                f"Category: {escape(str(f.get('category', '')))} | "
                f"Asset: {asset} | Status: {escape(str(f.get('status', 'Open')))}</font><br/>"
                f"<b>Observation:</b> {escape(str(f.get('detail', '')))}<br/>"
            )
            if f.get("evidence"):
                block += f"<b>Evidence:</b> <font face='Courier' size='8'>{escape(str(f['evidence'])[:240])}</font><br/>"
            assessment_status = f.get("assessment_status", "confirmed_observation")
            classification = (
                "Potential vulnerability (unverified)"
                if assessment_status == "potential_vulnerability"
                else "Confirmed observation (exploitability not established)"
            )
            block += f"<b>Classification:</b> {escape(classification)}<br/>"
            block += f"<b>Recommendation:</b> {escape(str(f.get('fix', '')))}"
            story.append(Paragraph(block, body_style))
            story.append(Spacer(1, 7))

    if scan.get("ai_analysis"):
        story.append(Paragraph(f"Local AI Analysis ({escape(str(scan.get('ai_model') or 'Ollama'))})", h2_style))
        for para in str(scan["ai_analysis"]).splitlines():
            clean = para.strip()
            if clean:
                story.append(Paragraph(escape(clean), body_style))
                story.append(Spacer(1, 3))

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
    return buff.getvalue()
