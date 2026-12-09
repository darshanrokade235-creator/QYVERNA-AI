"""QYVERNA AI - PDF and CSV report generation."""
import csv
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config import Config, ensure_dirs
from src.attacks import get_attack

NEON = colors.HexColor("#00b25a")
DARK = colors.HexColor("#0b1220")


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def build_csv(rows, username: str) -> str:
    """Write prediction rows to reports/*.csv and return the filename."""
    ensure_dirs()
    fname = f"qyverna_report_{username}_{_stamp()}.csv"
    path = os.path.join(Config.REPORT_DIR, fname)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "ID", "Date", "Source", "Threat Category",
            "Uncalibrated Confidence %", "Risk Severity", "Source IP",
        ])
        for r in rows:
            writer.writerow([
                r.get("id"),
                r.get("created_at"),
                r.get("source"),
                r.get("label"),
                r.get("confidence"),
                r.get("risk"),
                r.get("src_ip") or "-",
            ])
    return fname


def build_pdf(rows, username: str, meta: dict) -> str:
    """Render a professional QYVERNA AI PDF report and return the filename."""
    ensure_dirs()
    fname = f"qyverna_report_{username}_{_stamp()}.pdf"
    path = os.path.join(Config.REPORT_DIR, fname)

    metrics = (meta or {}).get("metrics", {})
    dataset_info = (meta or {}).get("dataset_info", {})

    doc = SimpleDocTemplate(
        path,
        pagesize=A4,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        title="QYVERNA AI - Cyber Threat Detection & Risk Analysis Report",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Title"], textColor=DARK, fontSize=18)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=NEON, fontSize=12.5)
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8.5, leading=11)

    story = [
        Paragraph("QYVERNA AI - Cyber Threat Detection &amp; Risk Analysis Report", h1),
        Paragraph(
            f"Generated for <b>{username}</b> on {datetime.now().strftime('%d %b %Y, %H:%M')} | "
            f"Response Mode: <b>{Config.RESPONSE_MODE} (Safe Mode)</b>",
            small,
        ),
        Spacer(1, 10),
    ]

    total = len(rows)
    attacks = sum(1 for r in rows if r.get("label") != "BENIGN")
    normal = total - attacks
    critical = sum(1 for r in rows if r.get("risk") == "Critical")

    story += [Paragraph("Executive Summary", h2)]
    summary = [
        ["Total Analyzed", "Normal Traffic", "Detected Threats", "Critical Risk", "Best Model Acc."],
        [
            str(total),
            str(normal),
            str(attacks),
            str(critical),
            f"{metrics.get('accuracy', 0) * 100:.2f}%",
        ],
    ]
    t = Table(summary, colWidths=[36 * mm] * 5)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [t, Spacer(1, 10)]

    if dataset_info:
        story += [
            Paragraph(
                f"<b>Dataset Provenance:</b> {dataset_info.get('dataset_type', 'unknown')} "
                f"({dataset_info.get('dataset_note', '')})",
                small,
            ),
            Spacer(1, 8),
        ]

    story += [Paragraph(f"Model Evaluation ({meta.get('best_model_name', 'Random Forest')})", h2)]
    mt = Table(
        [
            ["Accuracy", "Precision", "Recall", "F1-Score"],
            [
                f"{metrics.get('accuracy', 0):.4f}",
                f"{metrics.get('precision', 0):.4f}",
                f"{metrics.get('recall', 0):.4f}",
                f"{metrics.get('f1', 0):.4f}",
            ],
        ],
        colWidths=[45 * mm] * 4,
    )
    mt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NEON),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [mt, Spacer(1, 10)]

    story += [Paragraph("Detection Records", h2)]
    data = [["#", "Date", "Source", "Threat", "Score %", "Risk", "Source IP"]]
    for r in rows[:400]:
        data.append([
            str(r.get("id")),
            str(r.get("created_at")),
            str(r.get("source"))[:22],
            str(r.get("label")),
            f"{r.get('confidence', 0):.1f}",
            str(r.get("risk")),
            str(r.get("src_ip") or "-"),
        ])
    dt = Table(
        data,
        colWidths=[12 * mm, 30 * mm, 36 * mm, 26 * mm, 16 * mm, 20 * mm, 30 * mm],
        repeatRows=1,
    )
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for i, r in enumerate(rows[:400], start=1):
        if r.get("label") != "BENIGN":
            style.append(("TEXTCOLOR", (3, i), (5, i), colors.HexColor("#c62828")))
        if i % 2 == 0:
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f4f7fb")))
    dt.setStyle(TableStyle(style))
    story += [dt, Spacer(1, 10)]

    detected = {r.get("label") for r in rows if r.get("label") != "BENIGN"}
    if detected:
        story += [Paragraph("Recommended Defensive Actions (Simulated Response Mode)", h2)]
        for label in sorted(detected):
            info = get_attack(label)
            story += [
                Paragraph(f"<b>{info['name']}</b> - Base Severity: {info['severity']}", small),
                Paragraph(info["description"], small),
                Paragraph("Recommended action: " + info["action"], small),
                Spacer(1, 6),
            ]

    story += [
        Spacer(1, 8),
        Paragraph(
            "Generated automatically by QYVERNA AI (Phase 1). Model confidence values "
            "represent uncalibrated classifier scores.",
            small,
        ),
    ]
    doc.build(story)
    return fname
