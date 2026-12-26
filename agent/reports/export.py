"""
export.py — Render a stored evidence report to PDF, CSV, or JSON for download & archival.

Industrial-grade export engine:
  - PDF: Formatted forensic security certificate and SOC report with Merkle roots,
         browser evidence tables, and integrity audits.
  - CSV: Flattened spreadsheet for security incident reviews.
  - JSON: Machine-readable raw cryptographic proof and evidence bundle.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def to_json_bytes(report: dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, sort_keys=True).encode("utf-8")


def to_csv_bytes(report: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["CryptoVeil Daily Security & Forensic Evidence Report", report.get("date", "")])
    writer.writerow(["Generated At", report.get("generated_at", "")])
    writer.writerow([])

    # Synchronous Cryptographic Hash Check-Up
    shc = report.get("synchronous_hash_checkup", {})
    if shc:
        writer.writerow(["Synchronous Cryptographic Hash Check-Up"])
        writer.writerow(["Synchronous Status", shc.get("status_text", "VALID")])
        writer.writerow([f"Old Hash Value ({shc.get('old_hash_label', 'H_old')})", shc.get("old_hash", "")])
        writer.writerow([f"New Hash Value ({shc.get('new_hash_label', 'H_new')})", shc.get("new_hash", "")])
        writer.writerow(["Mathematical Formula", shc.get("formula", "")])
        writer.writerow(["Verification Latency (ms)", shc.get("latency_ms", "")])
        writer.writerow(["Checked At", shc.get("checked_at", "")])
        writer.writerow([])

    for section_title, key in [
        ("Executive Summary", "executive_summary"),
        ("Browser Security", "browser_security"),
        ("Endpoint Security", "endpoint_security"),
    ]:
        if key in report:
            writer.writerow([section_title])
            for k, v in report[key].items():
                writer.writerow([k, v])
            writer.writerow([])

    # Browser Evidences
    browser_ev = report.get("browser_evidences", [])
    if browser_ev:
        writer.writerow(["Browser Security Evidences"])
        writer.writerow(["Timestamp", "Event Kind", "Hostname", "Trust Score", "Scoped Principal", "Browser"])
        for b in browser_ev:
            writer.writerow([
                b.get("timestamp", ""), b.get("event_kind", ""), b.get("hostname", ""),
                b.get("trust_score", ""), b.get("masked_principal") or b.get("pair_ref") or "Scoped", b.get("browser_name", ""),
            ])
        writer.writerow([])

    gaps = report.get("scope", {}).get("coverage_gaps") or report.get("coverage_gaps", [])
    if gaps:
        writer.writerow(["Coverage Limitations & Gaps"])
        for g in gaps:
            writer.writerow([g])
        writer.writerow([])

    val_sum = report.get("validation_summary", {})
    if val_sum.get("count", 0) > 0:
        writer.writerow(["Validation Events (Excluded from Production Totals)", val_sum.get("count", 0)])
        writer.writerow([])

    ad = report.get("analyst_decisions", {})
    if ad.get("total", 0) > 0:
        writer.writerow(["Analyst Investigation Decisions"])
        writer.writerow(["Case ID", "Scope", "Status", "Notes", "Latest Note", "Updated At"])
        for d in ad.get("decisions", []):
            writer.writerow([
                d.get("case_id", ""), d.get("scope_type", ""), d.get("status", ""),
                d.get("notes_count", 0), d.get("latest_note", ""), d.get("updated_at", ""),
            ])
        writer.writerow([])

    # MITRE ATT&CK
    mitre = report.get("mitre_attack", [])
    writer.writerow(["MITRE ATT&CK Techniques"])
    writer.writerow(["technique_id", "technique_name", "detection_time", "source", "severity", "evidence_id"])
    for t in mitre:
        writer.writerow([
            t.get("technique_id", ""), t.get("technique_name", ""), t.get("detection_time", ""),
            t.get("source", ""), t.get("severity", ""), t.get("evidence_id", ""),
        ])
    writer.writerow([])

    # Merkle Checkpoints
    cps = report.get("merkle_checkpoints", [])
    if cps:
        writer.writerow(["RFC 6962 Merkle Checkpoints"])
        writer.writerow(["Checkpoint #", "Events Included", "Merkle Root Hash", "Ed25519 Signature", "Time"])
        for cp in cps:
            writer.writerow([
                cp.get("checkpoint_seq", ""), cp.get("events_included", ""),
                cp.get("merkle_root", ""), cp.get("signature", ""), cp.get("timestamp", ""),
            ])
        writer.writerow([])

    # Forensic Integrity
    writer.writerow(["Forensic Integrity"])
    fi = report.get("forensic_integrity", {})
    for k, v in fi.items():
        if k not in ("violation_details", "tampered_records"):
            writer.writerow([k, v])

    return buf.getvalue().encode("utf-8")


def to_pdf_bytes(report: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=14 * mm, bottomMargin=14 * mm, leftMargin=14 * mm, rightMargin=14 * mm)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "CVTitle",
        parent=styles["Title"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CVSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#64748b"),
        spaceAfter=10,
    )
    heading_style = ParagraphStyle(
        "CVHeading",
        parent=styles["Heading2"],
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0284c7"),
        spaceBefore=8,
        spaceAfter=4,
    )
    cell_style = ParagraphStyle(
        "CVCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
    )

    story = [
        Paragraph("CryptoVeil &mdash; Daily Security &amp; Forensic Evidence Certificate", title_style),
        Paragraph(
            f"<strong>Evidence Period (UTC):</strong> {report.get('date', 'N/A')} &nbsp;|&nbsp; "
            f"<strong>Data Cutoff:</strong> {str(report.get('data_cutoff') or report.get('generated_at', 'N/A'))[:19]} UTC &nbsp;|&nbsp; "
            f"<strong>Device Scope:</strong> {'Authorized' if report.get('scope', {}).get('device_authorized') else 'Browser Only'}",
            subtitle_style,
        ),
    ]

    # Executive Status Banner
    overall_status = report.get("executive_summary", {}).get("overall_status", "NORMAL")
    is_compromised = "TAMPERED" in overall_status or "COMPROMISED" in overall_status
    status_bg = colors.HexColor("#fee2e2") if is_compromised else colors.HexColor("#dcfce7")
    status_text_color = colors.HexColor("#991b1b") if is_compromised else colors.HexColor("#166534")

    status_table = Table(
        [[
            Paragraph(f"<strong>OVERALL INTEGRITY &amp; DEFENSE POSTURE:</strong> {overall_status}",
                      ParagraphStyle("StatusP", parent=styles["Normal"], fontSize=10, textColor=status_text_color)),
            Paragraph(f"Total Events: <strong>{report.get('executive_summary', {}).get('total_events', 0)}</strong> &nbsp;|&nbsp; "
                      f"Threats Blocked: <strong>{report.get('executive_summary', {}).get('threats_blocked', 0)}</strong>",
                      ParagraphStyle("StatusR", parent=styles["Normal"], fontSize=9, textColor=status_text_color, alignment=2))
        ]],
        colWidths=[110 * mm, 72 * mm]
    )
    status_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), status_bg),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, status_text_color),
    ]))
    story.append(status_table)
    story.append(Spacer(1, 4 * mm))

    # Synchronous Cryptographic Hash Check-Up in PDF
    shc = report.get("synchronous_hash_checkup", {})
    if shc:
        shc_ok = shc.get("verified", True)
        shc_color = colors.HexColor("#166534") if shc_ok else colors.HexColor("#991b1b")
        shc_bg = colors.HexColor("#dcfce7") if shc_ok else colors.HexColor("#fee2e2")

        story.append(Paragraph("Synchronous Cryptographic Hash Check-Up", heading_style))
        sync_rows = [
            [Paragraph("<strong>Synchronous Status:</strong>", cell_style),
             Paragraph(f"<strong>{shc.get('status_text', 'VALID / UNBROKEN CHAIN')}</strong>", ParagraphStyle("SHCStatus", parent=styles["Normal"], fontSize=8, textColor=shc_color))],
            [Paragraph(f"<strong>{shc.get('old_hash_label', 'Old Hash Value (H_old)')}:</strong>", cell_style),
             Paragraph(f"<code>{shc.get('old_hash', '')}</code>", cell_style)],
            [Paragraph(f"<strong>{shc.get('new_hash_label', 'New Hash Value (H_new)')}:</strong>", cell_style),
             Paragraph(f"<code>{shc.get('new_hash', '')}</code>", cell_style)],
            [Paragraph("<strong>Mathematical Linkage:</strong>", cell_style),
             Paragraph(f"<code>{shc.get('formula', '')}</code>", cell_style)],
            [Paragraph("<strong>Verification Latency &amp; Time:</strong>", cell_style),
             Paragraph(f"{shc.get('latency_ms', 0)} ms &mdash; Checked at {shc.get('checked_at', '')}", cell_style)],
        ]
        sync_table = Table(sync_rows, colWidths=[62 * mm, 120 * mm])
        sync_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
            ("BACKGROUND", (1, 0), (1, 0), shc_bg),
            ("PADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(sync_table)
        story.append(Spacer(1, 4 * mm))

    def kv_section(title: str, data: dict[str, Any]) -> None:
        story.append(Paragraph(title, heading_style))
        rows = []
        for k, v in data.items():
            if not isinstance(v, (list, dict)):
                rows.append([
                    Paragraph(k.replace("_", " ").title(), cell_style),
                    Paragraph(str(v), cell_style),
                ])
        if rows:
            table = Table(rows, colWidths=[90 * mm, 92 * mm])
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f8fafc")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(table)
            story.append(Spacer(1, 4 * mm))

    kv_section("1. Executive Summary", report.get("executive_summary", {}))
    kv_section("2. Browser Protection Metrics", report.get("browser_security", {}))

    # Browser Evidences Table
    browser_ev = report.get("browser_evidences", [])
    story.append(Paragraph("3. Browser Extension Security Evidences Log", heading_style))
    if browser_ev:
        header = ["Time", "Kind", "Hostname / Target", "Score", "Scoped Binding"]
        rows = [[Paragraph(f"<strong>{h}</strong>", cell_style) for h in header]]
        for b in browser_ev[:15]:  # limit to top 15 in PDF
            rows.append([
                Paragraph(b.get("timestamp", ""), cell_style),
                Paragraph(b.get("event_kind", "").upper(), cell_style),
                Paragraph(b.get("hostname", "")[:35], cell_style),
                Paragraph(str(b.get("trust_score", "")), cell_style),
                Paragraph((b.get("masked_principal") or b.get("pair_ref") or "Scoped")[:24], cell_style),
            ])
        b_table = Table(rows, colWidths=[20 * mm, 32 * mm, 65 * mm, 20 * mm, 45 * mm])
        b_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("PADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(b_table)
    else:
        story.append(Paragraph("No browser extension events recorded during this reporting cycle.", styles["Normal"]))
    story.append(Spacer(1, 4 * mm))

    # Merkle Checkpoints & Cryptographic Seal Table
    story.append(Paragraph("4. RFC 6962 Merkle Checkpoints &amp; Ed25519 Digital Seals", heading_style))
    cps = report.get("merkle_checkpoints", [])
    if cps:
        header = ["CP #", "Events", "Time", "RFC 6962 Merkle Root Hash", "Ed25519 Sig"]
        rows = [[Paragraph(f"<strong>{h}</strong>", cell_style) for h in header]]
        for cp in cps:
            rows.append([
                Paragraph(f"#{cp.get('checkpoint_seq')}", cell_style),
                Paragraph(str(cp.get("events_included")), cell_style),
                Paragraph(cp.get("timestamp", ""), cell_style),
                Paragraph(f"<code>{cp.get('merkle_root', '')[:32]}…</code>", cell_style),
                Paragraph(cp.get("signature", ""), cell_style),
            ])
        cp_table = Table(rows, colWidths=[18 * mm, 18 * mm, 20 * mm, 80 * mm, 46 * mm])
        cp_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("PADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(cp_table)
    else:
        story.append(Paragraph("Evidence batch has not been sealed into a Merkle checkpoint yet.", styles["Normal"]))
    story.append(Spacer(1, 4 * mm))

    # MITRE ATT&CK
    story.append(Paragraph("5. Endpoint Security &amp; MITRE ATT&amp;CK Detections", heading_style))
    mitre = report.get("mitre_attack", [])
    if mitre:
        header = ["Technique", "Name", "Detected Time", "Severity"]
        rows = [[Paragraph(f"<strong>{h}</strong>", cell_style) for h in header]]
        for t in mitre:
            rows.append([
                Paragraph(t.get("technique_id", ""), cell_style),
                Paragraph(t.get("technique_name", ""), cell_style),
                Paragraph(t.get("detection_time", "")[:19], cell_style),
                Paragraph(str(t.get("severity", "")).upper(), cell_style),
            ])
        m_table = Table(rows, colWidths=[32 * mm, 65 * mm, 50 * mm, 35 * mm])
        m_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("PADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(m_table)
    else:
        story.append(Paragraph("No MITRE ATT&CK suspicious behaviors detected during this cycle.", styles["Normal"]))
    story.append(Spacer(1, 4 * mm))

    # Analyst Investigation Decisions
    ad = report.get("analyst_decisions", {})
    story.append(Paragraph("6. Analyst Investigation Decisions", heading_style))
    decisions = ad.get("decisions", [])
    if decisions:
        header = ["Case ID", "Scope", "Decision Status", "Notes", "Latest Analyst Note"]
        rows = [[Paragraph(f"<strong>{h}</strong>", cell_style) for h in header]]
        for d in decisions[:20]:
            rows.append([
                Paragraph(str(d.get("case_id", ""))[:22], cell_style),
                Paragraph(str(d.get("scope_type", "")), cell_style),
                Paragraph(str(d.get("status", "")), cell_style),
                Paragraph(str(d.get("notes_count", 0)), cell_style),
                Paragraph(str(d.get("latest_note", ""))[:70], cell_style),
            ])
        ad_table = Table(rows, colWidths=[38 * mm, 20 * mm, 28 * mm, 14 * mm, 82 * mm])
        ad_table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("PADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(ad_table)
    else:
        story.append(Paragraph("No analyst case decisions recorded in this scope.", styles["Normal"]))
    val_count = report.get("validation_summary", {}).get("count", 0)
    if val_count:
        story.append(Paragraph(f"<em>Validation findings: {val_count} (explicitly excluded from production event/threat totals).</em>", cell_style))
    story.append(Spacer(1, 4 * mm))

    # Forensic Integrity Summary
    fi = {k: v for k, v in report.get("forensic_integrity", {}).items() if k not in ("violation_details", "tampered_records")}
    kv_section("7. Forensic Chain &amp; Off-Host Evidence Verification", fi)

    # Tampered / Cleaned up records warning
    tampered_records = report.get("forensic_integrity", {}).get("tampered_records", [])
    if tampered_records:
        story.append(Paragraph("🚨 Tampered or Cleaned Up Records Discovered", heading_style))
        for r in tampered_records:
            t_text = f"<strong>Seq #{r.get('seq')}:</strong> {r.get('type')} &mdash; {r.get('message', '')}"
            story.append(Paragraph(t_text, ParagraphStyle("TamperP", parent=styles["Normal"], textColor=colors.HexColor("#b91c1c"))))

    doc.build(story)
    return buf.getvalue()


def export(report: dict[str, Any], fmt: str) -> tuple[bytes, str, str]:
    """Returns (bytes, media_type, filename)."""
    fmt = fmt.lower().lstrip(".")
    date = report.get("date", "report")
    if fmt == "pdf":
        return to_pdf_bytes(report), "application/pdf", f"cryptoveil_report_{date}.pdf"
    if fmt == "csv":
        return to_csv_bytes(report), "text/csv", f"cryptoveil_report_{date}.csv"
    if fmt == "json":
        return to_json_bytes(report), "application/json", f"cryptoveil_report_{date}.json"
    raise ValueError(f"Unsupported export format: {fmt!r} (use pdf, csv, or json)")
