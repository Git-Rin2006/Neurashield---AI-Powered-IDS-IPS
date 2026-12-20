#!/usr/bin/env python3
"""Private, collision-safe PDF incident reports with truthful verification states."""

from __future__ import annotations

import os
import re
import tempfile
import uuid
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any, Dict, List, Optional

import integrity

REPORTS_DIR = Path(os.environ.get("NEURASHIELD_REPORTS_DIR", Path(__file__).parent / "reports"))
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


def _text(value: Any, limit: int = 1500) -> str:
    """ReportLab Paragraph accepts markup: escape every incident-controlled value."""
    text = str(value if value is not None else "-")
    text = "".join(char for char in text if ord(char) >= 32 or char in "\n\t")
    return escape(text[:limit], quote=True).replace("\n", "<br/>")


def _filename_component(value: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(value))[:48] or "unknown"


def init_reports_dir(reports_dir: Optional[Path] = None) -> Path:
    directory = Path(reports_dir if reports_dir is not None else os.environ.get("NEURASHIELD_REPORTS_DIR", REPORTS_DIR)).expanduser()
    if directory.is_symlink():
        raise ValueError("Reports directory must not be a symlink")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    return directory.resolve()


def generate_incident_pdf_report(incident: Dict[str, Any], reports_dir: Optional[Path] = None) -> Path:
    """Generate a PDF using recorded actions and actual PCAP/record verification.

    Pass the ledger row as incident['evidence_record'] to verify canonical record
    integrity. Without it, a supplied PCAP hash can be checked but the canonical
    record is explicitly unverifiable. A PDF report never implies a firewall DROP
    occurred or that an unanchored ledger is immutable.
    """
    if not HAS_REPORTLAB:
        raise RuntimeError("ReportLab is required to generate PDF reports; install the reportlab package")
    directory = init_reports_dir(reports_dir)
    incident_id = incident.get("id", incident.get("incident_id", "unknown"))
    stamp = incident.get("timestamp") or datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = f"NeuraShield_Incident_{_filename_component(incident_id)}_{_filename_component(stamp)}"
    styles = getSampleStyleSheet()
    primary = colors.HexColor("#0f172a")
    accent = colors.HexColor("#0284c7")
    body = ParagraphStyle("IncidentBody", parent=styles["Normal"], fontSize=10, leading=14,
                          textColor=colors.HexColor("#334155"), wordWrap="CJK")
    code = ParagraphStyle("IncidentCode", parent=body, fontName="Courier", fontSize=8, leading=11)
    title = ParagraphStyle("IncidentTitle", parent=styles["Heading1"], fontSize=18, textColor=primary)
    section = ParagraphStyle("IncidentSection", parent=styles["Heading2"], fontSize=13, textColor=primary)
    story = [Paragraph("NEURASHIELD SECURITY PLATFORM", title),
             Paragraph("CONFIDENTIAL INCIDENT AUDIT REPORT", styles["Heading3"]),
             Paragraph(f"Incident reference: #{_text(incident_id)} | Generated: {_text(datetime.now().isoformat(timespec='seconds'))}", body),
             Spacer(1, 16)]

    def add_section(heading: str, rows: List[tuple]) -> None:
        story.append(Paragraph(heading, section))
        story.append(HRFlowable(width="100%", thickness=1, color=accent, spaceAfter=8))
        grid = [[Paragraph(f"<b>{_text(label)}</b>", body), Paragraph(_text(value), code if "hash" in label.lower() else body)]
                for label, value in rows]
        table = Table(grid, colWidths=[160, 380], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
            ("BOX", (0, 0), (-1, -1), .5, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), .5, colors.HexColor("#e2e8f0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        story.extend([table, Spacer(1, 14)])

    add_section("1. Executive Threat Summary", [
        ("Incident Database ID", incident_id), ("Detection Timestamp", incident.get("timestamp", "-")),
        ("Threat Classification", incident.get("threat", "UNKNOWN")),
        ("Trigger Rule / Model", incident.get("rule_id", "-")),
        ("Detection Method", incident.get("detection_method") or "Not recorded"),
        ("Threat Severity", incident.get("severity", "UNKNOWN")),
        ("Detector Confidence", f"{incident.get('confidence', '-')}%"),
    ])
    add_section("2. 5-Tuple Network Traffic Vector", [
        ("Source IP Address", incident.get("source_ip", "-")), ("Source Port", incident.get("source_port", "-")),
        ("Destination IP Address", incident.get("destination_ip", "-")),
        ("Destination Port", incident.get("destination_port", "-")),
        ("Transport Protocol", incident.get("protocol", "-")),
    ])
    story.append(Paragraph("Observed Evidence Rationale", section))
    story.extend([Paragraph(_text(incident.get("evidence", "Not recorded"), 4000), body), Spacer(1, 14)])
    add_section("3. Recorded Prevention Response", [
        ("Action Taken", incident.get("action_taken") or "Not recorded"),
    ])

    entry = incident.get("evidence_record")
    if not isinstance(entry, dict):
        # A flat ledger row is also accepted, but never fabricate record hashes.
        entry = {field: incident.get(field) for field in
                 ("incident_id", "record_hash", "pcap_hash", "pcap_path", "canonical_version")}
        if not entry.get("pcap_hash") and entry.get("pcap_path"):
            entry["pcap_hash"] = incident.get("sha256_hash")
    result = integrity.verify_incident(incident, entry)
    add_section("4. Digital Forensics & SHA-256 Integrity", [
        ("Forensic PCAP File", entry.get("pcap_path") or "No PCAP recorded"),
        ("PCAP SHA-256 Hash", entry.get("pcap_hash") or "Not applicable / not recorded"),
        ("PCAP Verification", result["pcap"]["status"]),
        ("Canonical Record Hash", entry.get("record_hash") or "Not recorded"),
        ("Current Record Hash", result["current_record_hash"] or "Unavailable"),
        ("Record Verification", result["record"]["status"]),
        ("Combined Verification", result["status"]),
    ])
    story.append(Paragraph(_text(integrity.CHAIN_LIMITATION), ParagraphStyle(
        "IntegrityNotice", parent=body, fontSize=8, leading=11, textColor=colors.HexColor("#64748b"))))

    descriptor, name = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=directory)
    os.close(descriptor)
    temporary = Path(name)
    try:
        doc = SimpleDocTemplate(str(temporary), pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        doc.build(story)
        temporary.chmod(0o600)
        with temporary.open("rb") as handle:
            if handle.read(5) != b"%PDF-":
                raise RuntimeError("ReportLab did not produce a valid PDF document")
            os.fsync(handle.fileno())
        for _ in range(8):
            path = directory / f"{stem}_{uuid.uuid4().hex}.pdf"
            try:
                os.link(temporary, path)
            except FileExistsError:
                continue
            temporary.unlink()
            return path
        raise FileExistsError("Could not allocate a unique report filename")
    finally:
        temporary.unlink(missing_ok=True)


def get_all_pdf_reports(reports_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    directory = init_reports_dir(reports_dir)
    files = [item for item in directory.glob("*.pdf") if item.is_file() and not item.is_symlink()]
    reports = []
    for item in sorted(files, key=lambda path: path.stat().st_mtime, reverse=True):
        stat = item.stat()
        reports.append({"filename": item.name, "filepath": str(item), "size_bytes": stat.st_size,
                        "size_formatted": f"{stat.st_size / 1024:.2f} KB",
                        "created_at": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")})
    return reports
