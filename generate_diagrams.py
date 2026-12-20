#!/usr/bin/env python3
"""
Generate high-resolution architecture and flow diagrams for NeuraShield miniproject report.
"""
from PIL import Image, ImageDraw, ImageFont
import os

FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT_REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

def get_font(path, size):
    try:
        return ImageFont.truetype(path, size)
    except:
        return ImageFont.load_default()

def draw_rounded_rect(draw, xy, radius, fill, outline, width=1):
    x0, y0, x1, y1 = xy
    draw.rounded_rectangle([x0, y0, x1, y1], radius=radius, fill=fill, outline=outline, width=width)

def draw_dfd():
    width, height = 1500, 950
    img = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    f_title = get_font(FONT_BOLD, 22)
    f_sub = get_font(FONT_BOLD, 15)
    f_box_title = get_font(FONT_BOLD, 13)
    f_box_text = get_font(FONT_REG, 11)
    f_legend = get_font(FONT_REG, 10)

    # Outer border
    draw.rectangle([15, 15, width - 15, height - 15], outline=(50, 60, 80), width=2)

    # Title Banner
    draw_rounded_rect(draw, (30, 25, width - 30, 75), 8, fill=(235, 242, 250), outline=(50, 90, 140), width=2)
    draw.text((width // 2, 50), "DATA FLOW DIAGRAM & PROCESSING PIPELINE: NEURASHIELD IDS/IPS", fill=(20, 45, 85), font=f_title, anchor="mm")

    # ================= PHASE 1 =================
    p1_box = (30, 90, width - 30, 260)
    draw_rounded_rect(draw, p1_box, 8, fill=(248, 250, 253), outline=(180, 200, 225), width=1)
    draw.text((45, 105), "Phase 1: Input Ingestion & Network Traffic Capture", fill=(30, 70, 130), font=f_sub)

    # Box 1.1 Network Interfaces
    draw_rounded_rect(draw, (50, 135, 330, 240), 6, fill=(225, 238, 250), outline=(100, 150, 200), width=2)
    draw.text((190, 155), "MULTI-INTERFACE TRAFFIC", fill=(20, 50, 90), font=f_box_title, anchor="mm")
    draw.text((190, 180), "• ens33 (External/WAN: 10.1.1.101)\n• ens37 (Internal LAN-A: 10.10.10.1)\n• ens38 (Internal LAN-B: 10.10.20.1)", fill=(40, 50, 70), font=f_box_text, anchor="mm")

    # Arrow 1.1 -> 1.2
    draw.line([(330, 185), (410, 185)], fill=(60, 100, 160), width=3)
    draw.polygon([(415, 185), (405, 180), (405, 190)], fill=(60, 100, 160))

    # Box 1.2 Scapy Sniffer
    draw_rounded_rect(draw, (415, 135, 715, 240), 6, fill=(255, 243, 230), outline=(230, 140, 60), width=2)
    draw.text((565, 155), "SCAPY CAPTURE ENGINE", fill=(140, 60, 10), font=f_box_title, anchor="mm")
    draw.text((565, 180), "• Raw Linux Socket Sniffing\n• IPv4 / TCP / UDP / ICMP Filter\n• Metadata Extraction (5-Tuple, Flags)", fill=(70, 40, 20), font=f_box_text, anchor="mm")

    # Arrow 1.2 -> 1.3
    draw.line([(715, 185), (795, 185)], fill=(60, 100, 160), width=3)
    draw.polygon([(800, 185), (790, 180), (790, 190)], fill=(60, 100, 160))

    # Box 1.3 Queue Manager
    draw_rounded_rect(draw, (800, 135, 1100, 240), 6, fill=(235, 250, 235), outline=(70, 160, 90), width=2)
    draw.text((950, 155), "BOUNDED PACKET QUEUE", fill=(20, 90, 40), font=f_box_title, anchor="mm")
    draw.text((950, 180), "• Capacity: 10,000 Packets\n• Deduplication Window: 50 ms\n• Thread-Safe Worker Dispatch", fill=(30, 60, 30), font=f_box_text, anchor="mm")

    # Arrow 1.3 -> 1.4
    draw.line([(1100, 185), (1175, 185)], fill=(60, 100, 160), width=3)
    draw.polygon([(1180, 185), (1170, 180), (1170, 190)], fill=(60, 100, 160))

    # Box 1.4 Flow Aggregator
    draw_rounded_rect(draw, (1180, 135, 1450, 240), 6, fill=(245, 235, 255), outline=(140, 80, 190), width=2)
    draw.text((1315, 155), "FLOW AGGREGATOR", fill=(90, 30, 130), font=f_box_title, anchor="mm")
    draw.text((1315, 180), "• Bidirectional 5-Tuple Hashing\n• Rolling Sliding Window (5 sec)\n• 12 Statistical Flow Features", fill=(50, 20, 70), font=f_box_text, anchor="mm")

    # Arrow from Phase 1 to Phase 2
    draw.line([(1315, 240), (1315, 275), (750, 275), (750, 290)], fill=(60, 100, 160), width=3)
    draw.polygon([(750, 295), (745, 285), (755, 285)], fill=(60, 100, 160))

    # ================= PHASE 2 =================
    p2_box = (30, 295, width - 30, 570)
    draw_rounded_rect(draw, p2_box, 8, fill=(253, 250, 248), outline=(225, 200, 180), width=1)
    draw.text((45, 310), "Phase 2: Core Detection, Machine Learning & Threat Scoring", fill=(130, 60, 20), font=f_sub)

    # Box 2.1 Rule-Based Detection
    draw_rounded_rect(draw, (50, 340, 480, 545), 6, fill=(255, 240, 240), outline=(210, 80, 80), width=2)
    draw.text((265, 360), "RULE-BASED DETECTION ENGINE", fill=(150, 20, 20), font=f_box_title, anchor="mm")
    rules_text = (
        "• R001: Port Scan (Dst Ports > 20 in 5s)\n"
        "• R002: Connection Flood (> 50 in 60s)\n"
        "• R003: SYN Flood (SYN > 20, Ratio > 4.0)\n"
        "• R004: Data Exfiltration (> 50KB/s out)\n"
        "• R005 / R006: ICMP / UDP Flood (> 100 pkts)\n"
        "• R007 / R008: High Rate / High Bandwidth\n"
        "• R010: Brute Force Authentication"
    )
    draw.text((265, 450), rules_text, fill=(70, 20, 20), font=f_box_text, anchor="mm")

    # Box 2.2 Machine Learning Engine
    draw_rounded_rect(draw, (520, 340, 950, 545), 6, fill=(240, 245, 255), outline=(70, 110, 200), width=2)
    draw.text((735, 360), "MACHINE LEARNING ENSEMBLE ENGINE", fill=(20, 60, 140), font=f_box_title, anchor="mm")
    ml_text = (
        "• Model Artifacts: Random Forest & XGBoost\n"
        "• Training Benchmark: NSL-KDD Dataset\n"
        "• Feature Scaler: Robust Normalization\n"
        "• Unsupervised Anomaly: Isolation Forest\n"
        "• Explainable AI Labels (Port Scan, DoS,\n"
        "  Exfiltration, Botnet Burst)\n"
        "• Live Feature Mapping & Inference Guard"
    )
    draw.text((735, 450), ml_text, fill=(20, 40, 70), font=f_box_text, anchor="mm")

    # Box 2.3 Threat Decision Engine
    draw_rounded_rect(draw, (990, 340, 1450, 545), 6, fill=(255, 252, 230), outline=(200, 160, 40), width=2)
    draw.text((1220, 360), "THREAT DECISION & ARBITRATION", fill=(130, 90, 10), font=f_box_title, anchor="mm")
    decision_text = (
        "• Dual Signal Fusion (Rule + ML Inference)\n"
        "• Severity Assignment (LOW, MED, HIGH, CRITICAL)\n"
        "• Confidence Scoring (0% - 100%)\n"
        "• Management Allowlist Protection (10.1.1.101,\n"
        "  10.10.10.1, 10.10.20.1, 127.0.0.1)\n"
        "• Cooldown Suppression & Alert Throttling\n"
        "• Action Decision: MONITOR | QUARANTINE"
    )
    draw.text((1220, 450), decision_text, fill=(70, 50, 10), font=f_box_text, anchor="mm")

    # Connecting arrows inside Phase 2
    draw.line([(480, 442), (520, 442)], fill=(100, 100, 100), width=2)
    draw.line([(950, 442), (990, 442)], fill=(100, 100, 100), width=2)

    # Arrow from Phase 2 to Phase 3
    draw.line([(1220, 545), (1220, 580), (750, 580), (750, 600)], fill=(60, 100, 160), width=3)
    draw.polygon([(750, 605), (745, 595), (755, 595)], fill=(60, 100, 160))

    # ================= PHASE 3 =================
    p3_box = (30, 605, width - 30, 890)
    draw_rounded_rect(draw, p3_box, 8, fill=(250, 253, 250), outline=(190, 220, 190), width=1)
    draw.text((45, 620), "Phase 3: Prevention, Evidence Ledger, Forensics & Dashboard Interface", fill=(20, 100, 40), font=f_sub)

    # Box 3.1 IPS Firewall Engine
    draw_rounded_rect(draw, (50, 650, 380, 865), 6, fill=(255, 235, 235), outline=(220, 70, 70), width=2)
    draw.text((215, 670), "ACTIVE IPS ENFORCEMENT", fill=(160, 20, 20), font=f_box_title, anchor="mm")
    ips_text = (
        "• Linux Netfilter / iptables Integration\n"
        "• Dedicated Chain: NEURASHIELD_QUARANTINE\n"
        "• Auto-Quarantine (INPUT & FORWARD drop)\n"
        "• Configurable Expiry (Default: 900s)\n"
        "• Source Rate Limiting & Safe Rollback\n"
        "• Stateful Rule Reconciliation on Restart"
    )
    draw.text((215, 765), ips_text, fill=(70, 20, 20), font=f_box_text, anchor="mm")

    # Box 3.2 Forensics & Integrity
    draw_rounded_rect(draw, (410, 650, 740, 865), 6, fill=(235, 245, 255), outline=(70, 130, 200), width=2)
    draw.text((575, 670), "FORENSICS & EVIDENCE INTEGRITY", fill=(20, 60, 130), font=f_box_title, anchor="mm")
    forensics_text = (
        "• Bounded Incident PCAP File Capture\n"
        "• Private Secure Storage (/evidence/)\n"
        "• SHA-256 Cryptographic File Hashing\n"
        "• Tamper-Evident Linear Ledger Chain\n"
        "• Genesis Hash & Previous Hash Linking\n"
        "• Automated Audit Verification Report"
    )
    draw.text((575, 765), forensics_text, fill=(20, 40, 70), font=f_box_text, anchor="mm")

    # Box 3.3 Database
    draw_rounded_rect(draw, (770, 650, 1100, 865), 6, fill=(245, 240, 255), outline=(130, 80, 180), width=2)
    draw.text((935, 670), "SQLITE PERSISTENCE LAYER", fill=(80, 30, 120), font=f_box_title, anchor="mm")
    db_text = (
        "• Write-Ahead Logging (WAL Mode)\n"
        "• Incidents Table (3,600+ records)\n"
        "• Blocked IPs & Quarantine Audit Table\n"
        "• Evidence Ledger & Hash History\n"
        "• Traffic Stats & Rolling Rates\n"
        "• Atomic Transactions & Thread Safety"
    )
    draw.text((935, 765), db_text, fill=(50, 20, 70), font=f_box_text, anchor="mm")

    # Box 3.4 API & Dashboard
    draw_rounded_rect(draw, (1130, 650, 1450, 865), 6, fill=(235, 252, 245), outline=(40, 160, 110), width=2)
    draw.text((1290, 670), "API & SOC CONSOLE", fill=(10, 100, 60), font=f_box_title, anchor="mm")
    api_text = (
        "• FastAPI REST Gateway (/api/incidents)\n"
        "• X-API-Key Administrative Session Auth\n"
        "• Web SOC Operations Dashboard\n"
        "  (Command Center, Flows, Quarantine)\n"
        "• Automated ReportLab PDF Incident Reports\n"
        "• Instant Telegram Bot Notifications"
    )
    draw.text((1290, 765), api_text, fill=(10, 60, 40), font=f_box_text, anchor="mm")

    # Connecting arrows inside Phase 3
    draw.line([(380, 757), (410, 757)], fill=(100, 100, 100), width=2)
    draw.line([(740, 757), (770, 757)], fill=(100, 100, 100), width=2)
    draw.line([(1100, 757), (1130, 757)], fill=(100, 100, 100), width=2)

    # Save
    out_path = "/home/dhanyatha/NeuraShield/reports/neurashield_dfd.png"
    img.save(out_path, "PNG", dpi=(300, 300))
    print("Saved DFD:", out_path)

def draw_system_flow():
    width, height = 1200, 1400
    img = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    f_title = get_font(FONT_BOLD, 22)
    f_sub = get_font(FONT_BOLD, 14)
    f_step_num = get_font(FONT_BOLD, 13)
    f_box_title = get_font(FONT_BOLD, 12)
    f_box_text = get_font(FONT_REG, 10)
    f_cond = get_font(FONT_BOLD, 11)
    f_legend = get_font(FONT_REG, 10)

    # Outer border
    draw.rectangle([15, 15, width - 15, height - 15], outline=(50, 60, 80), width=2)

    # Title Banner
    draw_rounded_rect(draw, (30, 25, width - 30, 75), 8, fill=(235, 242, 250), outline=(50, 90, 140), width=2)
    draw.text((width // 2, 50), "SYSTEM FLOW DIAGRAM: NEURASHIELD IDS/IPS", fill=(20, 45, 85), font=f_title, anchor="mm")

    # Center x
    cx = width // 2

    steps = [
        ("START: GATEWAY INITIALIZATION",
         "Discover network interfaces (ens33, ens37, ens38)\nLoad SQLite schema (WAL mode), models & verify Netfilter iptables presence",
         (230, 240, 255), (70, 110, 190), 100, 70),

        ("STEP 1: MULTI-INTERFACE PACKET CAPTURE",
         "Scapy raw socket sniffer captures packets on WAN/LAN interfaces\nExtract packet metadata (Src/Dst IP, Src/Dst Port, Protocol, TCP Flags, Size)",
         (240, 245, 255), (60, 100, 180), 200, 70),

        ("STEP 2: BOUNDED QUEUE INGESTION & DEDUPLICATION",
         "Check packet deduplication window (50 ms) to suppress duplicate multi-NIC frames\nEnqueue packet into thread-safe queue (Max Capacity: 10,000 packets)",
         (235, 250, 235), (60, 150, 80), 300, 70),

        ("STEP 3: 5-TUPLE FLOW AGGREGATION",
         "Aggregate packets into bidirectional network conversation flows\nCompute 12 rolling statistical features over sliding window (5 seconds)",
         (250, 240, 255), (140, 80, 190), 400, 70),

        ("STEP 4: DUAL-ENGINE THREAT DETECTION",
         "Evaluate Deterministic Signature Rules (R001 - R012)\nExecute Machine Learning Inference (Random Forest + XGBoost + Isolation Forest)",
         (255, 245, 230), (220, 130, 40), 500, 70),
    ]

    for title, text, fill, outline, y, h in steps:
        draw_rounded_rect(draw, (cx - 380, y, cx + 380, y + h), 8, fill=fill, outline=outline, width=2)
        draw.text((cx, y + 18), title, fill=(20, 30, 50), font=f_box_title, anchor="mm")
        draw.text((cx, y + 45), text, fill=(50, 60, 70), font=f_box_text, anchor="mm")

        # Arrow down
        draw.line([(cx, y + h), (cx, y + h + 25)], fill=(60, 90, 140), width=3)
        draw.polygon([(cx, y + h + 30), (cx - 5, y + h + 20), (cx + 5, y + h + 20)], fill=(60, 90, 140))

    # DECISION 1: Threat Confirmed? (Diamond at y=600)
    dy1 = 600
    dw, dh = 180, 60
    draw.polygon([(cx, dy1), (cx + dw, dy1 + dh), (cx, dy1 + 2*dh), (cx - dw, dy1 + dh)],
                 fill=(255, 250, 220), outline=(200, 150, 30), width=2)
    draw.text((cx, dy1 + dh - 10), "THREAT CONFIRMED?", fill=(120, 80, 10), font=f_box_title, anchor="mm")
    draw.text((cx, dy1 + dh + 10), "(Rule Match or ML Anomaly > Conf)", fill=(80, 60, 10), font=f_box_text, anchor="mm")

    # NO branch: Update Flow Telemetry
    draw.line([(cx + dw, dy1 + dh), (cx + dw + 90, dy1 + dh)], fill=(80, 120, 180), width=3)
    draw.text((cx + dw + 45, dy1 + dh - 15), "NO", fill=(30, 80, 160), font=f_cond, anchor="mm")
    draw_rounded_rect(draw, (cx + dw + 90, dy1 + dh - 35, cx + dw + 320, dy1 + dh + 35), 6, fill=(240, 248, 255), outline=(70, 130, 200), width=2)
    draw.text((cx + dw + 205, dy1 + dh - 10), "NORMAL TRAFFIC", fill=(20, 60, 120), font=f_box_title, anchor="mm")
    draw.text((cx + dw + 205, dy1 + dh + 12), "Update Active Flow Telemetry\nRelease Packet / Continue Flow", fill=(40, 50, 70), font=f_box_text, anchor="mm")

    # YES branch: Downwards
    draw.line([(cx, dy1 + 2*dh), (cx, dy1 + 2*dh + 35)], fill=(180, 40, 40), width=3)
    draw.polygon([(cx, dy1 + 2*dh + 40), (cx - 5, dy1 + 2*dh + 30), (cx + 5, dy1 + 2*dh + 30)], fill=(180, 40, 40))
    draw.text((cx + 25, dy1 + 2*dh + 18), "YES", fill=(180, 40, 40), font=f_cond, anchor="mm")

    # DECISION 2: Mode & Allowlist Check
    dy2 = 765
    draw.polygon([(cx, dy2), (cx + dw, dy2 + dh), (cx, dy2 + 2*dh), (cx - dw, dy2 + dh)],
                 fill=(255, 240, 240), outline=(210, 70, 70), width=2)
    draw.text((cx, dy2 + dh - 10), "IPS MODE ACTIVE &", fill=(160, 20, 20), font=f_box_title, anchor="mm")
    draw.text((cx, dy2 + dh + 10), "IP NOT ALLOWLISTED?", fill=(160, 20, 20), font=f_box_title, anchor="mm")

    # Allowlisted / Monitor-Only: Left branch
    draw.line([(cx - dw, dy2 + dh), (cx - dw - 90, dy2 + dh)], fill=(120, 120, 120), width=3)
    draw.text((cx - dw - 45, dy2 + dh - 15), "NO", fill=(80, 80, 80), font=f_cond, anchor="mm")
    draw_rounded_rect(draw, (cx - dw - 320, dy2 + dh - 35, cx - dw - 90, dy2 + dh + 35), 6, fill=(245, 245, 245), outline=(120, 120, 120), width=2)
    draw.text((cx - dw - 205, dy2 + dh - 10), "MONITOR-ONLY (IDS)", fill=(60, 60, 60), font=f_box_title, anchor="mm")
    draw.text((cx - dw - 205, dy2 + dh + 12), "Log Detection & Threat Alert\nNo Host Firewall Rules Changed", fill=(60, 60, 60), font=f_box_text, anchor="mm")

    # IPS Active: Downwards
    draw.line([(cx, dy2 + 2*dh), (cx, dy2 + 2*dh + 35)], fill=(180, 40, 40), width=3)
    draw.polygon([(cx, dy2 + 2*dh + 40), (cx - 5, dy2 + 2*dh + 30), (cx + 5, dy2 + 2*dh + 30)], fill=(180, 40, 40))
    draw.text((cx + 25, dy2 + 2*dh + 18), "YES", fill=(180, 40, 40), font=f_cond, anchor="mm")

    # STEP 5: IPS Enforcement
    y5 = 930
    draw_rounded_rect(draw, (cx - 380, y5, cx + 380, y5 + 75), 8, fill=(255, 230, 230), outline=(220, 60, 60), width=2)
    draw.text((cx, y5 + 18), "STEP 5: AUTOMATED IPTABLES FIREWALL MITIGATION", fill=(160, 20, 20), font=f_box_title, anchor="mm")
    draw.text((cx, y5 + 48), "Inject owned DROP rule in NEURASHIELD_QUARANTINE chain (INPUT & FORWARD)\nEnforce Rate Limits | Schedule Automatic Timeout Release (Default: 900s)", fill=(70, 20, 20), font=f_box_text, anchor="mm")

    # Arrow down
    draw.line([(cx, y5 + 75), (cx, y5 + 105)], fill=(60, 90, 140), width=3)
    draw.polygon([(cx, y5 + 110), (cx - 5, y5 + 100), (cx + 5, y5 + 100)], fill=(60, 90, 140))

    # STEP 6: Forensics & Ledger
    y6 = 1045
    draw_rounded_rect(draw, (cx - 380, y6, cx + 380, y6 + 75), 8, fill=(235, 245, 255), outline=(60, 120, 200), width=2)
    draw.text((cx, y6 + 18), "STEP 6: DIGITAL FORENSICS & CRYPTOGRAPHIC LEDGER SEALING", fill=(20, 60, 130), font=f_box_title, anchor="mm")
    draw.text((cx, y6 + 48), "Extract bounded incident PCAP artifact to secure evidence vault\nCompute SHA-256 digest | Append to linear tamper-evident ledger chain in SQLite WAL", fill=(20, 40, 70), font=f_box_text, anchor="mm")

    # Arrow down
    draw.line([(cx, y6 + 75), (cx, y6 + 105)], fill=(60, 90, 140), width=3)
    draw.polygon([(cx, y6 + 110), (cx - 5, y6 + 100), (cx + 5, y6 + 100)], fill=(60, 90, 140))

    # STEP 7: Operations Console & Reporting
    y7 = 1160
    draw_rounded_rect(draw, (cx - 380, y7, cx + 380, y7 + 75), 8, fill=(235, 252, 245), outline=(40, 160, 100), width=2)
    draw.text((cx, y7 + 18), "STEP 7: SOC TELEMETRY, PDF REPORT & NOTIFICATION DISPATCH", fill=(10, 100, 50), font=f_box_title, anchor="mm")
    draw.text((cx, y7 + 48), "Broadcast telemetry to Web SOC Console | Update active metrics & incidents\nGenerate formal ReportLab PDF report | Send critical Telegram alert to administrator", fill=(10, 60, 30), font=f_box_text, anchor="mm")

    # Arrow down to END
    draw.line([(cx, y7 + 75), (cx, y7 + 105)], fill=(60, 90, 140), width=3)
    draw.polygon([(cx, y7 + 110), (cx - 5, y7 + 100), (cx + 5, y7 + 100)], fill=(60, 90, 140))

    # END Box
    y_end = 1275
    draw_rounded_rect(draw, (cx - 200, y_end, cx + 200, y_end + 50), 25, fill=(230, 240, 255), outline=(50, 90, 160), width=2)
    draw.text((cx, y_end + 25), "CONTINUOUS MONITORING LOOP", fill=(20, 50, 110), font=f_box_title, anchor="mm")

    # Legend at bottom corners
    draw_rounded_rect(draw, (35, 1335, 330, 1380), 4, fill=(250, 250, 250), outline=(180, 180, 180), width=1)
    draw.rectangle([45, 1345, 65, 1365], fill=(255, 230, 230), outline=(220, 60, 60), width=1)
    draw.text((75, 1355), "IPS Prevention Flow", fill=(60, 60, 60), font=f_legend, anchor="lm")
    # Save
    out_path = "/home/dhanyatha/NeuraShield/reports/neurashield_system_flow.png"
    img.save(out_path, "PNG", dpi=(300, 300))
    print("Saved System Flow:", out_path)

def draw_approval_letter():
    width, height = 1240, 1754  # A4 ratio
    img = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    f_company = get_font(FONT_BOLD, 28)
    f_tagline = get_font(FONT_REG, 13)
    f_contact = get_font(FONT_REG, 12)
    f_title = get_font(FONT_BOLD, 22)
    f_subtitle = get_font(FONT_BOLD, 14)
    f_tbl_hdr = get_font(FONT_BOLD, 13)
    f_tbl_val = get_font(FONT_REG, 13)
    f_body = get_font(FONT_REG, 12)
    f_body_bold = get_font(FONT_BOLD, 12)
    f_sig = get_font(FONT_BOLD, 14)
    f_sig_title = get_font(FONT_REG, 12)

    # Outer border
    draw.rectangle([30, 30, width - 30, height - 30], outline=(220, 220, 220), width=1)

    # Header section
    draw.text((120, 70), "Mirective", fill=(20, 45, 110), font=f_company)
    draw.text((120, 115), "Innovation • Technology • Digital Solutions", fill=(80, 80, 80), font=f_tagline)
    draw.text((120, 140), "Malappuram, Kerala, India • Global Remote", fill=(100, 100, 100), font=f_tagline)

    draw.text((width - 80, 75), "www.mirective.in", fill=(20, 45, 110), font=f_contact, anchor="ra")
    draw.text((width - 80, 100), "team@mirective.in", fill=(60, 60, 60), font=f_contact, anchor="ra")
    draw.text((width - 80, 125), "+91 80783 28520", fill=(60, 60, 60), font=f_contact, anchor="ra")

    draw.line([(80, 175), (width - 80, 175)], fill=(0, 130, 200), width=3)

    # Title
    draw.text((width // 2, 215), "Project Approval Letter", fill=(20, 40, 90), font=f_title, anchor="mm")
    draw.text((width // 2, 250), "building the future of intelligence", fill=(70, 100, 160), font=f_subtitle, anchor="mm")

    # Table of details
    tbl_data = [
        ("Candidate Name", "Rimitha Tomy, Divya Rajesh"),
        ("Project Title", "NeuraShield: AI-Powered Low-Cost IDS/IPS Platform"),
        ("Project ID", "MRV-PA-002148"),
        ("Organization", "Mirective"),
        ("Approval Date", "12/08/2026"),
    ]

    ty = 285
    for i, (k, v) in enumerate(tbl_data):
        bg = (210, 225, 245) if i % 2 == 0 else (225, 235, 250)
        draw.rectangle([80, ty, 420, ty + 38], fill=bg, outline=(180, 200, 230), width=1)
        draw.rectangle([420, ty, width - 80, ty + 38], fill=(245, 248, 255), outline=(180, 200, 230), width=1)
        draw.text((100, ty + 10), k, fill=(30, 50, 90), font=f_tbl_hdr)
        draw.text((440, ty + 10), v, fill=(20, 30, 50), font=f_tbl_val)
        ty += 38

    # Letter Body Text
    ty += 35
    p1 = (
        "We are pleased to inform you that your proposed cybersecurity research project, NeuraShield:\n"
        "AI-Powered Low-Cost IDS/IPS & Automated Incident Response Platform, has been reviewed and\n"
        "officially approved by the technical governance committee of Mirective."
    )
    for line in p1.split("\n"):
        draw.text((80, ty), line, fill=(30, 30, 30), font=f_body)
        ty += 24

    ty += 15
    p2 = (
        "The proposed project focuses on developing an enterprise-grade, low-cost intrusion detection and\n"
        "prevention platform engineered for Linux gateway environments. The system integrates multi-interface\n"
        "packet capture (Scapy), thread-safe bounded queuing, bidirectional flow aggregation, deterministic\n"
        "rule matching, supervised machine learning anomaly detection (Random Forest & XGBoost), verified\n"
        "iptables Netfilter firewall containment, and a tamper-evident SHA-256 cryptographic evidence ledger."
    )
    for line in p2.split("\n"):
        draw.text((80, ty), line, fill=(30, 30, 30), font=f_body)
        ty += 24

    ty += 15
    p3 = (
        "Following our comprehensive technical evaluation, we conclude that this project architecture exhibits\n"
        "a rigorous understanding of modern perimeter defense, incident response workflows, and digital forensics."
    )
    for line in p3.split("\n"):
        draw.text((80, ty), line, fill=(30, 30, 30), font=f_body)
        ty += 24

    ty += 20
    draw.text((80, ty), "Project Technical Highlights:", fill=(20, 45, 110), font=f_body_bold)
    ty += 28

    highlights = [
        "• High-performance multi-interface packet capture with bounded queue deduplication.",
        "• Dual-engine threat detection uniting deterministic signature rules with machine learning inference.",
        "• Privileged active IPS mitigation utilizing owned iptables chains with automated timeout expiry.",
        "• Tamper-evident digital forensics vault anchored by a cryptographic SHA-256 linear hash ledger.",
        "• Real-time web-based Security Operations Console (SOC) and automated ReportLab PDF generation."
    ]
    for h in highlights:
        draw.text((100, ty), h, fill=(40, 40, 40), font=f_body)
        ty += 25

    ty += 18
    p4 = (
        "We encourage the project developers to maintain strict adherence to secure software engineering,\n"
        "empirical evidence preservation, and ethical cybersecurity operational standards."
    )
    for line in p4.split("\n"):
        draw.text((80, ty), line, fill=(30, 30, 30), font=f_body)
        ty += 24

    ty += 15
    draw.text((80, ty), "Project Status: APPROVED", fill=(0, 120, 50), font=f_subtitle)

    # Signatures
    ty_sig = height - 200
    draw.line([(80, ty_sig - 20), (width - 80, ty_sig - 20)], fill=(200, 200, 200), width=1)

    draw.text((80, ty_sig), "Sreeram R Menon", fill=(20, 30, 60), font=f_sig)
    draw.text((80, ty_sig + 25), "Founder & CEO", fill=(60, 60, 60), font=f_sig_title)
    draw.text((80, ty_sig + 48), "Mirective", fill=(60, 60, 60), font=f_sig_title)

    draw.text((width - 80, ty_sig), "VERIFIED BY", fill=(80, 80, 80), font=f_sig_title, anchor="ra")
    draw.text((width - 80, ty_sig + 25), "Mirective", fill=(20, 45, 110), font=f_sig, anchor="ra")
    draw.text((width - 80, ty_sig + 50), "Malappuram, Kerala, India", fill=(100, 100, 100), font=f_sig_title, anchor="ra")

    # Bottom bar
    draw.rectangle([80, height - 80, width - 80, height - 45], fill=(225, 235, 250), outline=(180, 200, 230), width=1)
    draw.text((width // 2, height - 63), "Mirective | Malappuram, Kerala, India | www.mirective.in", fill=(30, 60, 120), font=f_tagline, anchor="mm")

    out_path = "/home/dhanyatha/NeuraShield/reports/neurashield_approval_letter.png"
    img.save(out_path, "PNG", dpi=(300, 300))
    print("Saved Approval Letter:", out_path)

if __name__ == "__main__":
    draw_dfd()
    draw_system_flow()
    draw_approval_letter()
