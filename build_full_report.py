#!/usr/bin/env python3
"""
NeuraShield Miniproject Report Generator
Produces a high-quality academic DOCX document matching the reference formatting
from Sree Saraswathi Thyagaraja College (Autonomous), Pollachi.
"""

import os
import sys
from pathlib import Path
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn

OUTPUT_FILE = "/home/dhanyatha/NeuraShield/NeuraShield_Miniproject_Report.docx"
REPORTS_DIR = Path("/home/dhanyatha/NeuraShield/reports")
SCREENSHOTS_DIR = Path("/home/dhanyatha/Pictures/Screenshots")

def set_cell_margins(cell, top=120, bottom=120, left=150, right=150):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = parse_xml(f'''
        <w:tcMar {nsdecls("w")}>
            <w:top w:w="{top}" w:type="dxa"/>
            <w:bottom w:w="{bottom}" w:type="dxa"/>
            <w:left w:w="{left}" w:type="dxa"/>
            <w:right w:w="{right}" w:type="dxa"/>
        </w:tcMar>
    ''')
    tcPr.append(tcMar)

def set_cell_shading(cell, color_hex):
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{color_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shd)

def set_table_borders(table, color="B0C4DE", sz="4", val="single"):
    tblPr = table._tbl.tblPr
    borders = parse_xml(f'''
        <w:tblBorders {nsdecls("w")}>
            <w:top w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
            <w:bottom w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
            <w:left w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
            <w:right w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
            <w:insideH w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
            <w:insideV w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>
        </w:tblBorders>
    ''')
    tblPr.append(borders)

def add_footer_page_number(run):
    fldChar1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls('w'))
    instrText = parse_xml(r'<w:instrText %s xml:space="preserve"> PAGE </w:instrText>' % nsdecls('w'))
    fldChar2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls('w'))
    fldChar3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls('w'))
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    run._r.append(fldChar3)

def create_document():
    doc = docx.Document()

    # Configure Margins: 1.25" Left (Binding), 1.0" Right, Top, Bottom
    for sec in doc.sections:
        sec.top_margin = Inches(1.0)
        sec.bottom_margin = Inches(1.0)
        sec.left_margin = Inches(1.25)
        sec.right_margin = Inches(1.0)
        sec.page_width = Inches(8.27)  # A4
        sec.page_height = Inches(11.69)

        # Configure Header & Footer
        footer = sec.footer
        f_p = footer.paragraphs[0]
        f_p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        f_run = f_p.add_run()
        f_run.font.name = "Times New Roman"
        f_run.font.size = Pt(10)
        f_run.font.color.rgb = RGBColor(100, 100, 100)
        add_footer_page_number(f_run)

    # Style definitions
    normal_style = doc.styles['Normal']
    normal_style.font.name = 'Times New Roman'
    normal_style.font.size = Pt(12)
    normal_style.font.color.rgb = RGBColor(0, 0, 0)
    normal_style.paragraph_format.line_spacing = 1.15
    normal_style.paragraph_format.space_after = Pt(6)

    def p(text="", align=WD_ALIGN_PARAGRAPH.JUSTIFY, space_after=6, line_spacing=1.15, bold=False, italic=False, size=12):
        par = doc.add_paragraph()
        par.alignment = align
        par.paragraph_format.space_after = Pt(space_after)
        par.paragraph_format.line_spacing = line_spacing
        if text:
            run = par.add_run(text)
            run.font.name = 'Times New Roman'
            run.font.size = Pt(size)
            run.font.bold = bold
            run.font.italic = italic
        return par

    def heading_1(text):
        par = doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.space_before = Pt(12)
        par.paragraph_format.space_after = Pt(12)
        run = par.add_run(text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(16)
        run.font.bold = True
        return par

    def heading_2(text):
        par = doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_before = Pt(10)
        par.paragraph_format.space_after = Pt(4)
        run = par.add_run(text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(13)
        run.font.bold = True
        return par

    def heading_3(text):
        par = doc.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_before = Pt(8)
        par.paragraph_format.space_after = Pt(3)
        run = par.add_run(text)
        run.font.name = 'Times New Roman'
        run.font.size = Pt(12)
        run.font.bold = True
        return par

    def bullet(text, bold_prefix="", level=0):
        par = doc.add_paragraph(style='List Bullet')
        par.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        par.paragraph_format.space_after = Pt(4)
        par.paragraph_format.line_spacing = 1.15
        if bold_prefix:
            run_b = par.add_run(bold_prefix)
            run_b.font.name = 'Times New Roman'
            run_b.font.size = Pt(12)
            run_b.font.bold = True
        run_t = par.add_run(text)
        run_t.font.name = 'Times New Roman'
        run_t.font.size = Pt(12)
        return par

    # =========================================================================
    # 1. COVER / TITLE PAGE
    # =========================================================================
    p("NEURASHIELD: AI-POWERED LOW-COST IDS/IPS & AUTOMATED INCIDENT RESPONSE PLATFORM",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=17, space_after=14)

    p("A Project Report submitted in partial fulfilment of the requirements\nfor the award of the degree",
      align=WD_ALIGN_PARAGRAPH.CENTER, size=12, space_after=14)

    p("BACHELOR OF DIGITAL AND CYBER FORENSIC SCIENCE",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=14, space_after=20)

    p("Submitted by", align=WD_ALIGN_PARAGRAPH.CENTER, size=12, space_after=6)
    p("RIMITHA TOMY\n(24BFS039)\n\nDIVYA RAJESH\n(24BFS026)",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=13, space_after=18)

    p("Under the Guidance of", align=WD_ALIGN_PARAGRAPH.CENTER, size=12, space_after=6)
    p("DR. P.SHOBANA,M.Sc(IT),MCA,M.Phil,Ph.D\nHead of the Department\nDepartment of Digital and Cyber Forensic Science",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=12, space_after=14)

    # STC Logo
    logo_path = REPORTS_DIR / "stc_logo.png"
    if logo_path.exists():
        p_logo = doc.add_paragraph()
        p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_logo.paragraph_format.space_after = Pt(12)
        p_logo.add_run().add_picture(str(logo_path), width=Inches(1.2))

    p("DEPARTMENT OF B.S.c DIGITAL AND CYBER FORENSIC\nSCIENCE",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=12, space_after=6)

    p("SREE SARASWATHI THYAGARAJA COLLEGE (AUTONOMOUS)",
      align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=13, space_after=4)

    p("An Autonomous, NAAC Re-Accredited with ‘A+’ Grade, ISO 21001:2018 Certified\nInstitution Affiliated to Bharathiar University, Coimbatore",
      align=WD_ALIGN_PARAGRAPH.CENTER, size=10, space_after=4)

    p("Approved by AICTE for BBA/BCA & MBA/MCA and by UGC for 2(f) & 12(B)\nstatus Pollachi-642 107",
      align=WD_ALIGN_PARAGRAPH.CENTER, size=10, space_after=0)

    doc.add_page_break()

    # =========================================================================
    # 2. CERTIFICATE PAGE
    # =========================================================================
    heading_1("CERTIFICATE")

    p("This is to certify that the project report entitled “NEURASHIELD: AI-POWERED LOW-COST IDS/IPS & AUTOMATED INCIDENT RESPONSE PLATFORM” submitted to Sree Saraswathi Thyagaraja College (Autonomous), Pollachi, affiliated to Bharathiar University, Coimbatore in partial fulfilment of the requirements for the award of the degree of Bachelor of DIGITAL AND CYBER FORENSIC SCIENCE is a record of original work carried out by Rimitha Tomy (24BFS039) and Divya Rajesh (24BFS026) under the guidance and the report has not previously formed the basis for the award of any Degree / Diploma / Associateship / Fellowship or other similar title to any candidate of any University.",
      align=WD_ALIGN_PARAGRAPH.JUSTIFY, space_after=36, line_spacing=1.2)

    # Signature lines: Date/Place & Guide
    tbl_cert = doc.add_table(rows=2, cols=2)
    tbl_cert.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl_cert.rows[0].cells[0].paragraphs[0].text = "Date:"
    tbl_cert.rows[0].cells[1].paragraphs[0].text = "Guide"
    tbl_cert.rows[0].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    tbl_cert.rows[1].cells[0].paragraphs[0].text = "Place: Pollachi"
    tbl_cert.rows[1].cells[1].paragraphs[0].text = "(Dr. P. Shobana)"
    tbl_cert.rows[1].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    for row in tbl_cert.rows:
        for cell in row.cells:
            for para in cell.paragraphs:
                for run in para.runs:
                    run.font.name = "Times New Roman"
                    run.font.size = Pt(12)

    p("", space_after=24)
    p("Counter Signed by", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=12, space_after=24)

    tbl_sign = doc.add_table(rows=1, cols=3)
    tbl_sign.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl_sign.rows[0].cells[0].paragraphs[0].text = "HOD"
    tbl_sign.rows[0].cells[0].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.LEFT
    tbl_sign.rows[0].cells[1].paragraphs[0].text = "DEAN ACADEMICS"
    tbl_sign.rows[0].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    tbl_sign.rows[0].cells[2].paragraphs[0].text = "PRINCIPAL"
    tbl_sign.rows[0].cells[2].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    for cell in tbl_sign.rows[0].cells:
        for para in cell.paragraphs:
            for run in para.runs:
                run.font.name = "Times New Roman"
                run.font.bold = True
                run.font.size = Pt(12)

    p("", space_after=36)
    p("Viva-voce Examination held on -------------------", align=WD_ALIGN_PARAGRAPH.LEFT, size=12, space_after=36)

    tbl_exam = doc.add_table(rows=1, cols=2)
    tbl_exam.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl_exam.rows[0].cells[0].paragraphs[0].text = "INTERNAL EXAMINER"
    tbl_exam.rows[0].cells[0].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.LEFT
    tbl_exam.rows[0].cells[1].paragraphs[0].text = "EXTERNAL EXAMINER"
    tbl_exam.rows[0].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    for cell in tbl_exam.rows[0].cells:
        for para in cell.paragraphs:
            for run in para.runs:
                run.font.name = "Times New Roman"
                run.font.bold = True
                run.font.size = Pt(12)

    doc.add_page_break()

    # =========================================================================
    # 3. DECLARATION PAGE
    # =========================================================================
    heading_1("DECLARATION")

    p("We, Rimitha Tomy (24BFS039) and Divya Rajesh (24BFS026), hereby declare that the project entitled “NEURASHIELD: AI-POWERED LOW-COST IDS/IPS & AUTOMATED INCIDENT RESPONSE PLATFORM” submitted to Sree Saraswathi Thyagaraja College (Autonomous), Pollachi, affiliated to Bharathiar University, Coimbatore in partial fulfilment of the requirements for the award of the degree of BACHELOR OF DIGITAL AND CYBER FORENSIC SCIENCE is a record of original work done by us under the guidance of Dr. P. Shobana, M.Sc(IT).,MCA.,M.Phil.,Ph.D, Head of the Department, Department of DIGITAL AND CYBER FORENSIC SCIENCE and it has not previously formed the basis for the award of any Degree / Diploma / Associateship / Fellowship or other similar title to any candidate of any University.",
      align=WD_ALIGN_PARAGRAPH.JUSTIFY, space_after=48, line_spacing=1.2)

    tbl_decl = doc.add_table(rows=2, cols=2)
    tbl_decl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl_decl.rows[0].cells[0].paragraphs[0].text = "Place : Pollachi"
    tbl_decl.rows[0].cells[1].paragraphs[0].text = "Rimitha Tomy\nDivya Rajesh"
    tbl_decl.rows[0].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    tbl_decl.rows[1].cells[0].paragraphs[0].text = "Date :"
    tbl_decl.rows[1].cells[1].paragraphs[0].text = "Signature of Candidates"
    tbl_decl.rows[1].cells[1].paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.RIGHT

    for row in tbl_decl.rows:
        for cell in row.cells:
            for para in cell.paragraphs:
                for run in para.runs:
                    run.font.name = "Times New Roman"
                    run.font.size = Pt(12)

    doc.add_page_break()

    # =========================================================================
    # 4. ACKNOWLEDGEMENT PAGE
    # =========================================================================
    heading_1("ACKNOWLEDGEMENT")

    p("We are deeply thankful to the Management of Sree Saraswathi Thyagaraja College for providing excellent infrastructure and laboratory facilities that greatly facilitated our studies and project work.",
      space_after=12)

    p("Our sincere thanks go to Dr. M.R. Vanithamani, MBA., M.Phil., Ph.D., Principal of Sree Saraswathi Thyagaraja College, for her invaluable encouragement, academic guidance, and support throughout our academic journey.",
      space_after=12)

    p("We are deeply honored to express our profound gratitude to our project guide, Dr. P. Shobana, M.Sc(IT).,MCA.,M.Phil.,Ph.D, Head of the Department, Department of Digital and Cyber Forensic Science. Her expert guidance, continuous encouragement, and valuable technical advice were instrumental in the successful completion of our project. We are truly grateful for the academic freedom and departmental computing resources she provided to utilize departmental facilities effectively.",
      space_after=12)

    p("We also wish to express our heartfelt thanks to all the faculty members of the Department of Digital and Cyber Forensic Science for their unwavering support, technical insights, and encouragement throughout the implementation and evaluation of our project.",
      space_after=12)

    p("Lastly, we would like to express our heartfelt appreciation to our parents and friends for their continuous motivation, sacrifices, moral support, and inspiration, which gave us the strength to persevere and complete this project successfully.",
      space_after=12)

    doc.add_page_break()

    # =========================================================================
    # 5. ABSTRACT (Structured 7 Sections)
    # =========================================================================
    heading_1("ABSTRACT")

    heading_3("1. Introduction, System Title & Architecture Stack")
    p("The proposed system is officially titled “NeuraShield: AI-Powered Low-Cost IDS/IPS & Automated Incident Response Platform,” engineered as a robust, enterprise-inspired cybersecurity platform designed for Linux gateway topologies in small-to-medium organizations, educational computer labs, and research networks. The system implementation combines Python 3.14, Scapy for real-time multi-interface packet capture, FastAPI with Uvicorn for the operational REST backend, SQLite with Write-Ahead Logging (WAL) for persistent local telemetry and audit tracking, and Scikit-Learn alongside XGBoost for machine-learning-assisted anomaly detection. Linux Netfilter (iptables) provides kernel-level active intrusion prevention, and a responsive dark-themed Security Operations Console (SOC) built with modern HTML5, CSS3, and JavaScript provides live command-and-control visibility.",
      space_after=10)

    heading_3("2. Project Organization & Infrastructure")
    p("The platform is engineered specifically for deployment on Linux gateway hosts positioned between an external upstream network and internal subnets. The verified multi-interface infrastructure monitors an external WAN adapter (ens33, 10.1.1.101/24 with upstream gateway 10.1.1.1) and two protected internal department subnets (ens37, 10.10.10.1/24 and ens38, 10.10.20.1/24) with native Linux IPv4 packet forwarding enabled. The project utilizes a single-process gateway lifecycle to eliminate race conditions, bounded in-memory queues (10,000 packet capacity with a 50 ms deduplication window), and a strictly managed Netfilter custom chain (`NEURASHIELD_QUARANTINE`) ensuring zero disruption to existing firewall rules.",
      space_after=10)

    heading_3("3. Proposed System & Core Focusing Area")
    p("The core focus of NeuraShield is to bridge the critical gap between costly, resource-intensive enterprise security appliances and isolated student demonstration tools. Commercial IDS/IPS solutions frequently demand dedicated proprietary hardware and steep subscription fees, while standalone open-source sniffers offer only passive packet inspection without automated remediation. NeuraShield unites live packet sniffing, thread-safe queuing, 5-tuple bidirectional flow aggregation, deterministic heuristic rule analysis, supervised machine-learning anomaly scoring, verified Netfilter iptables containment, cryptographic digital forensics custody, and real-time dashboard telemetry into a unified, lightweight pipeline.",
      space_after=10)

    heading_3("4. Key System Functionalities")
    p("NeuraShield operates across two explicit modes: Monitor-Only (IDS) mode, which passively captures and classifies network metadata without altering host firewall state, and Privileged Prevention (IPS) mode, which actively injects temporary or permanent iptables drop rules against confirmed malicious source addresses. The system extracts 12 rolling statistical features per conversation flow, isolates malicious traffic across multiple categories (Port Scan, SYN Flood, UDP/ICMP Flood, Connection Flood, Data Exfiltration, and Brute Force), preserves bounded PCAP packet slices for every detected incident, and computes a linear SHA-256 tamper-evident cryptographic ledger chain for digital evidence integrity.",
      space_after=10)

    heading_3("5. Core Modules & Technical Description")
    p("The functional architecture comprises 16 coordinated stages: multi-interface packet capture (`capture.py`), thread-safe worker coordination (`queue_manager.py`), bidirectional 5-tuple flow aggregation (`flow_aggregator.py`), deterministic signature detection (`rule_detector.py`), supervised binary ML classification and explainable behavioral heuristics (`ml_detector.py`), Netfilter rule manipulation with automatic timeout release (`ips_engine.py`), SQLite persistence (`database.py`), private PCAP carving (`forensics.py`), SHA-256 linear chain verification (`integrity.py`), automated ReportLab PDF incident reporting (`report_generator.py`), instant Telegram alerts (`notification_engine.py`), and the FastAPI/SOC dashboard interface (`api.py` & `static/`).",
      space_after=10)

    heading_3("6. Detailed Expected Outcomes & Operational Impact")
    p("The implemented system drastically reduces incident response latency and manual analysis fatigue for security analysts. By automating detection, containment, and forensic evidence packaging into a sub-second loop, malicious hosts are neutralized before lateral network movement occurs. The operational impact is proven through a comprehensive test suite of 120 automated test cases passing with zero failures, safe offline replay validating 195 packets across five threat categories, and automated tamper-evident PDF incident receipts with verifiable SHA-256 digests.",
      space_after=10)

    heading_3("7. Comprehensive Conclusion & Target Audience Analysis")
    p("NeuraShield demonstrates that enterprise-grade perimeter defense, automated active containment, and forensic-grade chain of custody can be realized affordably on commodity Linux hardware using open-source technologies. The platform is targeted directly at small-and-medium businesses (SMBs), educational institutions, academic research laboratories, and Security Operations Center (SOC) training academies seeking a complete, transparent, and legally defensible network security monitoring and incident response solution.",
      space_after=12)

    doc.add_page_break()

    # =========================================================================
    # 6. PROJECT CONTENTS (TABLE OF CONTENTS)
    # =========================================================================
    heading_1("PROJECT CONTENTS")

    toc_items = [
        ("TITLE", ""),
        ("I. ACKNOWLEDGEMENT", ""),
        ("II. ABSTRACT", ""),
        ("1. INTRODUCTION", ""),
        ("    1.1 An overview", ""),
        ("    1.2 Organization profile", ""),
        ("2. SYSTEM STUDY", ""),
        ("    2.1 Existing System", ""),
        ("        2.1.1 Drawbacks of Existing System", ""),
        ("    2.2 Proposed System", ""),
        ("        2.2.1 Advantage of proposed system", ""),
        ("3. SYSTEM SPECIFICATION", ""),
        ("    3.1 Software Specifications", ""),
        ("    3.2 Hardware Specifications", ""),
        ("4. SYSTEM DESIGN", ""),
        ("    4.1 System Architecture", ""),
        ("    4.2 Data Flow Diagram", ""),
        ("    4.3 System Flow Diagram", ""),
        ("5. SYSTEM TESTING AND IMPLEMENTATION", ""),
        ("    5.1 System Testing", ""),
        ("        5.1.1 Testing Methodologies", ""),
        ("    5.2 Implementation", ""),
        ("6. CONCLUSION", ""),
        ("7. FUTURE ENHANCEMENT", ""),
        ("8. BIBLIOGRAPHY", ""),
        ("9. APPENDIX", ""),
        ("    9.1 Source code", ""),
        ("    9.2 Sample screen", ""),
    ]

    tbl_toc = doc.add_table(rows=len(toc_items), cols=2)
    tbl_toc.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_toc, color="FFFFFF", sz="0", val="none")  # clean no-border TOC

    for idx, (title, page_num) in enumerate(toc_items):
        cell_t = tbl_toc.rows[idx].cells[0]
        cell_p = tbl_toc.rows[idx].cells[1]
        set_cell_margins(cell_t, top=40, bottom=40, left=60, right=60)
        set_cell_margins(cell_p, top=40, bottom=40, left=60, right=60)

        p_t = cell_t.paragraphs[0]
        p_t.paragraph_format.space_after = Pt(2)
        p_t.paragraph_format.line_spacing = 1.15
        run_t = p_t.add_run(title)
        run_t.font.name = "Times New Roman"
        run_t.font.size = Pt(12)
        if not title.startswith("    "):
            run_t.font.bold = True

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 1: INTRODUCTION
    # =========================================================================
    heading_1("1. INTRODUCTION")

    p("Network security and perimeter monitoring represent the foundational defense mechanisms in modern information technology infrastructures. In contemporary cyberspace, network gateways serve as the primary conduits through which all ingress and egress communications transit. Consequently, these boundaries are the prime targets for sophisticated cyber threats, ranging from distributed denial-of-service (DDoS) barrages, distributed port reconnaissance, and credential brute-forcing, to covert lateral exploitation and data exfiltration campaigns.",
      space_after=10)

    p("While deep packet payload inspection has historically formed the cornerstone of network intrusion detection, modern encryption standards (such as TLS 1.3 and encrypted transport overlays) have rendered bulk payload scanning computationally prohibitive, privacy-invasive, and frequently impossible without complex man-in-the-middle decryption architectures. In contrast, electronic transport metadata—comprising IP routing headers, transport layer flags, connection frequencies, packet transmission rates, and bidirectional conversational symmetries—provides an immutable, privacy-preserving, and computationally lightweight foundation for high-fidelity behavioral anomaly detection.",
      space_after=10)

    p("The Technical Significance of Gateway Network Metadata", bold=True, size=13, space_after=6)
    p("The underlying architecture of an IP network connection is governed by strict Internet protocols (RFC 791 IPv4, RFC 793 TCP, RFC 768 UDP). These protocols generate vital forensic indicators across communication sessions:",
      space_after=6)

    bullet("Every packet traversing the gateway exposes source and destination IP addresses alongside layer-4 port numbers, establishing communication paths and pinpointing internal services targeted by unauthorized remote entities.",
           bold_prefix="• Address & Port Tuples: ")

    bullet("TCP header flags (SYN, ACK, FIN, RST, PSH, URG) reveal session establishment behaviors, teardown states, and anomalous scanning artifacts (e.g., asymmetric SYN storms, fragmented ACK responses, or invalid flag combinations).",
           bold_prefix="• Transport Layer Signaling: ")

    bullet("Rolling metrics calculated across conversational 5-tuple flows—including flow duration, packet velocity, byte throughput, and direction ratios—reliably differentiate benign bulk transfers from covert exfiltration channels or volumetric denial-of-service floods.",
           bold_prefix="• Volumetric and Temporal Behavioral Metrics: ")

    bullet("Capturing bounded PCAP artifacts and calculating cryptographic digests for confirmed threat events creates an unbroken, tamper-evident audit trail suitable for formal digital forensics investigations and post-incident reporting.",
           bold_prefix="• Forensic Artifact Preservation: ")

    p("During an active cyber incident, these discrete technical values must be continuously aggregated, correlated against deterministic threat signatures and machine-learning anomaly models, and immediately converted into defensive firewall enforcement actions to preserve network availability and integrity.",
      space_after=12)

    heading_2("1.1 An overview")
    p("The project titled “NeuraShield: AI-Powered Low-Cost IDS/IPS & Automated Incident Response Platform” is developed as an integrated, enterprise-inspired cybersecurity platform engineered specifically for deployment on commodity Linux gateway appliances. Its primary objective is to deliver comprehensive visibility, real-time threat detection, automated intrusion prevention, and legally defensible digital forensics evidence preservation without requiring costly enterprise hardware.",
      space_after=10)

    p("The primary project objectives are to:", bold=True, space_after=6)
    bullet("Continuously capture and monitor live multi-interface IPv4 gateway traffic across WAN and LAN segments.",
           bold_prefix="• Live Gateway Monitoring: ")
    bullet("Aggregate raw packets into bidirectional 5-tuple conversational flows with rolling 12-dimensional statistical feature extraction.",
           bold_prefix="• Flow Aggregation & Feature Extraction: ")
    bullet("Perform dual-engine threat detection combining deterministic heuristic security rules with supervised machine-learning models (Random Forest & XGBoost) trained on the NSL-KDD benchmark.",
           bold_prefix="• Dual-Engine Threat Detection: ")
    bullet("Execute automated, verified intrusion prevention via Linux Netfilter (iptables) by quarantining malicious hosts with configurable expiry timeouts.",
           bold_prefix="• Automated Active Prevention: ")
    bullet("Preserve incident PCAP evidence slices and maintain a tamper-evident linear SHA-256 cryptographic ledger chain.",
           bold_prefix="• Forensic Custody & Integrity: ")
    bullet("Provide an authenticated, real-time web-based Security Operations Console (SOC) with automated ReportLab PDF forensic reporting.",
           bold_prefix="• Centralized SOC Telemetry & Reporting: ")

    p("Technical Architecture & Operational Modes: The implementation utilizes Python 3.14 on Linux, leveraging Scapy for raw socket packet sniffing, FastAPI with Uvicorn for asynchronous REST endpoints, SQLite with Write-Ahead Logging (WAL) for persistent local telemetry, and Netfilter iptables for kernel-level firewall enforcement. The platform supports two distinct operational modes:",
      space_after=8)

    p("1. Monitor-Only (IDS) Mode: In this mode, the platform sniffs and inspects traffic across all configured interfaces, executes flow aggregation, evaluates detection rules and ML models, updates active telemetry, and logs incidents in the database without modifying any host firewall rules. This mode is ideal for baseline establishment, traffic auditing, and safe evaluation in production environments.",
      space_after=6)

    p("2. Privileged Prevention (IPS) Mode: In this mode, the platform requires root or CAP_NET_ADMIN privileges and actively interacts with Linux iptables. When a confirmed threat is detected, NeuraShield dynamically injects temporary or permanent DROP rules into a dedicated `NEURASHIELD_QUARANTINE` chain spanning both INPUT and FORWARD chains, actively severing the malicious host's network connectivity while preserving a strict management allowlist.",
      space_after=12)

    heading_2("1.2 Organization profile")
    p("The organizational context, collaborative framework, and industry alignment of this project are anchored by Mirective, which is officially recognized in the project approval documentation as the external industry partner and approving entity.",
      space_after=10)

    bullet("According to official documentation, Mirective operates under the tagline “Innovation • Technology • Digital Solutions”, focusing on cybersecurity research, intelligent automation, and applied artificial intelligence.",
           bold_prefix="• Corporate Philosophy: ")
    bullet("The organization maintains its operational base in Malappuram, Kerala, India, while maintaining a flexible, global-remote technological research orientation.",
           bold_prefix="• Geographical Presence: ")
    bullet("The corporate identity, documentation portal, and technology platform are hosted online at mirective.in.",
           bold_prefix="• Digital Identity & Touchpoints: ")
    bullet("The documentation identifies Sreeram R Menon as the Founder & CEO of Mirective, providing industry oversight, architectural review, and formal project approval governance.",
           bold_prefix="• Executive Leadership: ")

    p("Adherence to Evidentiary Boundaries", bold=True, size=13, space_after=6)
    p("To maintain strict academic integrity, empirical precision, and research transparency within this report, all organizational disclosures and technical parameters are strictly restricted to the verified approval framework (MRV-PA-002148) and the reproducible codebase in the NeuraShield repository. In compliance with research standards, no unverified third-party claims, speculative performance figures, or ungrounded commercial certifications are introduced.",
      space_after=10)

    p("Strategic Relevance to Cybersecurity and Digital Forensics", bold=True, size=13, space_after=6)
    p("The project approval documentation highlights the critical alignment of NeuraShield with modern high-demand domains in computer systems security:",
      space_after=6)

    bullet("Detects volumetric denial-of-service (SYN Flood, UDP Flood, ICMP Flood), distributed reconnaissance (Port Scan), and authentication attacks at the gateway before internal systems are compromised.",
           bold_prefix="• Perimeter Threat Interception: ")
    bullet("Correlates asymmetric forward/reverse byte ratios to identify unauthorized data transfer and covert exfiltration channels in real time.",
           bold_prefix="• Data Exfiltration Detection: ")
    bullet("Eliminates response lag by automatically applying kernel-level iptables rules to drop malicious ingress and forward packets without manual operator intervention.",
           bold_prefix="• Automated Incident Containment: ")
    bullet("Captures targeted PCAP slices for every incident and maintains an immutable linear SHA-256 hash ledger, ensuring complete chain-of-custody validity for legal and forensic audits.",
           bold_prefix="• Cryptographic Chain of Custody: ")
    bullet("Offers a responsive, unified web dashboard with live flow visualization, active quarantine management, and automated PDF incident reports.",
           bold_prefix="• SOC Analyst Triage Optimization: ")
    bullet("Provides cybersecurity students, forensic researchers, and network engineers with a fully documented, inspectable codebase demonstrating the entire security lifecycle from capture to mitigation.",
           bold_prefix="• Educational and Practical Training: ")

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 2: SYSTEM STUDY AND ANALYSIS
    # =========================================================================
    heading_1("2. SYSTEM STUDY AND ANALYSIS")

    p("The system study phase serves as the critical analytical foundation of this research, establishing a deep, structured understanding of how network intrusion detection, perimeter firewall prevention, and digital forensic investigations are traditionally conducted in modern enterprise environments. Before engineering an integrated, low-cost solution, it is vital to rigorously examine the contemporary operational landscape, evaluate the technical capabilities and inherent limitations of existing open-source and commercial tools, and articulate the definitive requirements necessary to build an integrated, automated digital forensics platform.",
      space_after=10)

    p("In traditional Security Operations Center (SOC) workflows, monitoring network perimeter traffic requires deploying multiple disconnected tools: a packet sniffer for capture, a signature-based engine for alerting, manual firewall scripts for containment, a separate SIEM for event logging, and external forensic toolkits for post-mortem PCAP analysis. This severe tool fragmentation forces security analysts to constantly context-switch across disparate user interfaces, leading to significant incident response delays, analyst fatigue, and fragmented evidence trails. This section analyzes legacy solutions and contrasts them with the integrated architecture of NeuraShield.",
      space_after=10)

    heading_2("2.1 Existing System")
    p("A comprehensive comparative study was conducted evaluating five prominent industry and open-source network monitoring and security platforms: Snort, Suricata, Zeek (formerly Bro), Wazuh/OSSEC, and pfSense/OPNsense. While these platforms offer substantial capabilities in isolated domains, each exhibits specific systemic limitations when deployed as a low-cost, unified gateway IDS/IPS with integrated forensic custody.",
      space_after=10)

    # Comparison Table
    tbl_existing = doc.add_table(rows=6, cols=3)
    tbl_existing.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_existing, color="333333", sz="4", val="single")

    headers_ext = ["Tool / Platform", "Main Use & Core Focus", "Limitation for Low-Cost Gateway Forensics"]
    for i, h in enumerate(headers_ext):
        cell = tbl_existing.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(255, 255, 255)

    ext_data = [
        ("Snort (Cisco)", "Signature-based deep packet inspection and network intrusion detection.",
         "High CPU/memory footprint; complex custom rule syntax; lacks native integrated machine learning; stateless alerting without tamper-evident forensic ledger."),
        ("Suricata (OISF)", "Multi-threaded deep packet inspection with Lua scripting and Eve JSON logging.",
         "Requires heavy hardware specifications; complex configuration; lacks built-in automated host quarantine without external orchestration scripts; no native evidence chain of custody."),
        ("Zeek (formerly Bro)", "Network security monitoring and protocol metadata extraction.",
         "Passive analysis only; does not provide active inline prevention (IPS); steep domain-specific scripting language curve; requires separate tools for firewall containment."),
        ("Wazuh / OSSEC", "Host-based intrusion detection (HIDS) and log correlation SIEM.",
         "Primarily host and endpoint-centric; limited raw multi-NIC gateway packet flow capture; requires heavy multi-node cluster deployment (Elasticsearch/OpenSearch)."),
        ("pfSense / OPNsense", "Stateful packet filtering firewall and gateway routing platform.",
         "Requires dedicated PC hardware or specialized appliance installation; IDS/IPS requires complex heavy third-party plugins; lacks integrated machine learning and automated forensic PDF reporting.")
    ]

    for row_idx, data in enumerate(ext_data):
        row = tbl_existing.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=100, bottom=100, left=120, right=120)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            if col_idx == 0:
                run.font.bold = True

    p("", space_after=12)

    heading_3("2.1.1 Drawbacks of Existing System")
    bullet("Legacy deep packet inspection engines rely on exhaustive signature databases containing tens of thousands of rules, requiring massive RAM and high-end processors, making them impractical for low-cost gateway devices.",
           bold_prefix="• Excessive Resource Overhead: ")
    bullet("Traditional workflows require deploying separate tools for sniffing, alerting, firewalling, and forensic log correlation, creating severe operational friction and human error.",
           bold_prefix="• Analytical Workflow Fragmentation: ")
    bullet("Most standalone IDS tools only log alerts to static text files; they do not automatically execute verified kernel-level firewall blocks, allowing attackers to continue malicious traffic.",
           bold_prefix="• Absence of Closed-Loop Prevention: ")
    bullet("Pure signature-matching tools fail to identify zero-day anomalies, polymorphic attacks, or novel behavioral patterns that do not match exact byte patterns.",
           bold_prefix="• Static Signature Rigidity: ")
    bullet("Legacy network security tools store unhashed text logs in syslog or flat files that can be tampered with or modified by an adversary who achieves root access on the logging server.",
           bold_prefix="• Vulnerable Evidence Trails: ")
    bullet("High false-positive rates from overly broad signature sets overwhelm analysts with alert fatigue, causing genuine high-severity incidents to be overlooked.",
           bold_prefix="• Alert Fatigue and High False-Positive Rates: ")
    bullet("Tools like Snort and Zeek lack native executive and forensic reporting engines, requiring manual export, manual formatting, and third-party document creation.",
           bold_prefix="• Lack of Automated Executive Reporting: ")

    p("", space_after=10)

    heading_2("2.2 Proposed System")
    p("The proposed system, NeuraShield, is an integrated, low-cost AI-powered IDS/IPS and automated incident response platform. It unifies raw packet capture, bounded queuing, bidirectional flow aggregation, heuristic rule detection, supervised machine learning, Netfilter firewall enforcement, cryptographic evidence preservation, and web-based SOC operations into a coherent, single-process gateway platform.",
      space_after=10)

    p("The architecture uses modern Python 3.14 with Scapy for efficient metadata extraction, FastAPI for high-throughput asynchronous REST services, SQLite with Write-Ahead Logging (WAL) for persistent local telemetry, and standard Linux iptables for instant kernel-level packet filtering. The web dashboard provides real-time telemetry, live conversational flow tracking, active quarantine management, and one-click PDF incident report generation.",
      space_after=10)

    heading_3("2.2.1 Advantage of proposed system")
    bullet("Unifies monitoring, detection, prevention, evidence preservation, and reporting into a single coordinated pipeline, eliminating tool sprawl.",
           bold_prefix="• End-to-End Security Lifecycle: ")
    bullet("Designed to operate reliably on modest, commodity x86 hardware (2 CPU cores, 4 GB RAM) without requiring specialized hardware accelerators.",
           bold_prefix="• Affordable, Low-Cost Gateway Architecture: ")
    bullet("Combines fast, deterministic signature rules with machine-learning models (Random Forest and XGBoost) for resilient behavioral anomaly classification.",
           bold_prefix="• Dual-Engine Threat Detection: ")
    bullet("Strictly bounds memory queues to 10,000 packets and enforces a 50 ms deduplication window, preventing queue saturation and memory exhaustion under packet floods.",
           bold_prefix="• Bounded Resource Consumption: ")
    bullet("Creates an isolated `NEURASHIELD_QUARANTINE` Netfilter chain, enforces automated quarantine with timeout auto-release, and safeguards management addresses.",
           bold_prefix="• Safe, Owned Netfilter Prevention: ")
    bullet("Extracts bounded PCAP slices per incident and computes a linear SHA-256 hash chain with genesis anchoring, ensuring tamper-evident chain of custody.",
           bold_prefix="• Tamper-Evident Forensic Custody: ")
    bullet("Generates publication-quality, court-ready PDF incident reports via ReportLab containing cryptographic hashes, packet metrics, and full timeline logs.",
           bold_prefix="• Automated Forensic Documentation: ")
    bullet("Offers a responsive SOC dashboard featuring real-time health telemetry, live 5-tuple conversations, active quarantine controls, and CSV export.",
           bold_prefix="• Intuitive Operations Console: ")
    bullet("Comprehensive automated test suite featuring 120 passing tests and safe offline packet replays without generating live attack traffic.",
           bold_prefix="• Rigorous Empirical Verification: ")

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 3: SYSTEM SPECIFICATION
    # =========================================================================
    heading_1("3. SYSTEM SPECIFICATION")

    p("The system specification phase defines the operational parameters, computational resources, and software environments required to successfully develop, deploy, and execute the NeuraShield platform. Establishing a well-defined specification framework ensures that the application operates with optimal performance, deterministic stability, and high security during continuous gateway operations.",
      space_after=10)

    p("Defining these technical specifications bridges the gap between theoretical architecture and physical deployment, guaranteeing cross-platform compatibility across standard Linux server environments. This section provides a comprehensive breakdown of the software ecosystem and hardware infrastructure necessary to support NeuraShield's multi-layered architecture.",
      space_after=10)

    heading_2("3.1 Software Specifications")
    p("The software architecture of NeuraShield is built upon a decoupled, modular software stack designed for high throughput, absolute memory safety, and seamless Linux system integration. Each software component plays a specific role in maintaining data integrity, processing complex detection algorithms, and securing user interactions.",
      space_after=10)

    # Software Specs Table
    tbl_sw = doc.add_table(rows=11, cols=3)
    tbl_sw.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_sw, color="333333", sz="4", val="single")

    headers_sw = ["Technology / Component", "Primary Operational Function", "Technical Description & Role"]
    for i, h in enumerate(headers_sw):
        cell = tbl_sw.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(255, 255, 255)

    sw_data = [
        ("Python 3.14 (Linux)", "Core Runtime Environment", "Executes the main gateway process, background worker threads, detection engines, and API service."),
        ("Scapy Framework", "Packet Capture & Parsing", "Interfaces directly with raw Linux network sockets to capture and decode IPv4/TCP/UDP/ICMP metadata."),
        ("FastAPI & Uvicorn", "Asynchronous Operations API", "High-performance REST API backend exposing endpoints for status, flows, incidents, and admin actions."),
        ("Linux Netfilter (iptables)", "Active Firewall Enforcement", "Kernel-level packet filtering enforcing temporary and permanent IP quarantine in INPUT/FORWARD chains."),
        ("SQLite 3 with WAL", "Persistent Local Database", "Thread-safe relational storage for incidents, evidence records, traffic stats, and quarantine audit logs."),
        ("Scikit-Learn & XGBoost", "Machine Learning Analytics", "Supervised binary classification models (Random Forest and XGBoost) and Isolation Forest baseline detector."),
        ("ReportLab Toolkit", "Forensic Document Generation", "Generates structured, tamper-evident PDF incident reports containing cryptographic hashes and telemetry."),
        ("HTML5, CSS3, JavaScript", "SOC Presentation Dashboard", "Responsive web dashboard with real-time polling, flow tables, quarantine controls, and visual metric cards."),
        ("Python Hashlib", "Cryptographic Integrity", "Computes SHA-256 digests for PCAP files and maintains the linear tamper-evident evidence ledger."),
        ("Git & GitHub", "Version Control & SCM", "Maintains distributed source code revisions, issue tracking, and collaborative branch workflows.")
    ]

    for row_idx, data in enumerate(sw_data):
        row = tbl_sw.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=100, bottom=100, left=120, right=120)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            if col_idx == 0:
                run.font.bold = True

    p("", space_after=12)

    heading_2("3.2 Hardware Specifications")
    p("The underlying hardware infrastructure must provide sufficient computational power, multi-queue memory allocation, and multi-interface network connectivity to ensure that the gateway remains responsive during continuous high-velocity network packet streams.",
      space_after=10)

    # Hardware Specs Table
    tbl_hw = doc.add_table(rows=7, cols=4)
    tbl_hw.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_hw, color="333333", sz="4", val="single")

    headers_hw = ["Hardware Resource", "Minimum Specification", "Recommended Specification", "Operational Purpose"]
    for i, h in enumerate(headers_hw):
        cell = tbl_hw.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(10.5)
        run.font.color.rgb = RGBColor(255, 255, 255)

    hw_data = [
        ("Processor (CPU)", "2 Logical Cores (x86_64)", "4+ Logical Cores (Intel Core i5 / AMD Ryzen)", "Executes packet sniffer, queue workers, ML inference, and API."),
        ("Memory (RAM)", "4 GB RAM", "8 GB to 16 GB DDR4/DDR5", "Supports bounded packet queues, flow tables, ML models, and SQLite."),
        ("Storage (Disk)", "10 GB Free Disk Space", "20 GB+ Solid State Drive (SSD)", "Accommodates SQLite WAL databases, model artifacts, PCAP evidence, and PDFs."),
        ("Network Interfaces", "2 Dedicated Network NICs", "3 Physical or Virtual NICs (ens33, ens37, ens38)", "Provides multi-subnet gateway routing (WAN uplink and LAN subnets)."),
        ("Operating System", "Linux (Kernel 5.15+)", "Ubuntu 22.04 LTS / 24.04 LTS / Debian 12", "Native Linux kernel supporting Netfilter iptables and raw socket sniffing."),
        ("Firewall Subsystem", "Linux iptables Utility", "iptables v1.8+ with custom chain support", "Enforces kernel-level packet dropping and connection state tracking.")
    ]

    for row_idx, data in enumerate(hw_data):
        row = tbl_hw.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=100, bottom=100, left=100, right=100)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(9.5)
            if col_idx == 0:
                run.font.bold = True

    p("", space_after=12)

    heading_3("1. Processing Power and Core Computing")
    p("The multi-threaded execution model of NeuraShield relies on parallel worker threads to handle packet capture, flow aggregation, detection evaluation, and REST API dispatch concurrently. An Intel Core i5 or equivalent multi-core processor ensures that CPU saturation does not occur during bursty network traffic or simultaneous ML inference evaluations.",
      space_after=8)

    heading_3("2. Memory Allocation and Storage Capacity")
    p("Memory safety is enforced through strict bounded queues. The packet queue is fixed at a maximum capacity of 10,000 packets with an active deduplication cache. This design guarantees that even under sustained volumetric floods, RAM consumption remains strictly bounded within 150 MB to 300 MB, preventing out-of-memory kernel termination.",
      space_after=8)

    heading_3("3. Operating System Compatibility and Multi-NIC Gateway Topology")
    p("NeuraShield operates directly on Linux gateway kernels. In the verified testbed topology, the host router manages three network interfaces: `ens33` (External WAN / Upstream gateway at 10.1.1.101/24), `ens37` (Internal LAN-A at 10.10.10.1/24), and `ens38` (Internal LAN-B at 10.10.20.1/24). Linux IPv4 forwarding (`/proc/sys/net/ipv4/ip_forward`) is enabled to route traffic between subnets, allowing NeuraShield to monitor and filter cross-boundary traffic.",
      space_after=12)

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 4: SYSTEM DESIGN
    # =========================================================================
    heading_1("4. SYSTEM DESIGN")

    p("The system design phase translates functional requirements into a rigorous architectural blueprint for NeuraShield. It delineates how individual software components interact, how network telemetry flows across the pipeline from capture to mitigation, and how core subsystems cooperate to deliver deterministic, low-cost intrusion detection and digital forensic custody.",
      space_after=10)

    heading_2("4.1 System Architecture")
    p("The application follows a decoupled multi-layer gateway architecture that separates packet sniffing, analysis/detection, kernel mitigation, data persistence, and presentation. This design ensures high modularity, fault isolation, and low latency.",
      space_after=10)

    # Architecture Layers Table
    tbl_arch = doc.add_table(rows=6, cols=3)
    tbl_arch.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_arch, color="333333", sz="4", val="single")

    headers_arch = ["Architecture Layer", "Underlying Technology", "Core Operational Responsibility"]
    for i, h in enumerate(headers_arch):
        cell = tbl_arch.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(255, 255, 255)

    arch_data = [
        ("Presentation Layer", "HTML5, CSS3, JavaScript, Chart.js", "Web SOC dashboard: Command Center, live flow viewer, quarantine manager, and evidence downloads."),
        ("API & Gateway Layer", "FastAPI, Uvicorn, REST Endpoints", "Asynchronous operations API handling admin authentication (`X-API-Key`), telemetry feeds, and report downloads."),
        ("Detection & ML Layer", "Scikit-Learn, XGBoost, Rule Engine", "Dual-engine threat classification combining 12 deterministic rules with supervised ML models and Isolation Forest."),
        ("Enforcement Layer", "Linux Netfilter (iptables)", "Injects and manages owned DROP rules in `NEURASHIELD_QUARANTINE` with automatic timeout unblocking."),
        ("Forensics & Data Layer", "SQLite WAL, Scapy PCAP, SHA-256", "Stores incident telemetry, carves bounded PCAP slices, and appends the tamper-evident linear hash ledger.")
    ]

    for row_idx, data in enumerate(arch_data):
        row = tbl_arch.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=100, bottom=100, left=120, right=120)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            if col_idx == 0:
                run.font.bold = True

    p("", space_after=12)

    p("Architecture Flow: Network Traffic → Scapy Raw Sniffer (ens33/ens37/ens38) → Bounded Queue (10k pkts) → Bidirectional 5-Tuple Flow Aggregator → Parallel Detection (Rules + ML Ensemble) → Threat Decision Engine → Privileged Netfilter iptables Containment → Bounded PCAP Carving → SHA-256 Linear Ledger → SQLite WAL → FastAPI REST Endpoints → Web SOC Console.",
      italic=True, space_after=12)

    # Modules Table
    tbl_mod = doc.add_table(rows=12, cols=2)
    tbl_mod.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_mod, color="333333", sz="4", val="single")

    for i, h in enumerate(["Core Python Module", "Specific Functional Responsibility"]):
        cell = tbl_mod.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(255, 255, 255)

    mod_data = [
        ("capture.py", "Performs multi-interface discovery, IP address detection, raw socket sniffing, and packet metadata filtering."),
        ("queue_manager.py", "Manages the thread-safe bounded packet queue, 50 ms deduplication cache, worker lifecycles, and dispatching."),
        ("flow_aggregator.py", "Maintains bidirectional 5-tuple conversations, sliding time windows (5s), and extracts 12 statistical flow features."),
        ("rule_detector.py", "Executes deterministic signature logic (R001 to R012), threshold verifications, and alert cooldown suppression."),
        ("ml_detector.py", "Performs supervised ML inference (Random Forest + XGBoost), baseline Isolation Forest checks, and behavioral labeling."),
        ("ips_engine.py", "Manages owned `NEURASHIELD_QUARANTINE` iptables rules, temporary blocks, rate limiting, and safe restart recovery."),
        ("database.py", "Coordinates SQLite connections with WAL mode, schema migrations, incident records, traffic stats, and evidence indexing."),
        ("forensics.py", "Extracts and saves bounded PCAP packet slices for confirmed security incidents into the protected evidence repository."),
        ("integrity.py", "Computes SHA-256 cryptographic digests, builds the linear tamper-evident ledger, and verifies historical chain validity."),
        ("report_generator.py", "Renders formal, publication-ready PDF forensic incident reports using ReportLab with embedded hashes and timelines."),
        ("api.py & static/", "Exposes authenticated FastAPI REST endpoints and delivers the responsive dark-themed Security Operations Console.")
    ]

    for row_idx, data in enumerate(mod_data):
        row = tbl_mod.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=80, bottom=80, left=120, right=120)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            if col_idx == 0:
                run.font.bold = True

    p("", space_after=12)

    heading_2("4.2 Data Flow Diagram (DFD)")
    p("The Data Flow Diagram illustrates how information traverses the NeuraShield pipeline from raw packet capture to automated mitigation and forensic report export. The pipeline progresses through three synchronized phases:",
      space_after=8)

    bullet("Traffic crossing WAN/LAN interfaces is captured via Scapy raw sockets, stripped of heavy payload data, and validated. Packets pass through a 50 ms deduplication window and are placed into the bounded thread-safe queue.",
           bold_prefix="1. Ingestion & Queuing Phase: ")
    bullet("Worker threads dequeue packets and update conversational 5-tuple flows. Every 5 seconds, statistical features are fed concurrently into the Rule Engine and Machine Learning Ensemble. The Threat Decision Engine arbitrates the results.",
           bold_prefix="2. Core Analysis & Scoring Phase: ")
    bullet("When a threat is confirmed, the IPS Engine injects Netfilter DROP rules. Concurrently, the Forensics Module slices the relevant PCAP packets, calculates SHA-256 digests, appends the linear ledger, and notifies the SOC console.",
           bold_prefix="3. Containment & Forensics Phase: ")

    p("", space_after=6)

    # Insert DFD Diagram Image
    dfd_img_path = REPORTS_DIR / "neurashield_dfd.png"
    if dfd_img_path.exists():
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_before = Pt(8)
        p_img.paragraph_format.space_after = Pt(8)
        p_img.add_run().add_picture(str(dfd_img_path), width=Inches(6.2))
        p("Figure 4.1: NeuraShield Data Flow Diagram and Processing Pipeline",
          align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=10, italic=True, space_after=12)

    heading_2("4.3 System Flow Diagram")
    p("The operational lifecycle of a network packet within NeuraShield follows a deterministic 7-stage state machine from capture to final forensic sealing and telemetry visualization:",
      space_after=8)

    bullet("Auto-discovers network interfaces (`ens33`, `ens37`, `ens38`), initializes SQLite WAL database schema, loads pre-trained machine learning model artifacts, and reconciles existing iptables quarantine chains.",
           bold_prefix="• Step 1: Gateway Initialization & Interface Auto-Discovery: ")
    bullet("Sniffs packets in real time; extracts transport 5-tuples and flags; verifies the 50 ms deduplication cache; enqueues packets into the bounded buffer.",
           bold_prefix="• Step 2: Packet Capture & Deduplication: ")
    bullet("Maintains bidirectional flow states and computes 12 rolling behavioral metrics (rates, durations, TCP flag counts, port distribution).",
           bold_prefix="• Step 3: Rolling Flow Aggregation: ")
    bullet("Evaluates deterministic rules (R001 - R012) and executes machine learning inference (Random Forest + XGBoost + Isolation Forest).",
           bold_prefix="• Step 4: Parallel Threat Detection: ")
    bullet("Combines rule and ML signals; checks management allowlist; checks alert cooldowns; determines final action (MONITOR vs QUARANTINE).",
           bold_prefix="• Step 5: Threat Decision & Action Arbitration: ")
    bullet("In IPS mode, injects custom DROP rules in `NEURASHIELD_QUARANTINE` for INPUT and FORWARD chains; schedules auto-unblock timers.",
           bold_prefix="• Step 6: Active Netfilter Containment: ")
    bullet("Extracts bounded incident PCAP; computes SHA-256 digest; links to previous chain hash in the ledger; broadcasts telemetry to the SOC console; generates ReportLab PDF.",
           bold_prefix="• Step 7: Forensic Sealing & Telemetry Dispatch: ")

    p("", space_after=6)

    # Insert System Flow Diagram Image
    sf_img_path = REPORTS_DIR / "neurashield_system_flow.png"
    if sf_img_path.exists():
        p_img2 = doc.add_paragraph()
        p_img2.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img2.paragraph_format.space_before = Pt(8)
        p_img2.paragraph_format.space_after = Pt(8)
        p_img2.add_run().add_picture(str(sf_img_path), width=Inches(5.5))
        p("Figure 4.2: NeuraShield System Operational Flow Diagram",
          align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=10, italic=True, space_after=12)

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 5: SYSTEM TESTING AND IMPLEMENTATION
    # =========================================================================
    heading_1("5. SYSTEM TESTING AND IMPLEMENTATION")

    p("The system testing and implementation phase represents the final operational stage where the conceptual designs and coded components of NeuraShield are rigorously validated, benchmarked, and deployed into a live Linux gateway environment. This phase ensures that all functional requirements—ranging from raw socket packet sniffing and flow aggregation to machine learning inference, iptables prevention, and cryptographic evidence hashing—operate with deterministic reliability, memory safety, and high precision.",
      space_after=10)

    heading_2("5.1 System Testing")
    p("System testing is a comprehensive quality assurance process designed to evaluate the software against its functional and non-functional specifications. The primary objective is to verify runtime stability under packet floods, eliminate race conditions, validate iptables rule rollback mechanisms, prevent unauthorized API access, and confirm the cryptographic integrity of the forensic ledger. The application undergoes multi-layered verification across isolated environments.",
      space_after=10)

    heading_3("5.1.1 Testing Methodologies")
    bullet("Verifies individual helper functions and modules in isolation, including regex parsers, 5-tuple hash algorithms, feature normalization formulas, and database CRUD transactions.",
           bold_prefix="• Unit Testing: ")
    bullet("Validates synchronous and asynchronous communication between the Scapy capture engine, queue manager, detection modules, and FastAPI endpoints.",
           bold_prefix="• Integration Testing: ")
    bullet("Uses a stateful mocked Netfilter firewall harness to verify rule injection, duplicate suppression, expiration timing, restart recovery, and complete rule rollback without modifying host firewall rules.",
           bold_prefix="• IPS Enforcement & Firewall Safety Testing: ")
    bullet("Tests SHA-256 calculation against known file digests, verifies that PCAP files cannot be replaced with text stubs, and validates linear hash chain traversal across thousands of records.",
           bold_prefix="• Forensics & Cryptographic Integrity Testing: ")
    bullet("Tests the `X-API-Key` administrative authentication middleware, validates endpoint rejection of unauthorized requests (401 Unauthorized), tests for path traversal vulnerabilities in report downloads, and prevents CSV formula injection.",
           bold_prefix="• Security & API Hardening Testing: ")
    bullet("Evaluates the web dashboard usability, responsive dark-mode styling, real-time telemetry polling, manual IP quarantine forms, CSV export, and PDF report downloads.",
           bold_prefix="• User Acceptance Testing (UAT): ")

    p("", space_after=10)

    heading_2("5.2 Implementation")
    p("The implementation phase translates architectural specifications into a live, single-process Linux gateway deployment. In the verified deployment environment, the entire pipeline is coordinated through Python 3.14 on Linux with native Netfilter integration.",
      space_after=10)

    # Verification Results Table
    tbl_test = doc.add_table(rows=8, cols=3)
    tbl_test.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl_test, color="333333", sz="4", val="single")

    headers_test = ["Verification Test Suite", "Empirical Test Result", "Operational Verification Status"]
    for i, h in enumerate(headers_test):
        cell = tbl_test.rows[0].cells[i]
        set_cell_margins(cell, top=140, bottom=140, left=150, right=150)
        set_cell_shading(cell, "1F4E79")
        p_c = cell.paragraphs[0]
        p_c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p_c.add_run(h)
        run.font.name = "Times New Roman"
        run.font.bold = True
        run.font.size = Pt(11)
        run.font.color.rgb = RGBColor(255, 255, 255)

    test_data = [
        ("Comprehensive Automated Test Suite", "120 unit, integration, and security tests PASSED (0 failures)", "VERIFIED / PRODUCTION READY"),
        ("Safe Offline Packet Replay", "195 Scapy packets replayed across 5 attack categories; 0 errors", "VERIFIED / OFFLINE RECEIPT"),
        ("Incident Forensic Evidence Generation", "11 incidents carved; PCAP and PDF downloads verified", "VERIFIED / VALID EVIDENCE CHAIN"),
        ("Firewall Safety & Rollback Harness", "Mocked stateful iptables passed; zero unauthorized rules installed", "VERIFIED / SAFE ENFORCEMENT"),
        ("Dependency Health & Ecosystem Check", "`pip check` reports all packages compatible; zero conflicts", "VERIFIED / CLEAN ENVIRONMENT"),
        ("Frontend JavaScript Syntax Check", "`node --check static/app.js` passed with zero syntax errors", "VERIFIED / CLEAN SYNTAX"),
        ("FastAPI Endpoint Launch & Health Check", "`/api/status` returns ACTIVE; authenticated admin routes pass", "VERIFIED / LIVE OPERATIONAL")
    ]

    for row_idx, data in enumerate(test_data):
        row = tbl_test.rows[row_idx + 1]
        bg_col = "F2F5F9" if row_idx % 2 == 0 else "FFFFFF"
        for col_idx, text in enumerate(data):
            cell = row.cells[col_idx]
            set_cell_margins(cell, top=90, bottom=90, left=120, right=120)
            set_cell_shading(cell, bg_col)
            p_c = cell.paragraphs[0]
            p_c.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p_c.paragraph_format.line_spacing = 1.15
            p_c.paragraph_format.space_after = Pt(2)
            run = p_c.add_run(text)
            run.font.name = "Times New Roman"
            run.font.size = Pt(10)
            if col_idx == 0:
                run.font.bold = True
            elif col_idx == 2:
                run.font.bold = True
                run.font.color.rgb = RGBColor(0, 120, 50)

    p("", space_after=12)

    heading_3("1. Environment Configuration and Prerequisites")
    p("The deployment runs on Python 3.14 inside a pinned virtual environment (`.venv`). Linux networking prerequisites include enabling IPv4 packet forwarding (`sysctl -w net.ipv4.ip_forward=1`), ensuring the `iptables` binary is available in the system PATH, and configuring gateway routing tables across all monitored network adapters (`ens33`, `ens37`, `ens38`).",
      space_after=8)

    heading_3("2. Gateway Launch and Operational Execution")
    p("NeuraShield is executed through a single-process launcher that binds to the local loopback interface by default. To initiate monitor-only IDS mode:",
      space_after=4)
    p("    sudo .venv/bin/python run.py --port 8080", italic=True, space_after=6)
    p("To launch in privileged IPS mode with active Netfilter quarantine and an explicit management allowlist:",
      space_after=4)
    p("    sudo .venv/bin/python run.py --ips --port 8080 --management-allowlist 10.1.1.1/32", italic=True, space_after=8)
    p("The launcher securely prompts for the private administrator API key directly in the terminal memory without writing secrets to shell history or command arguments.",
      space_after=8)

    heading_3("3. Current Dashboard and Incident Report Interface")
    p("The web Security Operations Console provides real-time visibility through five dedicated tabs: Command Center (high-level telemetry, packet/flow rates, and CPU/memory gauges), Live Traffic (active bidirectional 5-tuple conversations and packet counters), Incidents Log (chronological threat alerts with severity badges and mitigation records), Firewall & Rules (active iptables quarantines, manual IP blocking forms, and timeout countdowns), and Forensics Vault (evidence PCAP downloads and SHA-256 chain verification). Every confirmed incident allows operators to download a structured, publication-ready PDF report.",
      space_after=12)

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 6: CONCLUSION
    # =========================================================================
    heading_1("6. CONCLUSION")

    p("NeuraShield demonstrates that enterprise-grade network perimeter defense, automated active containment, and forensic-grade chain of custody can be realized affordably on commodity Linux hardware using open-source technologies. The platform successfully bridges the divide between costly, inaccessible proprietary security appliances and passive, academic packet analyzers by establishing a closed-loop security workflow from live packet ingestion to verified Netfilter containment and court-ready PDF documentation.",
      space_after=10)

    p("The project's key architectural achievements include:", bold=True, space_after=6)
    bullet("Maintains a fixed in-memory buffer limit of 10,000 packets and an active 50 ms deduplication cache, guaranteeing deterministic execution without memory leaks or buffer bloat under network saturation.",
           bold_prefix="• Bounded Resource Execution: ")
    bullet("Combines explainable deterministic heuristic rules with supervised machine-learning models (Random Forest and XGBoost) trained on the NSL-KDD benchmark, maximizing detection breadth while preserving transparent reasoning.",
           bold_prefix="• Dual-Engine Threat Detection: ")
    bullet("Replaces destructive global firewall wipes with an owned, isolated custom Netfilter chain (`NEURASHIELD_QUARANTINE`) featuring automatic timeout unblocking, stateful restart recovery, and management address protection.",
           bold_prefix="• Verified Kernel-Level Containment: ")
    bullet("Slices targeted PCAP packets for confirmed incidents, calculates cryptographic SHA-256 digests, and links each event into a linear tamper-evident ledger, ensuring evidentiary integrity.",
           bold_prefix="• Immutable Forensic Chain of Custody: ")
    bullet("Provides security operators with a responsive, dark-themed operations dashboard and one-click ReportLab PDF forensic exports.",
           bold_prefix="• Unified Operations Console: ")

    p("The empirical validation—comprising 120 automated test cases passing with zero failures and safe offline packet replays—confirms that NeuraShield provides a reliable, robust, and research-grade cybersecurity platform ready for real-world academic, research, and SMB perimeter defense deployments.",
      space_after=12)

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 7: FUTURE ENHANCEMENTS
    # =========================================================================
    heading_1("7. FUTURE ENHANCEMENTS")

    p("To build upon the application's robust framework and counter evolving cyber threats, several strategic technical enhancements are proposed for future releases:",
      space_after=10)

    bullet("Extend the binary machine-learning classifier into a multi-class deep neural network trained and evaluated on contemporary, licensed network-flow datasets (such as CIC-IDS2018 or UNSW-NB15) with reproducible precision-recall metrics.",
           bold_prefix="• Multi-Class Flow ML Dataset Training: ")

    bullet("Integrate an external distributed ledger or public cryptographic timestamping authority (such as OpenTimestamps or RFC 3161 TSA) to externally anchor the linear SHA-256 chain tip, preventing retroactive history rewriting even if the underlying database host is fully compromised.",
           bold_prefix="• Distributed Ledger External Anchoring: ")

    bullet("Transition the packet capture ingestion layer from Scapy user-space raw sockets to kernel-level eBPF (Extended Berkeley Packet Filter) or XDP (eXpress Data Path), enabling zero-copy packet inspection and multi-gigabit throughput at wire speed.",
           bold_prefix="• Kernel-Bypass Packet Ingestion (eBPF / XDP): ")

    bullet("Implement automated Let's Encrypt TLS reverse-proxy automation (via Caddy or Nginx) alongside multi-user Role-Based Access Control (RBAC) with JWT session tokens, supporting tiered analyst and administrator privileges.",
           bold_prefix="• Automated TLS Reverse-Proxy & Multi-User RBAC: ")

    bullet("Expand all flow tracking, rule thresholds, and iptables containment mechanisms to provide full native IPv6 dual-stack support (via `ip6tables` / `nftables`) while preserving strict link-local and loopback management protections.",
           bold_prefix="• IPv6 Dual-Stack Support & STIX/TAXII Integration: ")

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 8: BIBLIOGRAPHY
    # =========================================================================
    heading_1("8. BIBLIOGRAPHY")

    bib_items = [
        "[1] J. Postel, Ed., \"Internet Protocol - DARPA Internet Program Protocol Specification,\" IETF RFC 791, Sep. 1981.",
        "[2] J. Postel, Ed., \"Transmission Control Protocol - DARPA Internet Program Protocol Specification,\" IETF RFC 793, Sep. 1981.",
        "[3] K. Scarfone and P. Hoffman, \"Guide to Intrusion Detection and Prevention Systems (IDPS),\" National Institute of Standards and Technology (NIST), Special Publication (SP) 800-94 Rev. 1, Feb. 2012.",
        "[4] P. Cichonski, T. Millar, T. Grance, and K. Scarfone, \"Computer Security Incident Handling Guide,\" National Institute of Standards and Technology (NIST), Special Publication (SP) 800-61 Rev. 2, Aug. 2012.",
        "[5] K. Kent, S. Chevalier, T. Grance, and H. Dang, \"Guide to Integrating Forensic Techniques into Incident Response,\" National Institute of Standards and Technology (NIST), Special Publication (SP) 800-86, Aug. 2006.",
        "[6] MITRE Corporation, \"MITRE ATT&CK: Enterprise Techniques and Tactics Matrix,\" [Online]. Available: https://attack.mitre.org/",
        "[7] The Netfilter Project, \"iptables(8) - Linux Administration Manual & Packet Filtering Framework,\" Netfilter Core Team. [Online]. Available: https://netfilter.org/documentation/",
        "[8] P. Biondi and Scapy Community, \"Scapy: Interactive Packet Manipulation Program and Library Documentation,\" [Online]. Available: https://scapy.readthedocs.io/",
        "[9] S. Ramírez, \"FastAPI: Modern, Fast Web Framework for Building APIs with Python,\" [Online]. Available: https://fastapi.tiangolo.com/",
        "[10] D. R. Hipp et al., \"SQLite Write-Ahead Logging (WAL) Architecture and Design,\" SQLite Development Team. [Online]. Available: https://www.sqlite.org/wal.html",
        "[11] F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" Journal of Machine Learning Research (JMLR), vol. 12, pp. 2825-2830, 2011.",
        "[12] T. Chen and C. Guestrin, \"XGBoost: A Scalable Tree Boosting System,\" in Proc. ACM SIGKDD Int. Conf. on Knowledge Discovery and Data Mining (KDD), pp. 785-794, 2016.",
        "[13] OWASP Foundation, \"OWASP Application Security Verification Standard (ASVS) Version 4.0,\" OWASP Foundation, 2021. [Online]. Available: https://owasp.org/www-project-application-security-verification-standard/",
        "[14] Mirective, \"NeuraShield Collaborative Research Project Specification and Architecture Study,\" Internal Technical Document MRV-PA-002148, 2026."
    ]

    for item in bib_items:
        p(item, align=WD_ALIGN_PARAGRAPH.JUSTIFY, space_after=8, line_spacing=1.15)

    doc.add_page_break()

    # =========================================================================
    # CHAPTER 9: APPENDIX
    # =========================================================================
    heading_1("9. APPENDIX")

    heading_2("9.1 Project Approval Letter")
    p("The formal project approval letter issued by external collaborating partner Mirective (Malappuram, Kerala, India; Founder & CEO: Sreeram R Menon; Ref: MRV-PA-002148) is embedded below:",
      space_after=8)

    appr_path = REPORTS_DIR / "neurashield_approval_letter.png"
    if appr_path.exists():
        p_app = doc.add_paragraph()
        p_app.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_app.paragraph_format.space_before = Pt(6)
        p_app.paragraph_format.space_after = Pt(8)
        p_app.add_run().add_picture(str(appr_path), width=Inches(5.8))
        p("Figure 9.1: Mirective Formal Project Approval Letter (MRV-PA-002148)",
          align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=10, italic=True, space_after=12)

    doc.add_page_break()

    heading_2("9.2 Source Code and Workspace Structure")
    p("The complete NeuraShield platform repository is organized into modular Python engines, machine-learning serialized artifacts, isolated test harnesses, web presentation assets, and persistent evidence stores:",
      space_after=8)

    tree_text = (
        "NeuraShield/\n"
        "├── api.py                    # FastAPI operations API, auth, and telemetry routes\n"
        "├── capture.py                # Multi-interface discovery and Scapy packet capture\n"
        "├── queue_manager.py          # Bounded packet queue, deduplication, and worker lifecycle\n"
        "├── flow_aggregator.py        # Bidirectional 5-tuple flow aggregation and feature extraction\n"
        "├── rule_detector.py          # Deterministic signature rules (R001 to R012)\n"
        "├── ml_detector.py            # Supervised ML ensemble (RF + XGBoost) and behavioral guards\n"
        "├── self_learning.py          # Baseline anomaly detector and retraining safeguards\n"
        "├── ips_engine.py             # Owned Netfilter iptables containment, quarantine, and recovery\n"
        "├── database.py               # SQLite WAL database management and atomic migrations\n"
        "├── forensics.py              # Bounded incident PCAP file carving and evidence indexing\n"
        "├── integrity.py              # SHA-256 cryptographic digests and linear evidence ledger\n"
        "├── report_generator.py       # Automated ReportLab PDF forensic report engine\n"
        "├── notification_engine.py    # Telegram alert dispatch and notification throttling\n"
        "├── run.py                    # Single-process gateway launcher (IDS / IPS modes)\n"
        "├── smoke_test.py             # Safe offline packet replay and detection test harness\n"
        "├── run_comprehensive_tests.py# Automated test suite runner (120 test cases)\n"
        "├── models/                   # Serialized ML models, scalers, and NSL-KDD benchmark data\n"
        "├── evidence/                 # Protected forensic PCAP evidence repository\n"
        "├── reports/                  # Generated PDF reports and architectural diagrams\n"
        "├── static/                   # SOC Web Console (HTML5, CSS3, JavaScript, Chart.js)\n"
        "└── tests/                    # Isolated test suites for API, IPS, integrity, and pipeline\n"
    )

    p_tree = doc.add_paragraph()
    p_tree.paragraph_format.space_after = Pt(12)
    run_tree = p_tree.add_run(tree_text)
    run_tree.font.name = "Courier New"
    run_tree.font.size = Pt(9.5)

    heading_2("9.3 Operational Commands and Evidence Validation Rules")
    p("Key operational commands for verifying, testing, and deploying NeuraShield on a Linux gateway host:",
      space_after=6)

    ops_text = (
        "# 1. Environment Setup & Dependency Verification\n"
        "python3 -m venv .venv\n"
        ".venv/bin/python -m pip install -r requirements.txt\n"
        ".venv/bin/python -m pip check\n\n"
        "# 2. Comprehensive Automated Testing (120 Isolated Tests)\n"
        ".venv/bin/python run_comprehensive_tests.py\n\n"
        "# 3. Safe Offline Packet Replay Verification\n"
        ".venv/bin/python smoke_test.py --output reports/offline-replay-receipt\n\n"
        "# 4. Launch Gateway in Monitor-Only (IDS) Mode\n"
        "sudo .venv/bin/python run.py --port 8080\n\n"
        "# 5. Launch Gateway in Privileged Prevention (IPS) Mode\n"
        "sudo .venv/bin/python run.py --ips --port 8080 --management-allowlist 10.1.1.1/32\n"
    )

    p_ops = doc.add_paragraph()
    p_ops.paragraph_format.space_after = Pt(12)
    run_ops = p_ops.add_run(ops_text)
    run_ops.font.name = "Courier New"
    run_ops.font.size = Pt(9.5)

    doc.add_page_break()

    heading_2("9.4 Sample Dashboard Screens & Visual Evidence")
    p("The following real screen captures demonstrate the NeuraShield Security Operations Console during live gateway monitoring, active flow tracking, incident containment, and forensic evidence analysis:",
      space_after=8)

    # Embed available screenshots from Screenshots folder
    screenshots = [
        ("Screenshot From 2026-10-04 15-02-38.png", "Figure 9.2: NeuraShield Web Security Operations Console - Command Center & Health Telemetry"),
        ("Screenshot From 2026-09-20 15-32-56.png", "Figure 9.3: Live Network Flow Aggregator & 5-Tuple Conversational Tracking"),
        ("Screenshot From 2026-09-20 15-41-18.png", "Figure 9.4: Incident Detection Log, Threat Classifications & Forensic Evidence Records"),
        ("Screenshot From 2026-09-20 16-50-07.png", "Figure 9.5: Active Netfilter iptables Quarantine Controls & Firewall Rule Enforcement"),
    ]

    for fname, caption in screenshots:
        fpath = SCREENSHOTS_DIR / fname
        if fpath.exists():
            p_s = doc.add_paragraph()
            p_s.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p_s.paragraph_format.space_before = Pt(6)
            p_s.paragraph_format.space_after = Pt(4)
            p_s.add_run().add_picture(str(fpath), width=Inches(5.8))
            p(caption, align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=10, italic=True, space_after=12)

    # Save document
    doc.save(OUTPUT_FILE)
    print(f"[SUCCESS] NeuraShield Miniproject Report generated at: {OUTPUT_FILE}")

if __name__ == "__main__":
    create_document()
