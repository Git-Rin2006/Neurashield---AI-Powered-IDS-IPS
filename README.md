# 🛡️ NeuraShield
### AI-Powered Intrusion Detection & Prevention System (IDS/IPS)

**Intelligent Network Monitoring · Machine Learning · Automated Threat Response · Digital Forensics**

NeuraShield is an AI-assisted network security platform that monitors network traffic, detects suspicious activities using rule-based analysis and machine learning, and provides automated intrusion prevention and incident investigation capabilities.

Built with Python and open-source technologies, NeuraShield brings network monitoring, threat detection, incident response, forensic evidence preservation, and security visualization into one integrated platform.

---

## 📌 Project Overview

Traditional network security solutions can be expensive and difficult to deploy for smaller organizations, educational institutions, and research environments.

NeuraShield aims to provide a lightweight and modular alternative by integrating multiple cybersecurity capabilities into a unified system.

The platform follows a complete security workflow:

**Monitor → Analyze → Detect → Respond → Preserve Evidence → Investigate**

### 🎯 Key Objectives

- Monitor network traffic in real time.
- Identify malicious network behavior.
- Combine rule-based detection with machine learning.
- Prevent threats through firewall-based enforcement.
- Preserve forensic evidence for investigation.
- Verify evidence integrity using SHA-256 hashing.
- Provide centralized monitoring through a web dashboard.
- Generate structured incident reports.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 📡 Network Monitoring | Captures and analyzes network packets using Scapy. |
| 🔍 Intrusion Detection | Identifies suspicious traffic using deterministic security rules. |
| 🧠 ML-Based Detection | Uses trained machine learning models for network threat classification. |
| 🛡️ Intrusion Prevention | Supports IP blocking and temporary quarantine through Linux firewall rules. |
| 🔄 Flow Aggregation | Groups packets into bidirectional network flows and extracts behavioral features. |
| 🔬 Digital Forensics | Preserves incident information and relevant packet-capture evidence. |
| 🔐 Evidence Integrity | Uses SHA-256 hashes to detect evidence tampering. |
| 📊 Security Dashboard | Displays traffic statistics, threats, incidents, blocked hosts, and system status. |
| 📄 Report Generation | Generates structured PDF incident reports. |
| 🔔 Notifications | Provides an incident notification component. |
| 🗄️ Database Management | Stores incidents, evidence references, and security information using SQLite. |

---

## 🏗️ System Architecture

NeuraShield uses a modular architecture in which each component performs a specific security function.

```mermaid
flowchart TD
    A["Network Traffic"] --> B["Packet Capture Engine - Scapy"]
    B --> C["Bounded Packet Queue"]
    C --> D["Flow Aggregator"]
    D --> E["Feature Extraction"]

    E --> F["Detection Layer"]

    F --> G["Rule-Based Detection"]
    F --> H["Machine Learning Detection"]

    G --> I["Threat Decision Engine"]
    H --> I

    I --> J["Intrusion Prevention System"]
    I --> K["Incident Response"]

    J --> L["Firewall Enforcement"]
    K --> M["Digital Forensics"]
    M --> N["SHA-256 Integrity Verification"]

    N --> O["SQLite Database"]
    O --> P["FastAPI Backend"]

    P --> Q["Web Security Dashboard"]
    P --> R["PDF Report Generator"]
    P --> S["Notification Engine"]
```

### 🔄 Detection and Response Workflow

1. Network packets are captured from configured interfaces.
2. Captured packets enter a bounded processing queue.
3. Packets are grouped into bidirectional network flows.
4. Behavioral features are extracted from the flows.
5. Rule-based and machine learning detectors analyze the traffic.
6. The threat decision layer evaluates detection results.
7. The IPS can enforce configured firewall actions.
8. Incident information and forensic evidence are preserved.
9. SHA-256 hashes support evidence integrity verification.
10. The dashboard and reporting components expose security information.

---

## 🖥️ Dashboard Preview

The NeuraShield web dashboard provides a centralized interface for monitoring network activity and security events.

### Command Center

![NeuraShield Dashboard](docs/images/dashboard-overview.png)

*Overview of system health, packet statistics, active flows, threat events, and blocked hosts.*

### Live Network Traffic

![NeuraShield Live Traffic](docs/images/live-traffic.png)

*Monitor active network conversations and traffic statistics.*

### Incidents and Forensics

![NeuraShield Forensics](docs/images/forensics.png)

*Review security incidents and preserved forensic evidence.*

> Add your actual dashboard screenshots to `docs/images/` using the filenames above. These preview images are placeholders until the screenshots are committed.

---

## 🧰 Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Operating System | Ubuntu Linux |
| Packet Capture | Scapy |
| Backend API | FastAPI |
| Machine Learning | Scikit-learn, XGBoost |
| Data Processing | NumPy, Pandas |
| Model Serialization | Joblib |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Firewall Enforcement | iptables |
| Evidence Integrity | SHA-256, hashlib |
| Report Generation | ReportLab |
| Testing | Python test scripts, HTTPX |

---

## 📂 Project Structure

```text
NeuraShield/
│
├── api.py
├── run.py
│
├── capture.py
├── queue_manager.py
├── flow_aggregator.py
│
├── rule_detector.py
├── ml_detector.py
├── ips_engine.py
├── self_learning.py
│
├── database.py
├── forensics.py
├── integrity.py
├── notification_engine.py
├── report_generator.py
│
├── models/
│   ├── baseline_isolation_forest.joblib
│   ├── baseline_scaler.joblib
│   ├── ensemble_meta.joblib
│   ├── feature_columns.joblib
│   ├── label_encoders.joblib
│   ├── nids_rf_model.joblib
│   ├── nids_xgboost_model.joblib
│   └── scaler.joblib
│
├── static/
│   ├── app.js
│   ├── index.html
│   └── style.css
│
├── tests/
│   └── test_*.py
│
├── docs/
│   └── images/
│
├── requirements.txt
├── requirements.lock.txt
├── README.md
└── .gitignore
```

---

## ⚙️ Installation and Setup

### Prerequisites

- Ubuntu Linux or a compatible Linux distribution.
- Python 3.14 (the currently verified runtime for the pinned dependencies).
- Git.
- Administrative privileges for live packet capture and firewall enforcement.

### 1. Clone the Repository

```bash
git clone https://github.com/Git-Rin2006/Neurashield---AI-Powered-IDS-IPS.git

cd Neurashield---AI-Powered-IDS-IPS
```

### 2. Create a Virtual Environment

```bash
python3.14 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip

python -m pip install -r requirements.txt
```

Verify the installed dependencies:

```bash
python -m pip check
```

### 4. Verify the Installation

Run the comprehensive test suite:

```bash
python run_comprehensive_tests.py
```

Run the offline pipeline smoke test:

```bash
python smoke_test.py --output reports/smoke-test
```

The smoke test exercises the pipeline using offline packet structures. It does not generate live attack traffic or modify host firewall rules.

---

## 🚀 Running NeuraShield

NeuraShield supports monitoring-only operation and privileged intrusion prevention operation.

### 1. IDS Mode — Monitoring Only

Start NeuraShield in monitoring-only mode:

```bash
sudo .venv/bin/python run.py --port 8080
```

Open the dashboard:

```text
http://localhost:8080
```

In IDS mode, NeuraShield captures and analyzes network traffic without installing automatic firewall blocks.

### 2. IPS Mode — Intrusion Prevention

After verifying normal traffic monitoring and configuring a suitable management allowlist, enable IPS mode:

```bash
sudo .venv/bin/python run.py --ips --port 8080 --management-allowlist YOUR_ADMIN_IP/32
```

Replace `YOUR_ADMIN_IP/32` with the actual trusted management address in your environment.

IPS mode requires appropriate Linux network privileges and a working `iptables` installation.

**Important:** Test firewall enforcement only in an isolated environment or on systems you are authorized to administer. Never risk blocking your own management connection.

### 3. Dashboard Access

Once the application is running, navigate to:

```text
http://localhost:8080
```

The dashboard provides access to:

- Command Center
- Live Traffic
- Incidents
- Firewall & Rules
- Forensics Vault

For remote access, use a secure SSH tunnel rather than exposing a privileged management API over plain HTTP.

---

## 🧪 Testing

NeuraShield includes tests covering core functionality, API security, evidence integrity, IPS enforcement, and pipeline behavior.

Run the comprehensive suite:

```bash
python run_comprehensive_tests.py
```

Run individual tests:

```bash
python test_core_ids.py
python test_ips_enforcement.py
python test_api_security.py
python test_evidence_security.py
python test_forensics_integrity.py
python test_pipeline_runtime.py
python test_upgraded_features.py
```

Run the smoke test:

```bash
python smoke_test.py --output reports/smoke-test
```

Tests use isolated or mocked operations where appropriate. Passing offline tests does not by itself establish successful live network monitoring or firewall enforcement.

---

## 🔐 Security Considerations

- Run the application with only the privileges required for the selected operating mode.
- Never commit API keys, passwords, private keys, or environment secrets.
- Keep forensic evidence and runtime databases outside public source control.
- Use an appropriate management IP allowlist before enabling IPS enforcement.
- Do not expose privileged API endpoints directly to untrusted networks.
- Use SSH tunneling for remote dashboard access.
- Verify evidence hashes during forensic investigations.
- Test prevention rules in an isolated environment before production use.

---

## 🔮 Future Enhancements

Potential areas for further development include:

- Advanced threat classification and model optimization.
- Expanded threat intelligence integration.
- Enhanced alert delivery and notification channels.
- Improved dashboard analytics and visualization.
- Additional firewall backend support.
- More extensive automated integration testing.
- Containerized deployment and deployment documentation.

---

## 📚 Documentation

For a more detailed explanation of the project's objectives, modules, and technical design, refer to:

- [NeuraShield Project Description](NS_Description.md)
- [Mini Project Report](NeuraShield_Miniproject_Report.docx)

---

## ⚠️ Disclaimer

NeuraShield is an educational and research-oriented cybersecurity project.

It is intended for authorized network monitoring, defensive security experimentation, and controlled testing environments.

The project should not be deployed to production networks without proper security review, configuration validation, and operational testing.

---

## 👨‍💻 Author

**Git-Rin2006**

Project: **NeuraShield — AI-Powered IDS/IPS**

[GitHub Repository](https://github.com/Git-Rin2006/Neurashield---AI-Powered-IDS-IPS)

---

⭐ If you find this project interesting, consider giving the repository a star!
