#!/usr/bin/env python3
"""NeuraShield SOC API. Startup owns one capture pipeline and its shutdown.

Administrative access always requires a key. The default development key is
restricted to loopback; network deployments need a private key and TLS.
"""
from __future__ import annotations

import csv
import io
import argparse
import ipaddress
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

try:
    from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
except ImportError as exc:
    raise RuntimeError("Install requirements with .venv/bin/python -m pip install -r requirements.txt") from exc

import database
import forensics
import integrity
import ips_engine
import queue_manager
import report_generator
from rule_detector import get_rule_registry

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEVELOPMENT_KEY = "neurashield-admin-key"
MIN_API_KEY_LENGTH = 16
ADMIN_API_KEY = os.environ.get("NEURASHIELD_API_KEY", DEVELOPMENT_KEY).strip()
VERSION = "3.0.0"
_LOCAL_TEST_CLIENTS = {"localhost", "testclient", "testserver"}


def get_admin_api_key() -> str:
    return os.environ.get("NEURASHIELD_API_KEY", ADMIN_API_KEY).strip()


def is_private_api_key(value: str) -> bool:
    """Apply the same minimum strength rule to prompted and preconfigured keys."""
    return isinstance(value, str) and len(value) >= MIN_API_KEY_LENGTH and value != DEVELOPMENT_KEY


def is_loopback_host(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_loopback_or_test_client(request: Request) -> bool:
    """Return whether a request is local enough to use the published dev key.

    Do not trust forwarded headers here: callers can forge them unless a
    trusted reverse proxy strips and replaces them. Starlette's TestClient
    uses ``testclient`` as its peer name, so it is explicitly allowed for
    isolated tests while all other non-IP hostnames fail closed.
    """
    client = getattr(request, "client", None)
    host = getattr(client, "host", "")
    if not host:
        return False
    if host.casefold() in _LOCAL_TEST_CLIENTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def db_path():
    raw = os.environ.get("NEURASHIELD_DB_PATH")
    if raw == ":memory:":
        raise RuntimeError("NEURASHIELD_DB_PATH=:memory: is unsupported; use a file-backed deployment database")
    return Path(raw if raw is not None else database.DB_PATH).expanduser().resolve()


def ips():
    return ips_engine.get_ips_engine(db_path=db_path())


def get_ips_status():
    # A monitor-only process must never probe or claim the host firewall merely
    # because persisted quarantine records exist in the database.
    if not queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED"):
        return {"mode": "ids_only", "enforcement_available": False,
                "last_error": "Automatic prevention explicitly disabled"}
    return ips().get_status()


def require_admin_api_key(request: Request, x_api_key: str = Header(default=""), api_key: str = Query(default="")):
    supplied = x_api_key or api_key
    key = get_admin_api_key()
    if not key:
        raise HTTPException(503, "Set NEURASHIELD_API_KEY before administrative use")
    if key != DEVELOPMENT_KEY and not is_private_api_key(key):
        raise HTTPException(503, f"NEURASHIELD_API_KEY must be at least {MIN_API_KEY_LENGTH} characters")
    if key == DEVELOPMENT_KEY and not is_loopback_or_test_client(request):
        raise HTTPException(401, "The published development key is restricted to loopback/test clients")
    if not supplied or len(supplied) > 4096 or not secrets.compare_digest(supplied.encode("utf-8"), key.encode("utf-8")):
        raise HTTPException(401, "Valid X-API-Key header required (api_key compatibility is also supported)")
    return True


def require_local_or_admin_api_key(request: Request, x_api_key: str = Header(default=""),
                                   api_key: str = Query(default="")):
    """Keep the local dashboard convenient while protecting remote telemetry."""
    if is_loopback_or_test_client(request):
        return True
    return require_admin_api_key(request, x_api_key=x_api_key, api_key=api_key)


@asynccontextmanager
async def lifespan(app):
    database.init_db()
    try:
        queue_manager.start_background_pipeline()
        if queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED"):
            ips()  # Recover only owned persisted firewall rules.
        yield
    finally:
        queue_manager.stop_background_pipeline()
        if ips_engine._ips_instance is not None:
            ips_engine._ips_instance.stop()
        database.close_connection()


app = FastAPI(title="NeuraShield Security Operations", version=VERSION, lifespan=lifespan)
origins = [value.strip() for value in os.environ.get(
    "NEURASHIELD_CORS_ORIGINS", "http://localhost:8080,http://127.0.0.1:8080").split(",") if value.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False,
                   allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/auth/status")
def auth_status():
    key = get_admin_api_key()
    return {"development_key": key == DEVELOPMENT_KEY,
            "authentication_required": True, "configured": bool(key)}


@app.get("/api/auth/check", dependencies=[Depends(require_admin_api_key)])
def auth_check():
    return {"authenticated": True}


@app.get("/api/status", dependencies=[Depends(require_local_or_admin_api_key)])
def get_system_status():
    pipeline = queue_manager.get_pipeline_status()
    summary = database.get_summary_counts()
    firewall = get_ips_status()
    status = pipeline["status"]
    if queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED") and not firewall["enforcement_available"]:
        status = "DEGRADED"
    return {**pipeline, "status": status, "engine": "NeuraShield Hybrid IDS", "version": VERSION,
            "total_packets": pipeline["processed_packets"], "total_bytes": pipeline["processed_bytes"],
            "total_incidents": summary["total_incidents"],
            "high_severity_incidents": summary["high_severity"],
            "critical_severity_incidents": summary["critical_severity"],
            "ips_status": firewall, "ips_enabled": queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED", True),
            "ml_prevention_enabled": queue_manager.setting_enabled("NEURASHIELD_IPS_ML_ENABLED"),
            "development_key": get_admin_api_key() == DEVELOPMENT_KEY,
            "sample_time": time.time()}


def get_topology_data():
    """Passive traffic observations & auto-discovered network endpoints."""
    from capture import discover_endpoints, get_configured_interfaces
    pipeline = queue_manager.get_pipeline_status()
    incidents = database.get_recent_active_incidents(seconds=60)
    now = time.time()
    nodes = {}
    for key, node_id, name, default_ip, interface in (
        ("vm1", "VM1", "Office PC 1", "10.10.10.10", "ens37"),
        ("vm2", "VM2", "Office PC 2", "10.10.20.10", "ens38"),
        ("host_machine", "WAN", "WAN / upstream gateway", "10.1.1.1", "ens33"),
    ):
        address = os.environ.get(f"NEURASHIELD_{node_id}_IP", default_ip)
        seen = queue_manager.get_node_last_seen(address)
        related = [record for record in incidents if address in
                   (record["source_ip"], record["destination_ip"])]
        nodes[key] = {"node_id": node_id, "name": name, "ip": address, "interface": interface,
                      "status": "ALERT" if related else "OBSERVED" if seen and now - seen <= 60 else "UNSEEN",
                      "last_seen": seen, "threat_count": len(related),
                      "latest_threat": related[0]["threat"] if related else None}
    rows = pipeline["interface_status"]
    nodes["vm3_gateway"] = {"node_id": "VM3", "name": "NeuraShield gateway", "role": "IDS/IPS gateway",
                            "ip": " / ".join(row["ip"] for row in rows if row["ip"]) or "unavailable",
                            "interfaces": rows, "status": pipeline["status"],
                            "active_flows": pipeline["active_flows"], "total_packets": pipeline["processed_packets"]}

    # Auto-discovered endpoints
    nodes["discovered_endpoints"] = discover_endpoints()
    nodes["configured_interfaces"] = get_configured_interfaces()
    return nodes


@app.get("/api/topology", dependencies=[Depends(require_local_or_admin_api_key)])
def get_topology():
    return get_topology_data()


@app.get("/api/endpoints", dependencies=[Depends(require_local_or_admin_api_key)])
def get_discovered_endpoints_api():
    from capture import discover_endpoints, get_configured_interfaces
    return {
        "configured_interfaces": get_configured_interfaces(),
        "endpoints": discover_endpoints(),
        "total_endpoints": len(discover_endpoints())
    }



@app.get("/api/incidents", dependencies=[Depends(require_local_or_admin_api_key)])
@app.get("/api/threats", dependencies=[Depends(require_local_or_admin_api_key)])
def get_incidents(limit: int = Query(50, ge=1, le=1000), offset: int = Query(0, ge=0),
                  severity: str | None = None, threat: str | None = None):
    records = database.get_incidents(limit=limit, offset=offset, severity=severity, threat=threat)
    return {"count": len(records), "incidents": records}


@app.get("/api/incidents/grouped", dependencies=[Depends(require_local_or_admin_api_key)])
def get_grouped_incidents(limit: int = Query(15, ge=1, le=100)):
    grouped = {}
    for record in database.get_incidents(limit=300):
        key = (record["rule_id"], record["threat"], record["source_ip"], record["destination_ip"])
        if key not in grouped:
            grouped[key] = {**record, "count": 1}
        else:
            grouped[key]["count"] += 1
    alerts = list(grouped.values())[:limit]
    return {"count": len(alerts), "alerts": alerts}


@app.get("/api/stats/traffic", dependencies=[Depends(require_local_or_admin_api_key)])
@app.get("/api/statistics", dependencies=[Depends(require_local_or_admin_api_key)])
def get_traffic_statistics(limit: int = Query(30, ge=1, le=1000)):
    history = database.get_traffic_stats_history(limit=limit)
    return {"count": len(history), "history": history}


@app.get("/api/summary", dependencies=[Depends(require_local_or_admin_api_key)])
def get_dashboard_summary():
    return database.get_summary_counts()


@app.post("/api/simulate/attack", dependencies=[Depends(require_admin_api_key)])
def simulate_attack_api(attack_type: str = Query("PORT_SCAN")):
    """Simulate realistic threat traffic for live IDS/IPS verification."""
    from datetime import datetime
    import notification_engine

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    scenarios = {
        "PORT_SCAN": {
            "threat": "PORT_SCAN_ATTACK",
            "rule_id": "R001",
            "severity": "HIGH",
            "confidence": 98,
            "source_ip": "192.168.1.150",
            "destination_ip": "10.10.10.10",
            "source_port": 49152,
            "destination_port": 80,
            "protocol": "TCP",
            "evidence": "35 unique destination ports targeted in 2.1s window | TCP SYN burst"
        },
        "SYN_FLOOD": {
            "threat": "SYN_FLOOD_DDOS",
            "rule_id": "R003",
            "severity": "HIGH",
            "confidence": 99,
            "source_ip": "10.10.10.99",
            "destination_ip": "10.10.10.1",
            "source_port": 54321,
            "destination_port": 443,
            "protocol": "TCP",
            "evidence": "Unanswered TCP SYN burst (SYN=50, ACK=0) | High packet rate (500 pkts/s)"
        },
        "EXFILTRATION": {
            "threat": "DATA_EXFILTRATION",
            "rule_id": "R004",
            "severity": "MEDIUM",
            "confidence": 92,
            "source_ip": "10.10.20.88",
            "destination_ip": "198.51.100.45",
            "source_port": 443,
            "destination_port": 8080,
            "protocol": "TCP",
            "evidence": "High outbound transfer velocity: 1,500,000 bytes/sec ratio"
        },
        "BOTNET_SUBNET": {
            "threat": "BOTNET_SUBNET_CLUSTER",
            "rule_id": "R002",
            "severity": "CRITICAL",
            "confidence": 99,
            "source_ip": "198.51.100.15",
            "destination_ip": "10.10.10.1",
            "source_port": 60001,
            "destination_port": 80,
            "protocol": "TCP",
            "evidence": "Multiple attacking hosts (3+) detected in subnet 198.51.100.0/24 | Escalated to Subnet Quarantine"
        }
    }

    spec = scenarios.get(attack_type.upper(), scenarios["PORT_SCAN"])

    # 1. Log incident to database
    incident_id = database.log_incident(
        timestamp=timestamp,
        rule_id=spec["rule_id"],
        threat=spec["threat"],
        severity=spec["severity"],
        confidence=spec["confidence"],
        source_ip=spec["source_ip"],
        destination_ip=spec["destination_ip"],
        source_port=spec["source_port"],
        destination_port=spec["destination_port"],
        protocol=spec["protocol"],
        evidence=spec["evidence"]
    )

    # 2. Record the actual response. Monitor-only simulation must not attempt
    # a firewall mutation; IPS mode records only verified enforcement.
    action = "ALERT_ONLY_IDS_MODE"
    if queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED"):
        try:
            engine = ips()
            enforced = engine.block_ip(
                ip=spec["source_ip"],
                threat=spec["threat"],
                severity=spec["severity"],
                duration_seconds=900,
                action_by="AUTOMATED_IPS"
            )
            action = "QUARANTINE_ENFORCED" if enforced else "PREVENTION_FAILED_OR_PROTECTED"
        except Exception as exc:
            action = "PREVENTION_FAILED_OR_PROTECTED"
            print(f"[SIMULATOR] IPS enforcement note: {type(exc).__name__}")
    database.set_incident_action(incident_id, action)

    # 3. Preserve PCAP & Record Cryptographic Evidence
    try:
        from scapy.all import IP, TCP
        packet = IP(src=spec["source_ip"], dst=spec["destination_ip"])/TCP(
            sport=spec["source_port"], dport=spec["destination_port"], flags="S")
        pcap_path = forensics.save_incident_pcap(
            incident_id, [packet], evidence_dir=evidence_directory())
        if pcap_path is None:
            raise RuntimeError("private PCAP publication was not accepted")
        pcap_path = str(Path(pcap_path).resolve())

        sha256_hash = integrity.calculate_file_hash(pcap_path)
        if not database.update_incident_evidence(incident_id, pcap_path, sha256_hash):
            raise RuntimeError("incident evidence ledger append was not accepted")
    except Exception as exc:
        print(f"[SIMULATOR] Evidence preservation note: {exc}")

    # 4. Dispatch Alert Notification
    try:
        notification_engine.send_security_notification({
            "incident_id": incident_id,
            "threat": spec["threat"],
            "severity": spec["severity"],
            "rule_id": spec["rule_id"],
            "source_ip": spec["source_ip"],
            "detection_method": "SIMULATION",
            "destination_ip": spec["destination_ip"],
            "evidence": spec["evidence"],
            "action_taken": action,
        })
    except Exception as exc:
        print(f"[SIMULATOR] Notification note: {exc}")

    return {
        "success": True,
        "incident_id": incident_id,
        "threat": spec["threat"],
        "severity": spec["severity"],
        "source_ip": spec["source_ip"],
        "message": {
            "QUARANTINE_ENFORCED":
                f"Attack '{spec['threat']}' simulated successfully. Incident #{incident_id} logged and quarantine enforced.",
            "ALERT_ONLY_IDS_MODE":
                f"Attack '{spec['threat']}' simulated successfully. Incident #{incident_id} logged in IDS-only mode; no quarantine was attempted.",
            "PREVENTION_FAILED_OR_PROTECTED":
                f"Attack '{spec['threat']}' simulated successfully. Incident #{incident_id} logged; prevention was not enforced.",
        }.get(action, f"Attack '{spec['threat']}' simulated successfully. Incident #{incident_id} logged; action: {action}.")
    }


@app.post("/api/incidents/clear", dependencies=[Depends(require_admin_api_key)])
def clear_database_incidents():
    return {"success": True, "cleared_count": database.clear_incidents(),
            "message": "Incident/traffic rows cleared. Evidence ledger and artifact files retained."}


@app.get("/api/ips/blocked", dependencies=[Depends(require_local_or_admin_api_key)])
@app.get("/api/blocked", dependencies=[Depends(require_local_or_admin_api_key)])
def get_blocked_ips_api():
    active = database.get_active_blocked_ips()
    # Explicit manual quarantines remain real mitigations even when automatic
    # threat-driven IPS is disabled. Verify their actual owned rules.
    status = ips().get_status() if active and queue_manager.setting_enabled("NEURASHIELD_IPS_ENABLED") else get_ips_status()
    # DB active is intended quarantine, not proof rules currently exist.
    for record in active:
        record["enforcement_verified"] = status["mode"] == "enforcing"
    history = database.get_all_blocked_ips_history(limit=100)
    for record in history:
        record["enforcement_verified"] = bool(record["is_active"] and status["mode"] == "enforcing")
    return {"active_count": len(active), "active": active, "history": history, "ips_status": status}


def firewall_failure(engine):
    state = engine.get_status()
    raise HTTPException(409, state.get("last_error") or
                        "Firewall operation was not enforced. Check privileges and protected addresses.")


@app.post("/api/ips/block", dependencies=[Depends(require_admin_api_key)])
def block_ip_api(ip: str = Query(..., min_length=7, max_length=45),
                 threat: str = Query("MANUAL_BLOCK", max_length=160),
                 duration: int = Query(900, ge=1, le=86400)):
    engine = ips()
    if not engine.block_ip(ip, threat=threat, severity="HIGH", duration_seconds=duration,
                           action_by="ADMIN_DASHBOARD"):
        firewall_failure(engine)
    return {"success": True, "message": f"Verified quarantine for {ip}", "duration_seconds": duration}


@app.post("/api/ips/unblock", dependencies=[Depends(require_admin_api_key)])
def unblock_ip_api(ip: str = Query(..., min_length=7, max_length=45)):
    engine = ips()
    if not engine.unblock_ip(ip, action_by="ADMIN_DASHBOARD"):
        firewall_failure(engine)
    return {"success": True, "message": f"Removed owned mitigation rules for {ip}"}


@app.get("/api/flows/active", dependencies=[Depends(require_local_or_admin_api_key)])
def get_active_flows_api(limit: int = Query(100, ge=1, le=1000)):
    flows = queue_manager.get_active_flow_features(limit)
    return {"count": len(flows), "flows": flows}


@app.get("/api/rules", dependencies=[Depends(require_local_or_admin_api_key)])
def get_rules_and_models_api():
    detector = queue_manager.get_ml_detector()
    status = detector.get_engine_status()
    return {"heuristic_rules": get_rule_registry(), "ml_status": {
        **status, "layer1_heuristics": True,
        "layer2_random_forest_loaded": status["layer_2_random_forest"],
        "layer2_xgboost_loaded": status["layer_2_xgboost"],
        "layer2_multi_model_ensemble": status["layer_2_ensemble"],
        "layer3_self_learning_loaded": status["layer_3_self_learning"],
        "dataset_trained": "NSL-KDD binary models; augmented training samples are synthetic, not measured CICIDS2017",
        "limitations": "Live feature mapping is partial. Behavioral labels are not learned multiclass probabilities. ML-only blocking is opt-in.",
    }}


@app.get("/api/logs/export", dependencies=[Depends(require_admin_api_key)])
def export_incidents_csv():
    fields = ["id", "timestamp", "rule_id", "threat", "severity", "confidence", "source_ip",
              "destination_ip", "source_port", "destination_port", "protocol", "evidence",
              "detection_method", "action_taken"]
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for record in database.get_incidents(limit=10000):
        values = {}
        for field in fields:
            value = record.get(field, "")
            # Protect spreadsheet consumers from executable formula prefixes.
            if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                value = "'" + value
            values[field] = value
        writer.writerow(values)
    return PlainTextResponse(output.getvalue(), media_type="text/csv",
                              headers={"Content-Disposition": "attachment; filename=neurashield_incidents.csv"})


def incident_or_404(incident_id):
    incident = database.get_incident(incident_id)
    if not incident:
        raise HTTPException(404, f"Incident #{incident_id} not found")
    return incident


def artifact_path(path, directory):
    """Artifacts cannot use database paths to escape the configured vault."""
    root = Path(directory).expanduser().resolve()
    raw = Path(path)
    candidate = raw if raw.is_absolute() else root / raw
    if candidate.is_symlink():
        raise HTTPException(404, "Artifact is not a regular vault file")
    candidate = candidate.resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file():
        raise HTTPException(404, "Artifact is missing or outside the configured vault")
    return candidate


def evidence_directory():
    configured = os.environ.get("NEURASHIELD_EVIDENCE_DIR")
    return forensics.init_forensics_dir(
        Path(configured).expanduser() if configured else forensics.EVIDENCE_DIR)


@app.get("/api/forensics/evidence", dependencies=[Depends(require_admin_api_key)])
def get_forensics_evidence_api(limit: int = Query(50, ge=1, le=1000)):
    records = database.get_evidence_records(limit=limit)
    return {"count": len(records), "evidence": records}


@app.post("/api/forensics/verify", dependencies=[Depends(require_admin_api_key)])
def verify_evidence_integrity_api(incident_id: int = Query(..., ge=1)):
    incident = incident_or_404(incident_id)
    evidence = database.get_evidence_for_incident(incident_id)
    if evidence and evidence.get("pcap_path"):
        try:
            artifact_path(evidence["pcap_path"], evidence_directory())
        except HTTPException:
            return {"valid": False, "status": "FILE_MISSING_OR_UNSAFE",
                    "message": "PCAP is missing or outside the configured vault."}
    return integrity.verify_incident(incident, evidence)


@app.get("/api/forensics/verify-chain", dependencies=[Depends(require_admin_api_key)])
def verify_forensics_chain_api():
    records = database.get_full_evidence_chain()
    for record in records:
        if record.get("pcap_path"):
            try:
                artifact_path(record["pcap_path"], evidence_directory())
            except HTTPException:
                return {"valid": False, "status": "FILE_MISSING_OR_UNSAFE", "incident_id": record["incident_id"],
                        "message": "Ledger artifact is missing or outside the configured vault."}
    return integrity.verify_evidence_chain(records)


@app.get("/api/forensics/download/{incident_id}", dependencies=[Depends(require_admin_api_key)])
def download_evidence_pcap(incident_id: int):
    incident_or_404(incident_id)
    evidence = database.get_evidence_for_incident(incident_id)
    if not evidence or not evidence.get("pcap_path"):
        raise HTTPException(404, "This incident has no captured PCAP (record-only or legacy evidence)")
    path = artifact_path(evidence["pcap_path"], evidence_directory())
    return FileResponse(path, media_type="application/vnd.tcpdump.pcap", filename=path.name)


@app.get("/api/reports/pdf/{incident_id}", dependencies=[Depends(require_admin_api_key)])
def get_incident_pdf_report_api(incident_id: int):
    incident = incident_or_404(incident_id)
    evidence = database.get_evidence_for_incident(incident_id)
    if evidence and evidence.get("pcap_path"):
        artifact_path(evidence["pcap_path"], evidence_directory())
    incident["evidence_record"] = evidence
    try:
        path = report_generator.generate_incident_pdf_report(incident)
    except (ValueError, RuntimeError, OSError) as exc:
        raise HTTPException(500, "Unable to generate PDF. Check ReportLab and the reports directory.") from exc
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.get("/api/reports/list", dependencies=[Depends(require_admin_api_key)])
def list_reports_api():
    reports = report_generator.get_all_pdf_reports()
    return {"count": len(reports), "reports": reports}


@app.get("/api/notifications/status", dependencies=[Depends(require_local_or_admin_api_key)])
def get_notification_status_api():
    return {"channels": {
        "telegram": bool(os.environ.get("NEURASHIELD_TELEGRAM_TOKEN") and os.environ.get("NEURASHIELD_TELEGRAM_CHAT_ID")),
        "webhook": bool(os.environ.get("NEURASHIELD_WEBHOOK_URL")), "console": True}}


@app.post("/api/notifications/test", dependencies=[Depends(require_admin_api_key)])
def trigger_test_notification_api():
    import notification_engine
    return notification_engine.send_security_notification({
        "threat": "TEST_ALERT_DISPATCH", "severity": "HIGH", "rule_id": "TEST",
        "source_ip": "192.0.2.1", "evidence": "Authorized notification diagnostic",
        "action_taken": "TEST_ONLY_NO_FIREWALL_CHANGE"})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def read_root():
    return FileResponse(STATIC_DIR / "index.html")


if __name__ == "__main__":
    import uvicorn
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.environ.get("NEURASHIELD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NEURASHIELD_PORT", "8080")))
    parser.add_argument("--tls-certfile", "--ssl-certfile", dest="tls_certfile",
                        help="PEM certificate required for remote binds")
    parser.add_argument("--tls-keyfile", "--ssl-keyfile", dest="tls_keyfile",
                        help="PEM private key required for remote binds")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port must be 1..65535")
    key = get_admin_api_key()
    if key and key != DEVELOPMENT_KEY and not is_private_api_key(key):
        parser.error(f"NEURASHIELD_API_KEY must be at least {MIN_API_KEY_LENGTH} characters")
    remote = not is_loopback_host(args.host)
    if remote and (not key or key == DEVELOPMENT_KEY or not is_private_api_key(key)):
        parser.error("Remote binds require a private NEURASHIELD_API_KEY")
    if bool(args.tls_certfile) != bool(args.tls_keyfile):
        parser.error("--tls-certfile and --tls-keyfile must be supplied together")
    if remote and not (args.tls_certfile and args.tls_keyfile):
        parser.error("Remote binds require explicit --tls-certfile and --tls-keyfile")
    uvicorn_options = dict(reload=False, workers=1, access_log=False)
    if args.tls_certfile:
        uvicorn_options.update(ssl_certfile=args.tls_certfile, ssl_keyfile=args.tls_keyfile)
    scheme = "https" if args.tls_certfile else "http"
    print(f"[SOC] Dashboard: {scheme}://{'localhost' if args.host == '0.0.0.0' else args.host}:{args.port}/")
    # No reload/duplicate pipeline; suppress access URLs because query-key compatibility exists.
    uvicorn.run(app, host=args.host, port=args.port, **uvicorn_options)
