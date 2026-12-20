#!/usr/bin/env python3
"""Safe end-to-end replay. Generates no attack traffic and changes no firewall.

Creates its own SQLite DB, evidence and PDF in the specified output directory;
refuses a directory with an existing replay database. This is NOT live capture.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (output / "replay.sqlite").exists():
        parser.error("Replay database already exists; choose a fresh output directory")
    os.environ.update({"NEURASHIELD_DB_PATH": str(output / "replay.sqlite"),
                      "NEURASHIELD_EVIDENCE_DIR": str(output / "evidence"),
                      "NEURASHIELD_REPORTS_DIR": str(output / "reports"),
                      "NEURASHIELD_CAPTURE_ENABLED": "false", "NEURASHIELD_IPS_ENABLED": "false",
                      "NEURASHIELD_MODEL_PERSISTENCE": "false",
                      "NEURASHIELD_API_KEY": secrets.token_urlsafe(32),
                      "NEURASHIELD_TELEGRAM_TOKEN": "", "NEURASHIELD_WEBHOOK_URL": ""})
    from fastapi.testclient import TestClient
    from scapy.all import IP, TCP, UDP, DNS, DNSQR
    import api
    import queue_manager as pipeline
    import database

    headers = {"X-API-Key": os.environ["NEURASHIELD_API_KEY"]}
    packets = []
    for index in range(25):
        packets.append(IP(src="198.51.100.10", dst="10.0.0.10") /
                       TCP(sport=40000 + index, dport=1000 + index, flags="S"))
        packets.append(IP(src="198.51.100.20", dst="10.0.0.10") /
                       TCP(sport=41000 + index, dport=22, flags="S"))
        label = ("abcdefghijklmnopqrstuvwxyz0123456789ABCD" + f"{index:02d}").encode()
        packets.append(IP(src="198.51.100.30", dst="10.0.0.53") /
                       UDP(sport=42000 + index, dport=53) / DNS(rd=1, qd=DNSQR(qname=label + b".example.test")))
    for source in ("198.51.100.40", "198.51.100.41", "198.51.100.42"):
        for index in range(40):
            packets.append(IP(src=source, dst="10.0.0.20") / TCP(sport=43000 + index, dport=80, flags="S"))

    with TestClient(api.app) as client:
        before = client.get("/api/status").json()["total_packets"]
        for packet in packets:
            packet.time = time.time()
            if not pipeline.enqueue_packet(packet, "smoke-replay", replay=True):
                raise RuntimeError("Packet fixture rejected")
        pipeline.packet_queue.join()
        deadline = time.monotonic() + 15
        expected = {"PORT_SCAN", "SYN_FLOOD", "BRUTE_FORCE_SUSPECTED", "DNS_TUNNELING_SUSPECTED", "DDOS_SYN_FLOOD"}
        incidents = []
        while time.monotonic() < deadline:
            incidents = client.get("/api/incidents?limit=1000").json()["incidents"]
            if expected <= {row["threat"] for row in incidents}:
                break
            time.sleep(.25)
        found = {row["threat"] for row in incidents}
        if not expected <= found:
            raise AssertionError(f"Replay detections missing: {sorted(expected - found)}")
        chain = client.get("/api/forensics/verify-chain", headers=headers).json()
        if not chain["valid"]:
            raise AssertionError("Generated evidence chain is not intact")
        incident = next(row for row in incidents if row["threat"] == "PORT_SCAN")
        identifier = incident["id"]
        pcap = client.get(f"/api/forensics/download/{identifier}", headers=headers)
        pdf = client.get(f"/api/reports/pdf/{identifier}", headers=headers)
        if pcap.status_code != 200 or not pdf.content.startswith(b"%PDF"):
            raise AssertionError("PCAP/PDF download failed")
        status = client.get("/api/status").json()
        result = {"verification_mode": "OFFLINE_REPLAY_NOT_LIVE", "packet_count": len(packets),
                  "processed_packet_delta": status["total_packets"] - before,
                  "detected_categories": sorted(found), "incident_count": len(incidents),
                  "evidence_chain_valid": chain["valid"], "evidence_entries": chain["chain_length"],
                  "pcap_download_bytes": len(pcap.content), "pdf_download_bytes": len(pdf.content),
                  "unauthenticated_clear_status": client.post("/api/incidents/clear").status_code,
                  "status": status["status"], "firewall_changes": "NONE; IDS-only replay",
                  "limitations": "Real capture and firewall enforcement require gateway privileges; binary models are not multiclass-trained"}
    # Shutdown finalizes every flow before publishing the final receipt.
    incidents = database.get_incidents(limit=1000)
    import integrity
    chain = integrity.verify_evidence_chain(database.get_full_evidence_chain())
    result.update({"incident_count": len(incidents), "detected_categories": sorted({row["threat"] for row in incidents}),
                   "evidence_chain_valid": chain["valid"], "evidence_entries": chain["chain_length"],
                   "analysis_workers_stopped": not pipeline.get_pipeline_status()["analysis_workers_alive"]})
    (output / "verification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    database.close_connection()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
