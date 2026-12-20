"""Actual API + DB + evidence + mock-firewall integration; never production data."""
import os
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from scapy.all import IP, TCP

import api
import database
import forensics
import integrity
import ips_engine
import queue_manager
from flow_aggregator import FlowAggregator
from ml_detector import MLDetector
from rule_detector import RuleDetector, get_rule_registry
from test_ips_enforcement import MockFirewall


class ApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(os.environ, {
            "NEURASHIELD_DB_PATH": str(self.root / "test.sqlite"),
            "NEURASHIELD_EVIDENCE_DIR": str(self.root / "evidence"),
            "NEURASHIELD_REPORTS_DIR": str(self.root / "reports"),
            "NEURASHIELD_CAPTURE_ENABLED": "false", "NEURASHIELD_IPS_ENABLED": "false",
            "NEURASHIELD_MODEL_PERSISTENCE": "false", "NEURASHIELD_TELEGRAM_TOKEN": "",
            "NEURASHIELD_WEBHOOK_URL": "", "NEURASHIELD_MANAGEMENT_ALLOWLIST": "",
        }))
        self.key = "test-only-not-a-deployment-key"
        self.stack.enter_context(patch.object(api, "ADMIN_API_KEY", self.key))
        database.init_db()
        self.addCleanup(database.close_connection)
        firewall = MockFirewall()
        self.stack.enter_context(patch("ips_engine.shutil.which", return_value="/mock/iptables"))
        self.stack.enter_context(patch("ips_engine.subprocess.run", side_effect=firewall.run))
        self.stack.enter_context(patch.object(ips_engine.IPSEngine, "_discover_local_addresses", return_value=set()))
        self.engine = ips_engine.IPSEngine(db_path=api.db_path(), start_worker=False)
        self.addCleanup(self.engine.stop)
        self.stack.enter_context(patch.object(api, "ips", return_value=self.engine))
        self.real_get_ips_status = api.get_ips_status
        self.stack.enter_context(patch.object(api, "get_ips_status", side_effect=self.engine.get_status))
        self.stack.enter_context(patch.object(queue_manager, "flow_aggregator", FlowAggregator()))
        self.stack.enter_context(patch.object(queue_manager, "rule_detector", RuleDetector()))
        self.stack.enter_context(patch.object(queue_manager, "ml_detector",
                                            MLDetector(load_models=False, persist_models=False, enable_self_learning=False)))
        self.client = self.stack.enter_context(TestClient(api.app))
        self.headers = {"X-API-Key": self.key}

    def record(self, *, pcap=False):
        identifier = database.log_incident("R001", "PORT_SCAN", "HIGH", 95, "198.51.100.10", "10.0.0.10",
                                           "test evidence", 40000, 80, 6,
                                           detection_method="RULE", action_taken="ALERT_ONLY_IDS_MODE")
        path = forensics.save_incident_pcap(identifier, [IP()/TCP()]) if pcap else None
        database.update_incident_evidence(identifier, str(path) if path else "",
                                          file_hash=integrity.calculate_file_hash(path) if path else "")
        return identifier

    def test_auth_header_query_and_missing_rejected_without_side_effect(self):
        self.record()
        for url in ("/api/incidents/clear", "/api/ips/block?ip=198.51.100.100"):
            self.assertEqual(self.client.post(url).status_code, 401)
            self.assertEqual(self.client.post(url, headers={"X-API-Key": "wrong"}).status_code, 401)
        self.assertEqual(database.get_summary_counts()["total_incidents"], 1)
        self.assertEqual(self.client.get("/api/auth/check", headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get("/api/auth/check", params={"api_key": self.key}).status_code, 200)
        self.assertTrue(self.client.get("/api/auth/status").json()["authentication_required"])

    def test_default_key_must_be_supplied(self):
        with patch.object(api, "ADMIN_API_KEY", api.DEVELOPMENT_KEY):
            self.assertTrue(self.client.get("/api/auth/status").json()["development_key"])
            self.assertEqual(self.client.get("/api/auth/check").status_code, 401)
            self.assertEqual(self.client.get("/api/auth/check", headers={"X-API-Key": api.DEVELOPMENT_KEY}).status_code, 200)

    def test_authenticated_simulator_records_ids_only_action_and_configured_evidence(self):
        response = self.client.post("/api/simulate/attack?attack_type=PORT_SCAN", headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        incident = database.get_incident(response.json()["incident_id"])
        self.assertEqual(incident["action_taken"], "ALERT_ONLY_IDS_MODE")
        self.assertIn("IDS-only", response.json()["message"])
        self.assertNotIn("quarantined", response.json()["message"].lower())
        evidence = database.get_evidence_for_incident(incident["id"])
        self.assertTrue(Path(evidence["pcap_path"]).is_relative_to(self.root / "evidence"))
        self.assertEqual(Path(evidence["pcap_path"]).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "evidence").stat().st_mode & 0o777, 0o700)

    def test_offline_startup_truth_and_rule_registry(self):
        state = self.client.get("/api/status").json()
        self.assertEqual(state["status"], "OFFLINE")
        self.assertEqual(state["ips_status"]["mode"], "ready")
        registry = self.client.get("/api/rules").json()
        self.assertEqual(registry["heuristic_rules"], get_rule_registry())
        self.assertEqual(self.client.get("/api/intel/dashboard").status_code, 404)

    def test_monitor_only_never_probes_persisted_quarantines(self):
        database.log_blocked_ip("198.51.100.90", "fixture", "HIGH",
                                "2026-10-12 09:00:00", "2026-10-12 10:00:00",
                                db_path=api.db_path())
        with patch.object(api, "get_ips_status", self.real_get_ips_status), \
                patch.object(api, "ips", side_effect=AssertionError("monitor-only must not create IPS engine")):
            status = self.client.get("/api/status")
            blocked = self.client.get("/api/ips/blocked")
        self.assertEqual(status.json()["ips_status"]["mode"], "ids_only")
        self.assertFalse(status.json()["ips_status"]["enforcement_available"])
        self.assertFalse(blocked.json()["active"][0]["enforcement_verified"])

    def test_topology_unseen_not_fabricated_online(self):
        state = self.client.get("/api/topology").json()
        self.assertEqual(state["vm1"]["status"], "UNSEEN")
        packet = IP(src="10.10.10.10", dst="10.10.20.10")/TCP(flags="S")
        metadata = queue_manager.extract_metadata(packet, "fixture", validate_interface=False)
        queue_manager.flow_aggregator.update(metadata)
        state = self.client.get("/api/topology").json()
        self.assertEqual(state["vm1"]["status"], "OBSERVED")
        flows = self.client.get("/api/flows/active").json()["flows"]
        self.assertIn("flow_duration_ms", flows[0])
        self.assertNotIn("snapshot_ids", flows[0])

    def test_firewall_actions_have_verified_persistence(self):
        response = self.client.post("/api/ips/block", params={"ip": "198.51.100.10", "duration": 60}, headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        records = self.client.get("/api/ips/blocked").json()
        self.assertEqual(records["active_count"], 1)
        self.assertTrue(records["active"][0]["enforcement_verified"])
        self.assertEqual(self.client.post("/api/ips/unblock", params={"ip": "198.51.100.10"}, headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get("/api/ips/blocked").json()["active_count"], 0)

    def test_failed_firewall_and_protected_targets_not_success(self):
        with patch.object(self.engine, "block_ip", return_value=False):
            self.assertEqual(self.client.post("/api/ips/block?ip=198.51.100.1", headers=self.headers).status_code, 409)
        self.assertEqual(self.client.post("/api/ips/block?ip=10.10.10.1", headers=self.headers).status_code, 409)
        self.assertEqual(database.get_active_blocked_ips(), [])

    def test_real_pcap_pdf_record_hash_and_downloads(self):
        identifier = self.record(pcap=True)
        self.assertEqual(self.client.get(f"/api/reports/pdf/{identifier}").status_code, 401)
        pdf = self.client.get(f"/api/reports/pdf/{identifier}", headers=self.headers)
        self.assertEqual(pdf.status_code, 200, pdf.text[:100] if not pdf.content.startswith(b"%PDF") else "PDF")
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        pcap = self.client.get(f"/api/forensics/download/{identifier}", headers=self.headers)
        self.assertEqual(pcap.status_code, 200)
        self.assertGreater(len(pcap.content), 24)
        verified = self.client.post(f"/api/forensics/verify?incident_id={identifier}", headers=self.headers).json()
        self.assertTrue(verified["valid"], verified)
        self.assertTrue(self.client.get("/api/forensics/verify-chain", headers=self.headers).json()["valid"])

    def test_record_only_visible_and_old_identifier_accessible(self):
        identifier = self.record()
        conn = database.get_connection()
        for i in range(501):
            conn.execute("INSERT INTO incidents SELECT NULL, timestamp,rule_id,threat,severity,confidence,source_ip,destination_ip,source_port,destination_port,protocol,evidence,created_at,pcap_path,sha256_hash,detection_method,action_taken FROM incidents WHERE id=?", (identifier,))
        conn.commit()
        records = self.client.get("/api/forensics/evidence", headers=self.headers).json()["evidence"]
        self.assertEqual(records[0]["evidence_type"], "RECORD_ONLY")
        verified = self.client.post(f"/api/forensics/verify?incident_id={identifier}", headers=self.headers).json()
        self.assertTrue(verified["valid"], verified)
        self.assertTrue(self.client.get(f"/api/reports/pdf/{identifier}", headers=self.headers).content.startswith(b"%PDF"))

    def test_clear_counts_and_keeps_ledger(self):
        self.record()
        result = self.client.post("/api/incidents/clear", headers=self.headers).json()
        self.assertEqual(result["cleared_count"], 1)
        self.assertEqual(database.get_summary_counts()["total_incidents"], 0)
        self.assertEqual(database.get_full_evidence_chain()[0]["incident_status"], "MISSING")

    def test_limits_security_headers_and_safe_export(self):
        for url in ("/api/incidents?limit=-1", "/api/stats/traffic?limit=100000", "/api/flows/active?limit=0"):
            self.assertEqual(self.client.get(url).status_code, 422)
        self.assertEqual(self.client.post("/api/ips/block?ip=198.51.100.1&duration=0", headers=self.headers).status_code, 422)
        database.log_incident("R001", "TEST", "HIGH", 90, "198.51.100.1", "10.0.0.1", '=HYPERLINK("bad")')
        response = self.client.get("/api/logs/export", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertIn("'=HYPERLINK", response.text)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.client.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
