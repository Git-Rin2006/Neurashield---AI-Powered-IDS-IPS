#!/usr/bin/env python3
"""
NeuraShield - Upgrade Verification Test Suite
Verifies Multi-Model Ensemble AI (Random Forest + XGBoost), Subnet /24 Escalation,
and Adaptive Rate Limiting.
"""

from __future__ import annotations

import unittest
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from ml_detector import MLDetector
import ips_engine
from test_ips_enforcement import MockFirewall

class TestNeuraShieldUpgrades(unittest.TestCase):

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        folder = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.test_db_path = Path(folder) / "upgrades.sqlite"
        self.firewall = MockFirewall()
        self.stack.enter_context(patch("ips_engine.sys.platform", "linux"))
        self.stack.enter_context(patch("ips_engine.shutil.which", return_value="/mock/iptables"))
        self.stack.enter_context(patch("ips_engine.subprocess.run", side_effect=self.firewall.run))
        self.stack.enter_context(patch.object(ips_engine.IPSEngine, "_discover_local_addresses", return_value=set()))
        self.stack.enter_context(patch.dict("os.environ", {"NEURASHIELD_MANAGEMENT_ALLOWLIST": ""}))

    def make_ips(self):
        ips = ips_engine.IPSEngine(db_path=self.test_db_path, start_worker=False)
        self.addCleanup(ips.stop)
        return ips

    def active_blocks(self):
        # Engine-owned operation-local connections are closed before temp cleanup.
        import sqlite3
        with sqlite3.connect(self.test_db_path) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute("SELECT * FROM blocked_ips WHERE is_active=1")]

    def test_01_multi_model_ensemble(self):
        """Verify Random Forest + XGBoost Multi-Model Ensemble loading & inference."""
        ml_detector = MLDetector(persist_models=False, enable_self_learning=False)
        status = ml_detector.get_engine_status()

        self.assertTrue(status["layer_2_random_forest"], "Random Forest model failed to load")
        self.assertTrue(status["layer_2_xgboost"], "XGBoost model failed to load")
        self.assertTrue(status["layer_2_ensemble"], "Layer 2 Multi-Model Ensemble failed to activate")

        attack_flow = {
            "source_ip": "45.33.32.156",
            "destination_ip": "10.0.0.1",
            "protocol": 6,
            "unique_destination_ports": 150,
            "syn_count": 1000,
            "ack_count": 0,
            "flow_duration": 1.0,
            "total_packets": 1000,
            "total_bytes": 60000,
            "packet_rate": 1000.0,
            "byte_rate": 60000.0,
            "average_packet_size": 60.0,
            "fin_count": 0,
            "rst_count": 0,
            "connection_frequency": 200
        }

        alert = ml_detector.analyze(attack_flow)
        self.assertTrue(ml_detector.last_inference["supervised_invoked"])
        self.assertFalse(ml_detector.last_inference["failed"], ml_detector.errors)
        self.assertIsNotNone(alert, "Ensemble ML missed high-density attack flow")
        print(f"  [✓] Multi-Model Ensemble Test PASSED | Detected: {alert.threat} | Evidence: {alert.evidence}")

    def test_02_subnet_quarantine_escalation(self):
        """Verify automated Subnet /24 quarantine escalation on multi-host botnet attack."""
        ips = self.make_ips()

        class MockAlert:
            def __init__(self, ip, severity="HIGH"):
                self.source_ip = ip
                self.severity = severity
                self.threat = "BOTNET_BURST"

        # Simulate 3 distinct host IPs from subnet 198.51.100.0/24 attacking within 60s
        self.assertTrue(ips.evaluate_alert(MockAlert("198.51.100.10")))
        self.assertTrue(ips.evaluate_alert(MockAlert("198.51.100.14")))
        self.assertTrue(ips.evaluate_alert(MockAlert("198.51.100.99")))

        # Verify that subnet 198.51.100.0/24 is present in active blocked IPs database
        active_blocks = self.active_blocks()
        subnet_blocked = any("198.51.100.0/24" in b.get("ip", "") for b in active_blocks)
        ips.stop()
        self.assertTrue(subnet_blocked, "Subnet /24 Quarantine Escalation failed")
        print("  [✓] Subnet /24 Quarantine Escalation PASSED")

    def test_03_adaptive_rate_limiting(self):
        """Verify adaptive rate limiting for MEDIUM severity threats."""
        ips = self.make_ips()

        class MockMediumAlert:
            def __init__(self, ip):
                self.source_ip = ip
                self.severity = "MEDIUM"
                self.threat = "BURST_TRAFFIC_WARNING"

        result = ips.evaluate_alert(MockMediumAlert("198.51.100.200"))
        for chain in ips_engine.CHAINS:
            actions = [self.firewall.packet_action("198.51.100.200", chain) for _ in range(21)]
            self.assertEqual(actions, ["ACCEPT"] * 20 + ["DROP"])
        ips.stop()
        self.assertTrue(result, "Adaptive Rate Limiting failed for MEDIUM alert")
        print("  [✓] Adaptive Rate Limiting PASSED")

if __name__ == "__main__":
    print("\n=======================================================")
    print("🚀 NeuraShield Upgrade Verification Test Suite")
    print("=======================================================\n")
    unittest.main(verbosity=2)
