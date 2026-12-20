#!/usr/bin/env python3
"""Isolated forensic integration checks; never initialize the runtime database."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import database
import forensics
import integrity


class TestForensicsAndIntegrity(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db_path = self.root / "test.sqlite"
        self.evidence_dir = self.root / "evidence"
        database.init_db(self.db_path)

    def tearDown(self):
        database.close_connection()
        self.temporary.cleanup()

    def incident(self, **overrides):
        fields = dict(rule_id="R001", threat="PORT_SCAN", severity="HIGH", confidence=95,
                      source_ip="10.10.10.55", destination_ip="10.10.20.10",
                      evidence="Unit test evidence", detection_method="RULE", action_taken="ALERT_ONLY")
        fields.update(overrides)
        return database.log_incident(**fields, db_path=self.db_path)

    @unittest.skipUnless(forensics.HAS_SCAPY, "Scapy unavailable")
    def test_digital_forensics_pcap_collector(self):
        from scapy.all import IP, TCP, rdpcap
        packets = [IP(src="10.10.10.10", dst="10.10.20.10") / TCP(sport=54321, dport=80, flags="S")]
        path = forensics.save_incident_pcap(9999, packets, evidence_dir=self.evidence_dir)
        self.assertIsNotNone(path)
        self.assertTrue(path.exists())
        self.assertTrue(path.name.startswith("incident_9999_"))
        self.assertEqual(len(rdpcap(str(path))), 1)

    def test_sha256_file_hashing_and_tampering(self):
        path = self.root / "sample.pcap"
        path.write_bytes(b"forensic evidence")
        expected = integrity.calculate_file_hash(path)
        self.assertEqual(len(expected), 64)
        self.assertTrue(integrity.verify_file_integrity(path, expected)["valid"])
        path.write_bytes(b"modified evidence")
        result = integrity.verify_file_integrity(path, expected)
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "TAMPERED_OR_CORRUPTED")

    def test_database_evidence_integration(self):
        incident_id = self.incident()
        path = self.root / "incident.pcap"
        path.write_bytes(b"captured packet bytes")
        expected = integrity.calculate_file_hash(path)
        self.assertTrue(database.update_incident_evidence(incident_id, str(path), expected, self.db_path))
        evidence = database.get_evidence_for_incident(incident_id, self.db_path)
        incident = database.get_incident(incident_id, self.db_path)
        self.assertEqual(evidence["pcap_hash"], expected)
        self.assertNotEqual(evidence["record_hash"], expected)
        self.assertEqual(evidence["record_hash"], integrity.calculate_record_hash(incident))
        self.assertTrue(integrity.verify_incident(incident, evidence)["valid"])
        self.assertEqual(database.get_evidence_records(db_path=self.db_path)[0]["incident_id"], incident_id)
        self.assertTrue(integrity.verify_evidence_chain(database.get_full_evidence_chain(self.db_path))["valid"])

    def test_record_only_evidence_is_listed_and_verifiable(self):
        incident_id = self.incident()
        self.assertTrue(database.update_incident_evidence(incident_id, "", "", self.db_path))
        evidence = database.get_evidence_records(db_path=self.db_path)[0]
        self.assertEqual(evidence["evidence_type"], "RECORD_ONLY")
        self.assertEqual(evidence["pcap_hash"], "")
        result = integrity.verify_incident(database.get_incident(incident_id, self.db_path), evidence)
        self.assertTrue(result["valid"])
        self.assertEqual(result["pcap"]["status"], "NOT_APPLICABLE")


if __name__ == "__main__":
    unittest.main()
