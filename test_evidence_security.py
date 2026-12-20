#!/usr/bin/env python3
"""Temporary-only persistence/artifact/notification security regression checks."""

from __future__ import annotations

import contextlib
import gc
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import database
import forensics
import integrity
import notification_engine
import report_generator


class TemporaryEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db_path = self.root / "security.sqlite"
        self.evidence_dir = self.root / "evidence"
        self.reports_dir = self.root / "reports"
        self.environment = patch.dict(os.environ, {
            "NEURASHIELD_DB_PATH": str(self.db_path), "NEURASHIELD_EVIDENCE_DIR": str(self.evidence_dir),
            "NEURASHIELD_REPORTS_DIR": str(self.reports_dir), "NEURASHIELD_TELEGRAM_TOKEN": "",
            "NEURASHIELD_TELEGRAM_CHAT_ID": "", "NEURASHIELD_WEBHOOK_URL": "",
            "NEURASHIELD_NOTIFICATION_TIMEOUT": "3", "NEURASHIELD_TRAFFIC_HISTORY_LIMIT": "10000",
            "NEURASHIELD_EVIDENCE_MAX_BYTES": str(8 * 1024 * 1024), "NEURASHIELD_EVIDENCE_MAX_PACKETS": "2048",
        })
        self.environment.start()
        database.close_connection()
        database.init_db()

    def tearDown(self):
        database.close_connection()
        self.environment.stop()
        self.temporary.cleanup()

    def incident(self, **overrides):
        fields = dict(rule_id="R001", threat="PORT_SCAN", severity="HIGH", confidence=96,
                      source_ip="192.0.2.1", destination_ip="192.0.2.2", evidence="Behavioral summary",
                      detection_method="RULE", action_taken="ALERT_ONLY", protocol="TCP")
        fields.update(overrides)
        return database.log_incident(**fields)

    def record_evidence(self):
        incident_id = self.incident()
        database.update_incident_evidence(incident_id, "", "")
        return incident_id, database.get_evidence_for_incident(incident_id)


class DatabaseAndLedgerSecurity(TemporaryEvidenceTest):
    def test_environment_paths_and_connection_settings(self):
        self.assertTrue(self.db_path.exists())
        conn = database.get_connection()
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
        old = conn
        database.close_connection()
        with self.assertRaises(sqlite3.ProgrammingError):
            old.execute("SELECT 1")
        self.assertIsNot(old, database.get_connection())
        alternate = self.root / "alternate.sqlite"
        database.init_db(alternate)
        self.assertTrue(alternate.exists())
        self.assertEqual(database.get_connection().execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 0)

    def test_worker_exit_closes_its_thread_owned_connection(self):
        closed = []
        original_connect = sqlite3.connect

        class TrackedConnection(sqlite3.Connection):
            def close(self):
                closed.append(threading.get_ident())
                super().close()

        def connect(*args, **kwargs):
            return original_connect(*args, **kwargs, factory=TrackedConnection)

        identities = []
        with patch.object(database.sqlite3, "connect", side_effect=connect):
            def worker():
                database.get_connection(self.db_path).execute("SELECT 1")
                identities.append(threading.get_ident())
            thread = threading.Thread(target=worker)
            thread.start()
            thread.join()
            gc.collect()
        self.assertEqual(closed, identities)

    def test_legacy_migration_preserves_rows_and_historical_hashes(self):
        legacy = self.root / "legacy.sqlite"
        with contextlib.closing(sqlite3.connect(legacy)) as conn:
            conn.executescript("""
                CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL, threat TEXT NOT NULL, severity TEXT NOT NULL, confidence INTEGER NOT NULL,
                    source_ip TEXT NOT NULL, destination_ip TEXT NOT NULL, source_port TEXT, destination_port TEXT,
                    protocol TEXT, evidence TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
                INSERT INTO incidents(timestamp,rule_id,threat,severity,confidence,source_ip,destination_ip,evidence)
                    VALUES ('2026-01-01','OLD','SCAN','HIGH',90,'192.0.2.1','192.0.2.2','retained');
                CREATE TABLE evidence_records(id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL,
                    pcap_path TEXT, pcap_hash TEXT, record_hash TEXT NOT NULL,
                    previous_hash TEXT, chain_hash TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
            """)
            historical = "a" * 64
            chain_hash = integrity.calculate_chain_hash(integrity.GENESIS_HASH, "", historical)
            conn.execute("INSERT INTO evidence_records(incident_id,pcap_path,pcap_hash,record_hash,previous_hash,chain_hash) VALUES(1,'','',?,?,?)",
                         (historical, integrity.GENESIS_HASH, chain_hash))
            conn.commit()
        database.init_db(legacy)
        database.init_db(legacy)
        entry = database.get_evidence_for_incident(1, legacy)
        self.assertEqual(entry["record_hash"], historical)
        self.assertEqual(entry["chain_hash"], chain_hash)
        self.assertEqual(entry["canonical_version"], "legacy-unversioned")
        self.assertEqual(database.get_incident(1, legacy)["evidence"], "retained")
        result = integrity.verify_incident(database.get_incident(1, legacy), entry)
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "LEGACY_UNVERIFIABLE")

    def test_traffic_retention_preserves_incident_evidence(self):
        incident_id, evidence = self.record_evidence()
        with patch.dict(os.environ, {"NEURASHIELD_TRAFFIC_HISTORY_LIMIT": "3"}):
            ids = [database.log_traffic_stats(1, index, index * 10, 1, 10) for index in range(8)]
        self.assertEqual([row["id"] for row in database.get_traffic_stats_history(100)], ids[-3:])
        self.assertIsNotNone(database.get_incident(incident_id))
        self.assertEqual(database.get_evidence_for_incident(incident_id)["record_hash"], evidence["record_hash"])

    def test_clear_reports_incident_count_and_explicit_missing_ledger_status(self):
        incident_id, evidence = self.record_evidence()
        artifact = self.root / "retained.pcap"
        artifact.write_bytes(b"never automatically erase evidence")
        other_id = self.incident()
        database.update_incident_evidence(other_id, str(artifact), integrity.calculate_file_hash(artifact))
        for _ in range(5):
            database.log_traffic_stats(1, 1, 1, 1, 1)
        self.assertEqual(database.clear_incidents(), 2)
        self.assertEqual(database.get_traffic_stats_history(), [])
        self.assertTrue(artifact.exists())
        self.assertEqual(database.get_evidence_for_incident(incident_id)["incident_status"], "MISSING")
        chain = database.get_full_evidence_chain()
        self.assertEqual(len(chain), 2)
        result = integrity.verify_evidence_chain(chain)
        self.assertTrue(result["chain_valid"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["status"], "INCIDENT_MISSING")
        self.assertEqual(database.clear_incidents(), 0)

    def test_missing_incident_does_not_create_an_orphan(self):
        self.assertFalse(database.update_incident_evidence(9000, "", ""))
        self.assertEqual(database.get_full_evidence_chain(), [])
        self.assertIsNone(database.get_evidence_for_incident(9000))
        self.assertFalse(database.get_connection().in_transaction)

    def test_failed_append_rolls_back_incident_evidence_update(self):
        incident_id = self.incident()
        conn = database.get_connection()
        conn.execute("CREATE TRIGGER reject_ledger BEFORE INSERT ON evidence_records BEGIN SELECT RAISE(ABORT, 'test failure'); END")
        conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            database.update_incident_evidence(incident_id, str(self.root / "sample.pcap"), "a" * 64)
        self.assertEqual(database.get_incident(incident_id)["pcap_path"], "")
        self.assertEqual(database.get_incident(incident_id)["sha256_hash"], "")
        self.assertEqual(database.get_full_evidence_chain(), [])

    def test_concurrent_append_is_one_serial_chain(self):
        ids = [self.incident() for _ in range(12)]

        def append(incident_id):
            try:
                return database.update_incident_evidence(incident_id, "", "", self.db_path)
            finally:
                database.close_connection()

        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertTrue(all(pool.map(append, ids)))
        chain = database.get_full_evidence_chain()
        self.assertEqual(len(chain), len(ids))
        self.assertEqual(chain[0]["previous_hash"], integrity.GENESIS_HASH)
        self.assertEqual(len({entry["chain_hash"] for entry in chain}), len(ids))
        for predecessor, successor in zip(chain, chain[1:]):
            self.assertEqual(successor["previous_hash"], predecessor["chain_hash"])
        self.assertTrue(integrity.verify_evidence_chain(chain)["valid"])

    def test_action_detection_and_confidence_are_hashed(self):
        incident_id, evidence = self.record_evidence()
        incident = database.get_incident(incident_id)
        for field, value in (("action_taken", "BLOCK_FAILED"), ("detection_method", "ML"), ("confidence", 10)):
            with self.subTest(field=field):
                changed = {**incident, field: value}
                self.assertFalse(integrity.verify_incident(changed, evidence)["record_valid"])
                self.assertNotEqual(integrity.calculate_record_hash(changed), evidence["record_hash"])
        conn = database.get_connection()
        conn.execute("UPDATE incidents SET action_taken = 'BLOCK_FAILED' WHERE id = ?", (incident_id,))
        conn.commit()
        result = integrity.verify_evidence_chain(database.get_full_evidence_chain())
        self.assertTrue(result["chain_valid"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["entries"][0]["record"]["status"], "TAMPERED_OR_CORRUPTED")

    def test_chain_checks_genesis_predecessor_and_missing_hashes(self):
        self.record_evidence()
        self.record_evidence()
        chain = database.get_full_evidence_chain()
        for index in (0, 1):
            with self.subTest(index=index):
                altered = [dict(entry) for entry in chain]
                altered[index]["previous_hash"] = "f" * 64
                altered[index]["chain_hash"] = integrity.calculate_chain_hash("f" * 64, "", altered[index]["record_hash"])
                result = integrity.verify_evidence_chain(altered)
                self.assertFalse(result["chain_valid"])
                self.assertEqual(result["status"], "CHAIN_PREDECESSOR_MISMATCH")
        for field in ("previous_hash", "chain_hash", "record_hash"):
            with self.subTest(field=field):
                altered = [dict(entry) for entry in chain]
                altered[0][field] = ""
                result = integrity.verify_evidence_chain(altered)
                self.assertFalse(result["valid"])
                self.assertEqual(result["status"], "MISSING_OR_INVALID_HASH")

    def test_missing_chain_tip_cannot_silently_restart_genesis(self):
        incident_id, evidence = self.record_evidence()
        conn = database.get_connection()
        conn.execute("UPDATE evidence_records SET chain_hash = ''")
        conn.commit()
        with self.assertRaises(ValueError):
            database.update_incident_evidence(incident_id, "", "")
        self.assertEqual(len(database.get_full_evidence_chain()), 1)

    def test_actual_pcap_audited_and_missing_file_has_no_record_fallback(self):
        incident_id = self.incident()
        path = self.root / "audit.pcap"
        path.write_bytes(b"original PCAP")
        expected = integrity.calculate_file_hash(path)
        database.update_incident_evidence(incident_id, str(path), file_hash=expected)
        self.assertTrue(integrity.verify_evidence_chain(database.get_full_evidence_chain())["valid"])
        path.write_bytes(b"tampered PCAP")
        result = integrity.verify_evidence_chain(database.get_full_evidence_chain())
        self.assertTrue(result["chain_valid"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["entries"][0]["pcap"]["status"], "TAMPERED_OR_CORRUPTED")
        path.unlink()
        result = integrity.verify_incident(database.get_incident(incident_id), database.get_evidence_for_incident(incident_id))
        self.assertFalse(result["valid"])
        self.assertTrue(result["record_valid"])
        self.assertEqual(result["pcap"]["status"], "FILE_NOT_FOUND")
        self.assertIsNone(result["pcap"]["computed_hash"])

    def test_missing_file_hash_and_wrong_incident_are_unverifiable(self):
        incident_id, evidence = self.record_evidence()
        path = self.root / "file.pcap"
        path.write_bytes(b"data")
        with self.assertRaises(ValueError):
            database.update_incident_evidence(incident_id, str(path), "")
        invalid = {**evidence, "pcap_path": str(path), "pcap_hash": ""}
        result = integrity.verify_incident(database.get_incident(incident_id), invalid)
        self.assertFalse(result["valid"])
        self.assertEqual(result["pcap"]["status"], "MISSING_OR_INVALID_HASH")
        other = database.get_incident(self.incident())
        self.assertEqual(integrity.verify_incident(other, evidence)["record"]["status"], "INCIDENT_ID_MISMATCH")


@unittest.skipUnless(forensics.HAS_SCAPY, "Scapy unavailable")
class ArtifactSecurity(TemporaryEvidenceTest):
    def packets(self):
        from scapy.all import IP, TCP
        return [IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=4321, dport=80)]

    def test_environment_private_permissions_traversal_and_collision(self):
        path = forensics.save_incident_pcap("../../outside", self.packets(), "../../unsafe/<b>stamp</b>")
        other = forensics.save_incident_pcap("../../outside", self.packets(), "../../unsafe/<b>stamp</b>")
        self.assertEqual(path.parent, self.evidence_dir.resolve())
        self.assertNotIn("/", path.name)
        self.assertNotEqual(path, other)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.evidence_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(forensics.get_all_pcap_files()), 2)

    def test_existing_artifact_is_never_overwritten_even_on_uuid_collision(self):
        with patch.object(forensics.uuid, "uuid4", return_value=SimpleNamespace(hex="fixed")):
            first = forensics.save_incident_pcap(1, self.packets(), "same")
        original = first.read_bytes()
        with patch.object(forensics.uuid, "uuid4", side_effect=[SimpleNamespace(hex="fixed"), SimpleNamespace(hex="unique")]):
            second = forensics.save_incident_pcap(1, self.packets(), "same")
        self.assertNotEqual(first, second)
        self.assertEqual(first.read_bytes(), original)

    def test_packet_and_byte_budgets_are_enforced(self):
        from scapy.all import rdpcap
        packets = self.packets() * 5
        # An IPv4/TCP packet is 40 bytes, plus a 16-byte record and 24-byte header.
        with patch.dict(os.environ, {"NEURASHIELD_EVIDENCE_MAX_BYTES": "80"}):
            path = forensics.save_incident_pcap(1, packets)
        self.assertLessEqual(path.stat().st_size, 80)
        self.assertEqual(len(rdpcap(str(path))), 1)
        with patch.dict(os.environ, {"NEURASHIELD_EVIDENCE_MAX_PACKETS": "2"}):
            path = forensics.save_incident_pcap(1, packets)
        self.assertEqual(len(rdpcap(str(path))), 2)

    def test_writer_failure_leaves_no_partial_or_fake_evidence(self):
        forensics.init_forensics_dir()
        with patch.object(forensics, "wrpcap", side_effect=OSError("sensitive packet contents")), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertIsNone(forensics.save_incident_pcap(1, self.packets()))
        self.assertEqual(list(self.evidence_dir.iterdir()), [])
        self.assertNotIn("sensitive", output.getvalue())

    def test_unexpected_writer_size_is_never_published(self):
        def oversized_writer(path, packets):
            Path(path).write_bytes(b"x" * 100)

        with patch.dict(os.environ, {"NEURASHIELD_EVIDENCE_MAX_BYTES": "80"}), patch.object(forensics, "wrpcap", side_effect=oversized_writer), contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(forensics.save_incident_pcap(1, self.packets()))
        self.assertEqual(list(self.evidence_dir.iterdir()), [])

    def test_symlink_root_and_symlink_artifacts_are_rejected(self):
        real_dir = self.root / "real"
        real_dir.mkdir()
        linked_dir = self.root / "linked"
        linked_dir.symlink_to(real_dir, target_is_directory=True)
        with self.assertRaises(ValueError):
            forensics.init_forensics_dir(linked_dir)
        directory = forensics.init_forensics_dir()
        target = self.root / "outside.pcap"
        target.write_bytes(b"outside")
        (directory / "linked.pcap").symlink_to(target)
        self.assertEqual(forensics.get_all_pcap_files(), [])
        self.assertIsNone(integrity.calculate_file_hash(directory / "linked.pcap"))


class ReportSecurity(TemporaryEvidenceTest):
    def test_missing_reportlab_fails_clearly_without_fake_pdf(self):
        with patch.object(report_generator, "HAS_REPORTLAB", False):
            with self.assertRaisesRegex(RuntimeError, "ReportLab is required"):
                report_generator.generate_incident_pdf_report({"id": "../../escape"})
        self.assertFalse(self.reports_dir.exists())

    @unittest.skipUnless(report_generator.HAS_REPORTLAB, "ReportLab unavailable")
    def test_real_pdf_escaped_markup_recorded_action_and_unique_private_files(self):
        incident_id, evidence = self.record_evidence()
        incident = database.get_incident(incident_id)
        hostile = {**incident, "id": "../../escape", "timestamp": "../../time", "threat": "<b>PORT_SCAN</b>",
                   "evidence": "<a href='file:///secret'>payload & data</a>", "action_taken": "BLOCK_FAILED",
                   "evidence_record": evidence}
        paragraphs = []
        original_paragraph = report_generator.Paragraph

        def paragraph(text, *args, **kwargs):
            paragraphs.append(text)
            return original_paragraph(text, *args, **kwargs)

        with patch.object(report_generator, "Paragraph", side_effect=paragraph):
            first = report_generator.generate_incident_pdf_report(hostile)
            second = report_generator.generate_incident_pdf_report(hostile)
        self.assertEqual(first.parent, self.reports_dir.resolve())
        self.assertNotEqual(first, second)
        self.assertTrue(first.read_bytes().startswith(b"%PDF-"))
        self.assertEqual(first.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.reports_dir.stat().st_mode & 0o777, 0o700)
        rendered = "\n".join(paragraphs)
        self.assertIn("&lt;b&gt;PORT_SCAN&lt;/b&gt;", rendered)
        self.assertNotIn("<a href=", rendered)
        self.assertIn("BLOCK_FAILED", rendered)
        self.assertNotIn("ACTIVE IPTABLES DROP", rendered)
        self.assertIn("INCIDENT_ID_MISMATCH", rendered)
        self.assertIn("not immutable", rendered)
        self.assertEqual(len(report_generator.get_all_pdf_reports()), 2)

    @unittest.skipUnless(report_generator.HAS_REPORTLAB, "ReportLab unavailable")
    def test_pdf_build_failure_is_atomic(self):
        incident = database.get_incident(self.incident())
        with patch.object(report_generator.SimpleDocTemplate, "build", side_effect=RuntimeError("failed")):
            with self.assertRaises(RuntimeError):
                report_generator.generate_incident_pdf_report(incident)
        self.assertEqual(list(self.reports_dir.iterdir()), [])


class NotificationSecurity(TemporaryEvidenceTest):
    def alert(self):
        return {"threat": "SCAN*[link](x)", "severity": "HIGH", "rule_id": "R_001", "source_ip": "192.0.2.1",
                "evidence": "summary\nFORGED LINE\x1b[31m", "action_taken": "BLOCK_FAILED"}

    def response(self, body=b'{"ok":true}', status=200):
        response = Mock(status=status)
        response.read.return_value = body
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        return response

    def test_console_fallback_reports_actual_action_and_sanitizes_control_text(self):
        engine = notification_engine.NotificationEngine("", "")
        with patch.object(engine._opener, "open") as network, contextlib.redirect_stdout(io.StringIO()) as output:
            result = engine.send_alert(self.alert())
        network.assert_not_called()
        self.assertEqual(result["status"], "LOGGED_LOCAL")
        self.assertIn("Action: BLOCK_FAILED", output.getvalue())
        self.assertNotIn("Quarantine Applied", output.getvalue())
        self.assertNotIn("\x1b", output.getvalue())
        self.assertNotIn("\nFORGED", output.getvalue())

    def test_telegram_escaped_markdown_actual_action_and_bounded_dispatch(self):
        engine = notification_engine.NotificationEngine("123:private_token", "chat")
        response = self.response()
        with patch.object(engine._opener, "open", return_value=response) as network:
            result = engine.send_alert(self.alert())
        self.assertTrue(result["sent"])
        self.assertEqual(result["channel"], "TELEGRAM")
        request = network.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(payload["parse_mode"], "MarkdownV2")
        self.assertIn("SCAN\\*\\[link\\]\\(x\\)", payload["text"])
        self.assertIn("BLOCK\\_FAILED", payload["text"])
        self.assertLess(len(payload["text"]), 4096)
        self.assertLessEqual(network.call_args.kwargs["timeout"], 5)
        response.read.assert_called_once_with(8193)

    def test_error_logs_and_results_never_expose_token_or_token_url(self):
        token = "123:secret_token"
        engine = notification_engine.NotificationEngine(token, "chat")
        alert = {**self.alert(), "evidence": token}
        with patch.object(engine._opener, "open", side_effect=OSError(f"https://api.telegram.org/bot{token}/sendMessage failed")), contextlib.redirect_stdout(io.StringIO()) as output:
            result = engine.send_alert(alert)
        self.assertFalse(result["sent"])
        self.assertTrue(result["console_logged"])
        self.assertNotIn(token, output.getvalue())
        self.assertNotIn(token, json.dumps(result))
        self.assertEqual(result["error"], "OSError")

    def test_telegram_api_rejection_is_not_success(self):
        engine = notification_engine.NotificationEngine("123:token", "chat")
        with patch.object(engine._opener, "open", return_value=self.response(b'{"ok":false}')), contextlib.redirect_stdout(io.StringIO()):
            result = engine.send_alert(self.alert())
        self.assertFalse(result["sent"])
        self.assertEqual(result["status"], "API_REJECTED")

    def test_https_webhook_dispatch_and_http_rejection(self):
        engine = notification_engine.NotificationEngine("", "", webhook_url="https://example.invalid/alerts")
        with patch.object(engine._opener, "open", return_value=self.response(b"ok", 202)) as network:
            result = engine.send_alert(self.alert())
        self.assertTrue(result["sent"])
        self.assertEqual(result["channel"], "WEBHOOK")
        payload = json.loads(network.call_args.args[0].data)
        self.assertEqual(payload["incident"]["action_taken"], "BLOCK_FAILED")
        self.assertIn("Action: BLOCK_FAILED", payload["text"])
        for url in ("http://example.invalid/alerts", "https://user:password@example.invalid/alerts",
                    "https://[invalid/alerts", "https://example.invalid/alerts\nforged"):
            engine = notification_engine.NotificationEngine("", "", webhook_url=url)
            with patch.object(engine._opener, "open") as network, contextlib.redirect_stdout(io.StringIO()):
                result = engine.send_alert(self.alert())
            network.assert_not_called()
            self.assertFalse(result["sent"])
            self.assertEqual(result["status"], "HTTPS_REQUIRED")

    def test_configured_dual_channels_and_response_budget(self):
        with patch.dict(os.environ, {"NEURASHIELD_TELEGRAM_TOKEN": "123:token", "NEURASHIELD_TELEGRAM_CHAT_ID": "chat",
                                     "NEURASHIELD_WEBHOOK_URL": "https://example.invalid/alerts"}):
            engine = notification_engine.NotificationEngine()
        with patch.object(engine._opener, "open", side_effect=[self.response(), self.response(b"ok", 204)]) as network:
            result = engine.send_alert(self.alert())
        self.assertEqual(network.call_count, 2)
        self.assertEqual(result["status"], "DELIVERED")
        self.assertEqual(result["channel"], "MULTI")
        with patch.object(engine._opener, "open", return_value=self.response(b"x" * 8193)), contextlib.redirect_stdout(io.StringIO()):
            result = engine.send_alert(self.alert())
        self.assertFalse(result["sent"])
        self.assertTrue(all(channel["status"] == "RESPONSE_TOO_LARGE" for channel in result["channels"]))

    def test_dispatch_concurrency_limit_has_no_unbounded_queue(self):
        engine = notification_engine.NotificationEngine("123:token", "chat")
        exhausted = threading.BoundedSemaphore(0)
        with patch.object(notification_engine, "_dispatch_slots", exhausted), patch.object(engine._opener, "open") as network, contextlib.redirect_stdout(io.StringIO()):
            result = engine.send_alert(self.alert())
        network.assert_not_called()
        self.assertEqual(result["status"], "DISPATCH_BUSY")


if __name__ == "__main__":
    unittest.main()
