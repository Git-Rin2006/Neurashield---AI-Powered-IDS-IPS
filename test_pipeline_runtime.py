"""Isolated runtime regressions: temporary storage, mocked sockets/firewall/models."""
from __future__ import annotations

import os
import tempfile
import time
import threading
import unittest
from collections import OrderedDict
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
from unittest.mock import Mock, patch

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, rdpcap
import capture
import database
import forensics
import integrity
import queue_manager as pipeline
from flow_aggregator import FlowAggregator, PacketMetadata
from ml_detector import MLDetector, MLAlert
from rule_detector import RuleDetector, SecurityAlert, get_rule_registry
from self_learning import SelfLearningEngine


class PipelineRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp/omnirush")))
        self.db = self.root / "runtime.sqlite"
        self.evidence = self.root / "evidence"
        self.stack.enter_context(patch.dict(os.environ, {
            "NEURASHIELD_DB_PATH": str(self.db), "NEURASHIELD_EVIDENCE_DIR": str(self.evidence),
            "NEURASHIELD_REPORTS_DIR": str(self.root / "reports"), "NEURASHIELD_IPS_ENABLED": "false",
            "NEURASHIELD_CAPTURE_ENABLED": "false", "NEURASHIELD_MODEL_PERSISTENCE": "false",
            "NEURASHIELD_IPS_ML_ENABLED": "false", "NEURASHIELD_AUTO_REPORTS": "false",
            "NEURASHIELD_TELEGRAM_TOKEN": "", "NEURASHIELD_WEBHOOK_URL": "",
        }))
        self.stack.enter_context(patch.object(forensics, "EVIDENCE_DIR", self.evidence))
        self.stack.enter_context(patch.object(pipeline, "flow_aggregator", FlowAggregator()))
        self.stack.enter_context(patch.object(pipeline, "rule_detector", RuleDetector()))
        self.stack.enter_context(patch.object(pipeline, "ml_detector", MLDetector(load_models=False, enable_self_learning=False)))
        self.notifier = self.stack.enter_context(patch("notification_engine.send_security_notification", return_value={"sent": True}))
        self.firewall = Mock()
        self.firewall.evaluate_alert.return_value = True
        self.stack.enter_context(patch.object(pipeline.ips_engine, "get_ips_engine", return_value=self.firewall))
        self.stack.enter_context(patch.object(pipeline.ips_engine, "_ips_instance", None))
        self.stack.enter_context(patch.object(pipeline, "packet_queue", Queue(maxsize=16)))
        self.stack.enter_context(patch.object(pipeline, "dedup_cache", OrderedDict()))
        self.stack.enter_context(patch.object(pipeline, "_ml_alert_times", OrderedDict()))
        self.stack.enter_context(patch.object(pipeline, "worker_errors", {}))
        for name in ("processed_packets", "processed_bytes", "dropped_packets", "notification_dropped", "report_dropped"):
            self.stack.enter_context(patch.object(pipeline, name, 0))
        self.stack.enter_context(patch("self_learning.joblib.dump", side_effect=AssertionError("Tests must not dump models")))
        self.stack.enter_context(patch("self_learning.IsolationForest.fit", side_effect=AssertionError("Tests must not train models")))
        database.init_db()
        self.addCleanup(database.close_connection)
        self.addCleanup(pipeline.stop_background_pipeline)
        self.addCleanup(pipeline.stop_background_pipeline)

    def add_packet(self, packet, timestamp=None):
        packet.time = time.time() if timestamp is None else timestamp
        metadata = pipeline.extract_metadata(packet, "replay", validate_interface=False)
        self.assertIsNotNone(metadata)
        token = pipeline.flow_aggregator.capture_snapshot(packet)
        return pipeline.flow_aggregator.update(metadata, snapshot_id=token)

    def test_udp_icmp_direction_and_frequency(self):
        for protocol in (UDP(sport=40000, dport=53), ICMP(type=8), ICMP(type=0)):
            aggregator = FlowAggregator()
            packet = IP(src="192.168.1.100", dst="10.0.0.1") / protocol
            metadata = pipeline.extract_metadata(packet, "replay", validate_interface=False)
            features = aggregator.generate_features(aggregator.update(metadata))
            self.assertEqual(features["source_ip"], "192.168.1.100")
            self.assertEqual(features["connection_frequency"], 1)

    def test_syn_boundary_balanced_and_cross_flow_flood(self):
        now = time.time()
        for i in range(20):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / TCP(sport=40000 + i, dport=80, flags="S"), now + i * .01)
        features = pipeline.flow_aggregator.generate_features(flow)
        self.assertNotIn("R003", [alert.rule_id for alert in RuleDetector().analyze(features)])
        flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / TCP(sport=40100, dport=80, flags="S"), now + .21)
        self.assertIn("R003", [alert.rule_id for alert in RuleDetector().analyze(pipeline.flow_aggregator.generate_features(flow))])
        features = {**pipeline.flow_aggregator.generate_features(flow), "syn_count": 25, "ack_count": 25,
                    "syn_count_5s": 25, "syn_ack_ratio": 1, "syn_ack_ratio_5s": 1}
        self.assertNotIn("R003", [alert.rule_id for alert in RuleDetector().analyze(features)])

    def test_live_features_reach_sustained_rate_rules(self):
        now = time.time()
        for i in range(601):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") /
                TCP(sport=40000, dport=443, flags="A", seq=i) / Raw(b"x" * 10000), now + i * .01)
        features = pipeline.flow_aggregator.generate_features(flow)
        rules = {alert.rule_id for alert in RuleDetector().analyze(features)}
        # >100/s and >1MB/s, duration 6s, with more than 500 packets.
        self.assertTrue({"R007", "R008"} <= rules)

    def test_scan_pipeline_pcap_and_ledger(self):
        now = time.time()
        for i in range(21):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") /
                                  TCP(sport=40000 + i, dport=1000 + i, flags="S"), now + i * .01)
        ids = pipeline.print_completed_flow(flow, finalized=False)
        self.assertTrue(ids)
        incident = database.get_incident(ids[0])
        self.assertEqual(incident["threat"], "PORT_SCAN")
        self.assertEqual(incident["action_taken"], "ALERT_ONLY_IDS_MODE")
        self.assertEqual(incident["detection_method"], "RULE")
        self.assertTrue(Path(incident["pcap_path"]).is_file())
        self.assertEqual(len(rdpcap(incident["pcap_path"])), 21)
        self.assertTrue(integrity.verify_evidence_chain(database.get_full_evidence_chain())["valid"])

    def test_capture_permission_failure_is_degraded(self):
        with patch.object(pipeline, "discover_interfaces", return_value=["fixture"]), \
             patch.object(pipeline, "interface_exists", return_value=True), \
             patch.object(pipeline, "get_interface_ipv4", return_value="10.0.0.1"), \
             patch.object(pipeline.conf, "L2listen", side_effect=PermissionError):
            self.assertFalse(pipeline.start_background_pipeline(capture=True))
            status = pipeline.get_pipeline_status()
            self.assertEqual(status["status"], "DEGRADED")
            self.assertEqual(status["capture_errors"]["fixture"], "PermissionError")
            self.assertTrue(status["started"])
            self.assertTrue(status["analysis_workers_alive"])
            self.assertFalse(status["healthy"])
            self.assertEqual(status["interface_status"], [
                {"name": "fixture", "ip": "10.0.0.1", "status": "ERROR", "error": "PermissionError"}])
            self.assertFalse(pipeline.start_background_pipeline(capture=True))

    def test_replay_is_offline_and_workers_stop(self):
        self.assertTrue(pipeline.start_background_pipeline(capture=False))
        packet = IP(src="198.51.100.10", dst="10.0.0.1") / UDP(sport=40000, dport=123)
        self.assertTrue(pipeline.enqueue_packet(packet, "replay", replay=True))
        pipeline.packet_queue.join()
        self.assertEqual(pipeline.get_pipeline_status()["status"], "OFFLINE")
        self.assertTrue(pipeline.stop_background_pipeline())
        self.assertFalse(pipeline.get_pipeline_status()["analysis_workers_alive"])
        self.assertEqual(pipeline.get_pipeline_status()["status"], "STOPPED")
        self.assertTrue(pipeline.start_background_pipeline(capture=False))

    def test_flow_read_contract_does_not_consume_reporter_snapshot(self):
        flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / TCP(flags="S"))
        features = pipeline.get_active_flow_features(limit=1)
        self.assertEqual(features, [pipeline.flow_aggregator.get_flow_features(flow)])
        self.assertEqual(pipeline.get_active_flow_features(limit=0), [])
        self.assertEqual(pipeline.get_node_last_seen("198.51.100.10"), flow.last_time)
        self.assertIsNone(pipeline.get_node_last_seen("192.0.2.254"))
        features[0]["interfaces"].append("mutated")
        self.assertNotIn("mutated", pipeline.flow_aggregator.get_flow_features(flow)["interfaces"])
        self.assertNotIn("snapshot_ids", features[0])
        self.assertEqual(flow.last_analyzed_packets, 0)
        self.assertEqual(len(pipeline.flow_aggregator.snapshot_flows()), 1)

    def test_dedup_preserves_same_interface_retransmissions(self):
        with patch.object(pipeline, "dedup_cache", OrderedDict()):
            packet = IP(src="198.51.100.10", dst="10.0.0.1") / TCP(flags="S")
            self.assertFalse(pipeline.is_duplicate(packet, interface="one"))
            self.assertFalse(pipeline.is_duplicate(packet, interface="one"))
            forwarded = packet.copy()
            forwarded[IP].ttl -= 1
            self.assertTrue(pipeline.is_duplicate(forwarded, interface="two"))
            self.assertTrue(pipeline.is_duplicate(forwarded, interface="two"))
            self.assertFalse(pipeline.is_duplicate(forwarded, interface="two"))

    def test_dedup_five_seconds_expiry_and_third_interface(self):
        packet = IP(src="198.51.100.10", dst="10.0.0.1") / TCP(flags="S")
        with patch.object(pipeline.time, "monotonic", side_effect=[10, 14.9, 15, 15.1]):
            self.assertFalse(pipeline.is_duplicate(packet, interface="one"))
            self.assertTrue(pipeline.is_duplicate(packet, interface="two"))
            self.assertTrue(pipeline.is_duplicate(packet, interface="three"))
            self.assertFalse(pipeline.is_duplicate(packet, interface="two"))

    def test_dedup_global_and_repeated_fingerprint_limits(self):
        with patch.object(pipeline, "MAX_DEDUP_CACHE", 4), patch.object(pipeline, "MAX_DEDUP_REPEATS", 2):
            for i in range(10):
                packet = IP(src="198.51.100.10", dst="10.0.0.1", id=i) / TCP(flags="S")
                self.assertFalse(pipeline.is_duplicate(packet, interface="one"))
            self.assertLessEqual(sum(map(len, pipeline.dedup_cache.values())), 4)
            for _ in range(10):
                self.assertFalse(pipeline.is_duplicate(packet, interface="one"))
            self.assertLessEqual(sum(map(len, pipeline.dedup_cache.values())), 4)
            self.assertLessEqual(len(pipeline.dedup_cache[pipeline.packet_fingerprint(packet)]), 2)

    def test_capture_defaults_and_designated_missing_interfaces(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(capture.get_configured_interfaces(), ["ens33", "ens37", "ens38"])
            self.assertEqual(pipeline.discover_interfaces(), ["ens33", "ens37", "ens38"])
        with patch.dict(os.environ, {"NEURASHIELD_INTERFACES": "ens33, ens37 ens33"}):
            self.assertEqual(capture.get_configured_interfaces(), ["ens33", "ens37"])
        with patch.object(pipeline, "interface_exists", return_value=False), \
             patch.object(pipeline, "get_interface_ipv4", return_value=None):
            self.assertFalse(pipeline.start_background_pipeline(capture=True, interfaces=["absent"]))
            self.assertEqual(pipeline.get_pipeline_status()["interface_status"][0]["status"], "ERROR")

    def test_legacy_capture_failure_stops_started_analysis(self):
        with patch.object(pipeline, "interface_exists", return_value=True), \
             patch.object(pipeline, "get_interface_ipv4", return_value="10.0.0.1"), \
             patch.object(pipeline.conf, "L2listen", side_effect=PermissionError):
            self.assertEqual(capture.start_capture("fixture"), 1)
        self.assertEqual(pipeline.get_pipeline_status()["status"], "STOPPED")
        self.assertFalse(pipeline.get_pipeline_status()["analysis_workers_alive"])

    def test_idle_capture_has_timeout_closes_and_restarts(self):
        listener = Mock()
        called = threading.Event()

        def idle_sniff(**kwargs):
            self.assertEqual(kwargs["timeout"], pipeline.CAPTURE_CHUNK_SECONDS)
            self.assertFalse(kwargs["store"])
            called.set()
            pipeline.stop_event.wait(kwargs["timeout"])

        with patch.object(pipeline, "interface_exists", return_value=True), \
             patch.object(pipeline, "get_interface_ipv4", return_value="10.0.0.1"), \
             patch.object(pipeline.conf, "L2listen", return_value=listener), \
             patch.object(pipeline, "sniff", side_effect=idle_sniff):
            for _ in range(2):
                called.clear()
                self.assertTrue(pipeline.start_background_pipeline(capture=True, interfaces=["fixture"]))
                self.assertTrue(called.wait(1))
                status = pipeline.get_pipeline_status()
                self.assertEqual(status["status"], "ACTIVE")
                self.assertTrue(status["healthy"])
                start = time.monotonic()
                self.assertTrue(pipeline.stop_background_pipeline())
                self.assertLess(time.monotonic() - start, 2)
                self.assertFalse(any(t.is_alive() for t in pipeline.capture_threads))
        listener.close.assert_called()

    def test_status_current_rates_decay_and_do_not_require_database(self):
        self.assertTrue(pipeline.start_background_pipeline(capture=False))
        now = time.monotonic()
        with pipeline.stats_lock:
            pipeline._rate_time = now - 2
            pipeline._rate_packets = pipeline._rate_bytes = 0
            pipeline.processed_packets, pipeline.processed_bytes = 100, 2000
        with patch.object(pipeline.time, "monotonic", return_value=now):
            status = pipeline.get_pipeline_status()
            self.assertEqual(status["packet_rate"], 50)
            self.assertEqual(status["byte_rate"], 1000)
        with patch.object(pipeline.time, "monotonic", return_value=now + 2):
            self.assertEqual(pipeline.get_pipeline_status()["packet_rate"], 0)

    def test_raw_snapshots_per_flow_and_global_caps(self):
        aggregator = FlowAggregator(pcap_flow_packets=2, pcap_flow_bytes=256,
                                    pcap_global_packets=3, pcap_global_bytes=300, pcap_snaplen=80)
        now = time.time()
        for i in range(12):
            packet = IP(src="198.51.100.10", dst="10.0.0.1") / UDP(sport=40000 + i // 4, dport=123) / Raw(b"private-payload" * 30)
            packet.time = now + i * .01
            token = aggregator.capture_snapshot(packet)
            metadata = pipeline.extract_metadata(packet, "replay", validate_interface=False)
            flow = aggregator.update(metadata, token)
            status = aggregator.get_pcap_status()
            self.assertLessEqual(status["retained_packets"], 3)
            self.assertLessEqual(status["retained_bytes"], 300)
            self.assertLessEqual(len(flow.snapshot_ids), 2)
            self.assertTrue(all(len(bytes(p)) <= 80 for p in aggregator.get_flow_packets(flow)))
        features = aggregator.get_active_flow_features(100)
        self.assertNotIn("private-payload", str(features))
        self.assertNotIn("snapshot_ids", str(features))
        for flow in aggregator.flush():
            aggregator.release_flow(flow)
        self.assertEqual(aggregator.get_pcap_status()["retained_bytes"], 0)

    def test_full_queue_discards_pending_raw_snapshot(self):
        with patch.object(pipeline, "packet_queue", Queue(maxsize=1)):
            packet = IP(src="198.51.100.10", dst="10.0.0.1") / UDP(sport=40000, dport=123)
            self.assertTrue(pipeline.enqueue_packet(packet, "replay", replay=True))
            self.assertFalse(pipeline.enqueue_packet(packet, "replay", replay=True))
            self.assertEqual(pipeline.dropped_packets, 1)
            self.assertEqual(pipeline.flow_aggregator.get_pcap_status()["retained_packets"], 1)
            _, token = pipeline.packet_queue.get_nowait()
            pipeline.flow_aggregator.discard_snapshot(token)
            pipeline.packet_queue.task_done()

    def test_rule_registry_exact_boundaries_and_direction(self):
        base = {"source_ip": "198.51.100.10", "destination_ip": "10.0.0.1", "protocol": 6}
        cases = [("R001", {"unique_dst_ports": 20}, {"unique_dst_ports": 21}),
                 ("R002", {"connection_frequency": 50}, {"connection_frequency": 51}),
                 ("R003", {"syn_count": 20, "syn_ack_ratio": 5}, {"syn_count": 21, "syn_ack_ratio": 5}),
                 ("R004", {"outbound_byte_rate": 50000, "bytes_forward": 100000, "bytes_reverse": 1},
                  {"outbound_byte_rate": 50001, "bytes_forward": 100000, "bytes_reverse": 1}),
                 ("R006", {"protocol": 17, "udp_packets_5s": 100}, {"protocol": 17, "udp_packets_5s": 101})]
        for rule_id, boundary, above in cases:
            with self.subTest(rule=rule_id):
                self.assertNotIn(rule_id, {a.rule_id for a in RuleDetector().analyze({**base, **boundary})})
                self.assertIn(rule_id, {a.rule_id for a in RuleDetector().analyze({**base, **above})})
        balanced = {**base, "outbound_byte_rate": 100000, "bytes_forward": 100000, "bytes_reverse": 25000}
        self.assertNotIn("R004", {a.rule_id for a in RuleDetector().analyze(balanced)})
        registry = {r["rule_id"]: r for r in get_rule_registry()}
        self.assertEqual((registry["R001"]["threshold"], registry["R001"]["window_seconds"]), (20, 5))
        self.assertEqual((registry["R002"]["threshold"], registry["R002"]["window_seconds"]), (50, 60))
        self.assertEqual(registry["R006"]["threshold"], 100)

    def test_snapshots_detect_continuous_syn_udp_and_scan(self):
        for attack, expected in (("syn", "R003"), ("udp", "R006"), ("scan", "R001")):
            with self.subTest(attack=attack):
                aggregator = FlowAggregator()
                start = time.time()
                for i in range(121):
                    layer = (UDP(sport=40000, dport=123) if attack == "udp" else
                             TCP(sport=40000 + (i if attack == "scan" else 0),
                                 dport=1000 + (i if attack == "scan" else 0), flags="S"))
                    packet = IP(src="198.51.100.10", dst="10.0.0.1") / layer
                    packet.time = start + i * .02
                    flow = aggregator.update(pipeline.extract_metadata(packet, "replay", validate_interface=False))
                snapshots = aggregator.snapshot_flows(current_time=start + 2.5)
                self.assertTrue(aggregator.active_flows)
                self.assertTrue(any(expected in {a.rule_id for a in RuleDetector().analyze(aggregator.generate_features(s))}
                                    for s in snapshots))
                self.assertEqual(aggregator.snapshot_flows(current_time=start + 3), [])
                packet.time = start + 3
                aggregator.update(pipeline.extract_metadata(packet, "replay", validate_interface=False))
                self.assertEqual(len(aggregator.snapshot_flows(current_time=start + 3.1)), 1)

    def test_history_windows_expire_and_bounds_are_respected(self):
        aggregator = FlowAggregator(max_active_flows=3, max_sources=2)
        for i in range(12):
            metadata = PacketMetadata(100 + i * .01, f"198.51.100.{i + 1}", "10.0.0.1", 40000, 1000 + i, 6, 60, "S")
            flow = aggregator.update(metadata)
        self.assertLessEqual(len(aggregator.active_flows), 3)
        self.assertLessEqual(len(aggregator._completed), 3)
        self.assertLessEqual(len(aggregator.source_last_seen), 2)
        self.assertLessEqual(len(aggregator.node_last_seen), 4)
        source = "198.51.100.12"
        self.assertEqual(aggregator.get_unique_destination_ports(source, 105.2), 0)
        self.assertEqual(aggregator.get_connection_frequency(source, 160.2), 0)
        self.assertEqual(aggregator.get_flow_features(flow, current_time=105.2)["syn_count_5s"], 0)

    def test_behavior_history_entries_have_global_budgets(self):
        aggregator = FlowAggregator(max_sources=100, max_history_entries=8)
        for i in range(30):
            metadata = PacketMetadata(100 + i * .01, f"198.51.100.{i + 1}", f"10.0.0.{i + 1}",
                                      40000 + i, 22, 6, 60, "S")
            aggregator.update(metadata)
            for name, count in aggregator._history_sizes.items():
                self.assertLessEqual(count, 8)
                self.assertEqual(count, sum(map(len, getattr(aggregator, name).values())))

    def test_dns_statistics_never_serialize_query_name_and_syn_ack_counts(self):
        label = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefgh"
        now = time.time()
        for i in range(21):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") /
                                  UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname=label + b".example")), now + i * .01)
        features = pipeline.flow_aggregator.get_flow_features(flow)
        self.assertEqual(features["suspicious_dns_queries_5s"], 21)
        self.assertNotIn(label.decode(), str(pipeline.get_active_flow_features()))
        self.assertIn("R011", {a.rule_id for a in RuleDetector().analyze(features)})
        tcp_flow = self.add_packet(IP(src="198.51.100.11", dst="10.0.0.1") / TCP(sport=40001, dport=80, flags="S"), now)
        self.add_packet(IP(src="10.0.0.1", dst="198.51.100.11") / TCP(sport=80, dport=40001, flags="SA"), now + .01)
        self.add_packet(IP(src="198.51.100.11", dst="10.0.0.1") / TCP(sport=40001, dport=80, flags="A"), now + .02)
        tcp = pipeline.flow_aggregator.get_flow_features(tcp_flow)
        self.assertEqual((tcp["syn_count"], tcp["syn_ack_count"], tcp["ack_count"]), (1, 1, 2))
        self.assertEqual(tcp["syn_ack_ratio_5s"], .5)

    def test_cooldown_rule_matches_never_poison_normal_baseline_or_emit_ml_duplicate(self):
        now = time.time()
        for i in range(21):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / TCP(sport=40000, dport=80, flags="S"), now + i * .01)
        detector = pipeline.ml_detector
        with patch.object(detector, "accept_normal", wraps=detector.accept_normal) as accepted:
            first = pipeline.print_completed_flow(pipeline.flow_aggregator.snapshot_flows()[0], finalized=False)
            self.assertTrue(first)
            second = pipeline.print_completed_flow(flow)
            self.assertEqual(second, [])
            accepted.assert_not_called()
            self.assertTrue(flow.known_attack)
            self.assertFalse(detector.last_inference["accepted_normal"])
        self.assertTrue(all(i["detection_method"] == "RULE" for i in database.get_incidents()))

    def test_new_flow_suppressed_by_rule_cooldown_is_still_known_attack(self):
        features = {"source_ip": "198.51.100.10", "destination_ip": "10.0.0.1", "protocol": 17,
                    "udp_packets_5s": 101}
        pipeline.rule_detector.analyze(features)
        flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / UDP(sport=40001, dport=123))
        flow.feature_snapshot = features
        self.assertEqual(pipeline.print_completed_flow(flow), [])
        self.assertTrue(flow.known_attack)
        self.assertFalse(pipeline.ml_detector.last_inference["accepted_normal"])

    def test_ml_cooldown_snapshot_path_marks_attack_even_when_suppressed(self):
        alert = MLAlert("ML001", "ML_BINARY_ATTACK_DETECTED", "HIGH", 85, "198.51.100.10", "10.0.0.1", "binary fixture")
        detector = Mock()
        detector.analyze.return_value = alert
        with patch.object(pipeline, "ml_detector", detector):
            flow = self.add_packet(IP(src=alert.source_ip, dst=alert.destination_ip) / TCP(flags="A"))
            self.assertTrue(pipeline.print_completed_flow(flow, finalized=False))
            self.assertEqual(pipeline.print_completed_flow(flow), [])
            self.assertTrue(flow.known_attack)
            detector.accept_normal.assert_not_called()

    def test_ml_failure_does_not_hide_rule_alert(self):
        for i in range(21):
            flow = self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / TCP(sport=40000, dport=80, flags="S"))
        with patch.object(pipeline.ml_detector, "analyze", side_effect=RuntimeError):
            self.assertTrue(pipeline.print_completed_flow(flow))
        self.assertEqual(database.get_incidents()[0]["detection_method"], "RULE")

    def fixture_alert(self, rule_id="R001"):
        return SecurityAlert(rule_id, "PORT_SCAN", "HIGH", 95, "198.51.100.10", "10.0.0.1", "metadata fixture")

    def fixture_flow(self):
        return self.add_packet(IP(src="198.51.100.10", dst="10.0.0.1") / UDP(sport=40000, dport=123))

    def test_rule_ips_records_actual_action_before_evidence_hash(self):
        flow = self.fixture_flow()
        with patch.dict(os.environ, {"NEURASHIELD_IPS_ENABLED": "true"}):
            identifier = pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow)
        self.firewall.evaluate_alert.assert_called_once()
        incident = database.get_incident(identifier)
        record = database.get_evidence_for_incident(identifier)
        self.assertEqual(incident["action_taken"], "QUARANTINE_ENFORCED")
        self.assertTrue(integrity.verify_incident(incident, record)["valid"])

    def test_rule_ips_default_and_ml_alert_only_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(pipeline.setting_enabled("NEURASHIELD_IPS_ENABLED"))
            self.assertFalse(pipeline.setting_enabled("NEURASHIELD_IPS_ML_ENABLED"))
        flow = self.fixture_flow()
        with patch.dict(os.environ, {"NEURASHIELD_IPS_ENABLED": "true"}):
            identifier = pipeline.handle_alert(self.fixture_alert("ML001"), pipeline.flow_aggregator.generate_features(flow), flow)
            self.assertEqual(database.get_incident(identifier)["action_taken"], "ML_ALERT_ONLY_UNCALIBRATED")
            self.firewall.evaluate_alert.assert_not_called()
            with patch.dict(os.environ, {"NEURASHIELD_IPS_ML_ENABLED": "true"}):
                identifier = pipeline.handle_alert(self.fixture_alert("ML001"), pipeline.flow_aggregator.generate_features(flow), flow)
            self.assertEqual(database.get_incident(identifier)["action_taken"], "QUARANTINE_ENFORCED")

    def test_failed_prevention_is_never_recorded_as_enforced(self):
        self.firewall.evaluate_alert.return_value = False
        flow = self.fixture_flow()
        with patch.dict(os.environ, {"NEURASHIELD_IPS_ENABLED": "true"}):
            identifier = pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow)
        self.assertEqual(database.get_incident(identifier)["action_taken"], "PREVENTION_FAILED_OR_PROTECTED")

    def test_db_failure_does_not_skip_ips_and_dispatches_actual_action(self):
        flow = self.fixture_flow()
        with patch.dict(os.environ, {"NEURASHIELD_IPS_ENABLED": "true"}), \
             patch.object(database, "log_incident", side_effect=RuntimeError), \
             patch.object(pipeline, "_enqueue_dispatch") as dispatch:
            self.assertIsNone(pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow))
        self.firewall.evaluate_alert.assert_called_once()
        self.assertEqual(dispatch.call_args.args[1]["action_taken"], "QUARANTINE_ENFORCED")

    def test_failed_action_persistence_prevents_sealing_wrong_action(self):
        flow = self.fixture_flow()
        with patch.object(database, "set_incident_action", side_effect=RuntimeError), \
             patch.object(database, "update_incident_evidence") as sealing:
            pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow)
            sealing.assert_not_called()

    def test_slow_notification_does_not_block_incidents_capture_or_pdf_reports(self):
        entered, release, reported = threading.Event(), threading.Event(), threading.Event()

        def slow_notification(incident):
            entered.set()
            release.wait(3)

        flow = self.fixture_flow()
        try:
            with patch.dict(os.environ, {"NEURASHIELD_AUTO_REPORTS": "true"}), \
                 patch("notification_engine.send_security_notification", side_effect=slow_notification), \
                 patch("report_generator.generate_incident_pdf_report", side_effect=lambda incident: reported.set()):
                start = time.monotonic()
                identifier = pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow)
                self.assertLess(time.monotonic() - start, 1)
                self.assertIsNotNone(database.get_incident(identifier))
                self.assertTrue(entered.wait(1))
                self.assertTrue(reported.wait(1))
                self.assertTrue(pipeline.start_background_pipeline(capture=False))
                self.assertTrue(pipeline.enqueue_packet(IP(src="198.51.100.11", dst="10.0.0.1") / UDP(), "replay", replay=True))
                pipeline.packet_queue.join()
                self.assertEqual(pipeline.processed_packets, 1)
                release.set()
                pipeline._notification_queue.join()
                pipeline._report_queue.join()
        finally:
            release.set()

    def test_notification_failure_does_not_suppress_report_dispatch(self):
        reported = threading.Event()
        flow = self.fixture_flow()
        with patch.dict(os.environ, {"NEURASHIELD_AUTO_REPORTS": "true"}), \
             patch("notification_engine.send_security_notification", side_effect=RuntimeError), \
             patch("report_generator.generate_incident_pdf_report", side_effect=lambda incident: reported.set()):
            identifier = pipeline.handle_alert(self.fixture_alert(), pipeline.flow_aggregator.generate_features(flow), flow)
            self.assertTrue(reported.wait(1))
            pipeline._notification_queue.join()
            pipeline._report_queue.join()
            self.assertIsNotNone(database.get_incident(identifier))
        self.assertEqual(pipeline.worker_errors["notification"], "RuntimeError")

    def test_dispatch_worker_start_failure_is_fail_open(self):
        pipeline._stop_dispatch_workers()
        with patch.object(threading.Thread, "start", side_effect=RuntimeError):
            self.assertFalse(pipeline._enqueue_dispatch("notification", {"id": 1}))
        self.assertEqual(pipeline.notification_dropped, 1)
        self.assertEqual(pipeline.worker_errors["notification"], "RuntimeError")

    def test_notification_queue_is_bounded_and_fail_open(self):
        entered, release = threading.Event(), threading.Event()

        def slow_notification(incident):
            entered.set()
            release.wait(3)

        queue = Queue(maxsize=1)
        try:
            with patch.object(pipeline, "_notification_queue", queue), \
                 patch("notification_engine.send_security_notification", side_effect=slow_notification):
                self.assertTrue(pipeline._enqueue_dispatch("notification", {"id": 1}))
                self.assertTrue(entered.wait(1))
                self.assertTrue(pipeline._enqueue_dispatch("notification", {"id": 2}))
                self.assertFalse(pipeline._enqueue_dispatch("notification", {"id": 3}))
                self.assertEqual(pipeline.notification_dropped, 1)
                release.set()
                queue.join()
                pipeline._stop_dispatch_workers()
        finally:
            release.set()

    def test_supervised_null_ports_binary_label_and_normal_baseline_guard(self):
        detector = MLDetector(load_models=False, enable_self_learning=True, persist_models=False, models_dir=str(self.root / "models"))
        model = Mock()
        model.classes_ = [0, 1]
        model.predict_proba.return_value = [[.1, .9]]
        detector.rf_model, detector.rf_loaded = model, True
        detector.rf_feature_columns = ["duration", "protocol_type", "service", "src_bytes", "dst_bytes", "count"]
        features = {"source_ip": "198.51.100.10", "destination_ip": "10.0.0.1", "source_port": None,
                    "destination_port": None, "protocol": 1, "total_packets": 2}
        result = detector.analyze(features)
        self.assertEqual(result.threat, "ML_BINARY_ATTACK_DETECTED")
        self.assertIn("Binary supervised attack probability", result.evidence)
        self.assertTrue(detector.last_inference["supervised_invoked"])
        self.assertFalse(detector.accept_normal(features))
        model.predict_proba.return_value = [[.9, .1]]
        self.assertIsNone(detector.analyze(features, known_attack=True))
        self.assertFalse(detector.accept_normal(features))
        self.assertIsNone(detector.analyze(features))
        self.assertTrue(detector.accept_normal(features))
        self.assertFalse(detector.accept_normal({**features, "total_packets": 3}))
        self.assertEqual(detector.self_learning_engine.get_status()["training_samples_collected"], 1)
        self.assertFalse((self.root / "models").exists())

    def test_multiclass_model_rejected_and_mapping_failure_never_trains(self):
        detector = MLDetector(load_models=False, enable_self_learning=True, persist_models=False)
        detector.rf_model = Mock(classes_=[0, 1, 2])
        detector.rf_loaded = True
        features = {"source_ip": "198.51.100.10", "destination_ip": "10.0.0.1", "protocol": 1}
        detector.rf_feature_columns = ["duration"]
        self.assertIsNone(detector.analyze(features))
        self.assertFalse(detector.accept_normal(features))
        self.assertGreater(detector.error_count, 0)
        self.assertEqual(detector.get_engine_status()["model_task"], "binary_attack_detection")

    def test_baseline_collect_requires_explicit_normal_and_finite_inference(self):
        engine = SelfLearningEngine(load_existing=False, persist_models=False, models_dir=self.root / "models")
        features = {"total_packets": 10}
        self.assertFalse(engine.collect_sample(features))
        self.assertFalse(engine.collect_sample(features, accepted_normal=True, known_attack=True))
        self.assertFalse(engine.collect_sample({**features, "known_attack": True}, accepted_normal=True))
        self.assertTrue(engine.collect_sample(features, accepted_normal=True))
        engine._model = Mock()
        engine._model.predict.return_value = [1]
        engine._model.score_samples.return_value = [float("nan")]
        engine._scaler = Mock()
        engine._scaler.transform.side_effect = lambda matrix: matrix
        result = engine.detect_anomaly(features)
        self.assertFalse(result.is_anomaly)
        self.assertIn("Detection error", result.reason)
        self.assertEqual(engine.error_count, 1)
        self.assertEqual(engine.get_status()["training_samples_collected"], 1)


if __name__ == "__main__":
    unittest.main()
