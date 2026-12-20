"""Metadata-only rules. The registry and decisions share the same constants."""
from dataclasses import dataclass, asdict
from collections import Counter, OrderedDict
from threading import RLock
from typing import Any
import math
import time

PORT_SCAN_PORTS = 20
PORT_SCAN_WINDOW = 5.0
CONNECTION_FLOOD_CONNECTIONS = 50
CONNECTION_FLOOD_WINDOW = 60.0
SYN_FLOOD_MIN_SYN = 20
SYN_FLOOD_RATIO = 4.0
EXFILTRATION_BYTE_RATE = 50000.0
EXFILTRATION_DIRECTION_RATIO = 4.0
UDP_FLOOD_MIN_PACKETS = 100
UDP_FLOOD_WINDOW = 5.0
ICMP_FLOOD_MIN_PACKETS = 100
RST_FLOOD_MIN_RST = 20
HIGH_PACKET_RATE = 100.0
HIGH_PACKET_RATE_MIN_PACKETS = 100
HIGH_PACKET_RATE_MIN_DURATION = 2.0
HIGH_BYTE_RATE = 1000000.0
HIGH_BANDWIDTH_MIN_BYTES = 5000000
HIGH_BANDWIDTH_MIN_PACKETS = 500
HIGH_BANDWIDTH_MIN_DURATION = 5.0
ALERT_COOLDOWN = 30.0
PORT_SCAN_ALERT_COOLDOWN = CONNECTION_FLOOD_COOLDOWN = SYN_FLOOD_ALERT_COOLDOWN = ALERT_COOLDOWN
UDP_FLOOD_ALERT_COOLDOWN = ICMP_FLOOD_ALERT_COOLDOWN = ALERT_COOLDOWN
RST_FLOOD_ALERT_COOLDOWN = HIGH_PACKET_RATE_ALERT_COOLDOWN = HIGH_BANDWIDTH_ALERT_COOLDOWN = ALERT_COOLDOWN
MAX_ALERT_HISTORY = 10000
BRUTE_FORCE_ATTEMPTS = 20
DNS_SUSPICIOUS_QUERIES = 20
DDOS_SYN_PACKETS = 100
DDOS_MIN_SOURCES = 3


def get_rule_registry():
    return [
        {"rule_id": "R001", "threat": "PORT_SCAN", "severity": "HIGH",
         "threshold": PORT_SCAN_PORTS, "window_seconds": PORT_SCAN_WINDOW,
         "condition": f"unique_dst_ports > {PORT_SCAN_PORTS} in {PORT_SCAN_WINDOW:g}s"},
        {"rule_id": "R002", "threat": "CONNECTION_FLOOD", "severity": "HIGH",
         "threshold": CONNECTION_FLOOD_CONNECTIONS, "window_seconds": CONNECTION_FLOOD_WINDOW,
         "condition": f"initiated connections > {CONNECTION_FLOOD_CONNECTIONS} in {CONNECTION_FLOOD_WINDOW:g}s"},
        {"rule_id": "R003", "threat": "SYN_FLOOD", "severity": "HIGH",
          "threshold": SYN_FLOOD_MIN_SYN, "ratio_threshold": SYN_FLOOD_RATIO,
          "window_seconds": 5,
          "condition": f"SYN > {SYN_FLOOD_MIN_SYN} and SYN/max(ACK,1) > {SYN_FLOOD_RATIO:g} in 5s"},
        {"rule_id": "R004", "threat": "DATA_EXFILTRATION", "severity": "HIGH",
         "threshold": EXFILTRATION_BYTE_RATE, "ratio_threshold": EXFILTRATION_DIRECTION_RATIO,
         "condition": f"initiator outbound bytes/s > {EXFILTRATION_BYTE_RATE:g} and forward/max(reverse,1) > {EXFILTRATION_DIRECTION_RATIO:g}"},
        {"rule_id": "R005", "threat": "ICMP_FLOOD", "severity": "HIGH",
         "threshold": ICMP_FLOOD_MIN_PACKETS, "window_seconds": 5.0,
         "condition": f"initiator ICMP packets > {ICMP_FLOOD_MIN_PACKETS} in 5s"},
        {"rule_id": "R006", "threat": "UDP_FLOOD", "severity": "HIGH",
         "threshold": UDP_FLOOD_MIN_PACKETS, "window_seconds": UDP_FLOOD_WINDOW,
         "condition": f"initiator UDP packets > {UDP_FLOOD_MIN_PACKETS} in {UDP_FLOOD_WINDOW:g}s"},
        {"rule_id": "R007", "threat": "HIGH_PACKET_RATE", "severity": "MEDIUM",
         "threshold": HIGH_PACKET_RATE, "min_packets": HIGH_PACKET_RATE_MIN_PACKETS,
         "min_duration": HIGH_PACKET_RATE_MIN_DURATION, "condition": "sustained high packet rate"},
        {"rule_id": "R008", "threat": "HIGH_BANDWIDTH_USAGE", "severity": "HIGH",
         "threshold": HIGH_BYTE_RATE, "min_bytes": HIGH_BANDWIDTH_MIN_BYTES,
         "min_packets": HIGH_BANDWIDTH_MIN_PACKETS, "min_duration": HIGH_BANDWIDTH_MIN_DURATION,
         "condition": "sustained high total bandwidth"},
        {"rule_id": "R009", "threat": "TCP_RST_ABUSE", "severity": "HIGH",
          "threshold": RST_FLOOD_MIN_RST, "condition": f"TCP RST > {RST_FLOOD_MIN_RST}"},
        {"rule_id": "R010", "threat": "BRUTE_FORCE_SUSPECTED", "severity": "MEDIUM",
         "threshold": BRUTE_FORCE_ATTEMPTS, "window_seconds": 60,
         "condition": "More than 20 new connections to one authentication service in 60s; not proof of failed authentication"},
        {"rule_id": "R011", "threat": "DNS_TUNNELING_SUSPECTED", "severity": "MEDIUM",
         "threshold": DNS_SUSPICIOUS_QUERIES, "window_seconds": 5,
         "condition": "More than 20 DNS queries with a >=40-character label and >=3.5 bits/character entropy in 5s"},
        {"rule_id": "R012", "threat": "DDOS_SYN_FLOOD", "severity": "CRITICAL",
         "threshold": DDOS_SYN_PACKETS, "window_seconds": 5, "minimum_sources": DDOS_MIN_SOURCES,
         "condition": "Destination receives >100 SYNs from >=3 sources in 5s; current source also exceeds the SYN-flood threshold"},
    ]


@dataclass
class SecurityAlert:
    rule_id: str
    threat: str
    severity: str
    confidence: int
    source_ip: str
    destination_ip: str
    evidence: str

    def to_dict(self):
        return asdict(self)

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key):
        return getattr(self, key)


class RuleDetector:
    def __init__(self):
        self.lock = RLock()
        self.alert_times = OrderedDict()
        self.total_flows_analyzed = self.total_alerts_generated = 0
        self.rule_trigger_counts = Counter()

    @staticmethod
    def _get(flow, key, default=None):
        return flow.get(key, default) if isinstance(flow, dict) else getattr(flow, key, default)

    @staticmethod
    def _safe_float(value, default=0.0):
        try:
            number = float(value or 0)
            return number if math.isfinite(number) else default
        except (TypeError, ValueError):
            return default

    @classmethod
    def _safe_int(cls, value, default=0):
        return int(cls._safe_float(value, default))

    @classmethod
    def _protocol_name(cls, flow):
        protocol = cls._get(flow, "protocol")
        return {6: "TCP", 17: "UDP", 1: "ICMP", "6": "TCP", "17": "UDP", "1": "ICMP"}.get(
            protocol, str(cls._get(flow, "protocol_name", protocol) or "").upper())

    @staticmethod
    def _now():
        return time.monotonic()

    def _cooldown_active(self, rule_id, source_ip, destination_ip, cooldown=ALERT_COOLDOWN):
        key = rule_id, source_ip, destination_ip
        now = self._now()
        with self.lock:
            last = self.alert_times.get(key)
            if last is not None and now - last < cooldown:
                return True
            self.alert_times[key] = now
            self.alert_times.move_to_end(key)
            while len(self.alert_times) > MAX_ALERT_HISTORY:
                self.alert_times.popitem(last=False)
            return False

    def analyze_with_context(self, flow: Any, apply_cooldown=True):
        """Return emitted alerts and all matches, including suppressed matches."""
        g = lambda key, default=0: self._safe_float(self._get(flow, key, default))
        source = str(self._get(flow, "source_ip", ""))
        destination = str(self._get(flow, "destination_ip", ""))
        if not source or not destination:
            return [], []
        protocol = self._protocol_name(flow)
        ports = g("unique_dst_ports", self._get(flow, "unique_destination_ports", 0))
        connections = g("connection_frequency")
        syn, ack = g("syn_count"), g("ack_count")
        syn_ratio = g("syn_ack_ratio", syn / max(ack, 1))
        if self._get(flow, "syn_count_5s") is not None:
            syn = g("syn_count_5s")
            syn_ratio = g("syn_ack_ratio_5s", syn / max(g("ack_count_5s"), 1))
        duration = g("flow_duration", self._get(flow, "duration", 0))
        forward, reverse = g("bytes_forward"), g("bytes_reverse")
        outbound_rate = g("outbound_byte_rate", forward / max(duration, 1.0))
        direction_ratio = forward / max(reverse, 1)
        udp = g("udp_packets_5s", g("packets_forward", g("total_packets")) if duration <= UDP_FLOOD_WINDOW else 0)
        icmp = g("icmp_packets_5s", g("packets_forward", g("total_packets")) if duration <= 5 else 0)
        matches = [
            ("R001", protocol in {"TCP", "UDP"} and ports > PORT_SCAN_PORTS,
             f"{ports:g} unique destination ports in {PORT_SCAN_WINDOW:g}s (> {PORT_SCAN_PORTS}).", 95),
            ("R002", connections > CONNECTION_FLOOD_CONNECTIONS,
             f"{connections:g} initiated connections in {CONNECTION_FLOOD_WINDOW:g}s (> {CONNECTION_FLOOD_CONNECTIONS}).", 90),
            ("R003", protocol == "TCP" and syn > SYN_FLOOD_MIN_SYN and syn_ratio > SYN_FLOOD_RATIO,
             f"SYN={syn:g}; SYN/max(ACK,1)={syn_ratio:g} (> {SYN_FLOOD_RATIO:g}); ACK includes SYN-ACK and ordinary ACK packets.", 95),
            ("R004", outbound_rate > EXFILTRATION_BYTE_RATE and direction_ratio > EXFILTRATION_DIRECTION_RATIO,
             f"Initiator outbound={outbound_rate:g} B/s; forward/max(reverse,1)={direction_ratio:g} (> {EXFILTRATION_DIRECTION_RATIO:g}). Directional transfer behavior, not proof of stolen data.", 90),
            ("R005", protocol == "ICMP" and icmp > ICMP_FLOOD_MIN_PACKETS,
             f"{icmp:g} initiator ICMP packets in 5s.", 95),
            ("R006", protocol == "UDP" and udp > UDP_FLOOD_MIN_PACKETS,
             f"{udp:g} initiator UDP packets in {UDP_FLOOD_WINDOW:g}s (> {UDP_FLOOD_MIN_PACKETS}).", 95),
            ("R007", g("packet_rate") > HIGH_PACKET_RATE and g("total_packets") >= HIGH_PACKET_RATE_MIN_PACKETS and duration >= HIGH_PACKET_RATE_MIN_DURATION,
             f"Sustained packet rate={g('packet_rate'):g}/s over {duration:g}s.", 85),
            ("R008", g("byte_rate") > HIGH_BYTE_RATE and g("total_bytes") >= HIGH_BANDWIDTH_MIN_BYTES and g("total_packets") >= HIGH_BANDWIDTH_MIN_PACKETS and duration >= HIGH_BANDWIDTH_MIN_DURATION,
             f"Sustained total bandwidth={g('byte_rate'):g} B/s over {duration:g}s.", 90),
            ("R009", protocol == "TCP" and g("rst_count") > RST_FLOOD_MIN_RST,
              f"TCP RST packets={g('rst_count'):g} (> {RST_FLOOD_MIN_RST}).", 90),
            ("R010", protocol == "TCP" and g("auth_attempts_60s") > BRUTE_FORCE_ATTEMPTS,
             f"Authentication-service connection attempts={g('auth_attempts_60s'):g} in 60s; authentication success/failure cannot be observed on encrypted protocols.", 75),
            ("R011", g("suspicious_dns_queries_5s") > DNS_SUSPICIOUS_QUERIES,
             f"Long, high-entropy DNS queries={g('suspicious_dns_queries_5s'):g} in 5s; suspected tunneling, not proof of exfiltration.", 75),
            ("R012", protocol == "TCP" and g("destination_syn_count_5s") > DDOS_SYN_PACKETS
             and g("destination_syn_sources_5s") >= DDOS_MIN_SOURCES and syn > SYN_FLOOD_MIN_SYN
             and syn_ratio > SYN_FLOOD_RATIO,
             f"Destination SYNs={g('destination_syn_count_5s'):g} from {g('destination_syn_sources_5s'):g} sources in 5s; current source SYN={syn:g}.", 95),
        ]
        registry = {row["rule_id"]: row for row in get_rule_registry()}
        alerts, matched_rules = [], []
        for rule_id, triggered, evidence, confidence in matches:
            if triggered:
                matched_rules.append(rule_id)
            if triggered and (not apply_cooldown or not self._cooldown_active(rule_id, source, destination)):
                rule = registry[rule_id]
                alerts.append(SecurityAlert(rule_id, rule["threat"], rule["severity"], confidence,
                                            source, destination, evidence))
        with self.lock:
            self.total_flows_analyzed += 1
            self.total_alerts_generated += len(alerts)
            self.rule_trigger_counts.update(a.rule_id for a in alerts)
        return alerts, matched_rules

    def analyze(self, flow: Any, apply_cooldown=True):
        return self.analyze_with_context(flow, apply_cooldown=apply_cooldown)[0]

    check_rules = analyze
    detect = analyze

    def statistics(self):
        with self.lock:
            return {"total_flows_analyzed": self.total_flows_analyzed,
                    "total_alerts_generated": self.total_alerts_generated,
                    "rule_trigger_counts": dict(self.rule_trigger_counts),
                    "connection_flood_tracked_services": 0}


def make_flow(**overrides):
    flow = {"source_ip": "10.10.10.10", "destination_ip": "10.10.20.10",
            "source_port": 50000, "destination_port": 443, "protocol": 6,
            "total_packets": 10, "total_bytes": 10000, "flow_duration": 1.0,
            "syn_count": 1, "ack_count": 5, "fin_count": 0, "rst_count": 0,
            "unique_destination_ports": 1, "connection_frequency": 1,
            "packet_rate": 10.0, "byte_rate": 10000.0}
    flow.update(overrides)
    if "duration" in overrides:
        flow["flow_duration"] = overrides["duration"]
    return flow
