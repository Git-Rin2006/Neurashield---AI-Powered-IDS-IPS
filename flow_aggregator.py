#!/usr/bin/env python3
"""Bounded bidirectional flows. Metadata and PCAP evidence are separate stores."""
from __future__ import annotations

import copy
import ipaddress
import math
import os
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from itertools import islice
from threading import RLock
from typing import Optional, Tuple

FLOW_INACTIVITY_TIMEOUT = 5.0
CONNECTION_WINDOW = 60.0
DESTINATION_PORT_WINDOW = 5.0
MAX_ACTIVE_FLOWS = 50000
MAX_CONNECTION_HISTORY = 4096
MAX_DESTINATION_PORT_HISTORY = 65536
MAX_SOURCES = 10000
MAX_TOTAL_HISTORY_ENTRIES = 65536
MAX_FLOW_INTERFACES = 16
MAX_TELEMETRY_FLOWS = 1000
Endpoint = Tuple[str, Optional[int]]
FlowKey = Tuple[str, str, Optional[int], Optional[int], int]


@dataclass(frozen=True)
class PacketMetadata:
    timestamp: float
    source_ip: str
    destination_ip: str
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: int
    packet_size: int
    tcp_flags: str = ""
    interface: str = ""
    icmp_type: Optional[int] = None
    dns_label_length: int = 0
    dns_label_entropy: float = 0.0


@dataclass
class FlowRecord:
    endpoint_a: Endpoint
    endpoint_b: Endpoint
    protocol: int
    start_time: float
    last_time: float
    initiator: Optional[Endpoint] = None
    total_packets: int = 0
    total_bytes: int = 0
    packets_a_to_b: int = 0
    packets_b_to_a: int = 0
    bytes_a_to_b: int = 0
    bytes_b_to_a: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    destination_ports: set = field(default_factory=set)
    interfaces: set = field(default_factory=set)
    snapshot_ids: list = field(default_factory=list, repr=False)
    known_attack: bool = False
    connection_recorded: bool = False
    last_analyzed_packets: int = 0
    feature_snapshot: Optional[dict] = field(default=None, repr=False)


class FlowAggregator:
    def __init__(self, timeout=FLOW_INACTIVITY_TIMEOUT,
                 connection_window=CONNECTION_WINDOW,
                  destination_port_window=DESTINATION_PORT_WINDOW,
                  max_active_flows=MAX_ACTIVE_FLOWS, max_sources=MAX_SOURCES,
                  pcap_enabled=None, pcap_flow_packets=32, pcap_flow_bytes=65536,
                  pcap_global_packets=4096, pcap_global_bytes=8 * 1024 * 1024,
                  pcap_snaplen=2048, on_evict=None, max_history_entries=MAX_TOTAL_HISTORY_ENTRIES):
        if min(timeout, connection_window, destination_port_window,
               max_active_flows, max_sources, max_history_entries) <= 0:
            raise ValueError("Flow limits and windows must be positive")
        self.timeout = float(timeout)
        self.connection_window = float(connection_window)
        self.destination_port_window = float(destination_port_window)
        self.max_active_flows = int(max_active_flows)
        self.max_sources = int(max_sources)
        self.max_history_entries = int(max_history_entries)
        self.active_flows = OrderedDict()
        self.connection_history = OrderedDict()
        self.destination_port_history = OrderedDict()
        self.packet_history = OrderedDict()
        self.auth_history = OrderedDict()
        self.destination_syn_history = OrderedDict()
        self.node_last_seen = OrderedDict()
        self.source_last_seen = OrderedDict()
        self._history_sizes = {name: 0 for name in ("connection_history", "destination_port_history",
                                                   "packet_history", "auth_history", "destination_syn_history")}
        self.lock = RLock()
        self.accepted_packets = self.rejected_packets = self.duplicate_packets = 0
        self.evicted_flows = self.dropped_flows = self.history_evictions = 0
        self.on_evict = on_evict
        self._completed = deque()
        self._last_cleanup = 0.0
        self.pcap_enabled = (os.environ.get("NEURASHIELD_PCAP_ENABLED", "true").lower()
                             not in {"0", "false", "no", "off"}
                             if pcap_enabled is None else bool(pcap_enabled))
        self.pcap_flow_packets = max(0, int(pcap_flow_packets))
        self.pcap_flow_bytes = max(0, int(pcap_flow_bytes))
        self.pcap_global_packets = max(0, int(pcap_global_packets))
        self.pcap_global_bytes = max(0, int(pcap_global_bytes))
        self.pcap_snaplen = max(0, int(pcap_snaplen))
        self._snapshots = OrderedDict()
        self._snapshot_sequence = self._snapshot_bytes = 0

    @staticmethod
    def _valid_ip(value):
        try:
            return isinstance(value, str) and bool(ipaddress.ip_address(value))
        except ValueError:
            return False

    @staticmethod
    def _valid_port(value):
        return value is None or (type(value) is int and 0 <= value <= 65535)

    @staticmethod
    def _valid_protocol(value):
        return type(value) is int and 0 <= value <= 255

    @staticmethod
    def _valid_packet_size(value):
        return type(value) is int and 0 < value <= 65535

    def validate_packet(self, packet):
        return (isinstance(packet, PacketMetadata)
                and self._valid_ip(packet.source_ip)
                and self._valid_ip(packet.destination_ip)
                and self._valid_port(packet.source_port)
                and self._valid_port(packet.destination_port)
                and self._valid_protocol(packet.protocol)
                and self._valid_packet_size(packet.packet_size)
                and isinstance(packet.timestamp, (int, float))
                and not isinstance(packet.timestamp, bool)
                and math.isfinite(packet.timestamp) and packet.timestamp >= 0
                and isinstance(packet.tcp_flags, str) and len(packet.tcp_flags) <= 16
                and isinstance(packet.interface, str) and len(packet.interface) <= 128
                and (packet.icmp_type is None or type(packet.icmp_type) is int
                     and 0 <= packet.icmp_type <= 255)
                and type(packet.dns_label_length) is int and 0 <= packet.dns_label_length <= 255
                and isinstance(packet.dns_label_entropy, (int, float))
                and math.isfinite(packet.dns_label_entropy) and 0 <= packet.dns_label_entropy <= 8)

    @staticmethod
    def create_flow_key(packet):
        first, second = sorted([(packet.source_ip, packet.source_port),
                                (packet.destination_ip, packet.destination_port)],
                               key=lambda ep: (ep[0], -1 if ep[1] is None else ep[1]))
        return first[0], second[0], first[1], second[1], packet.protocol

    @staticmethod
    def _detect_initiator(packet):
        source = (packet.source_ip, packet.source_port)
        destination = (packet.destination_ip, packet.destination_port)
        flags = packet.tcp_flags.upper()
        if packet.protocol == 6 and "S" in flags and "A" in flags:
            return destination
        # Orient connectionless traffic by its first observation. A missing ICMP
        # request cannot establish the initiator of an observed reply.
        return source

    def capture_snapshot(self, packet):
        """Global byte/packet budget includes evidence waiting in the queue."""
        if not self.pcap_enabled or not self.pcap_snaplen:
            return None
        from scapy.all import Ether, IP
        raw = bytes(packet)[:self.pcap_snaplen]
        if not raw or len(raw) > self.pcap_global_bytes:
            return None
        snapshot = Ether(raw) if packet.haslayer(Ether) else IP(raw)
        snapshot.time = float(getattr(packet, "time", time.time()))
        with self.lock:
            if not self.pcap_global_packets:
                return None
            while self._snapshots and (len(self._snapshots) >= self.pcap_global_packets
                                      or self._snapshot_bytes + len(raw) > self.pcap_global_bytes):
                self._drop_snapshot(next(iter(self._snapshots)))
            self._snapshot_sequence += 1
            token = self._snapshot_sequence
            self._snapshots[token] = (snapshot, len(raw), None)
            self._snapshot_bytes += len(raw)
            return token

    def _drop_snapshot(self, token):
        entry = self._snapshots.pop(token, None)
        if entry:
            self._snapshot_bytes -= entry[1]
            owner = entry[2]
            if owner is not None and token in owner.snapshot_ids:
                owner.snapshot_ids.remove(token)

    def discard_snapshot(self, token):
        with self.lock:
            self._drop_snapshot(token)

    def _attach_snapshot(self, flow, token):
        entry = self._snapshots.get(token)
        if entry is None:
            return
        size = entry[1]
        if not self.pcap_flow_packets or size > self.pcap_flow_bytes:
            self._drop_snapshot(token)
            return
        while flow.snapshot_ids and (len(flow.snapshot_ids) >= self.pcap_flow_packets
                                    or sum(self._snapshots[t][1] for t in flow.snapshot_ids
                                           if t in self._snapshots) + size > self.pcap_flow_bytes):
            self._drop_snapshot(flow.snapshot_ids[0])
        flow.snapshot_ids.append(token)
        self._snapshots[token] = (entry[0], size, flow)

    def get_flow_packets(self, flow):
        """Internal forensic accessor; never serialize through telemetry."""
        with self.lock:
            return [self._snapshots[t][0] for t in flow.snapshot_ids if t in self._snapshots]

    def get_incident_packets(self, flow):
        """Include bounded cross-flow context for scans/floods from this source."""
        with self.lock:
            source = (flow.initiator or flow.endpoint_a)[0]
            observation = (flow.feature_snapshot or {}).get("observation_time", flow.last_time)
            cutoff = observation - self.destination_port_window
            packets = [packet for packet, _, owner in self._snapshots.values()
                       if owner is not None and (owner.initiator or owner.endpoint_a)[0] == source
                       and cutoff <= float(packet.time) <= observation]
            return packets or self.get_flow_packets(flow)

    def release_flow(self, flow):
        with self.lock:
            for token in list(flow.snapshot_ids):
                self._drop_snapshot(token)

    def get_pcap_status(self):
        with self.lock:
            return {"enabled": self.pcap_enabled, "retained_packets": len(self._snapshots),
                    "retained_bytes": self._snapshot_bytes,
                    "global_packet_limit": self.pcap_global_packets,
                    "global_byte_limit": self.pcap_global_bytes,
                    "per_flow_packet_limit": self.pcap_flow_packets,
                    "per_flow_byte_limit": self.pcap_flow_bytes, "snaplen": self.pcap_snaplen}

    def _cleanup_histories(self, now):
        if now - self._last_cleanup < 1.0:
            return
        self._last_cleanup = now
        cutoff = now - max(self.connection_window, self.destination_port_window)
        for source, last in list(self.source_last_seen.items()):
            if last < cutoff:
                self._remove_source(source)

    def _remove_source(self, source):
        self.source_last_seen.pop(source, None)
        for name in ("connection_history", "destination_port_history", "packet_history"):
            removed = getattr(self, name).pop(source, ())
            self._history_sizes[name] -= len(removed)

    def _bound_history(self, name, key, size_before):
        mapping = getattr(self, name)
        self._history_sizes[name] += len(mapping[key]) - size_before
        mapping.move_to_end(key)
        while (len(mapping) > self.max_sources or self._history_sizes[name] > self.max_history_entries):
            self._history_sizes[name] -= len(mapping.popitem(last=False)[1])
            self.history_evictions += 1

    def _append_history(self, name, key, item, now, window, per_source_limit):
        mapping = getattr(self, name)
        history = mapping.setdefault(key, deque(maxlen=per_source_limit))
        before = len(history)
        history.append(item)
        cutoff = now - window
        while history and (history[0][0] if isinstance(history[0], tuple) else history[0]) < cutoff:
            history.popleft()
        self._bound_history(name, key, before)

    def _touch_source(self, source, now):
        self.source_last_seen[source] = max(now, self.source_last_seen.get(source, 0))
        self.source_last_seen.move_to_end(source)
        while len(self.source_last_seen) > self.max_sources:
            self._remove_source(next(iter(self.source_last_seen)))
            self.history_evictions += 1

    def _record_connection(self, source, timestamp):
        self._append_history("connection_history", source, timestamp, timestamp,
                             self.connection_window, MAX_CONNECTION_HISTORY)

    def _record_destination_port(self, source, port, timestamp):
        history = self.destination_port_history.setdefault(source, {})
        before = len(history)
        history[port] = max(timestamp, history.get(port, 0))
        cutoff = timestamp - self.destination_port_window
        for stale in [p for p, seen in history.items() if seen < cutoff]:
            del history[stale]
        self._bound_history("destination_port_history", source, before)

    def get_connection_frequency(self, source_ip, current_time):
        with self.lock:
            return sum(current_time - self.connection_window <= t <= current_time
                       for t in self.connection_history.get(source_ip, ()))

    def get_unique_destination_ports(self, source_ip, current_time):
        with self.lock:
            return sum(current_time - self.destination_port_window <= t <= current_time
                       for t in self.destination_port_history.get(source_ip, {}).values())

    def update(self, packet, snapshot_id=None):
        if not self.validate_packet(packet):
            with self.lock:
                self.rejected_packets += 1
                self._drop_snapshot(snapshot_id)
            return None
        evicted = None
        with self.lock:
            self._cleanup_histories(packet.timestamp)
            key = self.create_flow_key(packet)
            flow = self.active_flows.get(key)
            flags = packet.tcp_flags.upper()
            if flow is not None and (packet.timestamp - flow.last_time >= self.timeout
                                     or ("S" in flags and "A" not in flags
                                         and (flow.fin_count or flow.rst_count))):
                evicted = self._finalize(self.active_flows.pop(key))
                flow = None
            if flow is None:
                if len(self.active_flows) >= self.max_active_flows:
                    oldest = self._finalize(self.active_flows.popitem(last=False)[1])
                    self.evicted_flows += 1
                    self._queue_completed(oldest)
                flow = FlowRecord((key[0], key[2]), (key[1], key[3]), packet.protocol,
                                  packet.timestamp, packet.timestamp,
                                  initiator=self._detect_initiator(packet))
                self.active_flows[key] = flow
                initiator_ip = flow.initiator[0]
                self._touch_source(initiator_ip, packet.timestamp)
                if packet.protocol != 6 or "S" in flags:
                    self._record_connection(initiator_ip, packet.timestamp)
                    flow.connection_recorded = True
                    if packet.protocol == 6:
                        service = flow.endpoint_b if flow.initiator == flow.endpoint_a else flow.endpoint_a
                        if service[1] in {21, 22, 23, 3389, 5900}:
                            auth_key = (initiator_ip, service[0], service[1])
                            self._append_history("auth_history", auth_key, packet.timestamp,
                                                 packet.timestamp, self.connection_window, 512)
            self.active_flows.move_to_end(key)
            flow.last_time = max(flow.last_time, packet.timestamp)
            if packet.interface and len(flow.interfaces) < MAX_FLOW_INTERFACES:
                flow.interfaces.add(packet.interface)
            source = (packet.source_ip, packet.source_port)
            if source == flow.endpoint_a:
                flow.packets_a_to_b += 1
                flow.bytes_a_to_b += packet.packet_size
            else:
                flow.packets_b_to_a += 1
                flow.bytes_b_to_a += packet.packet_size
            flow.total_packets += 1
            flow.total_bytes += packet.packet_size
            if packet.protocol == 6:
                flow.syn_count += int("S" in flags and "A" not in flags)
                flow.syn_ack_count += int("S" in flags and "A" in flags)
                flow.ack_count += int("A" in flags)
                flow.fin_count += int("F" in flags)
                flow.rst_count += int("R" in flags)
            initiator_ip = flow.initiator[0]
            self._touch_source(packet.source_ip, packet.timestamp)
            self._touch_source(initiator_ip, packet.timestamp)
            if source == flow.initiator and packet.destination_port is not None:
                flow.destination_ports.add(packet.destination_port)
                self._record_destination_port(initiator_ip, packet.destination_port, packet.timestamp)
            self._append_history("packet_history", initiator_ip,
                                 (packet.timestamp, packet.protocol,
                                  int(packet.protocol == 6 and "S" in flags and "A" not in flags),
                                  int(packet.protocol == 6 and "A" in flags), source == flow.initiator,
                                  packet.dns_label_length, packet.dns_label_entropy),
                                 packet.timestamp, self.destination_port_window, MAX_CONNECTION_HISTORY)
            if packet.protocol == 6 and "S" in flags and "A" not in flags:
                self._append_history("destination_syn_history", packet.destination_ip,
                                     (packet.timestamp, packet.source_ip), packet.timestamp,
                                     self.destination_port_window, MAX_CONNECTION_HISTORY)
            for node in (packet.source_ip, packet.destination_ip):
                self.node_last_seen[node] = max(packet.timestamp, self.node_last_seen.get(node, 0))
                self.node_last_seen.move_to_end(node)
            while len(self.node_last_seen) > self.max_sources * 2:
                self.node_last_seen.popitem(last=False)
            self._attach_snapshot(flow, snapshot_id)
            self.accepted_packets += 1
            if evicted:
                self._queue_completed(evicted)
            completed = list(self._completed) if self.on_evict else []
            if self.on_evict:
                self._completed.clear()
        for old in completed:
            try:
                self.on_evict(old)
            finally:
                self.release_flow(old)
        return flow

    def _queue_completed(self, flow):
        if len(self._completed) >= self.max_active_flows:
            self.release_flow(self._completed.popleft())
            self.dropped_flows += 1
        self._completed.append(flow)

    def _finalize(self, flow):
        flow.feature_snapshot = self._features(flow, flow.last_time)
        return flow

    def get_expired_flows(self, current_time=None):
        now = time.time() if current_time is None else current_time
        with self.lock:
            result = list(self._completed)
            self._completed.clear()
            for key, flow in list(self.active_flows.items()):
                if now - flow.last_time >= self.timeout:
                    result.append(self._finalize(self.active_flows.pop(key)))
            self._cleanup_histories(now)
            return result

    def snapshot_flows(self, current_time=None, changed_only=True):
        """Snapshots allow periodic detection even for flows which never go idle."""
        with self.lock:
            result = []
            for flow in self.active_flows.values():
                if changed_only and flow.last_analyzed_packets == flow.total_packets:
                    continue
                snapshot = copy.copy(flow)
                snapshot.snapshot_ids = list(flow.snapshot_ids)
                snapshot.interfaces = set(flow.interfaces)
                snapshot.destination_ports = set(flow.destination_ports)
                snapshot.feature_snapshot = self._features(
                    flow, flow.last_time if current_time is None else current_time)
                if changed_only:
                    flow.last_analyzed_packets = flow.total_packets
                result.append(snapshot)
            return result

    def mark_attack(self, flow):
        with self.lock:
            flow.known_attack = True
            key = (flow.endpoint_a[0], flow.endpoint_b[0], flow.endpoint_a[1],
                   flow.endpoint_b[1], flow.protocol)
            active = self.active_flows.get(key)
            if active and active.start_time == flow.start_time:
                active.known_attack = True

    def flush(self):
        with self.lock:
            result = list(self._completed)
            self._completed.clear()
            result.extend(self._finalize(flow) for flow in self.active_flows.values())
            self.active_flows.clear()
            return result

    def _features(self, flow, now):
        duration = max(0.0, flow.last_time - flow.start_time)
        rate_duration = max(duration, 1.0)
        forward_a = flow.initiator is None or flow.initiator == flow.endpoint_a
        source, destination = ((flow.endpoint_a, flow.endpoint_b) if forward_a
                               else (flow.endpoint_b, flow.endpoint_a))
        bf = flow.bytes_a_to_b if forward_a else flow.bytes_b_to_a
        br = flow.bytes_b_to_a if forward_a else flow.bytes_a_to_b
        ports = self.get_unique_destination_ports(source[0], now)
        average = flow.total_bytes / max(flow.total_packets, 1)
        recent = [entry for entry in self.packet_history.get(source[0], ())
                  if now - self.destination_port_window <= entry[0] <= now]
        syn5 = sum(entry[2] for entry in recent)
        ack5 = sum(entry[3] for entry in recent)
        auth_attempts = sum(now - self.connection_window <= stamp <= now for stamp in
                            self.auth_history.get((source[0], destination[0], destination[1]), ()))
        target_syn = [(stamp, host) for stamp, host in self.destination_syn_history.get(destination[0], ())
                      if now - self.destination_port_window <= stamp <= now]
        suspicious_dns = sum(e[4] and e[5] >= 40 and e[6] >= 3.5 for e in recent)
        return {
            "source_ip": source[0], "destination_ip": destination[0],
            "source_port": source[1], "destination_port": destination[1],
            "protocol": flow.protocol, "protocol_name": protocol_name(flow.protocol),
            "flow_duration": round(duration, 6), "duration": round(duration, 6),
            "flow_duration_ms": round(duration * 1000, 3),
            "total_packets": flow.total_packets, "total_bytes": flow.total_bytes,
            "packet_rate": round(flow.total_packets / rate_duration, 4),
            "byte_rate": round(flow.total_bytes / rate_duration, 4),
            "outbound_byte_rate": round(bf / rate_duration, 4),
            "inbound_byte_rate": round(br / rate_duration, 4),
            "outbound_inbound_ratio": round(bf / max(br, 1), 4),
            "average_packet_size": round(average, 4), "avg_packet_size": round(average, 4),
            "syn_count": flow.syn_count, "syn_ack_count": flow.syn_ack_count,
            "ack_count": flow.ack_count, "fin_count": flow.fin_count, "rst_count": flow.rst_count,
            "syn_ack_ratio": round(flow.syn_count / max(flow.ack_count, 1), 4),
            "syn_count_5s": syn5, "ack_count_5s": ack5,
            "syn_ack_ratio_5s": round(syn5 / max(ack5, 1), 4),
            "udp_packets_5s": sum(e[1] == 17 and e[4] for e in recent),
            "icmp_packets_5s": sum(e[1] == 1 and e[4] for e in recent),
            "behavior_window_seconds": self.destination_port_window,
            "unique_destination_ports": ports, "unique_dst_ports": ports,
            "flow_destination_port_count": len(flow.destination_ports),
            "connection_frequency": self.get_connection_frequency(source[0], now),
            "connection_window_seconds": self.connection_window,
            "auth_attempts_60s": auth_attempts,
            "destination_syn_count_5s": len(target_syn),
            "destination_syn_sources_5s": len({host for _, host in target_syn}),
            "suspicious_dns_queries_5s": suspicious_dns,
            "packets_forward": flow.packets_a_to_b if forward_a else flow.packets_b_to_a,
            "packets_reverse": flow.packets_b_to_a if forward_a else flow.packets_a_to_b,
            "bytes_forward": bf, "bytes_reverse": br, "interfaces": sorted(flow.interfaces),
            "first_seen": flow.start_time, "last_seen": flow.last_time,
            "observation_time": now,
        }

    def generate_features(self, flow, current_time=None):
        with self.lock:
            features = (flow.feature_snapshot if flow.feature_snapshot is not None
                        else self._features(flow, flow.last_time if current_time is None else current_time))
            return copy.deepcopy(features)

    get_flow_features = generate_features

    def get_active_flow_features(self, limit=100):
        """Read metadata without consuming the reporter's changed-flow cursor."""
        limit = max(0, min(int(limit), MAX_TELEMETRY_FLOWS))
        with self.lock:
            return [self.generate_features(flow) for flow in
                    islice(reversed(self.active_flows.values()), limit)]

    def get_node_last_seen(self, ip):
        with self.lock:
            return self.node_last_seen.get(ip)


def protocol_name(protocol):
    return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(protocol, f"PROTO-{protocol}")


def print_flow(flow, aggregator=None):
    print((aggregator or FlowAggregator()).generate_features(flow))
