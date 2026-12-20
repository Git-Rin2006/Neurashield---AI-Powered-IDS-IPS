#!/usr/bin/env python3
"""Real-time metadata IDS pipeline with a separate bounded forensic packet store.

Live capture uses real sockets; replay mode is always labeled OFFLINE. Rule IPS
is enabled by default; ML prevention requires explicit opt-in. Shutdown closes
capture sockets, drains queued metadata, finalizes flows and joins workers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import signal
import socket
import threading
import time
from collections import OrderedDict, Counter, deque
from queue import Queue, Empty, Full
from typing import Optional

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, conf, get_if_addr, sniff
import database
import forensics
import integrity
import ips_engine
from capture import get_configured_interfaces
from flow_aggregator import FlowAggregator, PacketMetadata
from rule_detector import RuleDetector

QUEUE_MAX_SIZE = 10000
FLOW_TIMEOUT = 5.0
REPORT_INTERVAL = 1.0
DEDUP_WINDOW = 5.0
MAX_DEDUP_CACHE = 20000
MAX_DEDUP_REPEATS = 512
MAX_DEDUP_INTERFACES = 16
CAPTURE_CHUNK_SECONDS = 0.5
NOTIFICATION_QUEUE_SIZE = 128
REPORT_QUEUE_SIZE = 64

packet_queue = Queue(maxsize=QUEUE_MAX_SIZE)
flow_aggregator = FlowAggregator(timeout=FLOW_TIMEOUT)
rule_detector = RuleDetector()
ml_detector = None
stop_event = threading.Event()
capture_threads = []
capture_sockets = {}
capture_errors = {}
worker_errors = {}
dedup_lock = threading.Lock()
dedup_cache = OrderedDict()
_dedup_size = 0
stats_lock = threading.RLock()
_pipeline_lock = threading.RLock()
_detection_lock = threading.RLock()
_pipeline_started = False
_capture_mode = "stopped"
_configured_interfaces = []
_interface_ips = {}
_processor = _reporter = None
_ml_alert_times = OrderedDict()
dropped_packets = processed_packets = processed_bytes = 0
_rate_time = time.monotonic()
_rate_packets = _rate_bytes = 0
packet_rate = byte_rate = 0.0
_dispatch_lock = threading.Lock()
_notification_queue = Queue(maxsize=NOTIFICATION_QUEUE_SIZE)
_report_queue = Queue(maxsize=REPORT_QUEUE_SIZE)
_notification_stop = threading.Event()
_report_stop = threading.Event()
_notification_thread = _report_thread = None
notification_dropped = report_dropped = 0


def setting_enabled(name, default=None):
    if default is None:
        default = name in {"NEURASHIELD_CAPTURE_ENABLED", "NEURASHIELD_IPS_ENABLED"}
    return os.environ.get(name, "true" if default else "false").lower() in {"1", "true", "yes", "on"}


def interface_exists(interface):
    if not isinstance(interface, str) or not interface or interface != interface.strip() or interface == "lo":
        return False
    try:
        return interface in {name for _, name in socket.if_nameindex()}
    except OSError:
        return False


def capture_worker(interface, listener=None):
    """Use a pre-opened socket so startup can confirm capture privileges."""
    try:
        listener = listener if listener is not None else capture_sockets[interface]
        while not stop_event.is_set():
            sniff(opened_socket=listener, store=False, timeout=CAPTURE_CHUNK_SECONDS,
                  prn=lambda packet: enqueue_packet(packet, interface),
                  stop_filter=lambda _: stop_event.is_set())
    except Exception as exc:
        if not stop_event.is_set():
            with _pipeline_lock:
                capture_errors[interface] = type(exc).__name__
    finally:
        if listener is not None:
            try:
                listener.close()
            except Exception:
                pass
        database.close_connection()


def processor_worker():
    global processed_packets, processed_bytes
    try:
        while not stop_event.is_set() or not packet_queue.empty():
            try:
                item = packet_queue.get(timeout=0.2)
            except Empty:
                continue
            token = None
            try:
                metadata, token = item if isinstance(item, tuple) else (item, None)
                if flow_aggregator.update(metadata, snapshot_id=token) is not None:
                    with stats_lock:
                        processed_packets += 1
                        processed_bytes += metadata.packet_size
            except Exception as exc:
                flow_aggregator.discard_snapshot(token)
                worker_errors["processor"] = type(exc).__name__
            finally:
                packet_queue.task_done()
    finally:
        database.close_connection()


def get_ml_detector():
    global ml_detector
    with _detection_lock:
        if ml_detector is None:
            from ml_detector import MLDetector
            ml_detector = MLDetector()
        return ml_detector


def _ml_cooldown(alert):
    key = (alert.rule_id, alert.threat, alert.source_ip, alert.destination_ip)
    now = time.monotonic()
    last = _ml_alert_times.get(key)
    if last is not None and now - last < 30:
        return True
    _ml_alert_times[key] = now
    _ml_alert_times.move_to_end(key)
    while len(_ml_alert_times) > 10000:
        _ml_alert_times.popitem(last=False)
    return False


def _dispatch_worker(kind, queue, stopping):
    """One bounded worker per side effect; notification latency cannot delay PDF work."""
    try:
        while not stopping.is_set():
            try:
                incident = queue.get(timeout=0.2)
            except Empty:
                continue
            try:
                if kind == "notification":
                    import notification_engine
                    notification_engine.send_security_notification(incident)
                else:
                    import report_generator
                    report_generator.generate_incident_pdf_report(incident)
            except Exception as exc:
                worker_errors[kind] = type(exc).__name__
            finally:
                queue.task_done()
    finally:
        database.close_connection()


def _enqueue_dispatch(kind, incident):
    global _notification_thread, _report_thread, notification_dropped, report_dropped
    queue, stopping = ((_notification_queue, _notification_stop) if kind == "notification"
                       else (_report_queue, _report_stop))
    with _dispatch_lock:
        thread = _notification_thread if kind == "notification" else _report_thread
        if thread is None or not thread.is_alive():
            stopping.clear()
            thread = threading.Thread(target=_dispatch_worker, args=(kind, queue, stopping),
                                      name=f"NeuraShield-{kind.title()}", daemon=True)
            if kind == "notification":
                _notification_thread = thread
            else:
                _report_thread = thread
            try:
                thread.start()
            except Exception as exc:
                _record_error(kind, exc)
                if kind == "notification":
                    _notification_thread = None
                    notification_dropped += 1
                else:
                    _report_thread = None
                    report_dropped += 1
                return False
        try:
            if stopping.is_set():
                raise Full
            queue.put_nowait(dict(incident))
            return True
        except Full:
            if kind == "notification":
                notification_dropped += 1
            else:
                report_dropped += 1
            return False


def _stop_dispatch_workers(timeout=1.0):
    """Never wait for remote callbacks as part of capture shutdown."""
    global notification_dropped, report_dropped
    deadline = time.monotonic() + timeout
    with _dispatch_lock:
        for kind, queue, stopping in (("notification", _notification_queue, _notification_stop),
                                      ("report", _report_queue, _report_stop)):
            stopping.set()
            while True:
                try:
                    queue.get_nowait()
                except Empty:
                    break
                queue.task_done()
                if kind == "notification":
                    notification_dropped += 1
                else:
                    report_dropped += 1
        threads = [_notification_thread, _report_thread]
    for thread in threads:
        if thread:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))


def _record_error(component, exc):
    worker_errors[component] = type(exc).__name__


def handle_alert(alert, features, flow):
    """Persist first, record the actual response, then seal evidence and notify.

    An evidence/report/notification failure never prevents attempted prevention
    or hides the incident. Only a verified firewall result is called enforced.
    """
    detection = "RULE" if alert.rule_id.startswith("R") else "ML"
    incident = {**alert.to_dict(), "source_port": features.get("source_port"),
                "destination_port": features.get("destination_port"), "protocol": features.get("protocol"),
                "detection_method": detection, "action_taken": "PENDING"}
    incident_id = None
    try:
        incident_id = database.log_incident(**incident)
    except Exception as exc:
        _record_error("incident", exc)
    action = "ALERT_ONLY_IDS_MODE"
    if setting_enabled("NEURASHIELD_IPS_ENABLED") and (detection == "RULE" or setting_enabled("NEURASHIELD_IPS_ML_ENABLED")):
        try:
            enforced = ips_engine.get_ips_engine().evaluate_alert(alert)
            action = ("QUARANTINE_ENFORCED" if alert.severity in {"HIGH", "CRITICAL"}
                      else "RATE_LIMIT_ENFORCED") if enforced else "PREVENTION_FAILED_OR_PROTECTED"
        except Exception as exc:
            action = "PREVENTION_ERROR"
            worker_errors["ips"] = type(exc).__name__
    elif detection == "ML":
        action = "ML_ALERT_ONLY_UNCALIBRATED"
    incident.update(id=incident_id, action_taken=action)
    if incident_id:
        action_recorded = False
        try:
            action_recorded = database.set_incident_action(incident_id, action)
            if not action_recorded:
                raise RuntimeError("Incident action was not recorded")
        except Exception as exc:
            _record_error("incident_action", exc)
        if action_recorded:
            try:
                path = forensics.save_incident_pcap(incident_id, flow_aggregator.get_incident_packets(flow))
                file_hash = integrity.calculate_file_hash(path) if path else ""
                database.update_incident_evidence(incident_id, str(path) if path else "", file_hash=file_hash)
            except Exception as exc:
                _record_error("evidence", exc)
        try:
            incident = database.get_incident(incident_id) or incident
        except Exception as exc:
            _record_error("incident_read", exc)
        # If action persistence failed, local dispatch must still state the real outcome.
        incident["action_taken"] = action
    print(f"[INCIDENT] #{incident_id} {alert.threat} [{alert.severity}] action={action}")
    if alert.severity in {"HIGH", "CRITICAL"}:
        _enqueue_dispatch("notification", incident)
    if setting_enabled("NEURASHIELD_AUTO_REPORTS"):
        try:
            record = database.get_evidence_for_incident(incident_id) if incident_id else None
        except Exception as exc:
            _record_error("evidence_read", exc)
            record = None
        _enqueue_dispatch("report", {**incident, "evidence_record": record})
    return incident_id


def print_completed_flow(flow, *, finalized=True):
    """Analyze finalized flows and live snapshots using the same feature schema."""
    with _detection_lock:
        features = flow_aggregator.generate_features(flow)
        alerts, matched_rules = rule_detector.analyze_with_context(features)
        detector = ml_alert = None
        try:
            detector = get_ml_detector()
            # Do not run expensive learned inference for every one-packet scan
            # flow or hide a measured rule finding behind an untyped baseline.
            # Suppressed rule matches still mark attacks and never train baseline.
            if not matched_rules and not flow.known_attack:
                ml_alert = detector.analyze(features, known_attack=False)
        except Exception as exc:
            _record_error("ml", exc)
        # Rule findings are more directly actionable than a duplicate ML mapping.
        if ml_alert is not None and not matched_rules and not _ml_cooldown(ml_alert):
            alerts.append(ml_alert)
        if matched_rules or ml_alert is not None:
            flow_aggregator.mark_attack(flow)
        elif detector is not None and finalized and not flow.known_attack:
            detector.accept_normal(features, known_attack=False)
        incidents = []
        for alert in alerts:
            try:
                incidents.append(handle_alert(alert, features, flow))
            except Exception as exc:
                worker_errors["incident"] = type(exc).__name__
                print(f"[PIPELINE ERROR] incident persistence: {type(exc).__name__}")
        return incidents


def reporter_worker():
    try:
        while not stop_event.wait(REPORT_INTERVAL):
            try:
                for flow in flow_aggregator.snapshot_flows(current_time=time.time()):
                    print_completed_flow(flow, finalized=False)
                for flow in flow_aggregator.get_expired_flows():
                    try:
                        print_completed_flow(flow)
                    finally:
                        flow_aggregator.release_flow(flow)
                with stats_lock:
                    packets, size, dropped = processed_packets, processed_bytes, dropped_packets
                rates = _update_rates()
                with flow_aggregator.lock:
                    active_flows = len(flow_aggregator.active_flows)
                    duplicates = flow_aggregator.duplicate_packets
                database.log_traffic_stats(
                    active_flows=active_flows, total_packets=packets,
                    total_bytes=size, packet_rate=rates["packet_rate"], byte_rate=rates["byte_rate"],
                    duplicate_packets=duplicates, dropped_packets=dropped,
                )
            except Exception as exc:
                worker_errors["reporter"] = type(exc).__name__
                print(f"[PIPELINE ERROR] reporter: {type(exc).__name__}")
    finally:
        database.close_connection()


def get_interface_ipv4(interface):
    if not interface_exists(interface):
        return None
    try:
        address = str(get_if_addr(interface))
        return address if not ipaddress.IPv4Address(address).is_unspecified else None
    except (OSError, ValueError):
        return None


def discover_interfaces():
    """Keep every designated interface visible, including absent interfaces."""
    return get_configured_interfaces()


def _valid_timestamp(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def extract_metadata(packet, interface, *, validate_interface=True) -> Optional[PacketMetadata]:
    if validate_interface and not interface_exists(interface):
        return None
    try:
        if not packet.haslayer(IP):
            return None
        layer = packet[IP]
        timestamp = float(packet.time)
        if not _valid_timestamp(timestamp):
            return None
        ipaddress.IPv4Address(layer.src)
        ipaddress.IPv4Address(layer.dst)
        source_port = destination_port = None
        flags = ""
        if packet.haslayer(TCP):
            source_port, destination_port = int(packet[TCP].sport), int(packet[TCP].dport)
            flags = str(packet[TCP].flags)
        elif packet.haslayer(UDP):
            source_port, destination_port = int(packet[UDP].sport), int(packet[UDP].dport)
        dns_length, dns_entropy = 0, 0.0
        if destination_port == 53 and packet.haslayer(DNS) and packet[DNS].qr == 0 and packet.haslayer(DNSQR):
            # DNS name statistics only, not application payload strings in telemetry.
            labels = bytes(packet[DNSQR].qname)[:255].split(b".")
            label = max(labels, key=len, default=b"")
            dns_length = len(label)
            if label:
                dns_entropy = -sum((count / len(label)) * math.log2(count / len(label))
                                   for count in Counter(label).values())
        return PacketMetadata(timestamp, str(layer.src), str(layer.dst), source_port,
                              destination_port, int(layer.proto), len(packet), flags,
                              interface, int(packet[ICMP].type) if packet.haslayer(ICMP) else None,
                              dns_length, dns_entropy)
    except (ValueError, TypeError, AttributeError, OSError):
        return None


def packet_fingerprint(packet, timestamp=None):
    """Ignore forwarding TTL/checksum changes while retaining TCP sequence/IP ID.

    No timestamp buckets: adjacent-interface observations crossing a bucket must
    still deduplicate. Same-interface identical packets are never discarded.
    """
    if not packet.haslayer(IP):
        return ""
    layer = packet[IP].copy()
    layer.ttl = 0
    layer.chksum = 0
    return hashlib.blake2s(bytes(layer), digest_size=16).hexdigest()


def is_duplicate(packet, timestamp=None, interface=""):
    global _dedup_size
    fingerprint = packet_fingerprint(packet)
    if not fingerprint:
        return False
    now = time.monotonic()
    with dedup_lock:
        if not dedup_cache:
            _dedup_size = 0
        cutoff = now - DEDUP_WINDOW
        while dedup_cache and next(iter(dedup_cache.values()))[-1][0] < cutoff:
            _dedup_size -= len(dedup_cache.popitem(last=False)[1])
        observations = dedup_cache.get(fingerprint)
        if observations is not None:
            while observations and observations[0][0] < cutoff:
                observations.popleft()
                _dedup_size -= 1
            # Match each occurrence once per interface. Repeated identical frames
            # on a second interface are preserved after its cross-interface match.
            for _, interfaces in observations:
                if interface not in interfaces and len(interfaces) < MAX_DEDUP_INTERFACES:
                    interfaces.add(interface)
                    return True
        else:
            observations = dedup_cache[fingerprint] = deque()
        if len(observations) >= MAX_DEDUP_REPEATS:
            observations.popleft()
            _dedup_size -= 1
        observations.append((now, {interface}))
        _dedup_size += 1
        dedup_cache.move_to_end(fingerprint)
        while _dedup_size > MAX_DEDUP_CACHE or len(dedup_cache) > MAX_DEDUP_CACHE:
            _dedup_size -= len(dedup_cache.popitem(last=False)[1])
    return False


def enqueue_packet(packet, interface, *, replay=False):
    global dropped_packets
    metadata = extract_metadata(packet, interface, validate_interface=not replay)
    if metadata is None:
        return False
    if not replay and is_duplicate(packet, metadata.timestamp, interface):
        with flow_aggregator.lock:
            flow_aggregator.duplicate_packets += 1
        return False
    token = flow_aggregator.capture_snapshot(packet)
    try:
        packet_queue.put_nowait((metadata, token))
        return True
    except Full:
        flow_aggregator.discard_snapshot(token)
        with stats_lock:
            dropped_packets += 1
        return False


def start_background_pipeline(*, capture=None, interfaces=None):
    global _pipeline_started, _capture_mode, _configured_interfaces, _processor, _reporter
    global _rate_time, _rate_packets, _rate_bytes, packet_rate, byte_rate, _dedup_size
    with _pipeline_lock:
        if _pipeline_started:
            return get_pipeline_status()["healthy"]
        if any(thread and thread.is_alive() for thread in [*capture_threads, _processor, _reporter]):
            worker_errors["startup"] = "Previous capture or analysis worker has not stopped"
            return False
        capture_threads.clear()
        capture_sockets.clear()
        capture_errors.clear()
        worker_errors.clear()
        _interface_ips.clear()
        try:
            database.init_db()
        except Exception as exc:
            _record_error("database_startup", exc)
        capture = setting_enabled("NEURASHIELD_CAPTURE_ENABLED", True) if capture is None else capture
        _capture_mode = "live" if capture else "offline"
        try:
            _configured_interfaces = (discover_interfaces() if interfaces is None
                                      else list(dict.fromkeys(interfaces))) if capture else []
            for interface in _configured_interfaces:
                address = get_interface_ipv4(interface)
                _interface_ips[interface] = address
                if not interface_exists(interface) or not address:
                    capture_errors[interface] = "Invalid interface"
                    continue
                try:
                    capture_sockets[interface] = conf.L2listen(iface=interface)
                except Exception as exc:
                    capture_errors[interface] = type(exc).__name__
        except Exception as exc:
            worker_errors["startup"] = type(exc).__name__
        if capture and not capture_sockets:
            worker_errors["startup"] = "No capture socket opened; CAP_NET_RAW/root privileges are required"
        stop_event.clear()
        with stats_lock:
            _rate_time = time.monotonic()
            _rate_packets, _rate_bytes = processed_packets, processed_bytes
            packet_rate = byte_rate = 0.0
        with dedup_lock:
            dedup_cache.clear()
            _dedup_size = 0
        try:
            get_ml_detector()
        except Exception as exc:
            _record_error("ml_startup", exc)
        _processor = threading.Thread(target=processor_worker, name="NeuraShield-Processor", daemon=True)
        _reporter = threading.Thread(target=reporter_worker, name="NeuraShield-Reporter", daemon=True)
        _processor.start()
        _reporter.start()
        for interface, listener in capture_sockets.items():
            thread = threading.Thread(target=capture_worker, args=(interface, listener),
                                      name=f"NeuraShield-Capture-{interface}", daemon=True)
            capture_threads.append(thread)
            thread.start()
        _pipeline_started = True
        print(f"[PIPELINE] {_capture_mode.upper()} workers started; interfaces={len(capture_sockets)}")
        return get_pipeline_status()["healthy"]


def stop_background_pipeline():
    global _pipeline_started
    with _pipeline_lock:
        stop_event.set()
        sockets = list(capture_sockets.values())
        threads = list(capture_threads)
    for listener in sockets:
        try:
            listener.close()
        except Exception:
            pass
    deadline = time.monotonic() + 3.0
    for thread in threads:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))
    deadline = time.monotonic() + 10.0
    if _processor:
        _processor.join(timeout=max(0.0, deadline - time.monotonic()))
    if _reporter:
        _reporter.join(timeout=max(0.0, deadline - time.monotonic()))
    if any(thread and thread.is_alive() for thread in [*threads, _processor, _reporter]):
        worker_errors["shutdown"] = "Analysis workers did not stop; pending work remains"
        _stop_dispatch_workers()
        return False
    for flow in flow_aggregator.flush():
        try:
            print_completed_flow(flow)
        except Exception as exc:
            _record_error("shutdown_analysis", exc)
        finally:
            flow_aggregator.release_flow(flow)
    _stop_dispatch_workers()
    if ips_engine._ips_instance is not None:
        ips_engine._ips_instance.stop()
    with _pipeline_lock:
        _pipeline_started = False
        capture_sockets.clear()
    database.close_connection()
    return not any(thread.is_alive() for thread in threads)


def _update_rates():
    global _rate_time, _rate_packets, _rate_bytes, packet_rate, byte_rate
    with stats_lock:
        now = time.monotonic()
        elapsed = now - _rate_time
        if elapsed >= REPORT_INTERVAL:
            packet_rate = max(0, processed_packets - _rate_packets) / elapsed
            byte_rate = max(0, processed_bytes - _rate_bytes) / elapsed
            _rate_time, _rate_packets, _rate_bytes = now, processed_packets, processed_bytes
        return {"packet_rate": round(packet_rate, 4), "byte_rate": round(byte_rate, 4)}


def get_active_flow_features(limit=100):
    return flow_aggregator.get_active_flow_features(limit)


def get_node_last_seen(ip):
    return flow_aggregator.get_node_last_seen(ip)


def get_pipeline_status():
    with _pipeline_lock:
        active = [thread.name.removeprefix("NeuraShield-Capture-") for thread in capture_threads if thread.is_alive()]
        workers_alive = bool(_processor and _processor.is_alive() and _reporter and _reporter.is_alive())
        healthy = (_pipeline_started and workers_alive and not stop_event.is_set()
                   and (_capture_mode == "offline" or (bool(active) and len(active) == len(_configured_interfaces)))
                   and not capture_errors and not worker_errors)
        with flow_aggregator.lock:
            active_flows = len(flow_aggregator.active_flows)
        with stats_lock:
            counts = {"processed_packets": processed_packets, "processed_bytes": processed_bytes,
                      "dropped_packets": dropped_packets}
        status = ("STOPPED" if not _pipeline_started else
                  ("OFFLINE" if _capture_mode == "offline" else "ACTIVE") if healthy else "DEGRADED")
        interface_status = [{"name": name, "ip": _interface_ips.get(name),
                             "status": ("STOPPED" if not _pipeline_started else
                                        "ERROR" if name in capture_errors else
                                        "ACTIVE" if name in active else "ERROR"),
                             "error": capture_errors.get(name) or
                                      ("Capture worker is not running" if _pipeline_started and name not in active else None)}
                            for name in _configured_interfaces]
        rates = _update_rates() if _pipeline_started and not stop_event.is_set() else {"packet_rate": 0.0, "byte_rate": 0.0}
        return {"started": _pipeline_started, "healthy": healthy, "mode": _capture_mode,
                "status": status, "interface_status": interface_status,
                "interfaces": active, "configured_interfaces": list(_configured_interfaces),
                "capture_errors": dict(capture_errors), "worker_errors": dict(worker_errors),
                "analysis_workers_alive": workers_alive, "queue_depth": packet_queue.qsize(),
                "active_flows": active_flows, "pcap": flow_aggregator.get_pcap_status(),
                "notification_queue_depth": _notification_queue.qsize(), "report_queue_depth": _report_queue.qsize(),
                "notification_dropped": notification_dropped, "report_dropped": report_dropped,
                **counts, **rates}


def shutdown_handler(signum=None, frame=None):
    stop_event.set()


def main():
    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)
    if not start_background_pipeline():
        print(get_pipeline_status())
        stop_background_pipeline()
        return 1
    try:
        while not stop_event.wait(1):
            if not get_pipeline_status()["healthy"]:
                print("[PIPELINE] Capture/analysis health failure")
                break
    finally:
        stop_background_pipeline()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
