#!/usr/bin/env python3
"""Capture configuration and compatibility entry point for the shared pipeline."""
from __future__ import annotations
import ipaddress
import os
import socket
import time
from typing import Optional
from scapy.all import conf, get_if_addr

DEFAULT_INTERFACES = ("ens33", "ens37", "ens38")
EXCLUDED_INTERFACES = {"lo"}
MAX_IP_LENGTH = 45
MAX_PACKET_SIZE = 65535
MAX_PROTOCOL = 255
MAX_PORT = 65535
shutdown_requested = False


def discover_interfaces() -> list[str]:
    found = set()
    try:
        for _, name in socket.if_nameindex():
            if isinstance(name, str) and name and name not in EXCLUDED_INTERFACES:
                found.add(name)
    except Exception:
        pass

    if not found and os.path.exists("/sys/class/net"):
        try:
            for name in os.listdir("/sys/class/net"):
                if name not in EXCLUDED_INTERFACES:
                    found.add(name)
        except Exception:
            pass

    if not found:
        found = set(DEFAULT_INTERFACES)

    return sorted(found)


def discover_endpoints() -> list[dict[str, str]]:
    """Auto-discover network endpoints, interfaces, local IPs, and ARP table entries."""
    endpoints = []
    seen_ips = set()

    # 1. Local Interface IPv4 Endpoints
    for iface in discover_interfaces():
        ip = get_interface_ipv4(iface)
        if ip and ip not in seen_ips and ip != "127.0.0.1":
            seen_ips.add(ip)
            endpoints.append({
                "ip": ip,
                "interface": iface,
                "type": "LOCAL_INTERFACE",
                "label": f"Local Interface ({iface})"
            })

    # 2. ARP Table Endpoints
    if os.path.exists("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r") as f:
                lines = f.readlines()[1:]  # Skip header
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 6:
                        ip, mac, device = parts[0], parts[3], parts[5]
                        if ip and ip not in seen_ips and ip != "0.0.0.0" and mac != "00:00:00:00:00:00":
                            seen_ips.add(ip)
                            endpoints.append({
                                "ip": ip,
                                "mac": mac,
                                "interface": device,
                                "type": "DISCOVERED_HOST",
                                "label": f"Active Host ({device})"
                            })
        except Exception:
            pass

    # 3. Default Subnet Nodes
    defaults = [
        ("10.10.10.10", "Office PC 1 (VM1)", "ens37"),
        ("10.10.20.10", "Office PC 2 (VM2)", "ens38"),
        ("10.1.1.1", "WAN Gateway Host", "ens33"),
    ]
    for default_ip, default_label, default_iface in defaults:
        if default_ip not in seen_ips:
            endpoints.append({
                "ip": default_ip,
                "interface": default_iface,
                "type": "SUBNET_NODE",
                "label": default_label
            })

    return endpoints



def get_configured_interfaces() -> list[str]:
    """Auto-discovered interfaces by default."""
    value = os.environ.get("NEURASHIELD_INTERFACES")
    if value:
        names = value.replace(" ", ",").split(",")
        return list(dict.fromkeys(name.strip() for name in names if name.strip()))
    return discover_interfaces()


def interface_exists(interface: str) -> bool:
    return isinstance(interface, str) and interface in discover_interfaces()


def get_interface_ipv4(interface: str) -> Optional[str]:
    if not interface_exists(interface):
        return None
    try:
        address = str(get_if_addr(interface))
        ipaddress.IPv4Address(address)
        return address if address != "0.0.0.0" else None
    except Exception:
        return None


def discover_primary_interface(interfaces):
    try:
        name = conf.route.route("0.0.0.0")[0]
        return name if name in interfaces and get_interface_ipv4(name) else None
    except Exception:
        return None


def select_fallback_interface(interfaces):
    return next((name for name in sorted(interfaces) if get_interface_ipv4(name)), None)


def select_monitoring_interface():
    return next((name for name in get_configured_interfaces() if interface_exists(name)), None)


def init_ebpf_acceleration(interface):
    return {"accelerated": False, "engine": "Scapy raw socket", "interface": interface,
            "reason": "No eBPF program is loaded or attached by this runtime"}


def valid_ip(value):
    try:
        return isinstance(value, str) and bool(ipaddress.IPv4Address(value))
    except ValueError:
        return False


def valid_port(value):
    return type(value) is int and 0 <= value <= MAX_PORT


def valid_protocol(value):
    return type(value) is int and 0 <= value <= MAX_PROTOCOL


def valid_packet_size(value):
    return type(value) is int and 0 < value <= MAX_PACKET_SIZE


def process_packet(packet, interface):
    from queue_manager import enqueue_packet
    return enqueue_packet(packet, interface)


def shutdown_handler(signum=None, frame=None):
    global shutdown_requested
    shutdown_requested = True


def start_capture(interface):
    """Legacy blocking entry point, using the restartable shared runtime."""
    from queue_manager import start_background_pipeline, stop_background_pipeline, get_pipeline_status
    global shutdown_requested
    shutdown_requested = False
    try:
        if not start_background_pipeline(capture=True, interfaces=[interface]):
            return 1
        while not shutdown_requested:
            status = get_pipeline_status()
            if status["interface_status"] and all(row["status"] == "ERROR"
                                                  for row in status["interface_status"]):
                return 1
            time.sleep(0.2)
    finally:
        stop_background_pipeline()
    return 0


def main():
    from queue_manager import main as pipeline_main
    return pipeline_main()


if __name__ == "__main__":
    raise SystemExit(main())
