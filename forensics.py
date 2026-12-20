#!/usr/bin/env python3
"""Bounded, private and atomically published forensic PCAP artifacts."""

from __future__ import annotations

import os
import re
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

EVIDENCE_DIR = Path(os.environ.get("NEURASHIELD_EVIDENCE_DIR", Path(__file__).parent / "evidence"))
HAS_SCAPY = False
try:
    from scapy.all import wrpcap, Packet
    HAS_SCAPY = True
except ImportError:
    wrpcap = None
    Packet = None


def _safe_component(value: Any, limit: int = 64) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(value))[:limit] or "unknown"


def _bounded_setting(name: str, default: int, maximum: int, minimum: int = 1) -> int:
    try:
        return max(minimum, min(int(os.environ.get(name, default)), maximum))
    except (TypeError, ValueError):
        return default


def init_forensics_dir(evidence_dir: Optional[Path] = None) -> Path:
    """Use the configured directory with private permissions; reject symlink roots."""
    directory = Path(evidence_dir if evidence_dir is not None else os.environ.get("NEURASHIELD_EVIDENCE_DIR", EVIDENCE_DIR)).expanduser()
    if directory.is_symlink():
        raise ValueError("Evidence directory must not be a symlink")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    return directory.resolve()


def _publish(temp_path: Path, directory: Path, stem: str, suffix: str) -> Path:
    """Publish without replacement, even if another writer chooses the same name."""
    for _ in range(8):
        path = directory / f"{stem}_{uuid.uuid4().hex}{suffix}"
        try:
            os.link(temp_path, path)
        except FileExistsError:
            continue
        temp_path.unlink()
        return path
    raise FileExistsError("Could not allocate a unique artifact filename")


def save_incident_pcap(
    incident_id: int,
    packets: List[Any],
    timestamp: Optional[str] = None,
    evidence_dir: Optional[Path] = None
) -> Optional[Path]:
    """Save up to the configured packet/byte budget in one collision-safe PCAP.

    NEURASHIELD_EVIDENCE_MAX_BYTES defaults to 8 MiB (hard ceiling 64 MiB), and
    NEURASHIELD_EVIDENCE_MAX_PACKETS to 2048 (ceiling 10000). The byte budget
    includes the PCAP header and per-packet headers. Oversized packets are skipped.
    No automatic artifact erasure is performed.
    """
    if not packets or not isinstance(packets, list) or not HAS_SCAPY:
        return None
    budget = _bounded_setting("NEURASHIELD_EVIDENCE_MAX_BYTES", 8 * 1024 * 1024, 64 * 1024 * 1024, 24)
    packet_limit = _bounded_setting("NEURASHIELD_EVIDENCE_MAX_PACKETS", 2048, 10000)
    valid_packets = []
    size = 24
    for packet in packets[:packet_limit]:
        if not isinstance(packet, Packet):
            continue
        try:
            packet_size = len(bytes(packet)) + 16
        except Exception:
            continue
        if size + packet_size > budget:
            continue
        valid_packets.append(packet)
        size += packet_size
    if not valid_packets:
        return None

    temp_path = None
    try:
        directory = init_forensics_dir(evidence_dir)
        stamp = _safe_component(timestamp if timestamp is not None else datetime.now().strftime("%Y%m%d_%H%M%S"))
        stem = f"incident_{_safe_component(incident_id, 32)}_{stamp}"
        descriptor, name = tempfile.mkstemp(prefix=".pcap-", suffix=".tmp", dir=directory)
        os.close(descriptor)
        temp_path = Path(name)
        wrpcap(str(temp_path), valid_packets)
        # Check the writer's output too: never publish evidence beyond the budget.
        if temp_path.stat().st_size > budget:
            raise ValueError("PCAP writer exceeded the evidence byte budget")
        temp_path.chmod(0o600)
        with temp_path.open("rb") as handle:
            os.fsync(handle.fileno())
        return _publish(temp_path, directory, stem, ".pcap")
    except Exception as exc:
        # Avoid logging packet contents, paths supplied by clients or exception text.
        print(f"[FORENSICS ERROR] PCAP write failed ({type(exc).__name__}).")
        return None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def get_all_pcap_files(evidence_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return metadata only for regular artifacts contained in the evidence root."""
    directory = init_forensics_dir(evidence_dir)
    files = [item for item in directory.glob("*.pcap") if item.is_file() and not item.is_symlink()]
    records = []
    for item in sorted(files, key=lambda path: path.stat().st_mtime, reverse=True):
        stat = item.stat()
        records.append({"filename": item.name, "filepath": str(item), "size_bytes": stat.st_size,
                        "size_formatted": f"{stat.st_size / 1024:.2f} KB",
                        "created_at": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")})
    return records
