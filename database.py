#!/usr/bin/env python3
"""
NeuraShield - Database Storage Layer
SQLite database manager for persistent incident storage, traffic metrics, and system logging.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(os.environ.get("NEURASHIELD_DB_PATH", Path(__file__).parent / "neurashield.db"))

_local = threading.local()


class _ThreadConnection:
    """Owned by threading.local, so worker exit also releases its connection."""

    def __init__(self, path: str):
        self.path = path
        self.conn = sqlite3.connect(path, timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self.conn.execute("PRAGMA journal_mode = WAL")

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def _database_path(db_path: Optional[Path]) -> str:
    path = str(db_path if db_path is not None else os.environ.get("NEURASHIELD_DB_PATH", DB_PATH))
    return path if path == ":memory:" else str(Path(path).expanduser().resolve())


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Get a per-thread connection; explicit paths override the environment."""
    path = _database_path(db_path)
    state = getattr(_local, "state", None)
    if state is None or state.path != path or state.conn is None:
        close_connection()
        state = _ThreadConnection(path)
        _local.state = state
    return state.conn


def close_connection() -> None:
    """Close the calling thread's connection (use at worker/request shutdown)."""
    state = getattr(_local, "state", None)
    if state is not None:
        state.close()
        del _local.state

def init_db(db_path: Optional[Path] = None) -> None:
    """Initialize SQLite database tables and indices."""
    conn = get_connection(db_path)
    conn.execute("BEGIN IMMEDIATE")
    try:
        _init_schema(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _init_schema(conn: sqlite3.Connection) -> None:
    """Additive migrations only; historical hashes and rows are never rewritten."""
    cursor = conn.cursor()

    # Incidents table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            threat TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            source_port TEXT,
            destination_port TEXT,
            protocol TEXT,
            evidence TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Traffic statistics table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS traffic_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            active_flows INTEGER NOT NULL,
            total_packets INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            packet_rate REAL NOT NULL,
            byte_rate REAL NOT NULL,
            duplicate_packets INTEGER DEFAULT 0,
            dropped_packets INTEGER DEFAULT 0
        )
    """)

    # System logs table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            level TEXT NOT NULL,
            module TEXT NOT NULL,
            message TEXT NOT NULL
        )
    """)

    # Blocked IPs table for active IPS firewall
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            threat TEXT NOT NULL,
            severity TEXT NOT NULL,
            blocked_at TEXT NOT NULL,
            unblock_at TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            action_by TEXT DEFAULT 'AUTO_IPS',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Schema migration check for blocked_ips columns
    cursor.execute("PRAGMA table_info(blocked_ips)")
    cols = [row[1] for row in cursor.fetchall()]
    if "ip" not in cols and "ip_address" in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN ip TEXT")
        cursor.execute("UPDATE blocked_ips SET ip = ip_address WHERE ip IS NULL OR ip = ''")
    if "is_active" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN is_active INTEGER DEFAULT 1")
    if "action_by" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN action_by TEXT DEFAULT 'AUTO_IPS'")
    if "threat" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN threat TEXT DEFAULT 'IPS_RULE'")
    if "severity" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN severity TEXT DEFAULT 'HIGH'")
    if "blocked_at" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN blocked_at TEXT DEFAULT ''")
    if "unblock_at" not in cols:
        cursor.execute("ALTER TABLE blocked_ips ADD COLUMN unblock_at TEXT DEFAULT ''")

    # Evidence records table for Digital Forensics & Integrity Engine
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            pcap_path TEXT,
            pcap_hash TEXT,
            record_hash TEXT NOT NULL,
            previous_hash TEXT,
            chain_hash TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Check evidence_records columns for previous_hash and chain_hash
    cursor.execute("PRAGMA table_info(evidence_records)")
    ev_cols = [row[1] for row in cursor.fetchall()]
    if "previous_hash" not in ev_cols:
        cursor.execute("ALTER TABLE evidence_records ADD COLUMN previous_hash TEXT DEFAULT ''")
    if "chain_hash" not in ev_cols:
        cursor.execute("ALTER TABLE evidence_records ADD COLUMN chain_hash TEXT DEFAULT ''")
    if "canonical_version" not in ev_cols:
        # Old hashes omitted detection/action data or duplicated the PCAP hash.
        # Retain them verbatim and expose their limited verifiability explicitly.
        cursor.execute("ALTER TABLE evidence_records ADD COLUMN canonical_version TEXT NOT NULL DEFAULT 'legacy-unversioned'")

    # Check incidents table columns for pcap_path and sha256_hash
    cursor.execute("PRAGMA table_info(incidents)")
    inc_cols = [row[1] for row in cursor.fetchall()]
    if "pcap_path" not in inc_cols:
        cursor.execute("ALTER TABLE incidents ADD COLUMN pcap_path TEXT DEFAULT ''")
    if "sha256_hash" not in inc_cols:
        cursor.execute("ALTER TABLE incidents ADD COLUMN sha256_hash TEXT DEFAULT ''")
    if "detection_method" not in inc_cols:
        cursor.execute("ALTER TABLE incidents ADD COLUMN detection_method TEXT DEFAULT ''")
    if "action_taken" not in inc_cols:
        cursor.execute("ALTER TABLE incidents ADD COLUMN action_taken TEXT DEFAULT ''")

    # Create indices for quick querying
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_threat ON incidents(threat)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_stats(timestamp)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence_records(incident_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked_ips(ip)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_active ON blocked_ips(is_active)")


def log_incident(
    rule_id: str,
    threat: str,
    severity: str,
    confidence: int,
    source_ip: str,
    destination_ip: str,
    evidence: str,
    source_port: Optional[Any] = None,
    destination_port: Optional[Any] = None,
    protocol: Optional[Any] = None,
    timestamp: Optional[str] = None,
    db_path: Optional[Path] = None,
    *,
    detection_method: Optional[str] = None,
    action_taken: Optional[str] = None
) -> int:
    """Insert a security alert incident into the database."""
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO incidents (
            timestamp, rule_id, threat, severity, confidence,
            source_ip, destination_ip, source_port, destination_port, protocol, evidence,
            detection_method, action_taken
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp,
        rule_id,
        threat,
        severity,
        confidence,
        str(source_ip),
        str(destination_ip),
        str(source_port) if source_port is not None else "-",
        str(destination_port) if destination_port is not None else "-",
        str(protocol) if protocol is not None else "-",
        evidence,
        detection_method or "",
        action_taken or ""
    ))
    conn.commit()
    return cursor.lastrowid or 0


def log_traffic_stats(
    active_flows: int,
    total_packets: int,
    total_bytes: int,
    packet_rate: float,
    byte_rate: float,
    duplicate_packets: int = 0,
    dropped_packets: int = 0,
    timestamp: Optional[str] = None,
    db_path: Optional[Path] = None
) -> int:
    """Insert a traffic statistics snapshot into the database."""
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO traffic_stats (
            timestamp, active_flows, total_packets, total_bytes, packet_rate, byte_rate, duplicate_packets, dropped_packets
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (timestamp, active_flows, total_packets, total_bytes, packet_rate, byte_rate, duplicate_packets, dropped_packets))
    inserted_id = cursor.lastrowid or 0
    # Only transient chart snapshots are retained on a bounded rolling basis.
    # Incidents, evidence and artifact files are never automatically erased.
    try:
        retention = max(1, min(int(os.environ.get("NEURASHIELD_TRAFFIC_HISTORY_LIMIT", "10000")), 100000))
    except ValueError:
        retention = 10000
    cursor.execute("""
        DELETE FROM traffic_stats WHERE id <= COALESCE(
            (SELECT id FROM traffic_stats ORDER BY id DESC LIMIT 1 OFFSET ?), -1)
    """, (retention,))
    conn.commit()
    return inserted_id


def log_system_event(
    level: str,
    module: str,
    message: str,
    timestamp: Optional[str] = None,
    db_path: Optional[Path] = None
) -> None:
    """Log a system execution event."""
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO system_logs (timestamp, level, module, message)
        VALUES (?, ?, ?, ?)
    """, (timestamp, level, module, message))
    conn.commit()


def get_incidents(
    limit: int = 50,
    offset: int = 0,
    severity: Optional[str] = None,
    threat: Optional[str] = None,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Retrieve recent incidents from the database."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    
    query = "SELECT * FROM incidents"
    params: List[Any] = []
    where_clauses = []

    if severity:
        where_clauses.append("severity = ?")
        params.append(severity.upper())
    if threat:
        where_clauses.append("threat = ?")
        params.append(threat.upper())

    if where_clauses:
        query += " WHERE " + " AND ".join(where_clauses)

    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    cursor.execute(query, params)
    rows = cursor.fetchall()
    return [dict(row) for row in rows]


def get_incident(incident_id: int, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Retrieve one incident by its stable database identifier."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    row = cursor.fetchone()
    return dict(row) if row else None


def set_incident_action(incident_id: int, action_taken: str, db_path: Optional[Path] = None) -> bool:
    """Record the actual response before sealing an incident into the ledger."""
    conn = get_connection(db_path)
    if conn.execute("SELECT 1 FROM evidence_records WHERE incident_id = ?", (incident_id,)).fetchone():
        raise ValueError("Cannot mutate a sealed incident action")
    cursor = conn.execute("UPDATE incidents SET action_taken = ? WHERE id = ?", (action_taken, incident_id))
    conn.commit()
    return cursor.rowcount > 0


def get_traffic_stats_history(
    limit: int = 30,
    db_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Retrieve recent traffic statistics snapshots for charting."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM traffic_stats ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    return [dict(row) for row in reversed(rows)]


def clear_incidents(db_path: Optional[Path] = None) -> int:
    """Admin clear of incidents/traffic, preserving the independent evidence ledger.

    The ledger and on-disk artifacts remain intact. Its entries explicitly show
    incident_status=MISSING afterwards, so full record verification is unavailable
    even when the hash chain and PCAP remain intact. This is not artifact erasure.
    """
    conn = get_connection(db_path)
    conn.execute("BEGIN IMMEDIATE")
    try:
        count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        conn.execute("DELETE FROM incidents")
        conn.execute("DELETE FROM traffic_stats")
        conn.commit()
        return count
    except Exception:
        conn.rollback()
        raise


def get_recent_active_incidents(seconds: int = 60, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Retrieve incidents created within the last N seconds for live alert status."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM incidents 
        WHERE datetime(created_at) >= datetime('now', '-' || ? || ' seconds')
        ORDER BY id DESC
    """, (seconds,))
    rows = cursor.fetchall()
    return [dict(row) for row in rows]


def get_summary_counts(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Get aggregated metrics summary for dashboard display."""
    conn = get_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) as total FROM incidents")
    total_incidents = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM incidents WHERE severity = 'HIGH'")
    high_severity = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM incidents WHERE severity = 'CRITICAL'")
    critical_severity = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) as total FROM blocked_ips WHERE is_active = 1")
    blocked_count = cursor.fetchone()["total"]

    cursor.execute("SELECT threat, COUNT(*) as count FROM incidents GROUP BY threat ORDER BY count DESC LIMIT 5")
    top_threats = [dict(row) for row in cursor.fetchall()]

    return {
        "total_incidents": total_incidents,
        "high_severity": high_severity,
        "critical_severity": critical_severity,
        "blocked_ips_count": blocked_count,
        "top_threats": top_threats,
    }


def log_blocked_ip(
    ip: str,
    threat: str,
    severity: str,
    blocked_at: str,
    unblock_at: str,
    action_by: str = "AUTO_IPS",
    db_path: Optional[Path] = None
) -> int:
    """Log an IP block action in the database with dynamic column support."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(blocked_ips)")
    cols = [row[1] for row in cursor.fetchall()]

    extra_cols = []
    extra_vals = []

    if "ip_address" in cols:
        extra_cols.append("ip_address")
        extra_vals.append(ip)
    if "reason" in cols:
        extra_cols.append("reason")
        extra_vals.append(threat)
    if "expires_at" in cols:
        extra_cols.append("expires_at")
        extra_vals.append(unblock_at)
    if "confidence" in cols:
        extra_cols.append("confidence")
        extra_vals.append(100)
    if "status" in cols:
        extra_cols.append("status")
        extra_vals.append("ACTIVE")

    base_cols = ["ip", "threat", "severity", "blocked_at", "unblock_at", "is_active", "action_by"]
    base_vals = [ip, threat, severity, blocked_at, unblock_at, 1, action_by]

    all_cols = base_cols + extra_cols
    all_vals = base_vals + extra_vals
    placeholders = ", ".join(["?"] * len(all_vals))

    sql = f"INSERT INTO blocked_ips ({', '.join(all_cols)}) VALUES ({placeholders})"
    cursor.execute(sql, all_vals)
    conn.commit()
    return cursor.lastrowid or 0


def deactivate_blocked_ip(ip: str, db_path: Optional[Path] = None) -> int:
    """Mark an IP as unblocked/inactive in the database."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(blocked_ips)")
    cols = [row[1] for row in cursor.fetchall()]

    if "ip" in cols and "ip_address" in cols:
        cursor.execute("""
            UPDATE blocked_ips SET is_active = 0 WHERE (ip = ? OR ip_address = ?) AND is_active = 1
        """, (ip, ip))
    elif "ip" in cols:
        cursor.execute("""
            UPDATE blocked_ips SET is_active = 0 WHERE ip = ? AND is_active = 1
        """, (ip,))
    else:
        cursor.execute("""
            UPDATE blocked_ips SET is_active = 0 WHERE ip_address = ? AND is_active = 1
        """, (ip,))

    conn.commit()
    return cursor.rowcount or 0


def get_active_blocked_ips(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Retrieve all currently active blocked IPs."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY id DESC
    """)
    rows = cursor.fetchall()
    return [dict(row) for row in rows]


def get_all_blocked_ips_history(limit: int = 50, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Retrieve all historical blocked IP records."""
    conn = get_connection(db_path)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT * FROM blocked_ips ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    return [dict(row) for row in rows]


def update_incident_evidence(
    incident_id: int,
    pcap_path: str,
    sha256_hash: str = "",
    db_path: Optional[Path] = None,
    *,
    file_hash: Optional[str] = None
) -> bool:
    """Atomically append a tamper-evident ledger entry for an existing incident.

    sha256_hash is the compatibility name for file_hash. A blank path creates
    record-only evidence, whose PCAP hash is blank, never a duplicate record hash.
    The serialized write transaction prevents competing writers forking the chain.
    """
    from integrity import CANONICAL_VERSION, GENESIS_HASH, calculate_chain_hash, calculate_record_hash, is_sha256
    conn = get_connection(db_path)
    conn.execute("BEGIN IMMEDIATE")
    try:
        incident_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if incident_row is None:
            conn.rollback()
            return False
        record_hash = calculate_record_hash(dict(incident_row))
        path = str(pcap_path or "")
        artifact_hash = (file_hash if file_hash is not None else sha256_hash) or ""
        artifact_hash = str(artifact_hash).strip().lower() if path else ""
        if path and not is_sha256(artifact_hash):
            raise ValueError("A PCAP evidence entry requires a valid SHA-256 file hash")
        last_row = conn.execute("SELECT chain_hash FROM evidence_records ORDER BY id DESC LIMIT 1").fetchone()
        previous_hash = last_row["chain_hash"] if last_row else GENESIS_HASH
        if not is_sha256(previous_hash):
            raise ValueError("Cannot append to an unverifiable ledger tip with a missing/invalid hash")
        chain_hash = calculate_chain_hash(previous_hash, artifact_hash, record_hash)
        conn.execute("UPDATE incidents SET pcap_path = ?, sha256_hash = ? WHERE id = ?",
                     (path, artifact_hash or record_hash, incident_id))
        conn.execute("""
            INSERT INTO evidence_records
                (incident_id, pcap_path, pcap_hash, record_hash, previous_hash, chain_hash, canonical_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (incident_id, path, artifact_hash, record_hash, previous_hash, chain_hash, CANONICAL_VERSION))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def _read_evidence(db_path: Optional[Path], suffix: str, params: tuple = ()) -> List[Dict[str, Any]]:
    from integrity import calculate_record_hash
    fields = ("id", "timestamp", "rule_id", "threat", "severity", "confidence", "source_ip",
              "destination_ip", "source_port", "destination_port", "protocol", "evidence",
              "detection_method", "action_taken", "pcap_path", "sha256_hash")
    columns = ", ".join(f"i.{field} AS current_{field}" for field in fields)
    rows = get_connection(db_path).execute(
        f"SELECT e.*, {columns} FROM evidence_records e LEFT JOIN incidents i ON i.id = e.incident_id {suffix}", params
    ).fetchall()
    result = []
    for row in rows:
        entry = dict(row)
        current = {field: entry.pop(f"current_{field}") for field in fields}
        incident = current if current["id"] is not None else None
        entry["incident"] = incident
        entry["incident_status"] = "PRESENT" if incident else "MISSING"
        entry["current_record_hash"] = calculate_record_hash(incident) if incident else None
        entry["evidence_type"] = "PCAP" if entry.get("pcap_path") else "RECORD_ONLY"
        for field in fields:
            if field not in ("id", "pcap_path"):
                entry[field] = current[field]
        result.append(entry)
    return result


def get_evidence_records(limit: int = 50, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """List artifact AND record-only entries, including explicitly missing incidents."""
    return _read_evidence(db_path, "ORDER BY e.id DESC LIMIT ?", (max(0, int(limit)),))


def get_evidence_for_incident(incident_id: int, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Return the latest evidence entry for one incident, or None when not recorded."""
    rows = _read_evidence(db_path, "WHERE e.incident_id = ? ORDER BY e.id DESC LIMIT 1", (incident_id,))
    return rows[0] if rows else None


def get_full_evidence_chain(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Chronological ledger with current incident context for record/file auditing."""
    return _read_evidence(db_path, "ORDER BY e.id ASC")


if __name__ == "__main__":
    init_db()
    print("[DB] SQLite database initialized successfully at:", DB_PATH)
