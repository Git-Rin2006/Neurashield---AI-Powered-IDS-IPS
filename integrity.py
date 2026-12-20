#!/usr/bin/env python3
"""SHA-256 artifact/incident verification and a tamper-evident evidence ledger.

This is a linear hash chain, not a Merkle tree or immutable storage. An attacker
able to rewrite the entire database can recompute it; an independently retained
external tip/anchor is required to detect that rewrite or removal of the tail.
Historical, unversioned hashes are retained and reported as unverifiable.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any, Dict, Optional, Union

CANONICAL_VERSION = "incident-v2"
GENESIS_HASH = "0" * 64
CHAIN_LIMITATION = (
    "A tamper-evident linear SHA-256 chain, not immutable storage or a Merkle tree. "
    "Detecting full rewrites or tail truncation requires an independent external anchor."
)


def is_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value) is not None


def calculate_file_hash(filepath: Union[str, Path]) -> Optional[str]:
    """Hash the actual regular file; never substitute a record hash on failure."""
    try:
        path = Path(filepath)
        if not path.is_file() or path.is_symlink():
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, ValueError, TypeError):
        return None


def calculate_record_hash(record_dict: Dict[str, Any]) -> str:
    """Hash stable incident identity, detection, confidence and recorded action.

    Artifact paths/hashes and ledger fields are intentionally excluded so saving
    evidence does not mutate the incident being hashed. Values are normalized to
    strings to match SQLite's text storage of ports and protocol.
    """
    fields = (
        "id", "timestamp", "rule_id", "threat", "severity", "confidence",
        "source_ip", "destination_ip", "source_port", "destination_port",
        "protocol", "evidence", "detection_method", "action_taken",
    )
    data = {field: str(record_dict.get(field) if record_dict.get(field) is not None else "") for field in fields}
    data["canonical_version"] = CANONICAL_VERSION
    encoded = json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _result(valid: bool, status: str, message: str, computed: Optional[str] = None,
            expected: Optional[str] = None) -> Dict[str, Any]:
    return {"valid": valid, "status": status, "message": message,
            "computed_hash": computed, "expected_hash": expected}


def verify_file_integrity(filepath: Union[str, Path], expected_hash: str) -> Dict[str, Any]:
    """Verify a PCAP's own hash, with explicit missing/hash/error states."""
    try:
        path = Path(filepath)
        if not str(filepath) or not path.exists():
            return _result(False, "FILE_NOT_FOUND", "Evidence file is missing from disk.", expected=expected_hash)
    except (TypeError, ValueError, OSError):
        return _result(False, "FILE_NOT_FOUND", "Evidence file path is unavailable.", expected=expected_hash)
    computed = calculate_file_hash(path)
    if computed is None:
        return _result(False, "HASH_CALCULATION_FAILED", "Evidence file cannot be read as a regular file.", expected=expected_hash)
    if not is_sha256(expected_hash):
        return _result(False, "MISSING_OR_INVALID_HASH", "A valid expected PCAP hash was not recorded.", computed, expected_hash)
    expected = expected_hash.lower()
    intact = hmac.compare_digest(computed, expected)
    return _result(intact, "VERIFIED_INTACT" if intact else "TAMPERED_OR_CORRUPTED",
                   "File SHA-256 matches the recorded hash." if intact else "File SHA-256 does not match.", computed, expected)


def verify_incident(incident: Optional[Dict[str, Any]], evidence: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify the current incident and actual PCAP against one ledger entry.

    Record-only entries have an explicit NOT_APPLICABLE PCAP status. Missing
    evidence and legacy entries cannot claim complete verification; no historical
    hashes are rewritten or inferred from an unrelated public sha256_hash field.
    """
    entry = evidence or {}
    expected_record = entry.get("record_hash")
    if incident is None:
        record = _result(False, "INCIDENT_MISSING", "Current incident is missing; record verification is unavailable.", expected=expected_record)
    elif not evidence:
        record = _result(False, "EVIDENCE_NOT_RECORDED", "No ledger entry was provided.", calculate_record_hash(incident))
    elif entry.get("canonical_version") != CANONICAL_VERSION:
        record = _result(False, "LEGACY_UNVERIFIABLE", "Legacy/unrecognized canonical record version cannot verify all current incident fields.",
                         calculate_record_hash(incident), expected_record)
    elif entry.get("incident_id") is not None and str(entry["incident_id"]) != str(incident.get("id")):
        record = _result(False, "INCIDENT_ID_MISMATCH", "Evidence belongs to a different incident.", expected=expected_record)
    elif not is_sha256(expected_record):
        record = _result(False, "MISSING_OR_INVALID_HASH", "Canonical incident hash is missing or invalid.", calculate_record_hash(incident), expected_record)
    else:
        computed = calculate_record_hash(incident)
        intact = hmac.compare_digest(computed, expected_record.lower())
        record = _result(intact, "VERIFIED_INTACT" if intact else "TAMPERED_OR_CORRUPTED",
                         "Canonical incident SHA-256 matches." if intact else "Current incident fields differ from the evidence record.", computed, expected_record)

    path = entry.get("pcap_path") or ""
    expected_file = entry.get("pcap_hash")
    if path:
        pcap = verify_file_integrity(path, expected_file)
    elif expected_file:
        pcap = _result(False, "PCAP_PATH_MISSING", "A PCAP hash exists but its artifact path is missing.", expected=expected_file)
    elif evidence and entry.get("canonical_version") == CANONICAL_VERSION:
        pcap = _result(True, "NOT_APPLICABLE", "Record-only entry: no PCAP was captured.")
    else:
        pcap = _result(False, "PCAP_UNVERIFIABLE", "No explicitly versioned record-only entry or PCAP was provided.")

    valid = record["valid"] and pcap["valid"]
    status = "VERIFIED_INTACT" if valid else (record["status"] if not record["valid"] else pcap["status"])
    return {"valid": valid, "status": status, "record": record, "pcap": pcap,
            "record_valid": record["valid"], "pcap_valid": pcap["valid"],
            "current_record_hash": record["computed_hash"], "message": CHAIN_LIMITATION}


def calculate_chain_hash(previous_hash: str, file_hash: str, record_hash: str) -> str:
    """Compute the linear ledger link; predecessor validity is checked by auditing.

    The historical link encoding is retained for compatibility. Empty PCAP hashes
    are encoded as NO_FILE, but empty predecessor hashes are never genesis aliases.
    """
    combined = f"{previous_hash}:{file_hash or 'NO_FILE'}:{record_hash}"
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()


def verify_evidence_chain(chain_records: list[dict[str, Any]]) -> dict[str, Any]:
    """Audit genesis/predecessors, required hashes, stored incidents and PCAPs.

    get_full_evidence_chain supplies incident context. Bare ledger entries can
    establish link validity but cannot prove current incident integrity.
    """
    base = {"chain_length": len(chain_records), "message": CHAIN_LIMITATION, "entries": []}
    if not chain_records:
        return {**base, "valid": True, "chain_valid": True, "status": "EMPTY_CHAIN"}
    expected_previous = GENESIS_HASH
    first_failure = None
    chain_valid = True
    for index, entry in enumerate(chain_records):
        previous = entry.get("previous_hash")
        stored = entry.get("chain_hash")
        record_hash = entry.get("record_hash")
        file_hash = entry.get("pcap_hash") or ""
        link_status = "VERIFIED_INTACT"
        if not is_sha256(previous) or not is_sha256(stored) or not is_sha256(record_hash):
            link_status = "MISSING_OR_INVALID_HASH"
        elif previous != expected_previous:
            link_status = "CHAIN_PREDECESSOR_MISMATCH"
        elif (entry.get("pcap_path") and not is_sha256(file_hash)) or (file_hash and not is_sha256(file_hash)):
            link_status = "MISSING_OR_INVALID_HASH"
        elif calculate_chain_hash(previous, file_hash, record_hash) != stored:
            link_status = "CHAIN_BROKEN_TAMPER_DETECTED"
        if link_status != "VERIFIED_INTACT":
            chain_valid = False
        verification = verify_incident(entry.get("incident"), entry)
        audit = {"index": index, "incident_id": entry.get("incident_id"), "evidence_id": entry.get("id"),
                 "link_status": link_status, "chain_valid": link_status == "VERIFIED_INTACT", **verification}
        base["entries"].append(audit)
        if first_failure is None and (not audit["chain_valid"] or not audit["valid"]):
            first_failure = {"failed_index": index, "incident_id": entry.get("incident_id"),
                             "status": link_status if not audit["chain_valid"] else verification["status"]}
        expected_previous = stored
    if first_failure:
        return {**base, **first_failure, "valid": False, "chain_valid": chain_valid}
    return {**base, "valid": True, "chain_valid": True, "status": "CHAIN_FULLY_INTACT"}
