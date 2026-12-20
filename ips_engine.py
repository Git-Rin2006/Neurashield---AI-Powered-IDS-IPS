#!/usr/bin/env python3
"""IPv4 iptables enforcement with bounded quarantine and persistent recovery.

Only rules carrying NeuraShield's ownership comment are removed. Unsupported
platforms and failed commands never use simulated enforcement. Rate limiting
uses source-specific child chains: in-budget traffic returns to the existing
policy, and excess traffic is dropped rather than falling through an ACCEPT.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shlex
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import database

WHITELISTED_IPS: Set[str] = {
    "127.0.0.1", "::1", "0.0.0.0", "10.10.10.1", "10.10.20.1", "10.1.1.101",
}
DEFAULT_QUARANTINE_SECONDS = 900
MAX_QUARANTINE_SECONDS = 86400
MAX_TRACKED_SUBNETS = 1024
SUBNET_WINDOW_SECONDS = 60
CHAINS = ("INPUT", "FORWARD")
_SAFETY_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
))
_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
Rule = Tuple[str, List[str], int]


class IPSEngine:
    """Manage owned INPUT/FORWARD rules; bool results mean verified enforcement.

    Durations are integers in [1, 86400], with a 900-second default. Management
    addresses/networks can be supplied explicitly or through the comma-separated
    NEURASHIELD_MANAGEMENT_ALLOWLIST environment variable. CIDR blocking is
    restricted to canonical IPv4 /24 networks.
    """

    def __init__(self, db_path=None,
                 default_duration: int = DEFAULT_QUARANTINE_SECONDS,
                 management_allowlist: Optional[Iterable[str]] = None,
                 start_worker: bool = True):
        if not self._valid_duration(default_duration):
            raise ValueError("default_duration must be an integer between 1 and 86400 seconds")
        if str(db_path) == ":memory:" or (db_path is None and os.environ.get("NEURASHIELD_DB_PATH") == ":memory:"):
            raise ValueError("NEURASHIELD_DB_PATH=:memory: is unsupported; use a file-backed deployment database")
        self.db_path = Path(database._database_path(db_path))
        self.default_duration = default_duration
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.worker_thread: Optional[threading.Thread] = None
        self.subnet_tracker: OrderedDict[str, Dict[str, float]] = OrderedDict()
        self.management_networks = self._parse_management_allowlist(management_allowlist)
        self.local_addresses: Set[str] = set()
        self._last_error: Optional[str] = None
        self._mode = "unverified"
        self._enforcement_available = False
        self._last_stdout = ""
        self.iptables_path = shutil.which("iptables")
        self.is_linux = sys.platform.startswith("linux") and self.iptables_path is not None
        database.init_db(self.db_path)
        with self._connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS ips_rate_limits (
                ip TEXT PRIMARY KEY, rate TEXT NOT NULL, burst INTEGER NOT NULL,
                expires_at TEXT NOT NULL, threat TEXT NOT NULL, is_active INTEGER NOT NULL
            )""")
        self.reconcile()
        if start_worker:
            self.worker_thread = threading.Thread(
                target=self._quarantine_cleanup_worker,
                name="NeuraShield-IPS-QuarantineWorker", daemon=True,
            )
            self.worker_thread.start()

    def _connection(self):
        """Return an operation-local transaction that always closes its connection."""
        # Unlike database's shared thread-local connection, this cannot leak a
        # worker connection or silently switch another component's database.
        @contextmanager
        def transaction():
            with closing(sqlite3.connect(str(self.db_path), timeout=5)) as conn:
                conn.row_factory = sqlite3.Row
                with conn:
                    yield conn
        return transaction()

    @staticmethod
    def _valid_duration(value: Any) -> bool:
        return type(value) is int and 1 <= value <= MAX_QUARANTINE_SECONDS

    def _duration(self, value: Optional[int]) -> Optional[int]:
        duration = self.default_duration if value is None else value
        if not self._valid_duration(duration):
            self._last_error = "duration_seconds must be an integer between 1 and 86400"
            return None
        return duration

    @staticmethod
    def _parse_management_allowlist(values: Optional[Iterable[str]]):
        if values is None:
            values = [s.strip() for s in os.environ.get(
                "NEURASHIELD_MANAGEMENT_ALLOWLIST", "").split(",") if s.strip()]
        elif isinstance(values, str):
            values = [s.strip() for s in values.split(",") if s.strip()]
        networks = []
        for value in values:
            try:
                if not isinstance(value, str) or value != value.strip():
                    raise ValueError
                network = ipaddress.ip_network(value, strict=True)
                canonical = str(network) if "/" in value else str(network.network_address)
                if network.version != 4 or value != canonical:
                    raise ValueError
                networks.append(network)
            except (ValueError, TypeError):
                raise ValueError("management_allowlist requires canonical IPv4 addresses or CIDRs") from None
        return tuple(networks)

    @staticmethod
    def _parse_ip(value: Any) -> Optional[ipaddress.IPv4Address]:
        if not isinstance(value, str) or value != value.strip():
            return None
        try:
            ip = ipaddress.ip_address(value)
            return ip if ip.version == 4 else None
        except ValueError:
            return None

    @staticmethod
    def _parse_subnet(value: Any) -> Optional[ipaddress.IPv4Network]:
        if not isinstance(value, str) or value != value.strip() or "/" not in value:
            return None
        try:
            net = ipaddress.ip_network(value, strict=True)
            return net if net.version == 4 and net.prefixlen == 24 and value == str(net) else None
        except ValueError:
            return None

    def is_valid_ip(self, ip_str: str) -> bool:
        ip = self._parse_ip(ip_str)
        return ip is not None and not any(ip in net for net in _SAFETY_NETWORKS)

    def _discover_local_addresses(self) -> Set[str]:
        """Read every local IPv4 address, including interface aliases, via netlink.

        This is a local kernel query, with no IP packets or external commands.
        SIOCGIFADDR alone would miss secondary addresses on the same interface.
        """
        if not sys.platform.startswith("linux"):
            return set()
        addresses = set()
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
            sock.settimeout(2)
            sock.bind((0, 0))
            payload = struct.pack("=BBBBI", socket.AF_INET, 0, 0, 0, 0)
            # RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, sequence 1.
            sock.sendto(struct.pack("=IHHII", 24, 22, 0x301, 1, 0) + payload, (0, 0))
            for _ in range(128):
                data = sock.recv(65536)
                offset = 0
                while offset + 16 <= len(data):
                    length, kind, _, sequence, _ = struct.unpack_from("=IHHII", data, offset)
                    if length < 16 or offset + length > len(data):
                        raise OSError("Invalid local address response")
                    body = data[offset + 16:offset + length]
                    offset += (length + 3) & ~3
                    if sequence != 1:
                        continue
                    if kind == 3:  # NLMSG_DONE
                        return addresses
                    if kind == 2:  # NLMSG_ERROR
                        if len(body) < 4 or struct.unpack_from("=i", body)[0] != 0:
                            raise OSError("Local address query failed")
                    if kind != 20 or len(body) < 8 or body[0] != socket.AF_INET:
                        continue
                    attr_offset = 8
                    while attr_offset + 4 <= len(body):
                        size, attr = struct.unpack_from("=HH", body, attr_offset)
                        if size < 4 or attr_offset + size > len(body):
                            raise OSError("Invalid local address attribute")
                        # IFA_ADDRESS / IFA_LOCAL: also protects a point-to-point peer.
                        if attr in (1, 2) and size == 8:
                            addresses.add(socket.inet_ntoa(body[attr_offset + 4:attr_offset + 8]))
                        attr_offset += (size + 3) & ~3
        raise OSError("Local address query exceeded its bounded response budget")

    def _refresh_local_addresses(self) -> bool:
        try:
            self.local_addresses = self._discover_local_addresses()
            return True
        except (OSError, ImportError, AttributeError, ValueError, struct.error):
            self._last_error = "Unable to read local IPv4 interface addresses; enforcement refused"
            self._mode = "degraded"
            self._enforcement_available = False
            return False

    def _protected_networks(self):
        addresses = WHITELISTED_IPS | self.local_addresses
        return _SAFETY_NETWORKS + self.management_networks + tuple(
            ipaddress.ip_network(ip) for ip in addresses if self._parse_ip(ip) is not None)

    def is_whitelisted(self, ip_str: str) -> bool:
        ip = self._parse_ip(ip_str)
        if ip is None or not self._refresh_local_addresses():
            return True
        return any(ip in net for net in self._protected_networks())

    def _safe_target(self, target: str, subnet: bool = False) -> bool:
        obj = self._parse_subnet(target) if subnet else self._parse_ip(target)
        if obj is None:
            self._last_error = "Expected a canonical IPv4 /24 CIDR" if subnet else "Expected an IPv4 host address"
            return False
        if not self._refresh_local_addresses():
            return False
        protected = any(obj.overlaps(net) if subnet else obj in net
                        for net in self._protected_networks())
        if protected:
            self._last_error = "Target overlaps a protected local, gateway, or management address"
            return False
        return True

    def _command_error(self, text: str, code: int, args: List[str]) -> str:
        operation = {"-C": "rule check", "-I": "rule insertion", "-D": "rule removal",
                     "-S": "rule listing", "-N": "chain creation", "-X": "chain removal"}.get(args[0], "command")
        context = f" during {operation} in {args[1]}"
        lower = text.lower()
        if any(marker in lower for marker in ("permission denied", "must be root", "operation not permitted")):
            return "iptables permission denied" + context
        if "resource temporarily unavailable" in lower or "xtables lock" in lower:
            return "iptables lock unavailable" + context
        # Never expose subprocess output, which may contain unrelated private data.
        return f"iptables {operation} failed in {args[1]} (exit {code})"

    def _run_iptables_cmd(self, args: List[str]) -> Optional[bool]:
        """True=success, False=confirmed absence, None=execution failure.

        An absent -C rule is different from an unreadable firewall. Commands run
        directly, without sudo or shell expansion, and wait briefly for xtables.
        """
        self._last_stdout = ""
        if not sys.platform.startswith("linux"):
            self._mode = "unsupported"
            self._enforcement_available = False
            self._last_error = "IPv4 iptables enforcement requires Linux"
            return None
        if not self.iptables_path:
            self._mode = "unavailable"
            self._enforcement_available = False
            self._last_error = "iptables executable was not found"
            return None
        try:
            result = subprocess.run([self.iptables_path, "-w", "1"] + args,
                                    capture_output=True, text=True, timeout=2)
        except subprocess.TimeoutExpired:
            self._last_error = f"iptables command timed out in {args[1]}"
        except FileNotFoundError:
            self._last_error = "iptables executable is no longer available"
        except OSError:
            self._last_error = f"Unable to execute iptables command in {args[1]}"
        else:
            self._last_stdout = result.stdout or ""
            if result.returncode == 0:
                return True
            text = (result.stderr or "") + (result.stdout or "")
            lower = text.lower()
            missing = ("bad rule (does a matching rule exist" in lower or
                       "no chain/target/match by that name" in lower or
                       "chain '" in lower and "does not exist" in lower)
            if args[0] in ("-C", "-S") and result.returncode == 1 and missing:
                return False
            self._last_error = self._command_error(text, result.returncode, args)
        self._mode = "degraded"
        self._enforcement_available = False
        return None

    def _probe(self) -> bool:
        for chain in CHAINS:
            result = self._run_iptables_cmd(["-S", chain])
            if result is not True:
                if result is False:
                    self._last_error = f"iptables base chain {chain} is unavailable"
                    self._mode = "degraded"
                    self._enforcement_available = False
                return False
        self._enforcement_available = True
        return True

    @staticmethod
    def _block_rules(target: str) -> List[Rule]:
        return [(chain, ["-s", target, "-m", "comment", "--comment",
                         f"neurashield:block:{target}", "-j", "DROP"], 1) for chain in CHAINS]

    def _is_ip_blocked_in_iptables(self, ip: str) -> bool:
        return all(self._run_iptables_cmd(["-C", chain] + spec) is True
                   for chain, spec, _ in self._block_rules(ip))

    def _rollback(self, inserted: List[Rule]) -> bool:
        error = self._last_error
        ok = True
        for chain, spec, _ in reversed(inserted):
            if self._run_iptables_cmd(["-D", chain] + spec) is not True:
                ok = False
        if not ok:
            self._last_error = (error or "Enforcement failed") + "; rollback incomplete"
            self._mode = "degraded"
        else:
            self._last_error = error
        return ok

    def _ensure_rules(self, rules: List[Rule]) -> Tuple[bool, List[Rule]]:
        """Check all existing rules first, then insert and verify missing rules."""
        missing = []
        for rule in rules:
            chain, spec, _ = rule
            exists = self._run_iptables_cmd(["-C", chain] + spec)
            if exists is None:
                return False, []
            if exists is False:
                missing.append(rule)
        inserted = []
        for chain, spec, position in missing:
            if self._run_iptables_cmd(["-I", chain, str(position)] + spec) is not True:
                self._rollback(inserted)
                return False, []
            inserted.append((chain, spec, position))
        for chain, spec, _ in rules:
            exists = self._run_iptables_cmd(["-C", chain] + spec)
            if exists is not True:
                if exists is False:
                    self._last_error = f"Installed rule disappeared from {chain} before verification"
                    self._mode = "degraded"
                self._rollback(inserted)
                return False, []
        self._enforcement_available = True
        return True, inserted

    def _active_blocks(self) -> List[Dict[str, Any]]:
        with self._connection() as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM blocked_ips WHERE is_active = 1")]

    def _active_rates(self) -> List[Dict[str, Any]]:
        with self._connection() as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM ips_rate_limits WHERE is_active = 1")]

    @staticmethod
    def _log(conn, level: str, message: str):
        conn.execute("INSERT INTO system_logs(timestamp, level, module, message) VALUES (?, ?, 'IPS', ?)",
                     (datetime.now().strftime(_TIME_FORMAT), level, message))

    def _record_block(self, target, threat, severity, duration, action_by):
        now = datetime.now()
        expires = (now + timedelta(seconds=duration)).strftime(_TIME_FORMAT)
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM blocked_ips WHERE ip = ? AND is_active = 1", (target,)).fetchone():
                return
            values = dict(ip=target, threat=str(threat), severity=str(severity),
                          blocked_at=now.strftime(_TIME_FORMAT), unblock_at=expires,
                          is_active=1, action_by=str(action_by))
            columns = {row[1] for row in conn.execute("PRAGMA table_info(blocked_ips)")}
            legacy = dict(ip_address=target, reason=str(threat), expires_at=expires,
                          confidence=100, status="ACTIVE")
            values.update({key: value for key, value in legacy.items() if key in columns})
            conn.execute(f"INSERT INTO blocked_ips ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
                         tuple(values.values()))
            self._log(conn, "WARNING", f"Enforced quarantine for {target} for {duration}s")

    def _block(self, target, threat, severity, duration, action_by) -> bool:
        success, inserted = self._ensure_rules(self._block_rules(target))
        if not success:
            return False
        try:
            self._record_block(target, threat, severity, duration, action_by)
        except sqlite3.Error:
            self._last_error = "Quarantine audit transaction failed"
            self._mode = "degraded"
            self._rollback(inserted)
            return False
        self._mode = "enforcing"
        self._last_error = None
        return True

    def block_ip(self, ip: str, threat: str = "UNKNOWN_THREAT", severity: str = "HIGH",
                 duration_seconds: Optional[int] = None, action_by: str = "AUTO_IPS") -> bool:
        with self.lock:
            duration = self._duration(duration_seconds)
            if duration is None or not self._safe_target(ip):
                return False
            try:
                # Retire an expired row before reapplying, so it cannot immediately
                # expire a newly requested quarantine with an old deadline.
                if not self._retire_expired(ip):
                    return False
                if not self._block(ip, threat, severity, duration, action_by):
                    return False
                self._track_subnet(ip, duration)
                return True
            except sqlite3.Error:
                self._last_error = "Unable to read quarantine persistence"
                self._mode = "degraded"
                return False

    def _prune_tracker(self, now: float):
        for net, hosts in list(self.subnet_tracker.items()):
            fresh = {host: stamp for host, stamp in hosts.items() if now - stamp <= SUBNET_WINDOW_SECONDS}
            if fresh:
                self.subnet_tracker[net] = fresh
            else:
                del self.subnet_tracker[net]
        while len(self.subnet_tracker) > MAX_TRACKED_SUBNETS:
            self.subnet_tracker.popitem(last=False)

    def _track_subnet(self, ip: str, duration: int):
        now = time.monotonic()
        self._prune_tracker(now)
        subnet = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        hosts = self.subnet_tracker.setdefault(subnet, {})
        hosts[ip] = now
        # Only the three most recent distinct hosts are needed for escalation.
        if len(hosts) > 3:
            del hosts[min(hosts, key=hosts.get)]
        self.subnet_tracker.move_to_end(subnet)
        self._prune_tracker(now)
        if len(hosts) >= 3:
            self.block_subnet(subnet, duration_seconds=duration)

    def block_subnet(self, subnet_cidr: str, threat: str = "BOTNET_SUBNET_CLUSTER",
                     severity: str = "CRITICAL", duration_seconds: Optional[int] = None,
                     action_by: str = "AUTO_SUBNET_ESCALATION") -> bool:
        with self.lock:
            duration = self._duration(duration_seconds)
            if duration is None or not self._safe_target(subnet_cidr, subnet=True):
                return False
            try:
                if not self._retire_expired(subnet_cidr):
                    return False
                return self._block(subnet_cidr, threat, severity, duration, action_by)
            except sqlite3.Error:
                self._last_error = "Unable to read quarantine persistence"
                self._mode = "degraded"
                return False

    def _remove_rules(self, rules: List[Rule]) -> bool:
        ok = True
        error = None
        for chain, spec, _ in reversed(rules):
            for _ in range(1024):
                exists = self._run_iptables_cmd(["-C", chain] + spec)
                if exists is False:
                    break
                if exists is None or self._run_iptables_cmd(["-D", chain] + spec) is not True:
                    ok = False
                    error = self._last_error
                    break
            else:
                ok = False
                error = "Owned duplicate rule cleanup exceeded its bounded retry limit"
        if not ok:
            self._last_error = error
            self._mode = "degraded"
        return ok

    def unblock_ip(self, ip: str, action_by: str = "AUTO_IPS") -> bool:
        with self.lock:
            if self._parse_ip(ip) is None and self._parse_subnet(ip) is None:
                self._last_error = "Expected an IPv4 host address or canonical /24 CIDR for removal"
                return False
            try:
                rates = [row for row in self._active_rates() if row["ip"] == ip]
                ok = self._remove_rules(self._block_rules(ip))
                for row in rates:
                    if not self._remove_rate(row):
                        ok = False
                if not ok:
                    return False
                with self._connection() as conn:
                    conn.execute("UPDATE blocked_ips SET is_active = 0 WHERE ip = ? AND is_active = 1", (ip,))
                    conn.execute("UPDATE ips_rate_limits SET is_active = 0 WHERE ip = ?", (ip,))
                    self._log(conn, "INFO", f"Removed owned quarantine and rate rules for {ip} ({action_by})")
                self._last_error = None
                self._mode = "ready"
                return True
            except sqlite3.Error:
                self._last_error = "Unblock audit transaction failed; persistence remains active"
                self._mode = "degraded"
                return False

    @staticmethod
    def _valid_rate(rate: Any, burst: Any) -> bool:
        match = re.fullmatch(r"([1-9][0-9]{0,6})/(s|m|h|d)", rate) if isinstance(rate, str) else None
        return bool(match and int(match.group(1)) <= 1000000 and type(burst) is int and 1 <= burst <= 10000)

    @staticmethod
    def _rate_rules(ip: str, rate: str, burst: int):
        suffix = hashlib.sha256(ip.encode("ascii")).hexdigest()[:12]
        children, jumps = [], []
        for chain in CHAINS:
            child = f"NSRL_{chain[0]}_{suffix}"
            children.append((child, [
                (child, ["-m", "limit", "--limit", rate, "--limit-burst", str(burst),
                         "-m", "comment", "--comment", f"neurashield:rate:{ip}:budget", "-j", "RETURN"], 1),
                (child, ["-m", "comment", "--comment", f"neurashield:rate:{ip}:excess", "-j", "DROP"], 2),
            ]))
            jumps.append((chain, ["-s", ip, "-m", "comment", "--comment",
                                  f"neurashield:rate:{ip}", "-j", child], 1))
        return children, jumps

    @staticmethod
    def _rate_rule_identity(spec: List[str]):
        """Compare iptables-save normalization, including omitted default limits."""
        modules, options = [], {}
        for index in range(0, len(spec), 2):
            flag, value = spec[index:index + 2]
            if flag == "-m":
                modules.append(value)
            elif flag in ("--limit", "--limit-burst", "--comment", "-j") and flag not in options:
                options[flag] = value
            else:
                raise ValueError("Unexpected rate rule option")
        if "limit" in modules:
            rate = options.get("--limit", "3/h")
            number, unit = rate.split("/", 1)
            unit = {"sec": "s", "second": "s", "min": "m", "minute": "m",
                    "hour": "h", "day": "d"}.get(unit, unit)
            options["--limit"] = f"{number}/{unit}"
            options.setdefault("--limit-burst", "5")
        return sorted(modules), sorted(options.items())

    def _rate_chain_matches(self, child: str, rules: List[Rule]) -> bool:
        result = self._run_iptables_cmd(["-S", child])
        if result is not True:
            if result is False:
                self._last_error = f"Owned rate-limit chain {child} is missing"
                self._mode = "degraded"
            return False
        try:
            actual = [shlex.split(line)[2:] for line in self._last_stdout.splitlines()
                      if line.startswith(f"-A {child} ")]
            matches = ([self._rate_rule_identity(spec) for spec in actual] ==
                       [self._rate_rule_identity(spec) for _, spec, _ in rules])
        except ValueError:
            matches = False
        if not matches:
            self._last_error = f"Owned rate-limit chain {child} has unexpected rule order or contents"
            self._mode = "degraded"
            return False
        return True

    def _ensure_rate(self, ip: str, rate: str, burst: int) -> Tuple[bool, List[Rule], List[str]]:
        children, jumps = self._rate_rules(ip, rate, burst)
        inserted, created = [], []
        for child, rules in children:
            exists = self._run_iptables_cmd(["-S", child])
            if exists is None:
                break
            if exists is False:
                if self._run_iptables_cmd(["-N", child]) is not True:
                    break
                created.append(child)
            success, new_rules = self._ensure_rules(rules)
            inserted.extend(new_rules)
            if not success or not self._rate_chain_matches(child, rules):
                break
        else:
            success, new_rules = self._ensure_rules(jumps)
            inserted.extend(new_rules)
            if success:
                return True, inserted, created
        self._rollback_rate(inserted, created)
        return False, [], []

    def _rollback_rate(self, inserted: List[Rule], created: List[str]):
        error = self._last_error
        ok = self._rollback(inserted)
        for child in reversed(created):
            if self._run_iptables_cmd(["-X", child]) is not True:
                ok = False
        self._last_error = error if ok else (error or "Rate enforcement failed") + "; rollback incomplete"
        self._mode = "degraded"

    def apply_rate_limit(self, ip: str, rate: str = "10/s", burst: int = 20,
                         threat: str = "BURST_TRAFFIC_LIMIT") -> bool:
        with self.lock:
            if not self._valid_rate(rate, burst):
                self._last_error = "rate must be 1..1000000 per s/m/h/d; burst must be an integer in 1..10000"
                return False
            if not self._safe_target(ip):
                return False
            try:
                if not self._retire_expired(ip):
                    return False
                previous = next((r for r in self._active_rates() if r["ip"] == ip), None)
                if previous and (previous["rate"] != rate or previous["burst"] != burst):
                    self._last_error = "A different rate limit is already active for this source"
                    return False
                success, inserted, created = self._ensure_rate(ip, rate, burst)
                if not success:
                    return False
                try:
                    with self._connection() as conn:
                        if not previous:
                            expires = (datetime.now() + timedelta(seconds=self.default_duration)).strftime(_TIME_FORMAT)
                            conn.execute("""INSERT INTO ips_rate_limits VALUES (?, ?, ?, ?, ?, 1)
                                ON CONFLICT(ip) DO UPDATE SET rate=excluded.rate, burst=excluded.burst,
                                expires_at=excluded.expires_at, threat=excluded.threat, is_active=1""",
                                         (ip, rate, burst, expires, str(threat)))
                            self._log(conn, "INFO", f"Enforced source rate limit for {ip}: {rate}, burst={burst}")
                except sqlite3.Error:
                    self._last_error = "Rate-limit audit transaction failed"
                    self._rollback_rate(inserted, created)
                    return False
                self._mode = "enforcing"
                self._last_error = None
                return True
            except sqlite3.Error:
                self._last_error = "Unable to read rate-limit persistence"
                self._mode = "degraded"
                return False

    def _remove_rate(self, row: Dict[str, Any]) -> bool:
        children, jumps = self._rate_rules(row["ip"], row["rate"], row["burst"])
        if not self._remove_rules(jumps):
            return False
        for child, rules in children:
            exists = self._run_iptables_cmd(["-S", child])
            if exists is None:
                return False
            if exists is False:
                continue
            if not self._remove_rules(rules) or self._run_iptables_cmd(["-X", child]) is not True:
                return False
        return True

    def evaluate_alert(self, alert: Any) -> bool:
        if not alert or not hasattr(alert, "source_ip") or not hasattr(alert, "severity"):
            return False
        severity = str(alert.severity).upper()
        threat = getattr(alert, "threat", "SUSPICIOUS_BEHAVIOR")
        if severity in ("HIGH", "CRITICAL"):
            return self.block_ip(alert.source_ip, threat=threat, severity=severity, action_by="AUTO_ENGINE")
        if severity == "MEDIUM":
            return self.apply_rate_limit(alert.source_ip, threat=threat)
        return False

    @staticmethod
    def _expired(timestamp: Any) -> bool:
        return datetime.now() >= datetime.strptime(timestamp, _TIME_FORMAT)

    def _retire_expired(self, target: str) -> bool:
        try:
            rows = [(r, "unblock_at") for r in self._active_blocks() if r["ip"] == target]
            rows += [(r, "expires_at") for r in self._active_rates() if r["ip"] == target]
            for row, key in rows:
                if self._expired(row[key]) and not self._expire_record(row, key == "expires_at"):
                    return False
            return True
        except (ValueError, TypeError):
            self._last_error = "Invalid persisted quarantine expiry; enforcement refused"
            self._mode = "degraded"
            return False

    def _expire_record(self, row: Dict[str, Any], is_rate: bool) -> bool:
        """Expire one mitigation without deleting an independently active one."""
        target = row["ip"]
        if self._parse_ip(target) is None and (is_rate or self._parse_subnet(target) is None):
            self._last_error = "Invalid persisted IPS target; cleanup refused"
            return False
        if is_rate and not self._valid_rate(row["rate"], row["burst"]):
            self._last_error = "Invalid persisted rate-limit parameters; cleanup refused"
            return False
        success = self._remove_rate(row) if is_rate else self._remove_rules(self._block_rules(target))
        if not success:
            return False
        with self._connection() as conn:
            table = "ips_rate_limits" if is_rate else "blocked_ips"
            conn.execute(f"UPDATE {table} SET is_active = 0 WHERE ip = ?", (target,))
            self._log(conn, "INFO", f"Expired owned {'rate limit' if is_rate else 'quarantine'} for {target}")
        return True

    def reconcile(self) -> bool:
        """Restore active records after process/firewall restart; expire owned rules."""
        with self.lock:
            if not self._probe():
                return False
            self._last_error = None
            ok = True
            failure = None
            try:
                blocks, rates = self._active_blocks(), self._active_rates()
                if not self._refresh_local_addresses():
                    return False
                for row, key, is_rate in ([(r, "unblock_at", False) for r in blocks] +
                                           [(r, "expires_at", True) for r in rates]):
                    if self.stop_event.is_set():
                        return False
                    target = row["ip"]
                    try:
                        expired = self._expired(row[key])
                    except (ValueError, TypeError):
                        self._last_error = "Invalid persisted quarantine expiry; reconciliation incomplete"
                        failure = failure or self._last_error
                        ok = False
                        continue
                    if expired:
                        success = self._expire_record(row, is_rate)
                    elif self._parse_ip(target) is None and (is_rate or self._parse_subnet(target) is None):
                        self._last_error = "Invalid persisted IPS target; reconciliation refused"
                        success = False
                    elif not self._safe_target(target, subnet="/" in target):
                        # A newly local/management target must no longer be enforced.
                        if self._last_error == "Target overlaps a protected local, gateway, or management address":
                            success = self.unblock_ip(target, action_by="PROTECTED_ADDRESS")
                        else:
                            success = False
                    elif is_rate:
                        if not self._valid_rate(row["rate"], row["burst"]):
                            self._last_error = "Invalid persisted rate-limit parameters"
                            success = False
                        else:
                            success, _, _ = self._ensure_rate(target, row["rate"], row["burst"])
                    else:
                        success, _ = self._ensure_rules(self._block_rules(target))
                    ok = success and ok
                    if not success:
                        failure = failure or self._last_error
                self._prune_tracker(time.monotonic())
                if ok:
                    self._mode = "enforcing" if self._active_blocks() or self._active_rates() else "ready"
                    self._last_error = None
                else:
                    self._mode = "degraded"
                    self._last_error = failure or "IPS reconciliation incomplete"
                return ok
            except sqlite3.Error:
                self._last_error = "Unable to read IPS persistence during reconciliation"
                self._mode = "degraded"
                return False

    def get_status(self) -> Dict[str, Any]:
        """Report actual rule availability, never infer active status from a binary."""
        with self.lock:
            if (not self.stop_event.is_set() and self._probe() and
                    self._refresh_local_addresses()):
                try:
                    blocks, rates = self._active_blocks(), self._active_rates()
                    verified = True
                    for row in blocks:
                        if self._parse_ip(row["ip"]) is None and self._parse_subnet(row["ip"]) is None:
                            verified = False
                            self._last_error = "Invalid persisted IPS target; verification refused"
                            continue
                        if not self._is_ip_blocked_in_iptables(row["ip"]):
                            verified = False
                            if self._last_error is None:
                                self._last_error = "Persisted quarantine is not enforced in both INPUT and FORWARD"
                    for row in rates:
                        if self._parse_ip(row["ip"]) is None or not self._valid_rate(row["rate"], row["burst"]):
                            verified = False
                            self._last_error = "Invalid persisted rate limit; verification refused"
                            continue
                        children, jumps = self._rate_rules(row["ip"], row["rate"], row["burst"])
                        if not all(self._rate_chain_matches(child, rules) for child, rules in children):
                            verified = False
                        if not all(self._run_iptables_cmd(["-C", chain] + spec) is True for chain, spec, _ in jumps):
                            verified = False
                            if self._last_error is None:
                                self._last_error = "Persisted rate limit is not enforced in both INPUT and FORWARD"
                    if not verified:
                        # A successful iptables probe is not sufficient when a
                        # persisted mitigation has disappeared or degraded.
                        self._enforcement_available = False
                        self._mode = "degraded"
                    elif self._mode != "degraded":
                        self._enforcement_available = True
                        self._mode = "enforcing" if blocks or rates else "ready"
                except (sqlite3.Error, ValueError, TypeError):
                    self._last_error = "Unable to verify persisted IPS rules"
                    self._mode = "degraded"
                    self._enforcement_available = False
            available = self._enforcement_available and self._mode != "degraded" and not self.stop_event.is_set()
            return {"mode": "stopped" if self.stop_event.is_set() else self._mode,
                    "enforcement_available": available,
                    "available": available, "last_error": self._last_error}

    def _quarantine_cleanup_worker(self):
        # Rechecking active rules also recovers from an external firewall flush.
        while not self.stop_event.wait(1.0):
            self.reconcile()

    def stop(self):
        """Stop and join the worker; operation-local DB connections are closed."""
        self.stop_event.set()
        if self.worker_thread and self.worker_thread is not threading.current_thread():
            self.worker_thread.join()


_ips_instance: Optional[IPSEngine] = None
_ips_lock = threading.Lock()


def get_ips_engine(db_path=None) -> IPSEngine:
    """Return a singleton bound to the requested database; stop replaced workers."""
    global _ips_instance
    if str(db_path) == ":memory:" or (db_path is None and os.environ.get("NEURASHIELD_DB_PATH") == ":memory:"):
        raise ValueError("NEURASHIELD_DB_PATH=:memory: is unsupported; use a file-backed deployment database")
    path = Path(database._database_path(db_path))
    with _ips_lock:
        if (_ips_instance is None or _ips_instance.db_path != path or
                _ips_instance.stop_event.is_set()):
            if _ips_instance is not None:
                _ips_instance.stop()
            _ips_instance = IPSEngine(db_path=path)
        return _ips_instance
