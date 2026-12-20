"""IPS contracts exercised through a stateful, mocked iptables command layer.

No test executes sudo/iptables, opens a network socket, or uses a project DB.
"""
from __future__ import annotations

import shlex
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import ips_engine


class MockFirewall:
    """Minimal command-level firewall with real absence and duplicate semantics."""

    def __init__(self):
        self.rules = {"INPUT": [], "FORWARD": []}
        self.calls = []
        self.failures = []
        self.policy = {"INPUT": "ACCEPT", "FORWARD": "ACCEPT"}
        self.tokens = {}

    def fail_once(self, predicate, message="injected failure", code=2):
        self.failures.append([predicate, message, code])

    def run(self, command, **kwargs):
        assert command[0] == "/mock/iptables", "A test attempted an unexpected external command"
        assert command[1:3] == ["-w", "1"]
        args = command[3:]
        self.calls.append(args)
        for failure in list(self.failures):
            if failure[0](args):
                self.failures.remove(failure)
                return subprocess.CompletedProcess(command, failure[2], "", failure[1])
        op, chain = args[:2]
        if op == "-N":
            if chain in self.rules:
                return subprocess.CompletedProcess(command, 1, "", "Chain already exists")
            self.rules[chain] = []
        elif chain not in self.rules:
            return subprocess.CompletedProcess(command, 1, "", "No chain/target/match by that name.")
        elif op == "-S":
            prefix = f"-P {chain} {self.policy[chain]}" if chain in self.policy else f"-N {chain}"
            lines = [prefix] + [shlex.join(["-A", chain] + rule) for rule in self.rules[chain]]
            return subprocess.CompletedProcess(command, 0, "\n".join(lines), "")
        elif op == "-C":
            if args[2:] not in self.rules[chain]:
                return subprocess.CompletedProcess(command, 1, "", "Bad rule (does a matching rule exist in that chain?).")
        elif op == "-I":
            self.rules[chain].insert(int(args[2]) - 1, args[3:])
        elif op == "-D":
            if args[2:] not in self.rules[chain]:
                return subprocess.CompletedProcess(command, 1, "", "Bad rule (does a matching rule exist in that chain?).")
            self.rules[chain].remove(args[2:])
        elif op == "-X":
            references = any("-j" in spec and spec[spec.index("-j") + 1] == chain
                             for rules in self.rules.values() for spec in rules)
            if references or self.rules[chain]:
                return subprocess.CompletedProcess(command, 1, "", "Chain is not empty or referenced")
            del self.rules[chain]
        else:
            raise AssertionError(f"Unsupported mock operation: {args}")
        return subprocess.CompletedProcess(command, 0, "", "")

    def flush(self):
        self.rules = {"INPUT": [], "FORWARD": []}
        self.tokens.clear()

    def packet_action(self, source, chain="INPUT"):
        """Model same-instant packets: limit consumes a per-child burst budget."""
        for spec in self.rules[chain]:
            if "-s" in spec and spec[spec.index("-s") + 1] != source:
                continue
            target = spec[spec.index("-j") + 1]
            if "--limit" in spec:
                remaining = self.tokens.setdefault(chain, int(spec[spec.index("--limit-burst") + 1]))
                if remaining <= 0:
                    continue
                self.tokens[chain] -= 1
            if target == "RETURN":
                return "RETURN"
            if target in self.rules:
                outcome = self.packet_action(source, target)
                if outcome == "RETURN":
                    continue
                return outcome
            return target
        return self.policy.get(chain, "RETURN")


class TestIPSEnforcement(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.temp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.db_path = Path(self.temp) / "ips.sqlite"
        self.firewall = MockFirewall()
        self.stack.enter_context(patch("ips_engine.sys.platform", "linux"))
        self.stack.enter_context(patch("ips_engine.shutil.which", return_value="/mock/iptables"))
        self.runner = self.stack.enter_context(patch("ips_engine.subprocess.run", side_effect=self.firewall.run))
        self.discovery = self.stack.enter_context(patch.object(
            ips_engine.IPSEngine, "_discover_local_addresses", return_value={"192.0.2.5"}))
        self.stack.enter_context(patch.dict("os.environ", {"NEURASHIELD_MANAGEMENT_ALLOWLIST": ""}))
        self.ips = self.make_engine()
        self.firewall.calls.clear()

    def make_engine(self, **kwargs):
        engine = ips_engine.IPSEngine(self.db_path, start_worker=False, **kwargs)
        self.addCleanup(engine.stop)
        return engine

    def rows(self, table="blocked_ips", active=True):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            query = f"SELECT * FROM {table}" + (" WHERE is_active=1" if active else "")
            return [dict(row) for row in conn.execute(query)]

    def expire(self, table="blocked_ips", ip=None):
        key = "unblock_at" if table == "blocked_ips" else "expires_at"
        with sqlite3.connect(self.db_path) as conn:
            query = f"UPDATE {table} SET {key}=?" + (" WHERE ip=?" if ip else "")
            values = [(datetime.now() - timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")]
            if ip:
                values.append(ip)
            conn.execute(query, values)

    def test_strict_validation_happens_before_firewall_commands(self):
        for ip in (None, 12, "", " 198.51.100.10", "198.51.100.10 ", "198.51.100.10;id",
                   "2001:db8::1", "198.51.100.10/32", "999.1.1.1"):
            self.assertFalse(self.ips.block_ip(ip))
            self.assertFalse(self.ips.unblock_ip(ip))
            self.assertFalse(self.ips.apply_rate_limit(ip))
        for duration in (0, -1, True, 1.2, "900", 86401):
            self.assertFalse(self.ips.block_ip("198.51.100.10", duration_seconds=duration))
            self.assertFalse(self.ips.block_subnet("198.51.100.0/24", duration_seconds=duration))
        for subnet in (None, 3, "198.51.100.5/24", "198.51.100.0/16", "198.51.100.0/25",
                       "0.0.0.0/0", "2001:db8::/24", "198.51.100.0/24;id",
                       "198.51.100.0/024", "198.51.100.0/255.255.255.0", "198.51.100.0/0.0.0.255"):
            self.assertFalse(self.ips.block_subnet(subnet))
        for rate, burst in (("0/s", 2), ("10/second;id", 2), ("1000001/s", 2),
                            ("10/s", True), ("10/s", 0), ("10/s", 10001), ("10/s", "2")):
            self.assertFalse(self.ips.apply_rate_limit("198.51.100.10", rate, burst))
        self.assertEqual(self.firewall.calls, [])
        self.assertEqual(self.rows(), [])

    def test_duration_defaults_and_bounds(self):
        before = datetime.now()
        self.assertTrue(self.ips.block_ip("198.51.100.10"))
        row = self.rows()[0]
        ttl = datetime.strptime(row["unblock_at"], "%Y-%m-%d %H:%M:%S") - before
        self.assertGreater(ttl.total_seconds(), 898)
        self.assertLessEqual(ttl.total_seconds(), 900)
        self.assertTrue(self.ips.block_ip("203.0.113.10", duration_seconds=86400))
        self.assertTrue(self.ips.block_ip("203.0.114.10", duration_seconds=1))
        for invalid in (0, True, "900", 86401):
            with self.assertRaises(ValueError):
                self.make_engine(default_duration=invalid)

    def test_dynamic_local_gateway_and_management_protection(self):
        engine = self.make_engine(management_allowlist=["198.51.100.7", "203.0.113.0/25"])
        for ip in ("127.0.0.2", "0.0.0.0", "224.0.0.1", "169.254.1.1", "255.255.255.255",
                   "10.10.10.1", "192.0.2.5", "198.51.100.7", "203.0.113.4"):
            self.assertFalse(engine.block_ip(ip))
            self.assertFalse(engine.apply_rate_limit(ip))
        for net in ("10.10.10.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
            self.assertFalse(engine.block_subnet(net))
        self.discovery.return_value = {"198.18.0.5"}
        self.assertFalse(engine.block_ip("198.18.0.5"))
        self.assertTrue(engine.block_ip("192.0.2.5"))

    def test_interface_read_failure_is_fail_closed(self):
        self.discovery.side_effect = OSError("private diagnostic")
        status = self.ips.get_status()
        self.assertEqual(status["mode"], "degraded")
        self.assertFalse(status["enforcement_available"])
        self.firewall.calls.clear()
        self.assertFalse(self.ips.block_ip("198.51.100.10"))
        self.assertEqual(self.firewall.calls, [])
        self.assertNotIn("private", self.ips.get_status()["last_error"])

    def test_management_allowlist_requires_canonical_ipv4_values(self):
        for value in ("198.51.100.0/024", "198.51.100.0/255.255.255.0", "198.51.100.0/0.0.0.255",
                      "198.51.100.5/24", "198.51.100.7 ", "2001:db8::1", None, 12):
            with self.assertRaises(ValueError):
                self.make_engine(management_allowlist=[value])
        self.assertEqual(self.firewall.calls, [])

    def test_unsupported_missing_and_permission_denied_never_succeed(self):
        for platform, binary, expected in (("darwin", "/mock/iptables", "unsupported"),
                                           ("linux", None, "unavailable")):
            with patch("ips_engine.sys.platform", platform), patch("ips_engine.shutil.which", return_value=binary):
                engine = self.make_engine()
                self.assertFalse(engine.block_ip("198.51.100.10"))
                self.assertFalse(engine.block_subnet("198.51.100.0/24"))
                self.assertFalse(engine.apply_rate_limit("198.51.100.10"))
                self.assertFalse(engine.unblock_ip("198.51.100.10"))
                self.assertEqual(engine.get_status()["mode"], expected)
                self.assertFalse(engine.get_status()["enforcement_available"])
        self.assertEqual(self.firewall.calls, [])
        self.firewall.fail_once(lambda a: a[0] == "-S", "Permission denied (private-api-key)", 4)
        engine = self.make_engine()
        self.assertFalse(engine._enforcement_available)
        self.assertIn("permission denied", engine._last_error)
        self.assertNotIn("private-api-key", engine._last_error)
        self.firewall.fail_once(lambda a: a[0] == "-C", "Permission denied", 4)
        self.assertFalse(engine.block_ip("198.51.100.10"))
        self.assertFalse(any(a[0] == "-I" for a in self.firewall.calls))
        self.assertEqual(self.rows(), [])

    def test_command_timeout_and_unexpected_check_errors_are_not_absence(self):
        self.runner.side_effect = subprocess.TimeoutExpired("private command", 2)
        self.assertFalse(self.ips.block_ip("198.51.100.10"))
        self.assertIn("timed out", self.ips._last_error)
        self.runner.side_effect = self.firewall.run
        self.firewall.fail_once(lambda a: a[0] == "-C", "incompatible table", 1)
        self.assertFalse(self.ips.block_ip("198.51.100.10"))
        self.assertFalse(any(a[0] == "-I" for a in self.firewall.calls))

    def test_host_idempotent_and_actual_rules_are_checked_despite_db_row(self):
        ip = "198.51.100.10"
        self.assertTrue(self.ips.block_ip(ip))
        self.assertTrue(self.ips.block_ip(ip))
        self.assertEqual(len(self.rows(active=False)), 1)
        self.assertEqual([len(self.firewall.rules[c]) for c in ips_engine.CHAINS], [1, 1])
        self.firewall.rules["FORWARD"].clear()
        self.assertTrue(self.ips.block_ip(ip))
        self.assertEqual([len(self.firewall.rules[c]) for c in ips_engine.CHAINS], [1, 1])
        self.assertEqual(len(self.rows(active=False)), 1)

    def test_partial_insert_rolls_back_only_new_rule(self):
        ip = "198.51.100.10"
        self.firewall.fail_once(lambda a: a[:2] == ["-I", "FORWARD"])
        self.assertFalse(self.ips.block_ip(ip))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.firewall.rules["INPUT"], [])
        spec = self.ips._block_rules(ip)[0][1]
        self.firewall.rules["INPUT"].append(spec.copy())
        self.firewall.fail_once(lambda a: a[:2] == ["-I", "FORWARD"])
        self.assertFalse(self.ips.block_ip(ip))
        self.assertEqual(self.firewall.rules["INPUT"], [spec])
        self.assertEqual(self.rows(), [])

    def test_subnet_both_paths_atomic_and_idempotent(self):
        self.firewall.fail_once(lambda a: a[:2] == ["-I", "FORWARD"])
        self.assertFalse(self.ips.block_subnet("198.51.100.0/24"))
        self.assertEqual(self.rows(), [])
        self.assertTrue(self.ips.block_subnet("198.51.100.0/24"))
        self.assertTrue(self.ips.block_subnet("198.51.100.0/24"))
        self.assertEqual(len(self.rows(active=False)), 1)
        self.assertEqual([len(self.firewall.rules[c]) for c in ips_engine.CHAINS], [1, 1])
        self.assertTrue(self.ips.unblock_ip("198.51.100.0/24"))
        self.assertEqual(self.rows(), [])

    def test_escalation_distinct_hosts_window_and_bounded_tracker(self):
        with patch("ips_engine.time.monotonic", return_value=100):
            for _ in range(4):
                self.assertTrue(self.ips.block_ip("198.51.100.10"))
            self.assertEqual(len(self.rows()), 1)
            self.assertTrue(self.ips.block_ip("198.51.100.11"))
        with patch("ips_engine.time.monotonic", return_value=161):
            self.assertTrue(self.ips.block_ip("198.51.100.12"))
            self.assertFalse(any(r["ip"].endswith("/24") for r in self.rows()))
            self.assertTrue(self.ips.block_ip("198.51.100.13"))
            self.assertTrue(self.ips.block_ip("198.51.100.14"))
            self.assertTrue(self.ips.block_ip("198.51.100.15"))
            self.assertEqual(sum(r["ip"] == "198.51.100.0/24" for r in self.rows()), 1)
        with patch("ips_engine.MAX_TRACKED_SUBNETS", 2), patch("ips_engine.time.monotonic", return_value=162):
            self.ips._track_subnet("203.0.113.10", 900)
            self.ips._track_subnet("198.18.0.10", 900)
            self.assertEqual(len(self.ips.subnet_tracker), 2)
        self.assertTrue(all(len(hosts) <= 3 for hosts in self.ips.subnet_tracker.values()))

    def test_escalation_never_blocks_protected_gateway_subnet(self):
        for ip in ("10.10.10.10", "10.10.10.11", "10.10.10.12"):
            self.assertTrue(self.ips.block_ip(ip))
        self.assertFalse(any(r["ip"].endswith("/24") for r in self.rows()))
        self.assertEqual(len(self.rows()), 3)

    def test_unblock_removes_owned_duplicates_preserves_unrelated(self):
        ip = "198.51.100.10"
        self.assertTrue(self.ips.block_ip(ip))
        unrelated = ["-s", ip, "-j", "DROP"]
        for chain in ips_engine.CHAINS:
            self.firewall.rules[chain] += [self.firewall.rules[chain][0].copy(), unrelated.copy()]
        self.assertTrue(self.ips.unblock_ip(ip))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.firewall.rules["INPUT"], [unrelated])
        self.assertEqual(self.firewall.rules["FORWARD"], [unrelated])
        self.assertTrue(self.ips.unblock_ip(ip))

    def test_unblock_failure_keeps_db_active_and_can_retry(self):
        ip = "198.51.100.10"
        self.assertTrue(self.ips.block_ip(ip))
        self.firewall.fail_once(lambda a: a[:2] == ["-D", "FORWARD"], "Permission denied", 4)
        self.assertFalse(self.ips.unblock_ip(ip))
        self.assertEqual(len(self.rows()), 1)
        self.assertIn("permission denied", self.ips.get_status()["last_error"])
        self.assertTrue(self.ips.unblock_ip(ip))
        self.assertEqual(self.rows(), [])

    def test_db_failure_rolls_back_insertions_without_success_log(self):
        ip = "198.51.100.10"
        with patch.object(self.ips, "_record_block", side_effect=sqlite3.OperationalError("private db path")):
            self.assertFalse(self.ips.block_ip(ip))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.firewall.rules["INPUT"], [])
        self.assertEqual(self.firewall.rules["FORWARD"], [])
        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_logs").fetchone()[0], 0)

    def test_rate_limit_drops_excess_in_both_paths_without_accept_bypass(self):
        ip = "198.51.100.10"
        self.assertTrue(self.ips.apply_rate_limit(ip, rate="10/s", burst=2))
        self.assertTrue(self.ips.apply_rate_limit(ip, rate="10/s", burst=2))
        self.assertEqual(len(self.rows("ips_rate_limits")), 1)
        for chain in ips_engine.CHAINS:
            self.assertEqual([self.firewall.packet_action(ip, chain) for _ in range(3)],
                             ["ACCEPT", "ACCEPT", "DROP"])
            self.assertEqual(self.firewall.packet_action("203.0.113.8", chain), "ACCEPT")
        self.assertFalse(any("ACCEPT" in rule for rules in self.firewall.rules.values() for rule in rules))
        self.firewall.tokens.clear()
        self.firewall.policy = {"INPUT": "DROP", "FORWARD": "DROP"}
        self.assertEqual(self.firewall.packet_action(ip, "INPUT"), "DROP")
        self.assertFalse(self.ips.apply_rate_limit(ip, "20/s", 2))

    def test_rate_partial_failure_rolls_back_all_new_chains_and_no_audit(self):
        self.firewall.fail_once(lambda a: a[:2] == ["-I", "FORWARD"])
        self.assertFalse(self.ips.apply_rate_limit("198.51.100.10"))
        self.assertEqual(self.rows("ips_rate_limits"), [])
        self.assertEqual(self.firewall.rules, {"INPUT": [], "FORWARD": []})

    def test_rate_expiry_and_removal_failure_preserve_active_persistence(self):
        ip = "198.51.100.10"
        self.assertTrue(self.ips.apply_rate_limit(ip))
        self.expire("ips_rate_limits")
        self.firewall.fail_once(lambda a: a[:2] == ["-D", "FORWARD"])
        self.assertFalse(self.ips.reconcile())
        self.assertEqual(len(self.rows("ips_rate_limits")), 1)
        self.assertTrue(self.ips.reconcile())
        self.assertEqual(self.rows("ips_rate_limits"), [])
        self.assertEqual(self.firewall.rules, {"INPUT": [], "FORWARD": []})

    def test_startup_restore_firewall_flush_and_truthful_status(self):
        self.assertEqual(self.ips.get_status()["mode"], "ready")
        self.assertTrue(self.ips.block_ip("198.51.100.10"))
        self.assertTrue(self.ips.apply_rate_limit("203.0.113.10"))
        self.firewall.flush()
        status = self.ips.get_status()
        self.assertEqual(status["mode"], "degraded")
        self.assertFalse(status["enforcement_available"])
        self.assertIsNotNone(status["last_error"])
        engine = self.make_engine()
        self.assertEqual(engine.get_status()["mode"], "enforcing")
        self.assertEqual(len(self.rows(active=False)), 1)
        self.assertEqual(len(self.rows("ips_rate_limits", active=False)), 1)
        self.firewall.flush()
        self.assertTrue(engine.reconcile())
        self.assertEqual(engine.get_status()["mode"], "enforcing")

    def test_expired_startup_records_not_restored(self):
        self.assertTrue(self.ips.block_ip("198.51.100.10"))
        self.expire()
        self.firewall.flush()
        self.make_engine()
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.firewall.rules, {"INPUT": [], "FORWARD": []})

    def test_worker_stops_joins_and_databases_are_isolated(self):
        engine = ips_engine.IPSEngine(self.db_path)
        self.addCleanup(engine.stop)
        self.assertTrue(engine.worker_thread.is_alive())
        engine.stop()
        self.assertFalse(engine.worker_thread.is_alive())
        self.assertEqual(engine.get_status()["mode"], "stopped")
        other = Path(self.temp) / "other.sqlite"
        second = ips_engine.IPSEngine(other, start_worker=False)
        self.addCleanup(second.stop)
        self.assertTrue(second.block_ip("198.51.100.10"))
        self.assertEqual(self.rows(), [])
        with sqlite3.connect(other) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0], 1)

    def test_alert_dispatch_returns_bool(self):
        self.assertFalse(self.ips.evaluate_alert(None))
        self.assertFalse(self.ips.evaluate_alert(SimpleNamespace(source_ip="198.51.100.10", severity="LOW")))
        self.assertTrue(self.ips.evaluate_alert(SimpleNamespace(source_ip="198.51.100.10", severity="HIGH")))
        self.assertTrue(self.ips.evaluate_alert(SimpleNamespace(source_ip="203.0.113.10", severity="MEDIUM")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
