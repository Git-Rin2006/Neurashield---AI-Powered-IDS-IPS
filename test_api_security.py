"""API regressions use temporary storage and offline/IDS-only lifecycle."""
import csv
import io
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import api
import database
import ips_engine
import run
import queue_manager as pipeline
from flow_aggregator import FlowAggregator
from ml_detector import MLDetector


class APISecurityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp/omnirush")))
        self.stack.enter_context(patch.dict(os.environ, {
            "NEURASHIELD_DB_PATH": str(self.root / "api.sqlite"),
            "NEURASHIELD_EVIDENCE_DIR": str(self.root / "evidence"),
            "NEURASHIELD_REPORTS_DIR": str(self.root / "reports"),
            "NEURASHIELD_IPS_ENABLED": "false", "NEURASHIELD_CAPTURE_ENABLED": "false",
            "NEURASHIELD_MODEL_PERSISTENCE": "false", "NEURASHIELD_AUTO_REPORTS": "false"}))
        self.stack.enter_context(patch.object(api, "ADMIN_API_KEY", "isolated-api-fixture"))
        self.stack.enter_context(patch.object(pipeline, "ml_detector", MLDetector(load_models=False, enable_self_learning=False)))
        self.stack.enter_context(patch.object(pipeline, "flow_aggregator", FlowAggregator()))
        database.init_db()
        self.addCleanup(database.close_connection)
        self.client = self.stack.enter_context(TestClient(api.app))
        self.headers = {"X-API-Key": "isolated-api-fixture"}

    def incident(self, **overrides):
        fields = dict(rule_id="R001", threat="PORT_SCAN", severity="HIGH", confidence=95,
                      source_ip="198.51.100.10", destination_ip="10.0.0.1", evidence="fixture",
                      detection_method="RULE", action_taken="ALERT_ONLY")
        fields.update(overrides)
        return database.log_incident(**fields)

    def test_aliases_auth_discovery_and_fail_closed(self):
        for route in ("/api/incidents", "/api/threats", "/api/statistics", "/api/blocked"):
            self.assertEqual(self.client.get(route).status_code, 200)
        policy = self.client.get("/api/auth/status").json()
        self.assertTrue(policy["authentication_required"])
        self.assertFalse(policy["development_key"])
        self.assertEqual(self.client.get("/api/auth/check").status_code, 401)
        self.assertTrue(self.client.get("/api/auth/check", headers=self.headers).json()["authenticated"])
        self.assertEqual(self.client.post("/api/incidents/clear").status_code, 401)
        # Query compatibility requires the correct key; the dashboard uses
        # headers to avoid URLs containing credentials. No destructive probe.
        self.assertEqual(self.client.get("/api/auth/check?api_key=isolated-api-fixture").status_code, 200)
        self.assertEqual(self.client.get("/api/auth/check?api_key=wrong").status_code, 401)
        with patch.object(api, "ADMIN_API_KEY", ""):
            self.assertEqual(self.client.post("/api/incidents/clear", headers=self.headers).status_code, 503)

    def test_default_development_key_is_rejected_by_remote_client(self):
        remote = TestClient(api.app, client=("198.51.100.25", 54421))
        self.stack.callback(remote.close)
        with patch.object(api, "ADMIN_API_KEY", api.DEVELOPMENT_KEY):
            self.assertEqual(
                remote.get("/api/auth/check", headers={"X-API-Key": api.DEVELOPMENT_KEY}).status_code,
                401,
            )
            self.assertEqual(
                remote.get("/api/auth/check", params={"api_key": api.DEVELOPMENT_KEY}).status_code,
                401,
            )

    def test_remote_sensitive_telemetry_requires_admin_but_local_dashboard_is_open(self):
        remote = TestClient(api.app, client=("198.51.100.25", 54421))
        self.stack.callback(remote.close)
        for route in ("/api/status", "/api/topology", "/api/endpoints", "/api/incidents",
                      "/api/summary", "/api/blocked", "/api/stats/traffic",
                      "/api/flows/active", "/api/rules"):
            self.assertEqual(remote.get(route).status_code, 401, route)
            self.assertEqual(remote.get(route, headers=self.headers).status_code, 200, route)
        self.assertEqual(self.client.get("/api/incidents").status_code, 200)

    def test_memory_database_path_is_rejected(self):
        with patch.dict(os.environ, {"NEURASHIELD_DB_PATH": ":memory:"}):
            with self.assertRaisesRegex(RuntimeError, "file-backed"):
                api.db_path()
            with self.assertRaisesRegex(ValueError, "file-backed"):
                ips_engine.IPSEngine(":memory:", start_worker=False)

    def test_launcher_preserves_environment_configuration_and_passes_tls(self):
        with patch.dict(os.environ, {
            "NEURASHIELD_API_KEY": "launcher-test-private-key",
            "NEURASHIELD_INTERFACES": "eth9,eth10",
            "NEURASHIELD_MANAGEMENT_ALLOWLIST": "198.51.100.7/32",
        }, clear=False), patch.object(run.sys, "argv", ["run.py"]), \
                patch("uvicorn.run") as uvicorn_run:
            run.main()
            preserved_interfaces = os.environ["NEURASHIELD_INTERFACES"]
            preserved_allowlist = os.environ["NEURASHIELD_MANAGEMENT_ALLOWLIST"]
        self.assertEqual(preserved_interfaces, "eth9,eth10")
        self.assertEqual(preserved_allowlist, "198.51.100.7/32")
        self.assertNotIn("ssl_certfile", uvicorn_run.call_args.kwargs)

        with patch.dict(os.environ, {"NEURASHIELD_API_KEY": "launcher-test-private-key"}, clear=False), \
                patch.object(run.sys, "argv", ["run.py", "--host", "198.51.100.20",
                                                 "--tls-certfile", "/tmp/cert.pem",
                                                 "--tls-keyfile", "/tmp/key.pem"]), \
                patch("uvicorn.run") as uvicorn_run:
            run.main()
        self.assertEqual(uvicorn_run.call_args.kwargs["ssl_certfile"], "/tmp/cert.pem")
        self.assertEqual(uvicorn_run.call_args.kwargs["ssl_keyfile"], "/tmp/key.pem")

    def test_launcher_rejects_remote_plaintext_and_weak_preconfigured_key(self):
        with patch.dict(os.environ, {"NEURASHIELD_API_KEY": "short-key"}, clear=False), \
                patch.object(run.sys, "argv", ["run.py"]):
            with self.assertRaises(SystemExit):
                run.main()
        with patch.dict(os.environ, {"NEURASHIELD_API_KEY": "launcher-test-private-key"}, clear=False), \
                patch.object(run.sys, "argv", ["run.py", "--host", "198.51.100.20"]):
            with self.assertRaises(SystemExit):
                run.main()

    def test_simulator_requires_admin_authentication(self):
        self.assertEqual(self.client.post("/api/simulate/attack").status_code, 401)

    def test_old_incident_and_record_only_report(self):
        old = self.incident()
        database.update_incident_evidence(old, "")
        for _ in range(502):
            self.incident()
        response = self.client.post(f"/api/forensics/verify?incident_id={old}", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["valid"])
        self.assertEqual(self.client.get(f"/api/forensics/download/{old}", headers=self.headers).status_code, 404)
        report = self.client.get(f"/api/reports/pdf/{old}", headers=self.headers)
        self.assertEqual(report.status_code, 200)
        self.assertTrue(report.content.startswith(b"%PDF"))

    def test_csv_quoting_and_formula_neutralization(self):
        self.incident(evidence='=HYPERLINK("unsafe")\nnext, line')
        response = self.client.get("/api/logs/export", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        rows = list(csv.DictReader(io.StringIO(response.text)))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["evidence"].startswith("'="))
        self.assertIn("\n", rows[0]["evidence"])

    def test_missing_unsafe_artifact_never_falls_back_to_record(self):
        identifier = self.incident()
        path = self.root / "outside.pcap"
        path.write_bytes(b"outside evidence root")
        import integrity
        database.update_incident_evidence(identifier, str(path), integrity.calculate_file_hash(path))
        response = self.client.post(f"/api/forensics/verify?incident_id={identifier}", headers=self.headers)
        self.assertFalse(response.json()["valid"])
        self.assertEqual(response.json()["status"], "FILE_MISSING_OR_UNSAFE")
        self.assertEqual(self.client.get(f"/api/forensics/download/{identifier}", headers=self.headers).status_code, 404)


if __name__ == "__main__":
    unittest.main()
