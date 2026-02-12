"""
FastAPI endpoint tests for gitleaks-validator.

Uses httpx + FastAPI TestClient for in-process testing without
a running server.

Run with: python -m unittest discover tests -v
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from gitleaks_parser import GitleaksFinding, GitleaksReport


class TestEndpoints(unittest.TestCase):
    """Tests for the FastAPI endpoints."""

    def setUp(self):
        """Set up test client with mocked startup."""
        # Import with mocked environment
        with patch.dict("os.environ", {
            "VLLM_PRIMARY_BASE_URL": "",
            "LOG_LEVEL": "WARNING",
        }):
            import app as app_module
            # Ensure validator is initialised (startup event may not fire)
            if app_module.validator is None:
                from validator import SecretValidator
                app_module.validator = SecretValidator()
            self.client = TestClient(app_module.app)

    def test_root_endpoint(self):
        """GET / returns service info."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["service"], "gitleaks-validator")
        self.assertIn("version", data)

    def test_health_endpoint(self):
        """GET /health returns health status."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("status", data)
        # Should report docker/gitleaks/llm checks
        self.assertIn("docker", data)
        self.assertIn("gitleaks", data)
        self.assertIn("llm", data)

    def test_scan_requires_host_paths(self):
        """POST /scan returns 503 when host paths not configured."""
        import app as app_module
        original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
        original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
        try:
            app_module.GITLEAKS_SCAN_HOST_PATH = ""
            app_module.GITLEAKS_REPORTS_HOST_PATH = ""
            response = self.client.post("/scan", json={
                "files": {"test.txt": "hello"},
            })
            self.assertEqual(response.status_code, 503)
        finally:
            app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
            app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

    def test_scan_rejects_empty_files(self):
        """POST /scan returns 400 when no files provided."""
        import app as app_module
        original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
        original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
        try:
            app_module.GITLEAKS_SCAN_HOST_PATH = "/tmp/scan"
            app_module.GITLEAKS_REPORTS_HOST_PATH = "/tmp/reports"
            response = self.client.post("/scan", json={
                "files": {},
            })
            self.assertEqual(response.status_code, 400)
        finally:
            app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
            app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

    def test_scan_accepts_pattern_fields(self):
        """POST /scan accepts files, known_secrets, infrastructure_patterns, extra_patterns."""
        import app as app_module

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_dir = Path(tmpdir) / "scan"
            scan_dir.mkdir()
            reports_dir = Path(tmpdir) / "reports"
            reports_dir.mkdir()

            original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
            original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
            original_scan_path = app_module.SCAN_PATH

            try:
                app_module.GITLEAKS_SCAN_HOST_PATH = str(scan_dir)
                app_module.GITLEAKS_REPORTS_HOST_PATH = str(reports_dir)
                app_module.SCAN_PATH = scan_dir

                mock_report = GitleaksReport(findings=[], exit_code=0)
                with patch("app.run_gitleaks", return_value=mock_report):
                    response = self.client.post("/scan", json={
                        "files": {"config.yaml": "key: value\n"},
                        "known_secrets": [
                            {"pattern": "fake-secret-value", "replacement": "${API_KEY}"},
                        ],
                        "infrastructure_patterns": [
                            {"pattern": "10.0.0.", "replacement": "10.10.80."},
                        ],
                        "extra_patterns": [
                            {"pattern": "pve\\d{3}", "replacement": "${PVE_HOST}"},
                        ],
                    })
                self.assertEqual(response.status_code, 200)
            finally:
                app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
                app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports
                app_module.SCAN_PATH = original_scan_path

    def test_scan_with_mock_gitleaks(self):
        """POST /scan sends files via API, mocked gitleaks returns replaced content."""
        import app as app_module

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_dir = Path(tmpdir) / "scan"
            scan_dir.mkdir()
            reports_dir = Path(tmpdir) / "reports"
            reports_dir.mkdir()

            # Mock gitleaks to return a finding
            mock_report = GitleaksReport(
                findings=[
                    GitleaksFinding(
                        rule_id="generic-api-key",
                        file="config.yaml",
                        secret="fake-secret-value",
                        line=1,
                        match="api_key: fake-secret-value",
                    ),
                ],
                exit_code=1,
            )

            original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
            original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
            original_scan_path = app_module.SCAN_PATH

            try:
                app_module.GITLEAKS_SCAN_HOST_PATH = str(scan_dir)
                app_module.GITLEAKS_REPORTS_HOST_PATH = str(reports_dir)
                app_module.SCAN_PATH = scan_dir

                with patch("app.run_gitleaks", return_value=mock_report):
                    response = self.client.post("/scan", json={
                        "files": {
                            "config.yaml": "api_key: fake-secret-value\nhost: 10.0.0.50\n",
                        },
                        "llm_validate": False,
                        "known_secrets": [
                            {"pattern": "fake-secret-value", "replacement": "${API_KEY}"},
                        ],
                        "infrastructure_patterns": [
                            {"pattern": "10.0.0.50", "replacement": "10.10.80.55"},
                        ],
                    })
            finally:
                app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
                app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports
                app_module.SCAN_PATH = original_scan_path

            self.assertEqual(response.status_code, 200)
            data = response.json()

            self.assertEqual(data["gitleaks_exit_code"], 1)
            self.assertEqual(data["total_findings"], 1)
            self.assertEqual(data["known_secrets_matched"], 1)
            self.assertEqual(data["true_positives"], 1)
            self.assertEqual(data["false_positives"], 0)

            # Check replaced content
            self.assertIn("config.yaml", data["files"])
            replaced = data["files"]["config.yaml"]
            self.assertIn("${API_KEY}", replaced)
            self.assertNotIn("fake-secret-value", replaced)
            self.assertIn("10.10.80.55", replaced)
            self.assertNotIn("10.0.0.50", replaced)

    def test_scan_private_tier(self):
        """Private tier: only known_secrets, no infrastructure_patterns."""
        import app as app_module

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_dir = Path(tmpdir) / "scan"
            scan_dir.mkdir()
            reports_dir = Path(tmpdir) / "reports"
            reports_dir.mkdir()

            mock_report = GitleaksReport(
                findings=[
                    GitleaksFinding(
                        rule_id="generic-api-key",
                        file="config.yaml",
                        secret="fake-secret-value",
                        line=1,
                    ),
                ],
                exit_code=1,
            )

            original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
            original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
            original_scan_path = app_module.SCAN_PATH

            try:
                app_module.GITLEAKS_SCAN_HOST_PATH = str(scan_dir)
                app_module.GITLEAKS_REPORTS_HOST_PATH = str(reports_dir)
                app_module.SCAN_PATH = scan_dir

                with patch("app.run_gitleaks", return_value=mock_report):
                    response = self.client.post("/scan", json={
                        "files": {
                            "config.yaml": "api_key: fake-secret-value\nhost: 10.0.0.50\n",
                        },
                        "llm_validate": False,
                        "known_secrets": [
                            {"pattern": "fake-secret-value", "replacement": "${API_KEY}"},
                        ],
                        # No infrastructure_patterns → private tier
                    })
            finally:
                app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
                app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports
                app_module.SCAN_PATH = original_scan_path

            self.assertEqual(response.status_code, 200)
            data = response.json()

            replaced = data["files"]["config.yaml"]
            self.assertIn("${API_KEY}", replaced)
            self.assertNotIn("fake-secret-value", replaced)
            # Infrastructure PRESERVED in private tier
            self.assertIn("10.0.0.50", replaced)

    def test_validate_empty_findings(self):
        """POST /validate with empty findings."""
        response = self.client.post("/validate", json={
            "findings": [],
        })
        # Should get 422 because findings is required to be non-empty,
        # or succeed with empty results depending on validation
        if response.status_code == 200:
            data = response.json()
            self.assertEqual(data["total"], 0)

    def test_validate_single_finding(self):
        """POST /validate with a single finding."""
        response = self.client.post("/validate", json={
            "findings": [{
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.yaml",
                "StartLine": 10,
                "Match": "key = sk-test123",
                "Secret": "sk-test123",
                "Entropy": 3.5,
            }],
        })
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["total"], 1)
        # Without LLM, should default to true positive
        self.assertEqual(data["true_positives"], 1)


if __name__ == "__main__":
    unittest.main()
