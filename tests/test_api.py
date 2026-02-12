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
        # With empty GITLEAKS_SCAN_HOST_PATH, should get 503
        import app as app_module
        original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
        original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
        try:
            app_module.GITLEAKS_SCAN_HOST_PATH = ""
            app_module.GITLEAKS_REPORTS_HOST_PATH = ""
            response = self.client.post("/scan", json={})
            self.assertEqual(response.status_code, 503)
        finally:
            app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
            app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

    def test_scan_accepts_pattern_fields(self):
        """POST /scan accepts known_secrets, infrastructure_patterns, extra_patterns."""
        import app as app_module
        original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
        original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
        try:
            app_module.GITLEAKS_SCAN_HOST_PATH = "/tmp/scan"
            app_module.GITLEAKS_REPORTS_HOST_PATH = "/tmp/reports"

            # Should fail on scan_path not existing, not on validation
            response = self.client.post("/scan", json={
                "known_secrets": [
                    {"pattern": "nerdtastic", "replacement": "${API_KEY}"},
                ],
                "infrastructure_patterns": [
                    {"pattern": "192.168.70.", "replacement": "10.10.80."},
                ],
                "extra_patterns": [
                    {"pattern": "pve\\d{3}", "replacement": "${PVE_HOST}"},
                ],
            })
            # Should be 400 (path doesn't exist), not 422 (validation)
            self.assertIn(response.status_code, [400, 503])
        finally:
            app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
            app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

    def test_scan_with_mock_gitleaks(self):
        """POST /scan with mocked gitleaks returns replaced content."""
        import app as app_module
        from gitleaks_parser import GitleaksFinding, GitleaksReport

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_dir = Path(tmpdir) / "scan"
            scan_dir.mkdir()
            reports_dir = Path(tmpdir) / "reports"
            reports_dir.mkdir()

            # Create a test file with a "secret"
            test_file = scan_dir / "config.yaml"
            test_file.write_text(
                "api_key: nerdtastic\nhost: 192.168.70.154\n"
            )

            # Mock gitleaks to return a finding
            mock_report = GitleaksReport(
                findings=[
                    GitleaksFinding(
                        rule_id="generic-api-key",
                        file="config.yaml",
                        secret="nerdtastic",
                        line=1,
                        match="api_key: nerdtastic",
                    ),
                ],
                exit_code=1,
            )

            original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
            original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH
            original_scan_path = app_module.SCAN_PATH
            original_reports_path = app_module.REPORTS_PATH

            try:
                app_module.GITLEAKS_SCAN_HOST_PATH = str(scan_dir)
                app_module.GITLEAKS_REPORTS_HOST_PATH = str(reports_dir)

                with patch("app.run_gitleaks", return_value=mock_report):
                    response = self.client.post("/scan", json={
                        "scan_path": str(scan_dir),
                        "llm_validate": False,
                        "known_secrets": [
                            {"pattern": "nerdtastic", "replacement": "${API_KEY}"},
                        ],
                        "infrastructure_patterns": [
                            {"pattern": "192.168.70.154", "replacement": "10.10.80.55"},
                        ],
                    })
            finally:
                app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
                app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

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
            self.assertNotIn("nerdtastic", replaced)
            self.assertIn("10.10.80.55", replaced)
            self.assertNotIn("192.168.70.154", replaced)

    def test_scan_private_tier(self):
        """Private tier: only known_secrets, no infrastructure_patterns."""
        import app as app_module
        from gitleaks_parser import GitleaksFinding, GitleaksReport

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_dir = Path(tmpdir) / "scan"
            scan_dir.mkdir()
            reports_dir = Path(tmpdir) / "reports"
            reports_dir.mkdir()

            test_file = scan_dir / "config.yaml"
            test_file.write_text(
                "api_key: nerdtastic\nhost: 192.168.70.154\n"
            )

            mock_report = GitleaksReport(
                findings=[
                    GitleaksFinding(
                        rule_id="generic-api-key",
                        file="config.yaml",
                        secret="nerdtastic",
                        line=1,
                    ),
                ],
                exit_code=1,
            )

            original_scan = app_module.GITLEAKS_SCAN_HOST_PATH
            original_reports = app_module.GITLEAKS_REPORTS_HOST_PATH

            try:
                app_module.GITLEAKS_SCAN_HOST_PATH = str(scan_dir)
                app_module.GITLEAKS_REPORTS_HOST_PATH = str(reports_dir)

                with patch("app.run_gitleaks", return_value=mock_report):
                    response = self.client.post("/scan", json={
                        "scan_path": str(scan_dir),
                        "llm_validate": False,
                        "known_secrets": [
                            {"pattern": "nerdtastic", "replacement": "${API_KEY}"},
                        ],
                        # No infrastructure_patterns → private tier
                    })
            finally:
                app_module.GITLEAKS_SCAN_HOST_PATH = original_scan
                app_module.GITLEAKS_REPORTS_HOST_PATH = original_reports

            self.assertEqual(response.status_code, 200)
            data = response.json()

            replaced = data["files"]["config.yaml"]
            self.assertIn("${API_KEY}", replaced)
            self.assertNotIn("nerdtastic", replaced)
            # Infrastructure PRESERVED in private tier
            self.assertIn("192.168.70.154", replaced)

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
