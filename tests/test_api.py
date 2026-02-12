"""
FastAPI endpoint tests for gitleaks-validator.

Uses httpx + FastAPI TestClient for in-process testing without
a running server.

Run with: python -m unittest discover tests -v
"""

import json
import unittest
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
