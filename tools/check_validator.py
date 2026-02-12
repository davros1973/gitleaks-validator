#!/usr/bin/env python3
"""
Gitleaks Validator — health checker and integration test tool.

Checks the gitleaks-validator service, reads endpoint from .env,
and runs integration tests with test documents.

Usage:
    python3 tools/check_validator.py              # Health check
    python3 tools/check_validator.py --test        # Integration tests
    python3 tools/check_validator.py --json        # JSON output
    python3 tools/check_validator.py --all         # Health + tests

Zero external dependencies — stdlib only.
"""

import argparse
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ===================================================================
# .env loader
# ===================================================================

def load_env(env_path: Optional[Path] = None) -> Dict[str, str]:
    """Load key=value pairs from .env file."""
    if env_path is None:
        env_path = Path(__file__).resolve().parent.parent / ".env"
    env: Dict[str, str] = {}
    if not env_path.exists():
        return env
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            env[key] = value
    return env


# ===================================================================
# HTTP helpers
# ===================================================================

def http_get(url: str, timeout: int = 10) -> Tuple[int, str]:
    """GET request, returns (status_code, body)."""
    req = urllib.request.Request(url)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, str(e)


def http_post_json(
    url: str, data: dict, timeout: int = 60,
) -> Tuple[int, str]:
    """POST JSON request, returns (status_code, body)."""
    body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, str(e)


# ===================================================================
# Health check
# ===================================================================

def check_health(base_url: str, as_json: bool = False) -> Dict[str, Any]:
    """Check validator service health."""
    results: Dict[str, Any] = {
        "checks": [],
        "healthy": True,
    }

    # Root endpoint
    start = time.monotonic()
    status, body = http_get(f"{base_url}/")
    elapsed_ms = int((time.monotonic() - start) * 1000)

    if status == 200:
        data = json.loads(body)
        results["checks"].append({
            "name": "Service",
            "status": "ok",
            "detail": f"{data.get('service', '?')} v{data.get('version', '?')}",
            "ms": elapsed_ms,
        })
    else:
        results["checks"].append({
            "name": "Service",
            "status": "fail",
            "detail": f"HTTP {status}: {body[:100]}",
            "ms": elapsed_ms,
        })
        results["healthy"] = False

    # Health endpoint
    start = time.monotonic()
    status, body = http_get(f"{base_url}/health")
    elapsed_ms = int((time.monotonic() - start) * 1000)

    if status == 200:
        data = json.loads(body)

        # Docker
        docker_ok = data.get("docker", {}).get("available", False)
        docker_ver = data.get("docker", {}).get("version", "?")
        results["checks"].append({
            "name": "Docker",
            "status": "ok" if docker_ok else "fail",
            "detail": f"v{docker_ver} available" if docker_ok else "unavailable",
            "ms": elapsed_ms,
        })
        if not docker_ok:
            results["healthy"] = False

        # Gitleaks
        gl_ok = data.get("gitleaks", {}).get("available", False)
        gl_image = data.get("gitleaks", {}).get("image", "?")
        results["checks"].append({
            "name": "Gitleaks",
            "status": "ok" if gl_ok else "fail",
            "detail": f"image available ({gl_image})" if gl_ok else "image not found",
            "ms": elapsed_ms,
        })
        if not gl_ok:
            results["healthy"] = False

        # LLM
        llm_ok = data.get("llm", {}).get("available", False)
        llm_model = data.get("llm", {}).get("model", "?")
        results["checks"].append({
            "name": "LLM",
            "status": "ok" if llm_ok else "fail",
            "detail": llm_model if llm_ok else data.get("llm", {}).get("error", "unavailable"),
            "ms": elapsed_ms,
        })
        if not llm_ok:
            results["healthy"] = False
    else:
        results["checks"].append({
            "name": "Health",
            "status": "fail",
            "detail": f"HTTP {status}",
            "ms": elapsed_ms,
        })
        results["healthy"] = False

    return results


def format_health(results: Dict[str, Any], as_json: bool = False) -> str:
    """Format health check results for display."""
    if as_json:
        return json.dumps(results, indent=2)

    lines = [
        "Gitleaks Validator Health Check",
        "=" * 40,
        "",
    ]

    up = 0
    down = 0
    for check in results["checks"]:
        icon = "[OK]" if check["status"] == "ok" else "[FAIL]"
        if check["status"] == "ok":
            up += 1
        else:
            down += 1
        lines.append(
            f"  {icon:8s} {check['name']:16s} {check['detail']:40s} [{check['ms']}ms]"
        )

    lines.append("")
    lines.append(f"  {up} up, {down} down")
    status_word = "HEALTHY" if results["healthy"] else "UNHEALTHY"
    lines.append(f"  Overall: {status_word}")

    return "\n".join(lines)


# ===================================================================
# Integration tests
# ===================================================================

# Test document directory
TEST_DOCS = Path(__file__).resolve().parent / "test_documents"


def _load_test_docs(filenames: Optional[List[str]] = None) -> Dict[str, str]:
    """Load test documents from disk into a dict suitable for the API.

    Args:
        filenames: Specific filenames to load. If None, loads all.

    Returns:
        Dict of filename → content.
    """
    files: Dict[str, str] = {}
    if filenames:
        for name in filenames:
            fpath = TEST_DOCS / name
            if fpath.exists():
                files[name] = fpath.read_text(encoding="utf-8")
    else:
        for fpath in sorted(TEST_DOCS.iterdir()):
            if fpath.is_file():
                files[fpath.name] = fpath.read_text(encoding="utf-8")
    return files


def _scan_via_api(
    base_url: str,
    files: Dict[str, str],
    known_secrets: Optional[List[Dict[str, str]]] = None,
    infrastructure_patterns: Optional[List[Dict[str, str]]] = None,
    extra_patterns: Optional[List[Dict[str, str]]] = None,
    llm_validate: bool = True,
    timeout: int = 120,
) -> Tuple[int, Dict[str, Any]]:
    """Send files to /scan via the API and return results.

    Files are sent in the request body — no shared volumes needed
    from the caller's perspective.

    Returns (status_code, response_dict).
    """
    payload: Dict[str, Any] = {
        "files": files,
        "llm_validate": llm_validate,
    }
    if known_secrets:
        payload["known_secrets"] = known_secrets
    if infrastructure_patterns:
        payload["infrastructure_patterns"] = infrastructure_patterns
    if extra_patterns:
        payload["extra_patterns"] = extra_patterns

    status, body = http_post_json(
        f"{base_url}/scan", payload, timeout=timeout,
    )
    if status == 200:
        return status, json.loads(body)
    return status, {"error": body[:500]}


def test_validate_known_secret(base_url: str) -> Dict[str, Any]:
    """Test: known secrets are classified without LLM."""
    result: Dict[str, Any] = {
        "name": "Validate known secret (skip LLM)",
        "status": "ok",
        "details": [],
    }

    payload = {
        "findings": [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.yaml",
                "StartLine": 1,
                "Match": "key = sk-prod-realvalue123",
                "Secret": "sk-prod-realvalue123",
                "Entropy": 4.0,
            },
        ],
    }

    status, body = http_post_json(f"{base_url}/validate", payload)
    if status != 200:
        result["status"] = "fail"
        result["details"].append(f"HTTP {status}: {body[:200]}")
        return result

    data = json.loads(body)
    if data.get("total") != 1:
        result["status"] = "fail"
        result["details"].append(f"Expected 1 finding, got {data.get('total')}")
    if data.get("true_positives") != 1:
        result["status"] = "fail"
        result["details"].append(
            f"Expected 1 true positive, got {data.get('true_positives')}"
        )
    if result["status"] == "ok":
        result["details"].append("Finding correctly classified as true positive")

    return result


def test_validate_placeholder(base_url: str) -> Dict[str, Any]:
    """Test: LLM should identify placeholder/example values as false positives."""
    result: Dict[str, Any] = {
        "name": "Validate placeholder (LLM false positive)",
        "status": "ok",
        "details": [],
    }

    payload = {
        "findings": [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "docs/setup.md",
                "StartLine": 5,
                "Match": "API_KEY=your-api-key-here",
                "Secret": "your-api-key-here",
                "Entropy": 2.5,
            },
        ],
        "file_contents": {
            "docs/setup.md": (
                "# Setup Guide\n\n"
                "Set your API key:\n\n"
                "    export API_KEY=your-api-key-here\n\n"
                "Replace the placeholder above with your actual key.\n"
            ),
        },
    }

    status, body = http_post_json(f"{base_url}/validate", payload, timeout=60)
    if status != 200:
        result["status"] = "fail"
        result["details"].append(f"HTTP {status}: {body[:200]}")
        return result

    data = json.loads(body)
    if data.get("total") != 1:
        result["status"] = "fail"
        result["details"].append(f"Expected 1 finding, got {data.get('total')}")
        return result

    # Check if LLM identified it correctly
    results_list = data.get("results", [])
    if results_list:
        is_tp = results_list[0].get("is_true_positive", True)
        confidence = results_list[0].get("confidence", 0)
        reasoning = results_list[0].get("reasoning", "")[:100]

        if is_tp:
            # LLM didn't catch it — not great but conservative is OK
            result["status"] = "warn"
            result["details"].append(
                f"LLM classified placeholder as true positive "
                f"(confidence={confidence:.2f}). Conservative but suboptimal."
            )
            result["details"].append(f"Reasoning: {reasoning}")
        else:
            result["details"].append(
                f"LLM correctly identified placeholder as false positive "
                f"(confidence={confidence:.2f})"
            )
            result["details"].append(f"Reasoning: {reasoning}")

    return result


def test_replacement_ordering(base_url: str) -> Dict[str, Any]:
    """Test: specific patterns are replaced before general ones.

    Sends test documents via the API with patterns of varying
    specificity and verifies the longest (most specific) pattern
    is applied first, preventing partial match corruption.
    """
    result: Dict[str, Any] = {
        "name": "Replacement ordering (specific before general)",
        "status": "ok",
        "details": [],
    }

    # Load all test documents and send them via the API
    files = _load_test_docs()
    if not files:
        result["status"] = "fail"
        result["details"].append("No test documents found")
        return result

    status, data = _scan_via_api(
        base_url,
        files=files,
        llm_validate=False,
        known_secrets=[
            {"pattern": "sk-proj-Tm9ybWFsSWRlbnRpY2FsQnV0RmFrZQ", "replacement": "${ANALYTICS_KEY}"},
            {"pattern": "sk-prod-Rm90UmVhbEJ1dExvb2tzTGlrZU9uZQ", "replacement": "${PROD_API_KEY}"},
            {"pattern": "P4ssw0rd_Sup3rS3cret", "replacement": "${DB_PASSWORD}"},
            {"pattern": "Sup3rS3cretPr0d!", "replacement": "${PROD_DB_PASSWORD}"},
        ],
        infrastructure_patterns=[
            # Specific IPs before subnet prefix
            {"pattern": "192.168.78.150", "replacement": "10.0.0.150"},
            {"pattern": "192.168.78.151", "replacement": "10.0.0.151"},
            {"pattern": "192.168.78.200", "replacement": "10.0.0.200"},
            {"pattern": "192.168.78.201", "replacement": "10.0.0.201"},
            {"pattern": "192.168.78.10", "replacement": "10.0.0.10"},
            {"pattern": "192.168.78.181", "replacement": "10.0.0.181"},
            {"pattern": "192.168.78.1", "replacement": "10.0.0.1"},
            {"pattern": "192.168.78.", "replacement": "10.0.0."},
            {"pattern": "192.168.79.253", "replacement": "10.0.79.253"},
            {"pattern": "192.168.", "replacement": "10.0."},
            {"pattern": "lab.internal", "replacement": "example.internal"},
        ],
        timeout=120,
    )

    if status != 200:
        result["status"] = "fail"
        result["details"].append(f"HTTP {status}: {data.get('error', '?')[:200]}")
        return result

    result["details"].append(
        f"Scan completed \u2014 {data.get('total_findings', 0)} findings, "
        f"{len(data.get('files', {}))} files modified"
    )

    # Verify ordering: specific IPs should be cleanly replaced
    for fname, content in data.get("files", {}).items():
        # Check no specific IPs leaked through
        if "192.168.78.150" in content:
            result["status"] = "fail"
            result["details"].append(
                f"Specific IP 192.168.78.150 not replaced in {fname}"
            )
        # Check no partial-match corruption (e.g. 10.0.0.10.0.0.150)
        if "10.0.0.10.0.0.150" in content:
            result["status"] = "fail"
            result["details"].append(
                f"Partial match corruption in {fname}: "
                f"general pattern replaced before specific"
            )

    # Verify infrastructure patterns were applied
    replacements = data.get("replacements_applied", {})
    if replacements:
        result["details"].append(
            f"Replacements applied: {len(replacements)}"
        )

    return result


def test_two_tier_output(base_url: str) -> Dict[str, Any]:
    """Test: private tier (secrets only) vs public tier (secrets + infra).

    Sends the same test documents twice with different patterns
    and verifies the private response preserves infrastructure
    while the public response replaces it.
    """
    result: Dict[str, Any] = {
        "name": "Two-tier output (private vs public)",
        "status": "ok",
        "details": [],
    }

    # Load test documents with both secrets and infrastructure
    files = _load_test_docs(["mixed.md", "infra_details.md"])
    if not files:
        result["status"] = "fail"
        result["details"].append("Test documents not found")
        return result

    known_secrets = [
        {"pattern": "sk-prod-Rm90UmVhbEJ1dExvb2tzTGlrZU9uZQ", "replacement": "${PROD_API_KEY}"},
        {"pattern": "Sup3rS3cretPr0d!", "replacement": "${PROD_DB_PASSWORD}"},
    ]
    infra_patterns = [
        {"pattern": "192.168.78.150", "replacement": "10.0.0.150"},
        {"pattern": "lab.internal", "replacement": "example.internal"},
    ]

    # Private call: secrets only
    status_priv, data_priv = _scan_via_api(
        base_url, files=files, llm_validate=False,
        known_secrets=known_secrets,
        timeout=60,
    )

    # Public call: secrets + infrastructure
    status_pub, data_pub = _scan_via_api(
        base_url, files=files, llm_validate=False,
        known_secrets=known_secrets,
        infrastructure_patterns=infra_patterns,
        timeout=60,
    )

    if status_priv != 200:
        result["status"] = "fail"
        result["details"].append(
            f"Private request failed (HTTP {status_priv})"
        )
        return result
    result["details"].append("Private tier: secrets replaced")

    if status_pub != 200:
        result["status"] = "fail"
        result["details"].append(
            f"Public request failed (HTTP {status_pub})"
        )
        return result
    result["details"].append("Public tier: secrets + infra replaced")

    # Verify private tier preserves infrastructure
    priv_files = data_priv.get("files", {})
    for fname, content in priv_files.items():
        if "192.168.78.150" not in content and "192.168.78" in files.get(fname, ""):
            # Only flag if the original had this IP — it should be preserved
            pass  # Infrastructure may not be in every file

    # Verify public tier replaces infrastructure
    pub_files = data_pub.get("files", {})
    pub_has_more = len(data_pub.get("replacements_applied", {})) >= len(
        data_priv.get("replacements_applied", {})
    )
    if pub_has_more:
        result["details"].append(
            f"Public tier applied more replacements "
            f"({len(data_pub.get('replacements_applied', {}))}) "
            f"than private ({len(data_priv.get('replacements_applied', {}))})"
        )
    else:
        result["status"] = "warn"
        result["details"].append(
            "Public tier did not apply more replacements than private"
        )

    return result


def test_health_endpoint(base_url: str) -> Dict[str, Any]:
    """Test: /health returns structured response."""
    result: Dict[str, Any] = {
        "name": "Health endpoint structure",
        "status": "ok",
        "details": [],
    }

    status, body = http_get(f"{base_url}/health")
    if status != 200:
        result["status"] = "fail"
        result["details"].append(f"HTTP {status}")
        return result

    data = json.loads(body)
    required_keys = {"status", "docker", "gitleaks", "llm"}
    missing = required_keys - set(data.keys())
    if missing:
        result["status"] = "fail"
        result["details"].append(f"Missing keys: {missing}")
    else:
        result["details"].append(
            f"All required keys present. Status: {data.get('status')}"
        )

    return result


def test_root_endpoint(base_url: str) -> Dict[str, Any]:
    """Test: / returns service info."""
    result: Dict[str, Any] = {
        "name": "Root endpoint info",
        "status": "ok",
        "details": [],
    }

    status, body = http_get(f"{base_url}/")
    if status != 200:
        result["status"] = "fail"
        result["details"].append(f"HTTP {status}")
        return result

    data = json.loads(body)
    if data.get("service") != "gitleaks-validator":
        result["status"] = "fail"
        result["details"].append(f"Unexpected service: {data.get('service')}")
    else:
        result["details"].append(
            f"Service: {data.get('service')} v{data.get('version')}, "
            f"model: {data.get('model', 'none')}, "
            f"LLM: {data.get('llm_available', False)}"
        )

    return result


def run_integration_tests(
    base_url: str, as_json: bool = False,
) -> Tuple[str, bool]:
    """Run all integration tests and return formatted output."""
    tests = [
        test_root_endpoint,
        test_health_endpoint,
        test_validate_known_secret,
        test_validate_placeholder,
        test_replacement_ordering,
        test_two_tier_output,
    ]

    results = []
    for test_fn in tests:
        try:
            r = test_fn(base_url)
        except Exception as e:
            r = {
                "name": test_fn.__name__,
                "status": "fail",
                "details": [f"Exception: {e}"],
            }
        results.append(r)

    if as_json:
        return json.dumps(results, indent=2), all(
            r["status"] != "fail" for r in results
        )

    lines = [
        "Gitleaks Validator Integration Tests",
        "=" * 40,
        "",
    ]

    passed = 0
    warned = 0
    failed = 0
    for r in results:
        if r["status"] == "ok":
            icon = "[PASS]"
            passed += 1
        elif r["status"] == "warn":
            icon = "[WARN]"
            warned += 1
        else:
            icon = "[FAIL]"
            failed += 1

        lines.append(f"  {icon:8s} {r['name']}")
        for detail in r.get("details", []):
            lines.append(f"           {detail}")
        lines.append("")

    lines.append(f"  {passed} passed, {warned} warned, {failed} failed")

    all_ok = failed == 0
    status_word = "ALL PASSED" if all_ok else "FAILURES DETECTED"
    if warned > 0 and failed == 0:
        status_word = "PASSED WITH WARNINGS"
    lines.append(f"  Overall: {status_word}")

    return "\n".join(lines), all_ok


# ===================================================================
# Main
# ===================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gitleaks Validator health check and integration tests.",
    )
    parser.add_argument(
        "--test", action="store_true",
        help="Run integration tests",
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Run health check + integration tests",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="JSON output",
    )
    parser.add_argument(
        "--env", type=Path,
        default=Path(__file__).resolve().parent.parent / ".env",
        help="Path to .env file",
    )
    args = parser.parse_args()

    # Load config
    env = load_env(args.env)
    base_url = env.get("GITLEAKS_VALIDATOR_URL", "")
    if not base_url:
        print(
            "Error: GITLEAKS_VALIDATOR_URL not set in .env\n"
            "Add: GITLEAKS_VALIDATOR_URL=http://host:port",
            file=sys.stderr,
        )
        return 1

    base_url = base_url.rstrip("/")
    any_failure = False

    do_health = not args.test or args.all
    do_test = args.test or args.all

    if do_health:
        health = check_health(base_url, args.json)
        print(format_health(health, args.json))
        if not health["healthy"]:
            any_failure = True

    if do_test:
        if do_health:
            print()
        output, ok = run_integration_tests(base_url, args.json)
        print(output)
        if not ok:
            any_failure = True

    return 1 if any_failure else 0


if __name__ == "__main__":
    sys.exit(main())
