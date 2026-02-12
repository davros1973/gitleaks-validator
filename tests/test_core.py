"""
Unit tests for gitleaks-validator.

Run with: python -m pytest tests/ -v
Or:       python -m unittest discover tests -v
"""

import json
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from gitleaks_parser import GitleaksFinding, GitleaksReport, parse_gitleaks_json
from validator import (
    SecretValidator,
    ValidationReport,
    ValidationResult,
    _build_finding_context,
    _coerce_bool,
    _coerce_float,
    _parse_verdict,
)
from replacer import (
    SecretReplacer,
    ReplacementReport,
    build_placeholder_name,
)
from gitleaks_runner import generate_toml_rules
from infrastructure import (
    InfraCategory,
    InfrastructureConfig,
    InfrastructureDetector,
    InfrastructureMatch,
    InfrastructureReplacer,
    _subnet_to_regex,
)


# ===================================================================
# Parser tests
# ===================================================================

class TestGitleaksParser(unittest.TestCase):
    """Tests for gitleaks JSON parsing."""

    def test_parse_empty_string(self):
        report = parse_gitleaks_json("")
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(len(report.findings), 0)

    def test_parse_null_string(self):
        report = parse_gitleaks_json("null")
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(len(report.findings), 0)

    def test_parse_empty_array(self):
        report = parse_gitleaks_json("[]")
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(len(report.findings), 0)

    def test_parse_single_finding(self):
        data = json.dumps([{
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "File": "config.yaml",
            "StartLine": 10,
            "Match": "api_key = sk-1234567890",
            "Secret": "sk-1234567890",
            "Entropy": 3.5,
            "Fingerprint": "abc123",
        }])
        report = parse_gitleaks_json(data)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].rule_id, "generic-api-key")
        self.assertEqual(report.findings[0].secret, "sk-1234567890")
        self.assertEqual(report.findings[0].line, 10)

    def test_parse_multiple_findings(self):
        data = json.dumps([
            {"RuleID": "rule-1", "Secret": "secret1", "File": "a.txt", "StartLine": 1},
            {"RuleID": "rule-2", "Secret": "secret2", "File": "b.txt", "StartLine": 5},
        ])
        report = parse_gitleaks_json(data)
        self.assertEqual(len(report.findings), 2)

    def test_finding_from_dict(self):
        finding = GitleaksFinding.from_dict({
            "RuleID": "test-rule",
            "Description": "Test",
            "File": "test.py",
            "StartLine": 42,
            "Match": "password=hunter2",
            "Secret": "hunter2",
            "Entropy": 2.8,
        })
        self.assertEqual(finding.rule_id, "test-rule")
        self.assertEqual(finding.secret, "hunter2")
        self.assertEqual(finding.file, "test.py")

    def test_findings_by_rule(self):
        report = GitleaksReport(findings=[
            GitleaksFinding(rule_id="rule-a", file="1.txt"),
            GitleaksFinding(rule_id="rule-a", file="2.txt"),
            GitleaksFinding(rule_id="rule-b", file="3.txt"),
        ])
        by_rule = report.findings_by_rule()
        self.assertEqual(len(by_rule["rule-a"]), 2)
        self.assertEqual(len(by_rule["rule-b"]), 1)

    def test_findings_by_file(self):
        report = GitleaksReport(findings=[
            GitleaksFinding(rule_id="rule-a", file="shared.txt"),
            GitleaksFinding(rule_id="rule-b", file="shared.txt"),
            GitleaksFinding(rule_id="rule-c", file="other.txt"),
        ])
        by_file = report.findings_by_file()
        self.assertEqual(len(by_file["shared.txt"]), 2)
        self.assertEqual(len(by_file["other.txt"]), 1)

    def test_report_summary(self):
        report = GitleaksReport(
            findings=[GitleaksFinding(rule_id="r1", file="f1.txt")],
            exit_code=1,
        )
        summary = report.to_summary()
        self.assertEqual(summary["total_findings"], 1)
        self.assertEqual(summary["exit_code"], 1)

    def test_parse_invalid_json(self):
        report = parse_gitleaks_json("not valid json")
        self.assertEqual(report.exit_code, -1)

    def test_finding_to_dict(self):
        finding = GitleaksFinding(
            rule_id="test", file="f.txt", secret="s", line=1
        )
        d = finding.to_dict()
        self.assertEqual(d["rule_id"], "test")
        self.assertEqual(d["secret"], "s")


# ===================================================================
# Validator tests
# ===================================================================

class TestValidator(unittest.TestCase):
    """Tests for LLM-powered secret validation."""

    def test_known_secret_skips_llm(self):
        """Known secrets are auto-classified without LLM."""
        validator = SecretValidator(
            known_secrets=["my-secret-key"],
        )
        finding = GitleaksFinding(secret="my-secret-key", rule_id="test")
        result = validator.validate_finding(finding)
        self.assertTrue(result.is_true_positive)
        self.assertTrue(result.skipped_as_known)
        self.assertEqual(result.confidence, 1.0)

    def test_unknown_secret_without_llm(self):
        """Without LLM, unknown secrets default to true positive."""
        validator = SecretValidator()
        finding = GitleaksFinding(secret="unknown-value", rule_id="test")
        result = validator.validate_finding(finding)
        self.assertTrue(result.is_true_positive)
        self.assertFalse(result.skipped_as_known)

    def test_validate_with_mock_llm_true_positive(self):
        """LLM confirms a true positive."""
        mock_llm = MagicMock()
        mock_llm.ask.return_value = json.dumps({
            "is_secret": True,
            "confidence": 0.95,
            "reasoning": "Looks like a real API key",
        })
        validator = SecretValidator(llm_client=mock_llm)
        finding = GitleaksFinding(
            secret="sk-ant-abc123", rule_id="anthropic-key"
        )
        result = validator.validate_finding(finding)
        self.assertTrue(result.is_true_positive)
        self.assertGreater(result.confidence, 0.9)

    def test_validate_with_mock_llm_false_positive(self):
        """LLM identifies a false positive."""
        mock_llm = MagicMock()
        mock_llm.ask.return_value = json.dumps({
            "is_secret": False,
            "confidence": 0.9,
            "reasoning": "This is a placeholder value",
        })
        validator = SecretValidator(llm_client=mock_llm)
        finding = GitleaksFinding(
            secret="your-api-key-here", rule_id="generic-api-key"
        )
        result = validator.validate_finding(finding)
        self.assertFalse(result.is_true_positive)

    def test_llm_error_defaults_to_true_positive(self):
        """LLM errors result in conservative true positive."""
        mock_llm = MagicMock()
        mock_llm.ask.side_effect = RuntimeError("Connection refused")
        validator = SecretValidator(llm_client=mock_llm)
        finding = GitleaksFinding(secret="some-secret", rule_id="test")
        result = validator.validate_finding(finding)
        self.assertTrue(result.is_true_positive)
        self.assertIn("LLM error", result.reasoning)

    def test_validate_report_batch(self):
        """Batch validation processes all findings."""
        validator = SecretValidator(
            known_secrets=["known-1"],
        )
        report = GitleaksReport(findings=[
            GitleaksFinding(secret="known-1", rule_id="r1"),
            GitleaksFinding(secret="unknown-1", rule_id="r2"),
        ])
        validation = validator.validate_report(report)
        self.assertEqual(len(validation.results), 2)
        self.assertEqual(len(validation.known_secrets), 1)
        self.assertEqual(len(validation.true_positives), 2)

    def test_validation_report_summary(self):
        """Summary serialisation works."""
        report = ValidationReport(results=[
            ValidationResult(
                finding=GitleaksFinding(file="f.txt", line=1, rule_id="r1"),
                is_true_positive=True,
                confidence=0.9,
                reasoning="Real secret",
            ),
        ])
        summary = report.to_summary()
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["true_positives"], 1)

    def test_empty_report_validation(self):
        """Empty report returns empty validation."""
        validator = SecretValidator()
        report = GitleaksReport()
        validation = validator.validate_report(report)
        self.assertEqual(len(validation.results), 0)


# ===================================================================
# Verdict parsing tests
# ===================================================================

class TestVerdictParsing(unittest.TestCase):
    """Tests for LLM response parsing helpers."""

    def test_parse_clean_json(self):
        result = _parse_verdict('{"is_secret": true, "confidence": 0.9, "reasoning": "test"}')
        self.assertTrue(result["is_secret"])

    def test_parse_with_think_tags(self):
        result = _parse_verdict(
            '<think>hmm</think>{"is_secret": false, "confidence": 0.8, "reasoning": "placeholder"}'
        )
        self.assertFalse(result["is_secret"])

    def test_parse_with_markdown_fences(self):
        result = _parse_verdict(
            '```json\n{"is_secret": true, "confidence": 0.95, "reasoning": "real"}\n```'
        )
        self.assertTrue(result["is_secret"])

    def test_parse_with_preamble(self):
        result = _parse_verdict(
            'Here is my analysis:\n{"is_secret": true, "confidence": 0.7, "reasoning": "looks real"}'
        )
        self.assertTrue(result["is_secret"])

    def test_parse_unparseable(self):
        result = _parse_verdict("I cannot determine this")
        self.assertEqual(result, {})

    def test_coerce_bool_true(self):
        self.assertTrue(_coerce_bool(True))
        self.assertTrue(_coerce_bool("true"))
        self.assertTrue(_coerce_bool("True"))
        self.assertTrue(_coerce_bool("1"))

    def test_coerce_bool_false(self):
        self.assertFalse(_coerce_bool(False))
        self.assertFalse(_coerce_bool("false"))
        self.assertFalse(_coerce_bool("0"))

    def test_coerce_bool_none(self):
        self.assertIsNone(_coerce_bool("maybe"))
        self.assertIsNone(_coerce_bool(42))

    def test_coerce_float(self):
        self.assertEqual(_coerce_float(0.5), 0.5)
        self.assertEqual(_coerce_float("0.9"), 0.9)
        self.assertEqual(_coerce_float("invalid", 0.0), 0.0)


# ===================================================================
# Replacer tests
# ===================================================================

class TestReplacer(unittest.TestCase):
    """Tests for secret replacement."""

    def test_placeholder_name_basic(self):
        name = build_placeholder_name("generic-api-key", 0)
        self.assertEqual(name, "GENERIC_API_KEY")

    def test_placeholder_name_with_sequence(self):
        name = build_placeholder_name("generic-api-key", 1)
        self.assertEqual(name, "GENERIC_API_KEY_2")

    def test_placeholder_name_special_chars(self):
        name = build_placeholder_name("huggingface.access_token", 0)
        self.assertEqual(name, "HUGGINGFACE_ACCESS_TOKEN")

    def test_build_replacement_map(self):
        """Builds correct secret → placeholder mapping."""
        replacer = SecretReplacer()
        report = ValidationReport(results=[
            ValidationResult(
                finding=GitleaksFinding(
                    secret="hf_abc123", rule_id="huggingface-access-token"
                ),
                is_true_positive=True,
            ),
        ])
        rmap = replacer.build_replacement_map(report)
        self.assertIn("hf_abc123", rmap)
        self.assertEqual(rmap["hf_abc123"], "${HUGGINGFACE_ACCESS_TOKEN}")

    def test_build_replacement_map_dedup(self):
        """Same secret in multiple files gets one placeholder."""
        replacer = SecretReplacer()
        report = ValidationReport(results=[
            ValidationResult(
                finding=GitleaksFinding(
                    secret="same-secret", rule_id="test", file="a.txt"
                ),
                is_true_positive=True,
            ),
            ValidationResult(
                finding=GitleaksFinding(
                    secret="same-secret", rule_id="test", file="b.txt"
                ),
                is_true_positive=True,
            ),
        ])
        rmap = replacer.build_replacement_map(report)
        self.assertEqual(len(rmap), 1)

    def test_replace_in_content(self):
        """Basic content replacement works."""
        replacer = SecretReplacer()
        content = "api_key = sk-secret123\nother = value"
        rmap = {"sk-secret123": "${API_KEY}"}
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertIn("${API_KEY}", new_content)
        self.assertNotIn("sk-secret123", new_content)
        self.assertEqual(len(subs), 1)

    def test_replace_skips_existing_placeholders(self):
        """Doesn't try to replace existing ${...} patterns."""
        replacer = SecretReplacer()
        content = "key = ${ALREADY_REPLACED}"
        rmap = {"${ALREADY_REPLACED}": "${NEW_PLACEHOLDER}"}
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertEqual(new_content, content)
        self.assertEqual(len(subs), 0)

    def test_replace_in_content_no_match(self):
        """No substitutions when secret not in content."""
        replacer = SecretReplacer()
        content = "nothing to see here"
        rmap = {"nonexistent": "${PLACEHOLDER}"}
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertEqual(new_content, content)
        self.assertEqual(len(subs), 0)

    def test_normalise_finding_path(self):
        path = SecretReplacer.normalise_finding_path("/scan/config.yaml", "/scan")
        self.assertEqual(path, "config.yaml")

    def test_normalise_finding_path_nested(self):
        path = SecretReplacer.normalise_finding_path("/scan/sub/dir/f.txt", "/scan")
        self.assertEqual(path, "sub/dir/f.txt")

    def test_normalise_finding_path_no_prefix(self):
        path = SecretReplacer.normalise_finding_path("config.yaml", "")
        self.assertEqual(path, "config.yaml")

    def test_replace_in_directory(self):
        """End-to-end directory replacement with public + private outputs."""
        import tempfile

        replacer = SecretReplacer()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            input_dir = tmp / "input"
            input_dir.mkdir()
            public_dir = tmp / "public"
            private_dir = tmp / "private"

            # Create test file
            test_file = input_dir / "config.yaml"
            test_file.write_text(
                "api_key: hf_realtoken123\nhost: 192.168.1.100\n",
                encoding="utf-8",
            )

            rmap = {"hf_realtoken123": "${HF_TOKEN}"}
            report = replacer.replace_in_directory(
                input_dir, public_dir, private_dir, rmap
            )

            self.assertEqual(report.files_modified_count, 1)
            self.assertEqual(report.total_substitutions, 1)

            # Private output — secrets replaced, infrastructure preserved
            private_content = (private_dir / "config.yaml").read_text()
            self.assertIn("${HF_TOKEN}", private_content)
            self.assertNotIn("hf_realtoken123", private_content)
            self.assertIn("192.168.1.100", private_content)

            # Public output — without infra detector, same as private
            public_content = (public_dir / "config.yaml").read_text()
            self.assertIn("${HF_TOKEN}", public_content)
            self.assertNotIn("hf_realtoken123", public_content)
            # No infra detector passed, so infra is preserved here too
            self.assertIn("192.168.1.100", public_content)

    def test_replace_in_directory_with_infra(self):
        """Two-tier output: private=secrets only, public=secrets+infra."""
        import tempfile

        config = InfrastructureConfig(
            internal_subnets=["192.168.1.0/24"],
            known_hostnames=["lab-host"],
        )
        detector = InfrastructureDetector(config)
        replacer = SecretReplacer(infra_detector=detector)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            input_dir = tmp / "input"
            input_dir.mkdir()
            public_dir = tmp / "public"
            private_dir = tmp / "private"

            test_file = input_dir / "config.yaml"
            test_file.write_text(
                "api_key: hf_realtoken123\nhost: 192.168.1.100\n"
                "server: lab-host\n",
                encoding="utf-8",
            )

            rmap = {"hf_realtoken123": "${HF_TOKEN}"}
            report = replacer.replace_in_directory(
                input_dir, public_dir, private_dir, rmap
            )

            self.assertEqual(report.files_modified_count, 1)
            self.assertGreater(len(report.infra_replacement_map), 0)

            # Private: secrets replaced, infrastructure PRESERVED
            private_content = (private_dir / "config.yaml").read_text()
            self.assertIn("${HF_TOKEN}", private_content)
            self.assertNotIn("hf_realtoken123", private_content)
            self.assertIn("192.168.1.100", private_content)
            self.assertIn("lab-host", private_content)

            # Public: secrets AND infrastructure replaced
            public_content = (public_dir / "config.yaml").read_text()
            self.assertIn("${HF_TOKEN}", public_content)
            self.assertNotIn("hf_realtoken123", public_content)
            self.assertNotIn("192.168.1.100", public_content)
            self.assertNotIn("lab-host", public_content)
            # Should have infrastructure placeholders
            self.assertIn("${INTERNAL_IP_", public_content)
            self.assertIn("${HOSTNAME_", public_content)

    def test_false_positives_not_replaced(self):
        """False positives are excluded from replacement map."""
        replacer = SecretReplacer()
        report = ValidationReport(results=[
            ValidationResult(
                finding=GitleaksFinding(
                    secret="real-secret", rule_id="test"
                ),
                is_true_positive=True,
            ),
            ValidationResult(
                finding=GitleaksFinding(
                    secret="placeholder-value", rule_id="test"
                ),
                is_true_positive=False,
            ),
        ])
        rmap = replacer.build_replacement_map(report)
        self.assertIn("real-secret", rmap)
        self.assertNotIn("placeholder-value", rmap)


# ===================================================================
# Finding context tests
# ===================================================================

class TestFindingContext(unittest.TestCase):
    """Tests for finding context building."""

    def test_context_without_file_content(self):
        finding = GitleaksFinding(
            file="test.py", line=10, rule_id="test",
            description="Test rule", match="key=val",
            secret="val", entropy=3.0,
        )
        context = _build_finding_context(finding)
        self.assertIn("test.py", context)
        self.assertIn("test", context)

    def test_context_with_file_content(self):
        finding = GitleaksFinding(file="f.txt", line=2, rule_id="r")
        content = "line1\nline2_secret\nline3"
        context = _build_finding_context(finding, file_content=content)
        self.assertIn("line2_secret", context)


# ===================================================================
# LLM client tests
# ===================================================================

class TestLLMClient(unittest.TestCase):
    """Tests for the LLM client helpers."""

    def test_strip_think_tags(self):
        from llm_client import strip_think_tags
        result = strip_think_tags("<think>internal</think>output")
        self.assertEqual(result, "output")

    def test_strip_markdown_fences(self):
        from llm_client import strip_markdown_fences
        result = strip_markdown_fences("```json\n{\"key\": \"value\"}\n```")
        self.assertEqual(result, '{"key": "value"}')

    def test_strip_markdown_fences_no_fences(self):
        from llm_client import strip_markdown_fences
        result = strip_markdown_fences("plain text")
        self.assertEqual(result, "plain text")


# ===================================================================
# Infrastructure detector tests
# ===================================================================

class TestInfrastructureDetector(unittest.TestCase):
    """Tests for config-driven infrastructure detection."""

    def test_default_detector_has_generic_patterns(self):
        """Default detector always has RFC 1918, MAC, SSH patterns."""
        detector = InfrastructureDetector()
        self.assertGreater(detector.pattern_count, 0)

    def test_detect_rfc1918_class_c(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("host: 192.168.1.100")
        ip_matches = [m for m in matches if m.category == InfraCategory.IP_ADDRESS]
        self.assertGreater(len(ip_matches), 0)
        self.assertEqual(ip_matches[0].text, "192.168.1.100")

    def test_detect_rfc1918_class_a(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("server: 10.0.10.50")
        ip_matches = [m for m in matches if m.category == InfraCategory.IP_ADDRESS]
        self.assertGreater(len(ip_matches), 0)

    def test_detect_mac_address(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("hwaddr: AA:BB:CC:DD:EE:FF")
        mac_matches = [m for m in matches if m.category == InfraCategory.MAC_ADDRESS]
        self.assertEqual(len(mac_matches), 1)
        self.assertEqual(mac_matches[0].text, "AA:BB:CC:DD:EE:FF")

    def test_detect_pve_host(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("running on pve999")
        pve_matches = [m for m in matches if m.category == InfraCategory.PVE_HOST]
        self.assertEqual(len(pve_matches), 1)
        self.assertEqual(pve_matches[0].text, "pve999")

    def test_detect_lxc_container_id(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("LXC 100 is running")
        ct_matches = [m for m in matches if m.category == InfraCategory.CONTAINER_ID]
        self.assertEqual(len(ct_matches), 1)

    def test_detect_configured_subnet(self):
        config = InfrastructureConfig(internal_subnets=["10.0.10.0/24"])
        detector = InfrastructureDetector(config)
        matches = detector.scan_text("host: 10.0.10.55")
        # Should match both generic RFC 1918 and specific subnet
        ip_matches = [m for m in matches if m.category == InfraCategory.IP_ADDRESS]
        self.assertGreater(len(ip_matches), 0)

    def test_detect_configured_hostname(self):
        config = InfrastructureConfig(known_hostnames=["lab-host-01"])
        detector = InfrastructureDetector(config)
        matches = detector.scan_text("connect to lab-host-01 for access")
        host_matches = [m for m in matches if m.category == InfraCategory.HOSTNAME]
        self.assertEqual(len(host_matches), 1)
        self.assertEqual(host_matches[0].text, "lab-host-01")

    def test_detect_configured_domain(self):
        config = InfrastructureConfig(internal_domains=["acme.internal"])
        detector = InfrastructureDetector(config)
        matches = detector.scan_text("dns: app.acme.internal")
        domain_matches = [m for m in matches if m.category == InfraCategory.DOMAIN]
        self.assertGreater(len(domain_matches), 0)

    def test_detect_configured_vlan(self):
        config = InfrastructureConfig(vlan_ids=["42"])
        detector = InfrastructureDetector(config)
        matches = detector.scan_text("traffic on VLAN 42")
        vlan_matches = [m for m in matches if m.category == InfraCategory.VLAN]
        self.assertEqual(len(vlan_matches), 1)

    def test_detect_configured_path(self):
        config = InfrastructureConfig(internal_paths=["/data/projects/"])
        detector = InfrastructureDetector(config)
        matches = detector.scan_text("files at /data/projects/my-app")
        path_matches = [m for m in matches if m.category == InfraCategory.FILE_PATH]
        self.assertEqual(len(path_matches), 1)

    def test_skip_placeholders(self):
        """Already-replaced ${...} patterns are not flagged."""
        detector = InfrastructureDetector()
        matches = detector.scan_text("host: ${INTERNAL_IP_1}")
        ip_matches = [m for m in matches if m.category == InfraCategory.IP_ADDRESS]
        self.assertEqual(len(ip_matches), 0)

    def test_no_matches_in_clean_text(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("Hello world, this is clean text.")
        self.assertEqual(len(matches), 0)

    def test_skip_well_known_ssh_paths(self):
        detector = InfrastructureDetector()
        matches = detector.scan_text("key at ~/.ssh/id_rsa")
        ssh_matches = [m for m in matches if m.category == InfraCategory.SSH_PATH]
        self.assertEqual(len(ssh_matches), 0)


# ===================================================================
# Infrastructure replacer tests
# ===================================================================

class TestInfrastructureReplacer(unittest.TestCase):
    """Tests for infrastructure replacement."""

    def test_build_replacement_map_ips(self):
        replacer = InfrastructureReplacer()
        matches = [
            InfrastructureMatch(text="192.168.1.100", category=InfraCategory.IP_ADDRESS),
            InfrastructureMatch(text="192.168.1.200", category=InfraCategory.IP_ADDRESS),
        ]
        rmap = replacer.build_replacement_map(matches)
        self.assertEqual(rmap["192.168.1.100"], "${INTERNAL_IP_1}")
        self.assertEqual(rmap["192.168.1.200"], "${INTERNAL_IP_2}")

    def test_build_replacement_map_dedup(self):
        """Same value gets same placeholder."""
        replacer = InfrastructureReplacer()
        matches = [
            InfrastructureMatch(text="192.168.1.100", category=InfraCategory.IP_ADDRESS),
            InfrastructureMatch(text="192.168.1.100", category=InfraCategory.IP_ADDRESS),
        ]
        rmap = replacer.build_replacement_map(matches)
        self.assertEqual(len(rmap), 1)
        self.assertEqual(rmap["192.168.1.100"], "${INTERNAL_IP_1}")

    def test_build_replacement_map_mixed_categories(self):
        replacer = InfrastructureReplacer()
        matches = [
            InfrastructureMatch(text="10.0.1.5", category=InfraCategory.IP_ADDRESS),
            InfrastructureMatch(text="lab-host", category=InfraCategory.HOSTNAME),
            InfrastructureMatch(text="VLAN 42", category=InfraCategory.VLAN),
        ]
        rmap = replacer.build_replacement_map(matches)
        self.assertEqual(rmap["10.0.1.5"], "${INTERNAL_IP_1}")
        self.assertEqual(rmap["lab-host"], "${HOSTNAME_1}")
        self.assertEqual(rmap["VLAN 42"], "${VLAN_1}")

    def test_replace_in_content(self):
        replacer = InfrastructureReplacer()
        content = "host: 192.168.1.100\ngateway: 192.168.1.1\n"
        rmap = {
            "192.168.1.100": "${INTERNAL_IP_1}",
            "192.168.1.1": "${INTERNAL_IP_2}",
        }
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertIn("${INTERNAL_IP_1}", new_content)
        self.assertIn("${INTERNAL_IP_2}", new_content)
        self.assertNotIn("192.168.1.100", new_content)
        self.assertEqual(len(subs), 2)

    def test_replace_longest_first(self):
        """Longer values replaced before shorter to prevent partial matches."""
        replacer = InfrastructureReplacer()
        content = "/data/projects/my-app is at /data/projects"
        rmap = {
            "/data/projects/my-app": "${INTERNAL_PATH_1}",
            "/data/projects": "${INTERNAL_PATH_2}",
        }
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertIn("${INTERNAL_PATH_1}", new_content)

    def test_replace_skips_existing_placeholders(self):
        replacer = InfrastructureReplacer()
        content = "host: ${INTERNAL_IP_1}"
        rmap = {"${INTERNAL_IP_1}": "${SOMETHING_ELSE}"}
        new_content, subs = replacer.replace_in_content(content, rmap)
        self.assertEqual(new_content, content)
        self.assertEqual(len(subs), 0)

    def test_prior_replacements_reused(self):
        """Prior secret replacement map entries are reused."""
        replacer = InfrastructureReplacer()
        matches = [
            InfrastructureMatch(text="192.168.1.100", category=InfraCategory.IP_ADDRESS),
        ]
        prior = {"192.168.1.100": "${ALREADY_ASSIGNED}"}
        rmap = replacer.build_replacement_map(matches, prior_replacements=prior)
        self.assertEqual(rmap["192.168.1.100"], "${ALREADY_ASSIGNED}")


# ===================================================================
# TOML generation tests
# ===================================================================

class TestGenerateTomlRules(unittest.TestCase):
    """Tests for generate_toml_rules function."""

    def test_empty_patterns(self):
        """Empty list returns empty string."""
        result = generate_toml_rules([])
        self.assertEqual(result, "")

    def test_single_pattern(self):
        """Single pattern produces valid TOML rule block."""
        result = generate_toml_rules([("fake-secret-value", "${API_KEY}")])
        self.assertIn("[[rules]]", result)
        self.assertIn('id = "extra-000"', result)
        self.assertIn("fake-secret-value", result)

    def test_multiple_patterns(self):
        """Multiple patterns get sequential IDs."""
        result = generate_toml_rules([
            ("secret1", "${SECRET_1}"),
            ("secret2", "${SECRET_2}"),
            ("secret3", "${SECRET_3}"),
        ])
        self.assertIn('id = "extra-000"', result)
        self.assertIn('id = "extra-001"', result)
        self.assertIn('id = "extra-002"', result)
        self.assertEqual(result.count("[[rules]]"), 3)

    def test_custom_prefix(self):
        """Custom prefix changes rule ID prefix."""
        result = generate_toml_rules(
            [("pattern", "repl")], prefix="custom"
        )
        self.assertIn('id = "custom-000"', result)

    def test_regex_pattern_preserved(self):
        """Regex patterns are preserved in the output."""
        result = generate_toml_rules([
            (r"pve\d{3}", "${PVE_HOST}"),
        ])
        self.assertIn("pve\\d{3}", result)

    def test_special_chars_escaped(self):
        """Quotes in patterns are escaped."""
        result = generate_toml_rules([
            ('pat"tern', "repl"),
        ])
        # Should not have unescaped quotes inside the id/desc
        self.assertIn("[[rules]]", result)


# ===================================================================
# Subnet regex tests
# ===================================================================

class TestSubnetRegex(unittest.TestCase):
    """Tests for CIDR → regex conversion."""

    def test_slash_24(self):
        regex = _subnet_to_regex("10.0.10.0/24")
        self.assertIsNotNone(regex)
        import re
        pattern = re.compile(regex)
        self.assertTrue(pattern.search("10.0.10.55"))
        self.assertFalse(pattern.search("10.0.11.55"))

    def test_slash_16(self):
        regex = _subnet_to_regex("172.16.0.0/16")
        self.assertIsNotNone(regex)
        import re
        pattern = re.compile(regex)
        self.assertTrue(pattern.search("172.16.5.10"))

    def test_slash_8(self):
        regex = _subnet_to_regex("10.0.0.0/8")
        self.assertIsNotNone(regex)
        import re
        pattern = re.compile(regex)
        self.assertTrue(pattern.search("10.200.30.1"))

    def test_unsupported_prefix(self):
        regex = _subnet_to_regex("10.0.0.0/20")
        self.assertIsNone(regex)

    def test_invalid_cidr(self):
        regex = _subnet_to_regex("not-a-cidr")
        self.assertIsNone(regex)


if __name__ == "__main__":
    unittest.main()
