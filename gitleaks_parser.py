"""
Gitleaks report parser.

Parses gitleaks JSON report output into structured dataclasses for
downstream validation and replacement.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import json
import logging

logger = logging.getLogger("gitleaks-validator.parser")


@dataclass
class GitleaksFinding:
    """A single finding from a gitleaks scan.

    Maps the JSON fields from gitleaks report output.
    """
    rule_id: str = ""
    description: str = ""
    file: str = ""
    line: int = 0
    match: str = ""
    secret: str = ""
    entropy: float = 0.0
    fingerprint: str = ""
    start_line: int = 0
    end_line: int = 0
    start_column: int = 0
    end_column: int = 0
    commit: str = ""
    author: str = ""
    email: str = ""
    date: str = ""
    message: str = ""
    tags: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GitleaksFinding":
        """Create a finding from a gitleaks JSON dict."""
        return cls(
            rule_id=data.get("RuleID", ""),
            description=data.get("Description", ""),
            file=data.get("File", ""),
            line=data.get("StartLine", 0),
            match=data.get("Match", ""),
            secret=data.get("Secret", ""),
            entropy=data.get("Entropy", 0.0),
            fingerprint=data.get("Fingerprint", ""),
            start_line=data.get("StartLine", 0),
            end_line=data.get("EndLine", 0),
            start_column=data.get("StartColumn", 0),
            end_column=data.get("EndColumn", 0),
            commit=data.get("Commit", ""),
            author=data.get("Author", ""),
            email=data.get("Email", ""),
            date=data.get("Date", ""),
            message=data.get("Message", ""),
            tags=data.get("Tags", []),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialise to dict."""
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "file": self.file,
            "line": self.line,
            "match": self.match,
            "secret": self.secret,
            "entropy": self.entropy,
            "fingerprint": self.fingerprint,
            "start_line": self.start_line,
            "end_line": self.end_line,
        }


@dataclass
class GitleaksReport:
    """Parsed gitleaks scan report.

    Holds all findings and provides grouping/summary helpers.
    """
    findings: List[GitleaksFinding] = field(default_factory=list)
    scan_path: str = ""
    exit_code: int = 0
    raw_output: str = ""

    def findings_by_rule(self) -> Dict[str, List[GitleaksFinding]]:
        """Group findings by gitleaks rule ID."""
        by_rule: Dict[str, List[GitleaksFinding]] = {}
        for f in self.findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        return by_rule

    def findings_by_file(self) -> Dict[str, List[GitleaksFinding]]:
        """Group findings by file path."""
        by_file: Dict[str, List[GitleaksFinding]] = {}
        for f in self.findings:
            by_file.setdefault(f.file, []).append(f)
        return by_file

    def to_summary(self) -> Dict[str, Any]:
        """Return a serialisable summary."""
        by_rule = self.findings_by_rule()
        return {
            "total_findings": len(self.findings),
            "exit_code": self.exit_code,
            "rules_triggered": {
                rule: len(findings)
                for rule, findings in by_rule.items()
            },
            "files_affected": list(self.findings_by_file().keys()),
        }


def parse_gitleaks_json(json_content: str) -> GitleaksReport:
    """Parse gitleaks JSON report from string content.

    Args:
        json_content: Raw JSON string from gitleaks report.

    Returns:
        Parsed GitleaksReport.
    """
    if not json_content or json_content.strip() in ("", "null", "[]"):
        return GitleaksReport(exit_code=0)

    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse gitleaks JSON: %s", exc)
        return GitleaksReport(exit_code=-1, raw_output=json_content)

    if not isinstance(data, list):
        data = [data]

    findings = [GitleaksFinding.from_dict(item) for item in data]
    return GitleaksReport(findings=findings, exit_code=1 if findings else 0)
