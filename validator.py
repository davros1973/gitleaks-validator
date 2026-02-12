"""
LLM-powered secret validation.

Uses a local LLM to classify gitleaks findings as true positives
(real secrets) or false positives (placeholders, examples, etc.).

Known secrets (provided via configuration) skip LLM validation
entirely and are always treated as true positives — this avoids
wasting LLM calls on values we already know must be replaced.

Conservative default: if the LLM is uncertain or unavailable,
findings are treated as true positives — we never skip a real secret.

Secrets are validated using a **local LLM only** — sensitive values
never leave the network.
"""

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from gitleaks_parser import GitleaksFinding, GitleaksReport
from llm_client import LLMClient, strip_think_tags, strip_markdown_fences

logger = logging.getLogger("gitleaks-validator.validator")


# ===================================================================
# Result dataclasses
# ===================================================================

@dataclass
class ValidationResult:
    """Result of validating a single gitleaks finding.

    Attributes:
        finding: The original gitleaks finding.
        is_true_positive: True if the finding is a real secret.
        confidence: LLM's confidence in its verdict (0.0–1.0).
        reasoning: Explanation for the verdict.
        skipped_as_known: True if this was a known secret (no LLM call).
    """
    finding: GitleaksFinding = field(default_factory=GitleaksFinding)
    is_true_positive: bool = True
    confidence: float = 0.0
    reasoning: str = ""
    skipped_as_known: bool = False


@dataclass
class ValidationReport:
    """Aggregated results of validating all findings."""
    results: List[ValidationResult] = field(default_factory=list)

    @property
    def true_positives(self) -> List[ValidationResult]:
        """Findings confirmed as real secrets."""
        return [r for r in self.results if r.is_true_positive]

    @property
    def false_positives(self) -> List[ValidationResult]:
        """Findings classified as false positives."""
        return [r for r in self.results if not r.is_true_positive]

    @property
    def known_secrets(self) -> List[ValidationResult]:
        """Findings that matched known secrets (skipped LLM)."""
        return [r for r in self.results if r.skipped_as_known]

    @property
    def llm_validated(self) -> List[ValidationResult]:
        """Findings that went through LLM validation."""
        return [r for r in self.results if not r.skipped_as_known]

    def to_summary(self) -> Dict[str, Any]:
        """Return a serialisable summary."""
        return {
            "total": len(self.results),
            "true_positives": len(self.true_positives),
            "false_positives": len(self.false_positives),
            "known_secrets_skipped": len(self.known_secrets),
            "llm_validated": len(self.llm_validated),
            "results": [
                {
                    "file": r.finding.file,
                    "line": r.finding.line,
                    "rule_id": r.finding.rule_id,
                    "is_true_positive": r.is_true_positive,
                    "confidence": r.confidence,
                    "reasoning": r.reasoning,
                    "skipped_as_known": r.skipped_as_known,
                }
                for r in self.results
            ],
        }


# ===================================================================
# Prompt template
# ===================================================================

_SYSTEM_PROMPT = """\
You are a security reviewer classifying whether a detected value is a \
real sensitive value that must be sanitised (true positive) or a false \
positive (placeholder, example, or non-sensitive value).

Sensitive values include:
  1. Credentials — API keys, tokens, passwords, private keys, connection \
strings (e.g. hf_*, sk-ant-*, AKIA*, ghp_*, bcrypt hashes).

Both categories are TRUE positives if they represent real values that \
should not appear in public documentation.

Respond ONLY with a JSON object — no markdown fences, no explanation \
outside the JSON:
{
  "is_secret": true or false,
  "confidence": 0.0 to 1.0,
  "reasoning": "Brief explanation"
}

Rules:
- Placeholder patterns like 'your_key_here', 'example_token', \
'<YOUR_API_KEY>' are FALSE positives.
- Values in .env.example templates are FALSE positives.
- High-entropy strings matching known provider formats (hf_, sk-ant-, \
AKIA, ghp_) are almost certainly TRUE positives.
- If uncertain, err on the side of TRUE positive.
"""


def _build_finding_context(
    finding: GitleaksFinding,
    file_content: Optional[str] = None,
    context_lines: int = 5,
) -> str:
    """Build the user-message content for a single finding."""
    parts = [
        f"File: {finding.file}",
        f"Line: {finding.line}",
        f"Rule: {finding.rule_id} — {finding.description}",
        f"Matched text: {finding.match}",
        f"Secret value: {finding.secret}",
        f"Entropy: {finding.entropy:.2f}",
    ]

    if file_content:
        lines = file_content.splitlines()
        start = max(0, finding.line - 1 - context_lines)
        end = min(len(lines), finding.line + context_lines)
        context_block = "\n".join(
            f"  {i+1:4d} | {lines[i]}" for i in range(start, end)
        )
        parts.append(f"\nSurrounding context:\n{context_block}")

    return "\n".join(parts)


def _parse_verdict(raw_response: str) -> Dict[str, Any]:
    """Parse the LLM's JSON verdict, tolerating common formatting issues."""
    cleaned = strip_think_tags(raw_response)
    cleaned = strip_markdown_fences(cleaned).strip()

    # Try direct JSON parse
    try:
        return json.loads(cleaned)
    except (json.JSONDecodeError, ValueError):
        pass

    # Fallback: find first { ... } block
    match = re.search(r"\{[^{}]*\}", cleaned, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(0))
        except (json.JSONDecodeError, ValueError):
            pass

    return {}


def _coerce_bool(value: Any) -> Optional[bool]:
    """Coerce a value to bool, handling string representations."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lower = value.lower().strip()
        if lower in ("true", "1", "yes"):
            return True
        if lower in ("false", "0", "no"):
            return False
    return None


def _coerce_float(value: Any, default: float = 0.0) -> float:
    """Coerce a value to float."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


# ===================================================================
# SecretValidator
# ===================================================================

class SecretValidator:
    """Validates gitleaks findings using a local LLM.

    Known secrets (configured via ``known_secrets`` parameter) are
    automatically classified as true positives without LLM calls.
    This avoids wasting inference time on values we already know
    must be replaced.

    Conservative: on any error or ambiguity, findings are treated as
    true positives (real secrets).

    Args:
        llm_client: An ``LLMClient`` instance (local LLM only).
        known_secrets: List of known secret values to auto-classify.
        context_lines: Lines of context around each finding.
        max_workers: Concurrent LLM validation threads.
    """

    def __init__(
        self,
        llm_client: Optional[LLMClient] = None,
        known_secrets: Optional[List[str]] = None,
        context_lines: int = 5,
        max_workers: int = 1,
    ):
        self._llm = llm_client
        self._known_secrets = set(known_secrets or [])
        self._context_lines = context_lines
        self._max_workers = max(1, max_workers)

    def _is_known_secret(self, finding: GitleaksFinding) -> bool:
        """Check if a finding's secret value matches a known secret."""
        return finding.secret in self._known_secrets

    def validate_finding(
        self,
        finding: GitleaksFinding,
        file_content: Optional[str] = None,
    ) -> ValidationResult:
        """Validate a single gitleaks finding.

        Known secrets skip LLM validation entirely.
        """
        # Fast path: known secrets are always true positives
        if self._is_known_secret(finding):
            return ValidationResult(
                finding=finding,
                is_true_positive=True,
                confidence=1.0,
                reasoning="Matched known secret — skipped LLM validation",
                skipped_as_known=True,
            )

        # No LLM client — conservative default
        if not self._llm:
            return ValidationResult(
                finding=finding,
                is_true_positive=True,
                confidence=0.0,
                reasoning="No LLM available — conservative default",
            )

        content = _build_finding_context(
            finding,
            file_content=file_content,
            context_lines=self._context_lines,
        )

        try:
            raw_response = self._llm.ask(content, _SYSTEM_PROMPT)
        except Exception as exc:
            return ValidationResult(
                finding=finding,
                is_true_positive=True,
                confidence=0.0,
                reasoning=f"LLM error — conservative default: {exc}",
            )

        parsed = _parse_verdict(raw_response)

        if not parsed:
            return ValidationResult(
                finding=finding,
                is_true_positive=True,
                confidence=0.0,
                reasoning="Failed to parse LLM response — conservative default",
            )

        is_secret = _coerce_bool(parsed.get("is_secret"))
        if is_secret is None:
            is_secret = True  # Conservative

        confidence = _coerce_float(parsed.get("confidence"), 0.0)
        reasoning = str(parsed.get("reasoning", ""))

        return ValidationResult(
            finding=finding,
            is_true_positive=is_secret,
            confidence=confidence,
            reasoning=reasoning,
        )

    def validate_report(
        self,
        report: GitleaksReport,
        file_contents: Optional[Dict[str, str]] = None,
    ) -> ValidationReport:
        """Validate all findings in a gitleaks report.

        Args:
            report: Parsed gitleaks report.
            file_contents: Map of file path → content for context.

        Returns:
            ValidationReport with per-finding results.
        """
        if not report.findings:
            return ValidationReport()

        file_contents = file_contents or {}
        results: List[ValidationResult] = []

        if self._max_workers <= 1 or not self._llm:
            # Sequential
            for finding in report.findings:
                content = file_contents.get(finding.file)
                result = self.validate_finding(finding, content)
                results.append(result)
        else:
            # Parallel LLM calls
            with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
                futures = {
                    executor.submit(
                        self.validate_finding,
                        finding,
                        file_contents.get(finding.file),
                    ): finding
                    for finding in report.findings
                }
                for future in as_completed(futures):
                    try:
                        results.append(future.result())
                    except Exception as exc:
                        finding = futures[future]
                        results.append(ValidationResult(
                            finding=finding,
                            is_true_positive=True,
                            confidence=0.0,
                            reasoning=f"Thread error — conservative: {exc}",
                        ))

        return ValidationReport(results=results)
