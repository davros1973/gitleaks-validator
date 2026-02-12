"""
Secret and infrastructure replacement engine.

Takes validated true-positive findings and applies ``${PLACEHOLDER}``
replacements in target files. Produces two output tiers:

- **Private**: Secrets replaced with ``${PLACEHOLDER}`` tokens.
  Infrastructure values (IPs, hostnames, VLANs, etc.) are preserved.
- **Public**: Secrets AND infrastructure replaced with ``${PLACEHOLDER}``
  tokens. Safe for external sharing.

Infrastructure detection is config-driven via ``InfrastructureDetector``
from the ``infrastructure`` module.
"""

import logging
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from infrastructure import InfrastructureDetector, InfrastructureReplacer
from validator import ValidationReport, ValidationResult

logger = logging.getLogger("gitleaks-validator.replacer")


# ===================================================================
# Placeholder naming
# ===================================================================

def build_placeholder_name(rule_id: str, sequence: int) -> str:
    """Build a deterministic placeholder name from a gitleaks rule ID.

    Examples::

        build_placeholder_name("huggingface-access-token", 0)
          → "HUGGINGFACE_ACCESS_TOKEN"
        build_placeholder_name("huggingface-access-token", 1)
          → "HUGGINGFACE_ACCESS_TOKEN_2"
    """
    name = re.sub(r"[^a-zA-Z0-9]", "_", rule_id).upper()
    name = re.sub(r"_+", "_", name).strip("_")
    if sequence > 0:
        name = f"{name}_{sequence + 1}"
    return name


# ===================================================================
# Result dataclasses
# ===================================================================

@dataclass
class ReplacementResult:
    """Result of replacing secrets in a single file."""
    file: str = ""
    substitutions: List[Tuple[str, str]] = field(default_factory=list)
    original_content: str = ""
    new_content: str = ""


@dataclass
class ReplacementReport:
    """Aggregated results of replacing secrets across all files."""
    results: List[ReplacementResult] = field(default_factory=list)
    replacement_map: Dict[str, str] = field(default_factory=dict)
    infra_replacement_map: Dict[str, str] = field(default_factory=dict)

    @property
    def files_modified_count(self) -> int:
        return sum(1 for r in self.results if r.substitutions)

    @property
    def total_substitutions(self) -> int:
        return sum(len(r.substitutions) for r in self.results)

    def to_summary(self) -> Dict[str, Any]:
        """Return a serialisable summary (secrets masked)."""
        return {
            "files_modified": self.files_modified_count,
            "total_substitutions": self.total_substitutions,
            "replacement_map": {
                k[:6] + "...": v for k, v in self.replacement_map.items()
            },
            "infra_replacements": len(self.infra_replacement_map),
            "files": [
                {"file": r.file, "substitutions": len(r.substitutions)}
                for r in self.results
                if r.substitutions
            ],
        }


# ===================================================================
# Existing-placeholder regex
# ===================================================================

_PLACEHOLDER_PATTERN = re.compile(r"\$\{[A-Z_][A-Z_0-9]*\}")


# ===================================================================
# SecretReplacer
# ===================================================================

class SecretReplacer:
    """Replaces validated true-positive secrets with ``${PLACEHOLDER}`` tokens.

    Produces two output tiers:

    - **Private output**: Secrets replaced, infrastructure preserved.
      For internal downstream processing (deduplication, contradiction
      detection, RAG ingestion, etc.).
    - **Public output**: Secrets AND infrastructure replaced.
      Safe for external sharing.

    Infrastructure replacement is applied via ``InfrastructureDetector``
    and ``InfrastructureReplacer`` from the ``infrastructure`` module.

    Usage::

        replacer = SecretReplacer(infra_detector=detector)
        replacement_map = replacer.build_replacement_map(validation_report)
        report = replacer.replace_in_directory(
            input_dir, public_dir, private_dir, replacement_map,
        )
    """

    def __init__(
        self,
        infra_detector: Optional[InfrastructureDetector] = None,
    ):
        self._infra_detector = infra_detector
        self._infra_replacer = InfrastructureReplacer() if infra_detector else None

    def build_replacement_map(
        self, validation_report: ValidationReport
    ) -> Dict[str, str]:
        """Build a secret → ``${PLACEHOLDER}`` mapping from true positives.

        Deduplicates: the same secret value always gets the same
        placeholder regardless of how many files it appears in.
        """
        rule_counts: Dict[str, int] = {}
        replacement_map: Dict[str, str] = {}

        for result in validation_report.true_positives:
            secret = result.finding.secret
            if secret in replacement_map:
                continue

            rule_id = result.finding.rule_id
            seq = rule_counts.get(rule_id, 0)
            rule_counts[rule_id] = seq + 1

            placeholder_name = build_placeholder_name(rule_id, seq)
            replacement_map[secret] = f"${{{placeholder_name}}}"

        return replacement_map

    def replace_in_content(
        self,
        content: str,
        replacement_map: Dict[str, str],
    ) -> Tuple[str, List[Tuple[str, str]]]:
        """Replace secrets in text content.

        Returns:
            Tuple of (new_content, list of (secret, placeholder) pairs applied).
        """
        new_content = content
        substitutions: List[Tuple[str, str]] = []

        for secret, placeholder in replacement_map.items():
            if _PLACEHOLDER_PATTERN.fullmatch(secret):
                continue
            if secret not in new_content:
                continue
            new_content = new_content.replace(secret, placeholder)
            substitutions.append((secret, placeholder))

        return new_content, substitutions

    def replace_in_directory(
        self,
        input_dir: Path,
        public_dir: Path,
        private_dir: Path,
        replacement_map: Dict[str, str],
        scan_prefix: str = "",
    ) -> ReplacementReport:
        """Replace secrets across a directory, producing public + private outputs.

        1. Copies all files from ``input_dir``.
        2. Applies secret replacements to both tiers.
        3. **Private**: Only secret replacements (infrastructure preserved).
        4. **Public**: Secret replacements AND infrastructure replacements.

        If no ``InfrastructureDetector`` was provided at construction,
        public and private outputs will be identical (secrets only).

        Args:
            input_dir: Source directory with original files.
            public_dir: Output directory for fully sanitised files
                (secrets + infrastructure replaced).
            private_dir: Output directory for secret-only sanitised files
                (infrastructure preserved).
            replacement_map: Secret → placeholder mapping.
            scan_prefix: Path prefix to strip from gitleaks file paths.

        Returns:
            ReplacementReport with details of all changes.
        """
        results: List[ReplacementResult] = []

        # Ensure output directories exist
        public_dir.mkdir(parents=True, exist_ok=True)
        private_dir.mkdir(parents=True, exist_ok=True)

        # Build infrastructure replacement map if detector is available.
        # We scan all text files first, then apply a single consistent
        # mapping across all files.
        infra_replacement_map: Dict[str, str] = {}
        if self._infra_detector and self._infra_replacer:
            all_infra_matches = []
            for source_file in sorted(input_dir.rglob("*")):
                if not source_file.is_file():
                    continue
                try:
                    content = source_file.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                rel_path = str(source_file.relative_to(input_dir))
                matches = self._infra_detector.scan_text(
                    content, file_path=rel_path,
                )
                all_infra_matches.extend(matches)

            if all_infra_matches:
                infra_replacement_map = self._infra_replacer.build_replacement_map(
                    all_infra_matches,
                    prior_replacements=replacement_map,
                )

        for source_file in sorted(input_dir.rglob("*")):
            if not source_file.is_file():
                continue

            rel_path = source_file.relative_to(input_dir)
            public_file = public_dir / rel_path
            private_file = private_dir / rel_path

            # Create subdirectories
            public_file.parent.mkdir(parents=True, exist_ok=True)
            private_file.parent.mkdir(parents=True, exist_ok=True)

            try:
                content = source_file.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                # Binary or unreadable — copy as-is to both outputs
                shutil.copy2(source_file, public_file)
                shutil.copy2(source_file, private_file)
                continue

            # Apply secret replacements
            secret_replaced, substitutions = self.replace_in_content(
                content, replacement_map
            )

            # PRIVATE: secrets replaced, infrastructure preserved
            private_file.write_text(secret_replaced, encoding="utf-8")

            # PUBLIC: secrets replaced + infrastructure replaced
            if infra_replacement_map:
                public_content, infra_subs = self._infra_replacer.replace_in_content(
                    secret_replaced, infra_replacement_map,
                )
                public_file.write_text(public_content, encoding="utf-8")
            else:
                public_file.write_text(secret_replaced, encoding="utf-8")

            results.append(ReplacementResult(
                file=str(rel_path),
                substitutions=substitutions,
                original_content=content,
                new_content=secret_replaced,
            ))

        return ReplacementReport(
            results=results,
            replacement_map=replacement_map,
            infra_replacement_map=infra_replacement_map,
        )

    @staticmethod
    def normalise_finding_path(file_path: str, scan_prefix: str) -> str:
        """Strip the Docker/scan prefix and make the path relative.

        Gitleaks findings inside a Docker container have absolute paths
        like ``/scan/scripts/deploy.sh``. This strips the mount-point
        prefix so the path is relative to the actual target directory.
        """
        path = file_path
        if scan_prefix:
            prefix = scan_prefix.rstrip("/")
            if path.startswith(prefix + "/"):
                path = path[len(prefix) + 1:]
            elif path == prefix:
                path = ""
        path = path.lstrip("/")
        return path
