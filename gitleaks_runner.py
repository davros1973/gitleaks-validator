"""
Gitleaks runner — orchestrates the gitleaks container.

This module handles:
  - Staging files for scanning (copy to shared volume)
  - Invoking gitleaks via ``docker exec`` on the companion container
  - Collecting and parsing the JSON report
  - Deploying custom TOML configurations

The gitleaks container is expected to be in the same Docker network
and its volumes are shared with this service via Docker Compose.
"""

import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from gitleaks_parser import GitleaksReport, parse_gitleaks_json

logger = logging.getLogger("gitleaks-validator.runner")

# Container-side paths (shared volumes)
SCAN_PATH = Path("/shared/scan")
REPORTS_PATH = Path("/shared/reports")
CONFIG_PATH = Path("/shared/config")
REPORT_FILE = "report.json"


def stage_files(
    source_dir: Path,
    scan_dir: Path,
    exclude_patterns: Optional[List[str]] = None,
) -> int:
    """Copy files from source to the scan staging directory.

    Clears the scan directory first, then copies with optional
    exclusion patterns.

    Args:
        source_dir: Directory containing files to scan.
        scan_dir: Shared volume mount for gitleaks input.
        exclude_patterns: File/directory names to skip.

    Returns:
        Number of files staged.
    """
    exclude = set(exclude_patterns or [
        "__pycache__", ".git", ".sanitisation", "node_modules",
        ".env", ".env.local", "*.pyc",
    ])

    # Clear existing scan content
    if scan_dir.exists():
        shutil.rmtree(scan_dir)
    scan_dir.mkdir(parents=True, exist_ok=True)

    count = 0
    for item in sorted(source_dir.rglob("*")):
        # Check exclusions against any path component
        if any(part in exclude for part in item.parts):
            continue
        if not item.is_file():
            continue

        rel = item.relative_to(source_dir)
        dest = scan_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, dest)
        count += 1

    logger.info("Staged %d files from %s", count, source_dir)
    return count


def deploy_config(
    toml_content: Optional[str] = None,
    config_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Deploy a custom gitleaks TOML config to the shared config volume.

    Args:
        toml_content: Raw TOML configuration content.
        config_dir: Directory to write the config (defaults to TOML_PATH).

    Returns:
        Path to the deployed config file, or None if no config.
    """
    if not toml_content:
        return None

    target_dir = config_dir or CONFIG_PATH
    target_dir.mkdir(parents=True, exist_ok=True)

    config_file = target_dir / "gitleaks.toml"
    config_file.write_text(toml_content, encoding="utf-8")
    logger.info("Deployed gitleaks config to %s", config_file)
    return config_file


def run_gitleaks(
    scan_dir: Optional[Path] = None,
    reports_dir: Optional[Path] = None,
    config_file: Optional[Path] = None,
    gitleaks_command: Optional[str] = None,
) -> GitleaksReport:
    """Run gitleaks and parse the results.

    This function runs gitleaks either:
    - Via ``docker exec`` on the companion gitleaks container
    - Via a configurable command prefix (for flexibility)
    - Via direct binary invocation

    Args:
        scan_dir: Directory to scan (default: shared volume).
        reports_dir: Directory for report output (default: shared volume).
        config_file: Custom TOML config path.
        gitleaks_command: Command to invoke gitleaks.
            Defaults to ``gitleaks`` (expects it on PATH or via Docker).

    Returns:
        Parsed GitleaksReport.
    """
    scan = scan_dir or SCAN_PATH
    reports = reports_dir or REPORTS_PATH
    reports.mkdir(parents=True, exist_ok=True)

    report_path = reports / REPORT_FILE

    # Remove old report
    if report_path.exists():
        report_path.unlink()

    # Build command
    cmd_prefix = gitleaks_command or "gitleaks"
    cmd_parts = cmd_prefix.split()

    cmd = cmd_parts + [
        "dir",
        "-v",
        "--report-path", str(report_path),
        "--report-format", "json",
    ]

    if config_file and config_file.exists():
        cmd.extend(["-c", str(config_file)])

    cmd.append(str(scan))

    logger.info("Running gitleaks: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        logger.error("Gitleaks scan timed out after 300s")
        return GitleaksReport(exit_code=-1, raw_output="Timeout")
    except FileNotFoundError:
        logger.error("Gitleaks command not found: %s", cmd_prefix)
        return GitleaksReport(exit_code=-1, raw_output="Command not found")

    # Parse report
    if report_path.exists():
        report_content = report_path.read_text(encoding="utf-8")
        report = parse_gitleaks_json(report_content)
    else:
        report = GitleaksReport()

    report.exit_code = result.returncode
    report.raw_output = result.stdout + result.stderr
    report.scan_path = str(scan)

    logger.info(
        "Gitleaks scan complete: exit=%d, findings=%d",
        report.exit_code,
        len(report.findings),
    )

    return report
