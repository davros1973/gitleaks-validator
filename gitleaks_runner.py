"""
Gitleaks runner — orchestrates the gitleaks Docker container.

This module triggers the companion gitleaks container via the Docker
CLI (over the mounted Docker socket). No gitleaks binary is installed
in the validator container — scanning is delegated entirely to the
existing ``ghcr.io/gitleaks/gitleaks`` container in the same Docker
Compose stack.

Shared host volumes are mounted in both containers so the validator
can stage files and read reports:

  /shared/scan     → host scan directory  → gitleaks /scan
  /shared/reports  → host reports dir     → gitleaks /reports
  /shared/config   → host config dir      → gitleaks /config
"""

import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from gitleaks_parser import GitleaksReport, parse_gitleaks_json

logger = logging.getLogger("gitleaks-validator.runner")

# Container-side mount points (shared host volumes)
SCAN_PATH = Path("/shared/scan")
REPORTS_PATH = Path("/shared/reports")
CONFIG_PATH = Path("/shared/config")
REPORT_FILE = "report.json"


def generate_toml_rules(
    patterns: List[Tuple[str, str]],
    prefix: str = "extra",
) -> str:
    """Generate gitleaks TOML rules from pattern/replacement pairs.

    Each pair becomes a ``[[rules]]`` block that gitleaks will check
    in addition to its 222 built-in rules.

    Args:
        patterns: List of ``(regex_pattern, replacement)`` tuples.
        prefix: Rule ID prefix (default: ``extra``).

    Returns:
        TOML string with ``[[rules]]`` blocks.
    """
    if not patterns:
        return ""

    lines: List[str] = [
        "# Auto-generated extra rules",
        "",
    ]

    for idx, (pattern, replacement) in enumerate(patterns):
        rule_id = f"{prefix}-{idx:03d}"
        desc = f"Extra pattern {idx}: {pattern[:40]}"
        # Escape TOML strings
        escaped_pattern = pattern.replace("\\", "\\\\").replace('"', '\\"')
        escaped_desc = desc.replace('"', '\\"')
        lines.extend([
            "[[rules]]",
            f'id = "{rule_id}"',
            f'description = "{escaped_desc}"',
            f'regex = \'\'\'{escaped_pattern}\'\'\'',
            "",
        ])

    return "\n".join(lines)


def stage_files(
    source_dir: Path,
    scan_dir: Optional[Path] = None,
    exclude_patterns: Optional[List[str]] = None,
) -> int:
    """Copy files from source to the shared scan volume.

    Clears the scan directory first, then copies with optional
    exclusion patterns.

    Args:
        source_dir: Directory containing files to scan.
        scan_dir: Shared volume mount for gitleaks input
            (default: ``/shared/scan``).
        exclude_patterns: File/directory names to skip.

    Returns:
        Number of files staged.
    """
    target = scan_dir or SCAN_PATH
    exclude = set(exclude_patterns or [
        "__pycache__", ".git", ".sanitisation", "node_modules",
        ".env", ".env.local", "*.pyc",
    ])

    # Clear existing scan content
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)

    count = 0
    for item in sorted(source_dir.rglob("*")):
        if any(part in exclude for part in item.parts):
            continue
        if not item.is_file():
            continue

        rel = item.relative_to(source_dir)
        dest = target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, dest)
        count += 1

    logger.info("Staged %d files from %s", count, source_dir)
    return count


def deploy_config(
    toml_content: str,
    config_dir: Optional[Path] = None,
) -> Path:
    """Deploy a custom gitleaks TOML config to the shared config volume.

    Args:
        toml_content: Raw TOML configuration content.
        config_dir: Directory to write the config
            (default: ``/shared/config``).

    Returns:
        Path to the deployed config file.
    """
    target_dir = config_dir or CONFIG_PATH
    target_dir.mkdir(parents=True, exist_ok=True)

    config_file = target_dir / "gitleaks.toml"
    config_file.write_text(toml_content, encoding="utf-8")
    logger.info("Deployed gitleaks config to %s", config_file)
    return config_file


def check_docker(
    gitleaks_image: str = "ghcr.io/gitleaks/gitleaks:latest",
) -> Tuple[bool, bool, Dict]:
    """Check Docker and gitleaks image availability.

    Returns:
        Tuple of (docker_ok, gitleaks_ok, info_dict).
    """
    docker_ok = False
    gitleaks_ok = False
    info: Dict = {"docker": {}, "gitleaks": {}}

    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=10,
        )
        docker_ok = result.returncode == 0
        if docker_ok:
            info["docker"]["version"] = result.stdout.strip()
        else:
            info["docker"]["error"] = result.stderr.strip()
    except FileNotFoundError:
        info["docker"]["error"] = "docker CLI not found"
    except Exception as exc:
        info["docker"]["error"] = str(exc)

    if docker_ok:
        try:
            result = subprocess.run(
                ["docker", "image", "inspect", gitleaks_image,
                 "--format", "{{.Id}}"],
                capture_output=True, text=True, timeout=10,
            )
            gitleaks_ok = result.returncode == 0
            if gitleaks_ok:
                info["gitleaks"]["image"] = gitleaks_image
                info["gitleaks"]["id"] = result.stdout.strip()[:19]
            else:
                info["gitleaks"]["error"] = (
                    f"Image not found: {gitleaks_image}"
                )
        except Exception as exc:
            info["gitleaks"]["error"] = str(exc)

    return docker_ok, gitleaks_ok, info


def run_gitleaks(
    scan_host_path: str,
    reports_host_path: str,
    config_host_path: Optional[str] = None,
    gitleaks_image: str = "ghcr.io/gitleaks/gitleaks:latest",
    reports_dir: Optional[Path] = None,
    custom_config: Optional[str] = None,
) -> GitleaksReport:
    """Trigger the gitleaks container via ``docker run``.

    Invokes the gitleaks container through the Docker socket using
    ``docker run``. The host paths are mounted as volumes so gitleaks
    can read files to scan and write reports.

    Args:
        scan_host_path: Docker host path to scan directory
            (mounted as ``/scan`` in gitleaks).
        reports_host_path: Docker host path to reports directory
            (mounted as ``/reports`` in gitleaks).
        config_host_path: Docker host path to config directory
            (mounted as ``/config`` in gitleaks). Optional.
        gitleaks_image: Gitleaks Docker image reference.
        reports_dir: Container-local path to read the report from
            (default: ``/shared/reports``).
        custom_config: Filename of a custom TOML config in the
            config volume (e.g. ``gitleaks.toml``).

    Returns:
        Parsed ``GitleaksReport``.
    """
    reports = reports_dir or REPORTS_PATH
    reports.mkdir(parents=True, exist_ok=True)

    report_path = reports / REPORT_FILE

    # Remove stale report
    if report_path.exists():
        report_path.unlink()

    # Build docker run command
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{scan_host_path}:/scan:ro",
        "-v", f"{reports_host_path}:/reports",
    ]

    if config_host_path:
        cmd.extend(["-v", f"{config_host_path}:/config:ro"])

    cmd.extend([
        gitleaks_image,
        "dir", "-v",
        "--report-path", "/reports/" + REPORT_FILE,
        "--report-format", "json",
    ])

    if custom_config:
        cmd.extend(["-c", f"/config/{custom_config}"])

    cmd.append("/scan")

    logger.info("Running gitleaks: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300,
        )
    except subprocess.TimeoutExpired:
        logger.error("Gitleaks timed out after 300s")
        return GitleaksReport(findings=[], exit_code=-1)
    except FileNotFoundError:
        logger.error("docker CLI not found — is Docker socket mounted?")
        return GitleaksReport(findings=[], exit_code=-1)

    # gitleaks exit codes: 0 = no leaks, 1 = leaks found, other = error
    if result.returncode not in (0, 1):
        logger.error(
            "Gitleaks error (exit %d): %s",
            result.returncode,
            result.stderr.strip(),
        )

    if result.stdout:
        logger.debug("Gitleaks stdout: %s", result.stdout[:500])

    # Parse report from container-local path (shared host volume)
    if report_path.exists():
        try:
            report_text = report_path.read_text(encoding="utf-8")
            report = parse_gitleaks_json(report_text)
            report.exit_code = result.returncode
            logger.info(
                "Gitleaks complete — exit=%d, findings=%d",
                result.returncode,
                len(report.findings),
            )
            return report
        except Exception as exc:
            logger.error("Failed to parse gitleaks report: %s", exc)

    logger.info("Gitleaks complete — exit=%d, no report file", result.returncode)
    return GitleaksReport(findings=[], exit_code=result.returncode)
