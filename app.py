"""
Gitleaks Validator — FastAPI service.

Network-accessible wrapper around the gitleaks Docker container.
Receives scan requests via HTTP, triggers the gitleaks container
via Docker API (mounted socket), validates findings with a local
LLM, and produces two-tier sanitised output.

Endpoints:
  GET  /          — service info
  GET  /health    — health check (Docker, gitleaks, LLM)
  POST /scan      — scan files via gitleaks → validate → replace
  POST /validate  — validate pre-existing gitleaks findings
  POST /replace   — replace validated secrets in files

Environment variables:
  VLLM_PRIMARY_BASE_URL        — vLLM OpenAI-compatible base URL
  VLLM_PRIMARY_API_KEY         — vLLM Bearer token
  LLM_MODEL                    — model name (default: auto-detect)
  KNOWN_SECRETS                — comma-separated known secret values
  GITLEAKS_IMAGE               — gitleaks Docker image (default: ghcr.io/gitleaks/gitleaks:latest)
  GITLEAKS_SCAN_HOST_PATH      — Docker host path for scan volume
  GITLEAKS_REPORTS_HOST_PATH   — Docker host path for reports volume
  GITLEAKS_CONFIG_HOST_PATH    — Docker host path for config volume
  MAX_WORKERS                  — max concurrent LLM calls (default: 4)
  LOG_LEVEL                    — logging level (default: INFO)
"""

import json
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from gitleaks_parser import GitleaksFinding, GitleaksReport, parse_gitleaks_json
from gitleaks_runner import (
    CONFIG_PATH,
    REPORTS_PATH,
    SCAN_PATH,
    check_docker,
    deploy_config,
    generate_toml_rules,
    run_gitleaks,
    stage_files,
)
from llm_client import LLMClient, detect_model
from infrastructure import InfrastructureConfig, InfrastructureDetector
from replacer import ReplacementReport, SecretReplacer, build_placeholder_name
from validator import SecretValidator, ValidationReport

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, log_level, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("gitleaks-validator")

# ---------------------------------------------------------------------------
# Configuration from environment
# ---------------------------------------------------------------------------
VLLM_BASE_URL = os.environ.get("VLLM_PRIMARY_BASE_URL", "")
VLLM_API_KEY = os.environ.get("VLLM_PRIMARY_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "auto")
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "4"))
GITLEAKS_IMAGE = os.environ.get(
    "GITLEAKS_IMAGE", "ghcr.io/gitleaks/gitleaks:latest"
)
GITLEAKS_SCAN_HOST_PATH = os.environ.get("GITLEAKS_SCAN_HOST_PATH", "")
GITLEAKS_REPORTS_HOST_PATH = os.environ.get("GITLEAKS_REPORTS_HOST_PATH", "")
GITLEAKS_CONFIG_HOST_PATH = os.environ.get("GITLEAKS_CONFIG_HOST_PATH", "")
KNOWN_SECRETS_RAW = os.environ.get("KNOWN_SECRETS", "")

# Parse known secrets from comma-separated env var
KNOWN_SECRETS: List[str] = [
    s.strip() for s in KNOWN_SECRETS_RAW.split(",") if s.strip()
]

# Infrastructure detection config from environment
INTERNAL_SUBNETS = [
    s.strip() for s in os.environ.get("INTERNAL_SUBNETS", "").split(",")
    if s.strip()
]
KNOWN_HOSTNAMES = [
    s.strip() for s in os.environ.get("KNOWN_HOSTNAMES", "").split(",")
    if s.strip()
]
INTERNAL_DOMAINS = [
    s.strip() for s in os.environ.get("INTERNAL_DOMAINS", "").split(",")
    if s.strip()
]
VLAN_IDS = [
    s.strip() for s in os.environ.get("VLAN_IDS", "").split(",")
    if s.strip()
]
INTERNAL_PATHS = [
    s.strip() for s in os.environ.get("INTERNAL_PATHS", "").split(",")
    if s.strip()
]

# Build infrastructure config and detector
infra_config = InfrastructureConfig(
    internal_subnets=INTERNAL_SUBNETS,
    known_hostnames=KNOWN_HOSTNAMES,
    internal_domains=INTERNAL_DOMAINS,
    vlan_ids=VLAN_IDS,
    internal_paths=INTERNAL_PATHS,
)
infra_detector = InfrastructureDetector(infra_config)

# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------
llm_client: Optional[LLMClient] = None
detected_model: Optional[str] = None
validator: Optional[SecretValidator] = None
replacer = SecretReplacer(infra_detector=infra_detector)

# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Gitleaks Validator",
    description=(
        "Network-accessible wrapper around gitleaks. Receives scan "
        "requests via HTTP, triggers the gitleaks container via Docker, "
        "validates findings with a local LLM, and produces two-tier "
        "sanitised output: private (secrets replaced, infrastructure "
        "preserved) and public (secrets + infrastructure replaced)."
    ),
    version="0.1.0",
)


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
@app.on_event("startup")
async def startup():
    """Initialise the LLM client and validator."""
    global llm_client, detected_model, validator

    if not VLLM_BASE_URL:
        logger.warning("VLLM_PRIMARY_BASE_URL not set — LLM validation disabled")
        validator = SecretValidator(
            known_secrets=KNOWN_SECRETS,
            max_workers=MAX_WORKERS,
        )
        return

    model = LLM_MODEL
    if model == "auto":
        try:
            model = detect_model(VLLM_BASE_URL, VLLM_API_KEY)
            logger.info("Auto-detected model: %s", model)
        except Exception as exc:
            logger.error("Model auto-detection failed: %s", exc)
            model = None

    detected_model = model
    if model:
        llm_client = LLMClient(
            base_url=VLLM_BASE_URL,
            api_key=VLLM_API_KEY,
            model=model,
        )
        logger.info("LLM client ready — model=%s", model)

    validator = SecretValidator(
        llm_client=llm_client,
        known_secrets=KNOWN_SECRETS,
        max_workers=MAX_WORKERS,
    )
    logger.info(
        "Validator ready — known_secrets=%d, max_workers=%d",
        len(KNOWN_SECRETS),
        MAX_WORKERS,
    )


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------
class FindingInput(BaseModel):
    """A single gitleaks finding for validation."""
    RuleID: str = ""
    Description: str = ""
    File: str = ""
    StartLine: int = 0
    Match: str = ""
    Secret: str = ""
    Entropy: float = 0.0
    Fingerprint: str = ""
    EndLine: int = 0
    StartColumn: int = 0
    EndColumn: int = 0


class ValidateRequest(BaseModel):
    """Request body for POST /validate."""
    findings: List[FindingInput] = Field(
        ..., description="Gitleaks findings to validate."
    )
    file_contents: Optional[Dict[str, str]] = Field(
        None,
        description="Map of file path → content for context extraction.",
    )


class ValidationResultOutput(BaseModel):
    """Single finding validation result."""
    file: str
    line: int
    rule_id: str
    is_true_positive: bool
    confidence: float
    reasoning: str
    skipped_as_known: bool


class ValidateResponse(BaseModel):
    """Response body for POST /validate."""
    total: int
    true_positives: int
    false_positives: int
    known_secrets_skipped: int
    llm_validated: int
    results: List[ValidationResultOutput]
    processing_time_seconds: float
    model: Optional[str] = None


class PatternReplacement(BaseModel):
    """A pattern and its replacement.

    The pattern is a string (exact match or regex) to find.
    The replacement is the text to substitute.
    """
    pattern: str = Field(
        ..., description="String or regex pattern to find."
    )
    replacement: str = Field(
        ..., description="Replacement text (e.g. '${API_KEY}', '10.10.80.55')."
    )


class ScanRequest(BaseModel):
    """Request body for POST /scan."""
    files: Dict[str, str] = Field(
        ...,
        description=(
            "Map of filename → content to scan. "
            "All files are sent via the API body."
        ),
    )
    llm_validate: bool = Field(
        True,
        description="Whether to LLM-validate unknown findings.",
    )
    known_secrets: List[PatternReplacement] = Field(
        default_factory=list,
        description=(
            "Patterns to auto-classify as secrets (skip LLM). "
            "Each has a pattern to find and a replacement to apply."
        ),
    )
    infrastructure_patterns: List[PatternReplacement] = Field(
        default_factory=list,
        description=(
            "Infrastructure patterns to find and replace. "
            "Applied AFTER secret replacement. Not sent to gitleaks."
        ),
    )
    extra_patterns: List[PatternReplacement] = Field(
        default_factory=list,
        description=(
            "Additional detection patterns (beyond built-in 222 rules). "
            "Converted to gitleaks TOML rules. Findings go through "
            "LLM validation (if enabled)."
        ),
    )
    toml_config: Optional[str] = Field(
        None,
        description=(
            "Raw gitleaks TOML configuration (advanced). "
            "Merged with auto-generated rules from extra_patterns."
        ),
    )


class ScanResponse(BaseModel):
    """Response body for POST /scan."""
    gitleaks_exit_code: int
    total_findings: int
    true_positives: int = 0
    false_positives: int = 0
    known_secrets_matched: int = 0
    files: Dict[str, str] = Field(
        default_factory=dict,
        description="Map of filename → replaced content (modified files only).",
    )
    replacements_applied: Dict[str, str] = Field(
        default_factory=dict,
        description="Map of original value → replacement applied.",
    )
    processing_time_seconds: float = 0.0
    model: Optional[str] = None


class ReplaceRequest(BaseModel):
    """Request body for POST /replace."""
    input_path: str = Field(
        ..., description="Path to directory with files to process."
    )
    findings: List[FindingInput] = Field(
        ..., description="Validated true-positive findings."
    )
    public_output_path: Optional[str] = Field(
        None, description="Output path for public (fully sanitised) files."
    )
    private_output_path: Optional[str] = Field(
        None, description="Output path for private (secrets-only sanitised) files."
    )


class ReplaceResponse(BaseModel):
    """Response body for POST /replace."""
    files_modified: int
    total_substitutions: int
    replacement_map: Dict[str, str]
    processing_time_seconds: float


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.get("/")
async def root():
    """Service info."""
    return {
        "service": "gitleaks-validator",
        "version": "0.1.0",
        "model": detected_model,
        "llm_available": llm_client is not None,
        "known_secrets_count": len(KNOWN_SECRETS),
        "infra_patterns": infra_detector.pattern_count,
        "max_workers": MAX_WORKERS,
        "status": "ready" if validator else "initialising",
    }


@app.get("/health")
async def health():
    """Health check — verifies Docker, gitleaks, and LLM connectivity."""
    checks: Dict[str, Any] = {
        "status": "healthy",
        "docker": {"available": False},
        "gitleaks": {"available": False},
        "llm": {"available": False},
    }

    # Check Docker + gitleaks image
    docker_ok, gitleaks_ok, docker_info = check_docker(GITLEAKS_IMAGE)
    checks["docker"] = {"available": docker_ok, **docker_info.get("docker", {})}
    checks["gitleaks"] = {
        "available": gitleaks_ok, **docker_info.get("gitleaks", {})
    }
    if not docker_ok or not gitleaks_ok:
        checks["status"] = "degraded"

    # Check LLM
    if llm_client and VLLM_BASE_URL:
        try:
            detect_model(VLLM_BASE_URL, VLLM_API_KEY)
            checks["llm"] = {
                "available": True,
                "model": detected_model,
            }
        except Exception as exc:
            checks["llm"] = {
                "available": False,
                "error": str(exc),
            }
            checks["status"] = "degraded"
    else:
        checks["llm"]["error"] = "Not configured"
        checks["status"] = "degraded"

    return checks


@app.post("/validate", response_model=ValidateResponse)
async def validate_findings(request: ValidateRequest):
    """Validate gitleaks findings using LLM."""
    if not validator:
        raise HTTPException(status_code=503, detail="Validator not initialised")

    start = time.monotonic()

    # Convert input to internal types
    findings = [
        GitleaksFinding.from_dict(f.model_dump())
        for f in request.findings
    ]
    report = GitleaksReport(findings=findings)

    validation = validator.validate_report(
        report, file_contents=request.file_contents
    )

    elapsed = time.monotonic() - start
    summary = validation.to_summary()

    results = [
        ValidationResultOutput(
            file=r["file"],
            line=r["line"],
            rule_id=r["rule_id"],
            is_true_positive=r["is_true_positive"],
            confidence=r["confidence"],
            reasoning=r["reasoning"],
            skipped_as_known=r["skipped_as_known"],
        )
        for r in summary["results"]
    ]

    return ValidateResponse(
        total=summary["total"],
        true_positives=summary["true_positives"],
        false_positives=summary["false_positives"],
        known_secrets_skipped=summary["known_secrets_skipped"],
        llm_validated=summary["llm_validated"],
        results=results,
        processing_time_seconds=round(elapsed, 2),
        model=detected_model,
    )


@app.post("/scan", response_model=ScanResponse)
async def scan_directory(request: ScanRequest):
    """Scan files, validate findings, apply caller-controlled replacements.

    Files are sent in the request body as a ``files`` dict (filename → content).
    The server stages them to the shared scan volume, triggers gitleaks,
    validates findings, applies replacements, and returns modified content.

    Flow:
      1. Stage caller's files to the shared scan volume
      2. Generate TOML from ``extra_patterns`` (merged with ``toml_config``)
      3. Trigger gitleaks container (built-in 222 + custom rules)
      4. Match findings against ``known_secrets`` → auto true-positive,
         replaced with caller's specified replacement
      5. LLM-validate remaining findings (if ``llm_validate`` is true)
      6. Apply secret replacements to file content
      7. Apply ``infrastructure_patterns`` find-and-replace on top
      8. Return modified file contents in response

    Caller controls the output tier:
      - Private: send ``known_secrets`` only → secrets replaced
      - Public: send ``known_secrets`` + ``infrastructure_patterns``
        → secrets AND infrastructure replaced
    """
    if not validator:
        raise HTTPException(status_code=503, detail="Validator not initialised")

    if not GITLEAKS_SCAN_HOST_PATH or not GITLEAKS_REPORTS_HOST_PATH:
        raise HTTPException(
            status_code=503,
            detail=(
                "GITLEAKS_SCAN_HOST_PATH and GITLEAKS_REPORTS_HOST_PATH "
                "must be configured"
            ),
        )

    if not request.files:
        raise HTTPException(
            status_code=400,
            detail="No files provided. Send files as {filename: content}.",
        )

    start = time.monotonic()

    # --- 0. Stage caller's files to the shared scan volume ---
    scan_path = SCAN_PATH
    # Clear existing scan content.  ignore_errors handles rare
    # permission issues from cross-container UID mapping.
    if scan_path.exists():
        shutil.rmtree(scan_path, ignore_errors=True)
    # Recreate and ensure it's empty — if rmtree partially failed,
    # overwrite any leftover files with caller's content.
    scan_path.mkdir(parents=True, exist_ok=True)
    # Remove any stragglers that rmtree couldn't delete
    for leftover in scan_path.iterdir():
        try:
            if leftover.is_dir():
                shutil.rmtree(leftover, ignore_errors=True)
            else:
                leftover.unlink(missing_ok=True)
        except OSError:
            pass  # Best effort — gitleaks may ignore stale files

    for filename, content in request.files.items():
        # Prevent path traversal — strip ".." components and leading "/"
        parts = Path(filename).parts
        safe_parts = [p for p in parts if p not in ("..", "/", "\\")]
        safe_name = Path(*safe_parts) if safe_parts else Path(Path(filename).name)
        fpath = scan_path / safe_name
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")

    logger.info("Staged %d files from API request", len(request.files))
    # --- 1. Build gitleaks config ---
    toml_parts = []
    if request.toml_config:
        toml_parts.append(request.toml_config)
    if request.extra_patterns:
        extra_toml = generate_toml_rules(
            [(p.pattern, p.replacement) for p in request.extra_patterns]
        )
        toml_parts.append(extra_toml)

    config_name = None
    if toml_parts:
        combined_toml = "\n\n".join(toml_parts)
        deploy_config(combined_toml)
        config_name = "gitleaks.toml"

    # --- 2. Run gitleaks container ---
    gitleaks_report = run_gitleaks(
        scan_host_path=GITLEAKS_SCAN_HOST_PATH,
        reports_host_path=GITLEAKS_REPORTS_HOST_PATH,
        config_host_path=GITLEAKS_CONFIG_HOST_PATH or None,
        gitleaks_image=GITLEAKS_IMAGE,
        reports_dir=REPORTS_PATH,
        custom_config=config_name,
    )

    # --- 3. Classify findings against known_secrets ---
    # Build lookup: pattern → replacement for known secrets
    known_map = {p.pattern: p.replacement for p in request.known_secrets}
    # Build lookup: extra pattern rule IDs → replacement
    # IDs must match generate_toml_rules() output: extra-000, extra-001, ...
    extra_map = {}
    for idx, p in enumerate(request.extra_patterns):
        rule_id = f"extra-{idx:03d}"
        extra_map[rule_id] = p.replacement

    replacement_map: Dict[str, str] = {}  # original → replacement
    known_count = 0
    tp_count = 0
    fp_count = 0

    # Separate findings into known vs unknown
    unknown_findings = []
    for finding in gitleaks_report.findings:
        matched_known = False
        for pattern, repl in known_map.items():
            if pattern in finding.secret or pattern == finding.secret:
                replacement_map[finding.secret] = repl
                known_count += 1
                tp_count += 1
                matched_known = True
                break
        if not matched_known:
            unknown_findings.append(finding)

    # --- 4. LLM-validate remaining findings ---
    if request.llm_validate and unknown_findings and llm_client:
        unknown_report = GitleaksReport(findings=unknown_findings)
        # Read file contents for LLM context
        file_contents: Dict[str, str] = {}
        for finding in unknown_findings:
            fpath = scan_path / finding.file.lstrip("/")
            if fpath.exists() and finding.file not in file_contents:
                try:
                    file_contents[finding.file] = fpath.read_text(
                        encoding="utf-8"
                    )
                except (UnicodeDecodeError, OSError):
                    pass

        validation = validator.validate_report(
            unknown_report, file_contents=file_contents
        )

        for result in validation.results:
            if result.is_true_positive:
                tp_count += 1
                secret = result.finding.secret
                if secret not in replacement_map:
                    # Check if this came from an extra_pattern rule
                    rule_id = result.finding.rule_id
                    if rule_id in extra_map:
                        replacement_map[secret] = extra_map[rule_id]
                    else:
                        # Default: use ${RULE_ID} style placeholder
                        name = build_placeholder_name(rule_id, 0)
                        replacement_map[secret] = f"${{{name}}}"
            else:
                fp_count += 1
    elif unknown_findings:
        # No LLM or validation disabled — conservative: treat as true positive
        for finding in unknown_findings:
            tp_count += 1
            secret = finding.secret
            if secret not in replacement_map:
                rule_id = finding.rule_id
                if rule_id in extra_map:
                    replacement_map[secret] = extra_map[rule_id]
                else:
                    name = build_placeholder_name(rule_id, 0)
                    replacement_map[secret] = f"${{{name}}}"

    # --- 5 & 6. Apply replacements, return modified content ---
    # Build infrastructure replacement map
    infra_map = {p.pattern: p.replacement for p in request.infrastructure_patterns}

    modified_files: Dict[str, str] = {}
    all_replacements = dict(replacement_map)  # copy

    for source_file in sorted(scan_path.rglob("*")):
        if not source_file.is_file():
            continue
        try:
            content = source_file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        original = content

        # Apply secret replacements (longest first for safety)
        for secret in sorted(replacement_map, key=len, reverse=True):
            if secret in content:
                content = content.replace(secret, replacement_map[secret])

        # Apply infrastructure replacements (longest first)
        for pattern in sorted(infra_map, key=len, reverse=True):
            if pattern in content:
                content = content.replace(pattern, infra_map[pattern])
                all_replacements[pattern] = infra_map[pattern]

        if content != original:
            rel_path = str(source_file.relative_to(scan_path))
            modified_files[rel_path] = content

    elapsed = time.monotonic() - start

    return ScanResponse(
        gitleaks_exit_code=gitleaks_report.exit_code,
        total_findings=len(gitleaks_report.findings),
        true_positives=tp_count,
        false_positives=fp_count,
        known_secrets_matched=known_count,
        files=modified_files,
        replacements_applied={
            k[:20] + ("..." if len(k) > 20 else ""): v
            for k, v in all_replacements.items()
        },
        processing_time_seconds=round(elapsed, 2),
        model=detected_model,
    )


@app.post("/replace", response_model=ReplaceResponse)
async def replace_secrets(request: ReplaceRequest):
    """Replace validated secrets in files.

    Takes pre-validated findings and applies ``${PLACEHOLDER}``
    replacements, producing public and private output directories.
    """
    start = time.monotonic()

    input_path = Path(request.input_path)
    if not input_path.exists():
        raise HTTPException(
            status_code=400,
            detail=f"Input path does not exist: {request.input_path}",
        )

    # Build validation report from findings
    from validator import ValidationResult

    validation = ValidationReport(
        results=[
            ValidationResult(
                finding=GitleaksFinding.from_dict(f.model_dump()),
                is_true_positive=True,
                confidence=1.0,
                reasoning="Pre-validated",
            )
            for f in request.findings
        ]
    )

    replacement_map = replacer.build_replacement_map(validation)

    public_dir = Path(request.public_output_path) if request.public_output_path else input_path.parent / "output" / "public"
    private_dir = Path(request.private_output_path) if request.private_output_path else input_path.parent / "output" / "private"

    rep_report = replacer.replace_in_directory(
        input_dir=input_path,
        public_dir=public_dir,
        private_dir=private_dir,
        replacement_map=replacement_map,
    )

    elapsed = time.monotonic() - start

    return ReplaceResponse(
        files_modified=rep_report.files_modified_count,
        total_substitutions=rep_report.total_substitutions,
        replacement_map={
            k[:6] + "...": v for k, v in rep_report.replacement_map.items()
        },
        processing_time_seconds=round(elapsed, 2),
    )
