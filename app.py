"""
Gitleaks Validator — FastAPI service.

Provides a REST API for LLM-powered gitleaks secret validation and
replacement. Runs alongside a standard gitleaks container and uses
shared Docker volumes for file exchange.

Endpoints:
  GET  /          — service info
  GET  /health    — health check (LLM + gitleaks connectivity)
  POST /scan      — scan files for secrets (gitleaks + LLM validation)
  POST /validate  — validate a pre-existing gitleaks JSON report
  POST /replace   — replace validated secrets in files

Environment variables:
  VLLM_PRIMARY_BASE_URL  — vLLM OpenAI-compatible base URL
  VLLM_PRIMARY_API_KEY   — vLLM Bearer token
  LLM_MODEL              — model name (default: auto-detect)
  KNOWN_SECRETS          — comma-separated known secret values
  GITLEAKS_COMMAND        — command to invoke gitleaks (default: gitleaks)
  MAX_WORKERS            — max concurrent LLM calls (default: 4)
  LOG_LEVEL              — logging level (default: INFO)
"""

import json
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from gitleaks_parser import GitleaksFinding, GitleaksReport, parse_gitleaks_json
from gitleaks_runner import (
    REPORTS_PATH,
    SCAN_PATH,
    deploy_config,
    run_gitleaks,
    stage_files,
)
from llm_client import LLMClient, detect_model
from infrastructure import InfrastructureConfig, InfrastructureDetector
from replacer import ReplacementReport, SecretReplacer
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
GITLEAKS_COMMAND = os.environ.get("GITLEAKS_COMMAND", "gitleaks")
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
        "LLM-powered gitleaks finding validation and replacement. "
        "Produces two output tiers: private (secrets replaced, "
        "infrastructure preserved) and public (secrets + infrastructure "
        "replaced). Runs alongside gitleaks, validates findings with a "
        "local LLM, and produces sanitised file outputs."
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


class ScanRequest(BaseModel):
    """Request body for POST /scan."""
    scan_path: str = Field(
        ..., description="Path to directory to scan (inside shared volume)."
    )
    toml_config: Optional[str] = Field(
        None, description="Custom gitleaks TOML configuration content."
    )
    validate: bool = Field(
        True, description="Whether to LLM-validate findings after scanning."
    )
    replace: bool = Field(
        False, description="Whether to replace secrets after validation."
    )


class ScanResponse(BaseModel):
    """Response body for POST /scan."""
    gitleaks_exit_code: int
    total_findings: int
    validation: Optional[Dict[str, Any]] = None
    replacement: Optional[Dict[str, Any]] = None
    processing_time_seconds: float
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
    """Health check — verifies LLM and gitleaks connectivity."""
    checks: Dict[str, Any] = {
        "status": "healthy",
        "llm": {"available": False},
        "gitleaks": {"available": False},
    }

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

    # Check gitleaks
    try:
        from gitleaks_runner import SCAN_PATH
        # Simple check: can we find the gitleaks binary/command?
        import subprocess
        result = subprocess.run(
            GITLEAKS_COMMAND.split() + ["version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            checks["gitleaks"] = {
                "available": True,
                "version": result.stdout.strip(),
            }
        else:
            checks["gitleaks"]["error"] = result.stderr.strip()
            checks["status"] = "degraded"
    except Exception as exc:
        checks["gitleaks"]["error"] = str(exc)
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
    """Full pipeline: scan → validate → optionally replace.

    The scan path must be accessible from the container (typically
    via the shared volume mount).
    """
    if not validator:
        raise HTTPException(status_code=503, detail="Validator not initialised")

    start = time.monotonic()
    scan_path = Path(request.scan_path)

    if not scan_path.exists():
        raise HTTPException(
            status_code=400,
            detail=f"Scan path does not exist: {request.scan_path}",
        )

    # Deploy custom config if provided
    config_file = None
    if request.toml_config:
        config_file = deploy_config(request.toml_config)

    # Run gitleaks
    gitleaks_report = run_gitleaks(
        scan_dir=scan_path,
        config_file=config_file,
        gitleaks_command=GITLEAKS_COMMAND,
    )

    response_data: Dict[str, Any] = {
        "gitleaks_exit_code": gitleaks_report.exit_code,
        "total_findings": len(gitleaks_report.findings),
        "validation": None,
        "replacement": None,
        "processing_time_seconds": 0.0,
        "model": detected_model,
    }

    # Validate if requested
    if request.validate and gitleaks_report.findings:
        # Read file contents for context
        file_contents: Dict[str, str] = {}
        for finding in gitleaks_report.findings:
            fpath = scan_path / finding.file.lstrip("/")
            if fpath.exists() and finding.file not in file_contents:
                try:
                    file_contents[finding.file] = fpath.read_text(
                        encoding="utf-8"
                    )
                except (UnicodeDecodeError, OSError):
                    pass

        validation = validator.validate_report(
            gitleaks_report, file_contents=file_contents
        )
        response_data["validation"] = validation.to_summary()

        # Replace if requested
        if request.replace:
            replacement_map = replacer.build_replacement_map(validation)
            if replacement_map:
                public_dir = scan_path.parent / "output" / "public"
                private_dir = scan_path.parent / "output" / "private"

                rep_report = replacer.replace_in_directory(
                    input_dir=scan_path,
                    public_dir=public_dir,
                    private_dir=private_dir,
                    replacement_map=replacement_map,
                )
                response_data["replacement"] = rep_report.to_summary()

    elapsed = time.monotonic() - start
    response_data["processing_time_seconds"] = round(elapsed, 2)

    return ScanResponse(**response_data)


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
