![vLLM LLM Backend](https://img.shields.io/badge/vLLM-LLM%20Backend-green)
![Python 3.11](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Latest-blue)
![Docker](https://img.shields.io/badge/Docker-Ready-blue)
![Gitleaks](https://img.shields.io/badge/Gitleaks-Integrated-orange)

# Gitleaks Validator

A lightweight FastAPI service that wraps [gitleaks](https://github.com/gitleaks/gitleaks) with LLM-powered validation and config-driven infrastructure detection. Runs as a Docker container, validates findings using a local LLM (via OpenAI-compatible API), and produces two sanitised output tiers:

- **Private**: Secrets replaced, infrastructure preserved — for internal downstream processing.
- **Public**: Secrets AND infrastructure replaced — safe for external sharing.

## ⚠️ AI-Generated Content Notice

This project was **generated with AI assistance** and should be treated accordingly:

- **Not production-ready**: Created for a specific homelab environment.
- **May contain bugs**: AI-generated code can have subtle issues.
- **Author's Python experience**: The author is not an experienced Python programmer.

### AI Tools Used

- GitHub Copilot (Claude models)
- Local vLLM instances for validation

### Licensing Note

Released under the **MIT License**. Given the AI-generated nature:
- The author makes no claims about originality
- Use at your own risk
- If you discover any copyright concerns, please open an issue

---

## What It Does

You have documentation or configuration files that may contain secrets (API keys, tokens, passwords) and infrastructure details (IPs, hostnames, VLANs). You want to:

1. **Detect** secrets using gitleaks (222 built-in rules + custom TOML configs)
2. **Validate** findings with a local LLM to filter false positives (placeholders, examples)
3. **Skip** known secrets — values you already know must be replaced, without wasting LLM calls
4. **Replace** confirmed secrets with `${PLACEHOLDER}` tokens
5. **Detect infrastructure** — IPs, hostnames, VLANs, domains, paths, MAC addresses, container IDs — via config-driven regex patterns
6. **Produce two output tiers**:
   - **Private**: Secrets replaced with `${PLACEHOLDER}` syntax, infrastructure preserved — for internal downstream processing (deduplication, contradiction detection, RAG ingestion)
   - **Public**: Secrets AND infrastructure replaced with `${PLACEHOLDER}` syntax — safe for external sharing

This service handles the **secret detection, validation, replacement, and infrastructure sanitisation** concern as a clean, self-contained API.

## Architecture

```
┌─────────────────────────────────────┐
│  Gitleaks Validator Container       │
│  (FastAPI + gitleaks binary)        │
│                                     │
│  POST /scan                         │
│    1. Stage files → gitleaks scan   │
│    2. Parse JSON findings           │
│    3. Filter known secrets          │
│    4. LLM-validate unknowns        │
│    5. Replace secrets → both tiers  │
│    6. Detect infrastructure (regex) │
│    7. Replace infra → public only   │
│                                     │
│  POST /validate                     │
│    • Validate pre-existing report   │
│                                     │
│  POST /replace                      │
│    • Apply replacements to files    │
│                                     │
├─────────────────────────────────────┤
│  Shared volumes:                    │
│    /shared/scan     ← input files   │
│    /shared/reports  ← gitleaks JSON │
│    /shared/config   ← custom TOML   │
│    /shared/output/  ← sanitised     │
│      ├── public/   (secrets + infra)│
│      └── private/  (secrets only)   │
└────────────┬────────────────────────┘
             │ LLM calls via HTTP
             ▼
┌─────────────────────────────────────┐
│  vLLM Server (OpenAI-compatible)    │
│  Local network — secrets never      │
│  leave your infrastructure          │
└─────────────────────────────────────┘
```

## Key Features

- **Gitleaks integration**: Bundles gitleaks binary — no separate container needed for scanning.
- **LLM validation**: Local LLM classifies findings as true/false positives. Secrets never leave your network.
- **Known secret fast-path**: Configure known secret values that skip LLM validation entirely (faster, deterministic).
- **Conservative defaults**: Any LLM error or ambiguity → true positive (never skip a real secret).
- **Two-tier output**: Private (secrets only) and public (secrets + infrastructure) — consistently different.
- **Infrastructure detection**: Config-driven regex patterns for RFC 1918 IPs, subnets, hostnames, VLANs, domains, MAC addresses, container IDs, paths, PVE hosts.
- **Deterministic placeholders**: `${RULE_NAME}` for secrets, `${INTERNAL_IP_1}` / `${HOSTNAME_1}` for infrastructure — per-category counters ensure unique naming.
- **Custom TOML support**: Pass gitleaks configuration via API request.
- **Robust LLM parsing**: Handles think-tags, markdown fences, preamble text in LLM responses.
- **Retry logic**: Exponential backoff for 429, flat retry for 5xx — handles vLLM under load.
- **Lightweight container**: python:3.11-slim + gitleaks binary. No ML frameworks, no GPU required.
- **Stdlib LLM client**: Zero external dependencies for LLM communication (urllib only).

## API

### `GET /`

Service info and status.

### `GET /health`

Health check — verifies LLM and gitleaks connectivity.

### `POST /scan`

Full pipeline: stage files → gitleaks scan → validate → optionally replace.

```json
{
    "scan_path": "/shared/scan",
    "toml_config": null,
    "validate": true,
    "replace": false
}
```

### `POST /validate`

Validate pre-existing gitleaks findings.

```json
{
    "findings": [
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "File": "config.yaml",
            "StartLine": 10,
            "Match": "api_key = sk-1234567890",
            "Secret": "sk-1234567890",
            "Entropy": 3.5
        }
    ],
    "file_contents": {
        "config.yaml": "line1\nline2\n..."
    }
}
```

### `POST /replace`

Apply replacements to files from pre-validated findings.

```json
{
    "input_path": "/shared/scan",
    "findings": [...],
    "public_output_path": "/shared/output/public",
    "private_output_path": "/shared/output/private"
}
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `VLLM_PRIMARY_BASE_URL` | *(none)* | vLLM OpenAI-compatible base URL (e.g. `http://host:8000/v1`) |
| `VLLM_PRIMARY_API_KEY` | *(none)* | vLLM Bearer token |
| `LLM_MODEL` | `auto` | Model name or `auto` to detect from vLLM `/v1/models` |
| `KNOWN_SECRETS` | *(none)* | Comma-separated known secret values (skip LLM) |
| `GITLEAKS_COMMAND` | `gitleaks` | Command to invoke gitleaks |
| `MAX_WORKERS` | `4` | Max concurrent LLM validation calls |
| `LOG_LEVEL` | `INFO` | Logging level |
| `INTERNAL_SUBNETS` | *(none)* | Comma-separated CIDR subnets for high-confidence IP detection |
| `KNOWN_HOSTNAMES` | *(none)* | Comma-separated hostnames to detect |
| `INTERNAL_DOMAINS` | *(none)* | Comma-separated internal domains to detect |
| `VLAN_IDS` | *(none)* | Comma-separated VLAN IDs to detect |
| `INTERNAL_PATHS` | *(none)* | Comma-separated path prefixes to detect |

**Note**: RFC 1918 IPs (10.x, 172.16-31.x, 192.168.x), MAC addresses, SSH paths, PVE hosts, and LXC container IDs are always detected by generic patterns, even without explicit configuration. The config-driven patterns provide higher confidence scoring for your specific infrastructure.

## Local Development

### Prerequisites

- Python 3.11+
- gitleaks binary on PATH (optional — needed for actual scanning)
- Access to a vLLM endpoint (optional — service runs without, using conservative defaults)

### Setup

```bash
# Clone
git clone https://github.com/xarta/gitleaks-validator.git
cd gitleaks-validator

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your endpoint details

# Run locally
uvicorn app:app --host 0.0.0.0 --port 8000 --reload

# Run tests
python -m pytest tests/ -v
# or
python -m unittest discover tests -v
```

### Docker Build

```bash
docker build -t gitleaks-validator .
docker run -p 8103:8000 \
    -e VLLM_PRIMARY_BASE_URL=http://your-vllm:8000/v1 \
    -e VLLM_PRIMARY_API_KEY=your-key \
    gitleaks-validator
```

## Deployment

This container is designed to be deployed as part of a Docker Compose stack. See the deployment documentation in your infrastructure repository for stack configuration, secrets injection, and registry details.

### Environment and Secrets

Secrets are managed via environment variables, injected at deploy time. The `secrets.env.template` file shows the required variables with `${PLACEHOLDER}` syntax — real values are never stored in this repository.

## Project Structure

```
gitleaks-validator/
├── app.py                  # FastAPI application and endpoints
├── llm_client.py           # Stdlib-only OpenAI-compatible LLM client
├── gitleaks_parser.py       # Gitleaks JSON report parser
├── gitleaks_runner.py       # Gitleaks orchestration (staging, running, parsing)
├── validator.py            # LLM-powered finding validation + known-secret fast-path
├── replacer.py             # Secret + infrastructure replacement engine
├── infrastructure.py        # Config-driven infrastructure detection + replacement
├── requirements.txt        # Python dependencies (FastAPI, uvicorn, pydantic)
├── Dockerfile              # Multi-stage build with gitleaks binary
├── .env.example            # Example environment configuration
├── secrets.env.template    # Secrets placeholder template for deployment
├── LICENSE                 # MIT License
├── .gitignore
├── .dockerignore
└── tests/
    ├── __init__.py
    ├── test_core.py         # Unit tests for parser, validator, replacer, infrastructure
    └── test_api.py          # FastAPI endpoint tests
```

## Integration

This service exposes a clean REST API that can be consumed by any pipeline tool. The intended integration pattern:

1. **Caller** stages files and calls `POST /scan` or sends findings to `POST /validate`
2. **This service** runs gitleaks, validates with LLM, detects infrastructure, and returns structured results
3. **Caller** uses the output directories for downstream processing (deduplication, RAG ingestion, etc.)

The public/private output directories provide the two-tier sanitisation model:
- **Private output** → secrets removed, infrastructure intact → downstream analysis (deduplication, contradiction detection, knowledge ingestion)
- **Public output** → secrets AND infrastructure removed → safe for external sharing, public repositories, documentation sites

## Comparison with Inline Gitleaks

| Feature | Inline (e.g. in doc-sanitiser) | This Service |
|---------|-------------------------------|--------------|
| Gitleaks execution | Via Docker or binary | Built-in binary |
| LLM validation | Embedded in pipeline | Standalone API |
| Known secret handling | Not implemented | Auto-classify, skip LLM |
| Output tiers | Coupled to pipeline stages | Clean public/private API |
| Infrastructure | Separate pipeline stage | Built-in (config-driven) |
| Reusability | Tied to one project | Any consumer via REST |
| Testing | Part of larger test suite | Independent test suite |
