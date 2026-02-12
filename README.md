![vLLM LLM Backend](https://img.shields.io/badge/vLLM-LLM%20Backend-green)
![Python 3.11](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Latest-blue)
![Docker](https://img.shields.io/badge/Docker-Ready-blue)

# Gitleaks Validator

A network-accessible FastAPI wrapper around the [gitleaks](https://github.com/gitleaks/gitleaks) Docker container. Receives scan requests via HTTP, triggers the existing gitleaks container via Docker API, validates findings with a local LLM, and produces two sanitised output tiers:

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

1. **Scan** files for secrets by calling the existing gitleaks container over Docker API
2. **Validate** findings with a local LLM to filter false positives (placeholders, examples)
3. **Skip** known secrets — values you already know must be replaced, without wasting LLM calls
4. **Replace** confirmed secrets with `${PLACEHOLDER}` tokens
5. **Detect infrastructure** — IPs, hostnames, VLANs, domains, paths, MAC addresses, container IDs — via config-driven regex patterns
6. **Produce two output tiers**:
   - **Private**: Secrets replaced with `${PLACEHOLDER}` syntax, infrastructure preserved
   - **Public**: Secrets AND infrastructure replaced with `${PLACEHOLDER}` syntax

## Architecture

```
┌──────────────────────────────────────────┐
│  Caller (doc-sanitiser, scripts, etc.)   │
│  HTTP POST to http://<host>:8103/scan    │
└──────────────┬───────────────────────────┘
               │ HTTP (IP:port)
               ▼
┌──────────────────────────────────────────┐
│  Gitleaks Validator Container (port 8103)│
│  FastAPI + Docker CLI                    │
│                                          │
│  POST /scan                              │
│    1. Trigger gitleaks container (Docker) │
│    2. Parse JSON findings                │
│    3. Filter known secrets               │
│    4. LLM-validate unknowns             │
│    5. Replace secrets → both tiers       │
│    6. Detect infrastructure (regex)      │
│    7. Replace infra → public only        │
│                                          │
│  POST /validate                          │
│    • Validate pre-existing report        │
│                                          │
│  POST /replace                           │
│    • Apply replacements to files         │
│                                          │
├──────────────────────────────────────────┤
│  Docker socket: /var/run/docker.sock     │
│  Shared host volumes:                    │
│    /shared/scan    = /mnt/gitleaks/scan  │
│    /shared/reports = /mnt/gitleaks/reports│
│    /shared/config  = /mnt/gitleaks/config│
│    /shared/output/ = /mnt/gitleaks/output│
│      ├── public/                         │
│      └── private/                        │
└────────────┬──────────┬─────────────────┘
             │          │ LLM calls via HTTP
             │          ▼
             │   ┌──────────────────────┐
             │   │  vLLM Server         │
             │   │  (OpenAI-compatible) │
             │   └──────────────────────┘
             │ docker run (via socket)
             ▼
┌──────────────────────────────────────────┐
│  Gitleaks Container (existing, unchanged)│
│  ghcr.io/gitleaks/gitleaks:latest        │
│  Reads /scan, writes /reports            │
│  222 built-in rules + custom TOML        │
└──────────────────────────────────────────┘
```

## Key Features

- **Network API**: HTTP endpoints replace CLI invocation — call via IP:port from any client.
- **Docker orchestration**: Calls the existing gitleaks container via Docker socket — no gitleaks binary bundled.
- **LLM validation**: Local LLM classifies findings as true/false positives. Secrets never leave your network.
- **Known secret fast-path**: Configure known secret values that skip LLM validation entirely (faster, deterministic).
- **Conservative defaults**: Any LLM error or ambiguity → true positive (never skip a real secret).
- **Two-tier output**: Private (secrets only) and public (secrets + infrastructure) — consistently different.
- **Infrastructure detection**: Config-driven regex patterns for RFC 1918 IPs, subnets, hostnames, VLANs, domains, MAC addresses, container IDs, paths, PVE hosts.
- **Deterministic placeholders**: `${RULE_NAME}` for secrets, `${INTERNAL_IP_1}` / `${HOSTNAME_1}` for infrastructure — per-category counters ensure unique naming.
- **Robust LLM parsing**: Handles think-tags, markdown fences, preamble text in LLM responses.
- **Retry logic**: Exponential backoff for 429, flat retry for 5xx — handles vLLM under load.
- **Lightweight container**: python:3.11-slim + Docker CLI. No ML frameworks, no GPU required.
- **Stdlib LLM client**: Zero external dependencies for LLM communication (urllib only).

## API

### `GET /`

Service info and status.

### `GET /health`

Health check — verifies Docker, gitleaks image, and LLM connectivity.

### `POST /scan`

Full pipeline: trigger gitleaks container → validate → optionally replace.

```json
{
    "scan_path": "/shared/scan",
    "toml_config": null,
    "validate": true,
    "replace": false
}
```

Files must be pre-staged in the shared scan volume. The validator triggers the gitleaks container via Docker, reads the report, validates findings, and returns results.

### `POST /validate`

Validate pre-existing gitleaks findings (no gitleaks scan needed).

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
| `GITLEAKS_IMAGE` | `ghcr.io/gitleaks/gitleaks:latest` | Docker image for gitleaks container |
| `GITLEAKS_SCAN_HOST_PATH` | *(required)* | Docker host path for scan volume |
| `GITLEAKS_REPORTS_HOST_PATH` | *(required)* | Docker host path for reports volume |
| `GITLEAKS_CONFIG_HOST_PATH` | *(none)* | Docker host path for config volume |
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
- Docker (for gitleaks container orchestration)
- Access to a vLLM endpoint (optional — service runs without, using conservative defaults)

### Setup

```bash
cd gitleaks-validator

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your endpoint details

# Run locally
uvicorn app:app --host 0.0.0.0 --port 8000 --reload

# Run tests
python -m unittest discover tests -v
```

## Deployment

This container is deployed as part of the gitleaks Docker Compose stack. See the stack compose.yaml for volume mounts, Docker socket access, and secrets injection.

### Docker Socket

The validator container needs Docker socket access (`/var/run/docker.sock`) to trigger the gitleaks container. This is mounted in the compose.yaml.

### Shared Volumes

The validator and gitleaks containers share the same host directories:
- `/mnt/gitleaks/scan` — files to scan
- `/mnt/gitleaks/reports` — gitleaks JSON output
- `/mnt/gitleaks/config` — custom TOML configs

### Environment and Secrets

Secrets are managed via environment variables, injected at deploy time. The `secrets.env.template` file shows the required variables with `${PLACEHOLDER}` syntax — real values are never stored in this repository.

## Project Structure

```
gitleaks-validator/
├── app.py                  # FastAPI application and endpoints
├── llm_client.py           # Stdlib-only OpenAI-compatible LLM client
├── gitleaks_parser.py       # Gitleaks JSON report parser
├── gitleaks_runner.py       # Docker orchestrator — triggers gitleaks container
├── validator.py            # LLM-powered finding validation + known-secret fast-path
├── replacer.py             # Secret + infrastructure replacement engine
├── infrastructure.py        # Config-driven infrastructure detection + replacement
├── requirements.txt        # Python dependencies (FastAPI, uvicorn, pydantic)
├── Dockerfile              # Python 3.11-slim + Docker CLI
├── .env.example            # Example environment configuration
├── LICENSE                 # MIT License
├── .gitignore
├── .dockerignore
└── tests/
    ├── __init__.py
    ├── test_core.py         # Unit tests for parser, validator, replacer, infrastructure
    └── test_api.py          # FastAPI endpoint tests
```

## Integration

This service exposes a clean REST API that replaces direct gitleaks CLI invocation:

1. **Caller** stages files in the shared scan volume and calls `POST /scan`
2. **Validator** triggers gitleaks container via Docker, validates with LLM, detects infrastructure
3. **Caller** reads results from the API response or shared output directories

The public/private output directories provide the two-tier sanitisation model:
- **Private output** → secrets removed, infrastructure intact → downstream analysis
- **Public output** → secrets AND infrastructure removed → safe for external sharing

### Before (direct gitleaks CLI)

```bash
pct exec 841 -- docker compose -f /opt/stacks/gitleaks/compose.yaml run --rm gitleaks dir -v /scan
```

### After (HTTP API via validator)

```bash
curl -X POST http://192.168.70.171:8103/scan \
  -H 'Content-Type: application/json' \
  -d '{"validate": true, "replace": true}'
```
