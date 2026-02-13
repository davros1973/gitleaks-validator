# gitleaks-validator

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.128+-green.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Dockerised FastAPI service that wraps [gitleaks](https://github.com/gitleaks/gitleaks) for network-accessible secret scanning. The caller controls what gets replaced by sending per-request patterns — the server has no notion of "public" vs "private" output.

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

## How It Works

You POST files (as JSON text, not multipart) to `/scan` along with patterns describing what you consider secrets and infrastructure. The service:

1. Stages the files internally
2. Runs gitleaks (via Docker socket — a companion gitleaks container)
3. Matches findings against your `known_secrets` (auto true-positive, no LLM needed)
4. Optionally LLM-validates remaining findings via an OpenAI-compatible endpoint
5. Applies replacements (secrets first, then infrastructure) — longest match first
6. Returns the modified file contents in the response

You get back the same files with secrets and infrastructure replaced. The caller decides what to replace by choosing what patterns to send.

## Prerequisites

- **Docker** and **Docker Compose** on the host
- **A gitleaks image** — the official `ghcr.io/gitleaks/gitleaks:latest` or a private registry copy
- **Docker socket** — the validator container needs `/var/run/docker.sock` mounted so it can `docker run` the gitleaks container
- **(Optional) An OpenAI-compatible LLM endpoint** — for validating unknown findings. Without it, all gitleaks findings are treated as true positives. Any vLLM, Ollama, or OpenAI-compatible server works.

## Quick Start

### 1. Build the image

```bash
docker build -t gitleaks-validator:latest .
```

### 2. Create a Compose file

```yaml
# compose.yaml with made-up values
services:
  gitleaks:
    image: ghcr.io/gitleaks/gitleaks:latest
    container_name: gitleaks
    profiles: [scan]  # On-demand only — not started with docker compose up
    volumes:
      - scan-data:/scan:ro
      - reports:/reports
    entrypoint: ["gitleaks"]

  validator:
    image: gitleaks-validator:latest
    container_name: gitleaks-validator
    restart: unless-stopped
    ports:
      - "8209:8000"
    environment:
      # --- Required: host paths for Docker volume mounts ---
      # These are the HOST-SIDE paths that get passed to `docker run`
      # when launching the gitleaks container. They must match the
      # volume mounts below.
      GITLEAKS_SCAN_HOST_PATH: /path/to/shared/scan
      GITLEAKS_REPORTS_HOST_PATH: /path/to/shared/reports

      # --- Required: gitleaks image name ---
      GITLEAKS_IMAGE: ghcr.io/gitleaks/gitleaks:latest

      # --- Optional: LLM for validating unknown findings ---
      # Without these, all findings default to true positive.
      # VLLM_PRIMARY_BASE_URL: http://your-llm-host:8000/v1
      # VLLM_PRIMARY_API_KEY: your-api-key
      # LLM_MODEL: auto  # or a specific model name

      # --- Optional: gitleaks config path ---
      # GITLEAKS_CONFIG_HOST_PATH: /path/to/shared/config

      # --- Optional: tuning ---
      # MAX_WORKERS: 4        # Max concurrent LLM validation calls
      # LOG_LEVEL: INFO
    volumes:
      # Docker socket — required for triggering gitleaks container
      - /var/run/docker.sock:/var/run/docker.sock
      # Shared volumes — must match GITLEAKS_*_HOST_PATH above
      - /path/to/shared/scan:/shared/scan
      - /path/to/shared/reports:/shared/reports
      # Optional: custom gitleaks TOML rules
      # - /path/to/shared/config:/shared/config
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 15s

volumes:
  scan-data:
  reports:
```

### 3. Start the service

```bash
docker compose up -d validator
```

### 4. Test it

```bash
# Health check
curl http://localhost:8103/health

# Scan some files
curl -X POST http://localhost:8103/scan \
  -H "Content-Type: application/json" \
  -d '{
    "files": {
      "config.yaml": "api_key: sk-proj-abc123xyz\ndb_host: 10.0.0.50\n"
    },
    "known_secrets": [
      {"pattern": "sk-proj-abc123xyz", "replacement": "${API_KEY}"}
    ],
    "infrastructure_patterns": [
      {"pattern": "10.0.0.50", "replacement": "${DB_HOST}"}
    ]
  }'
```

### Volume Permissions

The validator container writes files to the shared scan volume. If you run the validator in an unprivileged container or with user namespacing, the shared volume directories must be writable by the container's mapped UID. Symptoms of a permissions problem: HTTP 500 with `PermissionError` in the container logs.

Fix by ensuring the shared directories are owned by the UID your container runs as:

```bash
# Check what UID the container uses
docker exec gitleaks-validator id

# Set ownership on the host-side shared directories
chown -R <uid>:<gid> /path/to/shared/scan /path/to/shared/reports
```

## Sending Files

Files are sent as JSON string values — `{"filename": "file content"}`. Your JSON library handles all escaping automatically (`json.dumps` in Python, `JSON.stringify` in JS, etc.). No manual escaping is needed.

### Supported File Types

Any **text** file works: Markdown, YAML, JSON, Python, shell scripts, TOML, `.env` files, XML, HTML, config files, etc. The content is serialised as a JSON string, written to disk as UTF-8, then gitleaks scans it normally.

JSON files work fine — your JSON content gets embedded as an escaped string value inside the request JSON. The server deserialises it back to the original content before scanning.

### Caller Example

```python
import json
import urllib.request

# Read files as text — your JSON library handles escaping
files = {}
for path in paths_to_scan:
    files[path.name] = path.read_text(encoding="utf-8")

payload = {
    "files": files,
    "known_secrets": [
        {"pattern": "sk-proj-abc123", "replacement": "${API_KEY}"},
    ],
    "infrastructure_patterns": [
        {"pattern": "10.0.0.50", "replacement": "${DB_HOST}"},
    ],
}

req = urllib.request.Request(
    "http://your-host:8209/scan",
    data=json.dumps(payload).encode(),  # escaping is automatic
    headers={"Content-Type": "application/json"},
    method="POST",
)
resp = urllib.request.urlopen(req)
result = json.loads(resp.read())

# result["files"] contains the modified file contents
for filename, content in result["files"].items():
    Path(filename).write_text(content, encoding="utf-8")
```

### Limitations

- **Text files only** — binary files (images, PDFs, compiled code) cannot be sent as JSON strings. No base64 support.
- **UTF-8 encoding** — files must be valid UTF-8. Other encodings (Latin-1, Windows-1252, Shift-JIS) will cause errors when the server writes them to disk.
- **No null bytes** — JSON strings cannot contain `\0`. This is rarely an issue with text files.
- **Request size** — no explicit limit is configured, but the entire request body is held in memory. A few hundred files totalling a few MB is fine. Sending hundreds of megabytes as JSON strings is not recommended.
- **Flat or shallow structure** — filenames can include subdirectory paths (e.g. `"src/config.yaml"`), but path traversal components (`..`) are stripped for security.

## Architecture

```
┌────────────────────────────────────────────────────┐
│  Caller (doc-sanitiser, CI, etc.)                  │
│  Sends: known_secrets, infrastructure_patterns,    │
│         extra_patterns, file contents              │
└──────────────────────┬─────────────────────────────┘
                       │ POST /scan
                       ▼
┌────────────────────────────────────────────────────┐
│  gitleaks-validator container  (port 8103)         │
│  FastAPI + Docker CLI                              │
│                                                    │
│  1. Accept files from API request body             │
│  2. Stage to shared scan volume (internal)         │
│  3. Convert extra_patterns → gitleaks TOML rules   │
│  4. docker run gitleaks (via Docker socket)        │
│  5. Match findings against known_secrets           │
│  6. LLM-validate remaining findings (optional)     │
│  7. Apply secret replacements (longest first)      │
│  8. Apply infrastructure_patterns (longest first)  │
│  9. Return modified file contents                  │
└──────────────────────┬─────────────────────────────┘
                       │ docker run
                       ▼
┌────────────────────────────────────────────────────┐
│  gitleaks container                                │
│  222 built-in rules + caller's extra_patterns      │
└────────────────────────────────────────────────────┘
```

**Why Docker socket?** The validator doesn't bundle gitleaks — it calls a companion gitleaks container via `docker run`. This means gitleaks updates are independent of validator updates, and you can pin whichever gitleaks version you want.

## Pattern-Driven API

### POST /scan

The core endpoint. Accepts file contents and three pattern lists:

| Field | Type | Purpose | LLM? |
|-------|------|---------|------|
| `files` | `{filename: content}` | **Required.** Map of filename → content to scan. Sent in the request body. | — |
| `known_secrets` | `[{pattern, replacement}]` | Values the caller knows are secrets — auto true-positive | Skipped |
| `infrastructure_patterns` | `[{pattern, replacement}]` | Find-replace for infrastructure values (IPs, hostnames, etc.) | N/A |
| `extra_patterns` | `[{pattern, replacement}]` | Additional gitleaks detection rules beyond the built-in 222 | Yes (if enabled) |
| `llm_validate` | `bool` | Whether to LLM-validate unknown findings (default: `true`) | — |
| `toml_config` | `str` | Raw gitleaks TOML config (advanced, merged with extra_patterns) | — |

### Replacement Ordering

1. Gitleaks scans with 222 built-in rules + `extra_patterns` (converted to TOML)
2. Findings matched against `known_secrets` → auto true-positive, caller's replacement used
3. Remaining findings LLM-validated (if `llm_validate: true`)
4. Secret replacements applied to file content (**longest match first**)
5. `infrastructure_patterns` applied on top (**longest match first**)
6. Modified file contents returned in response `files` dict

Longest-first ordering prevents partial matches — `10.0.0.50` is always replaced before `10.0.0.` regardless of JSON order.

### Two-Tier Usage

The caller controls output tiers by what patterns it sends:

```bash
# Private tier — secrets replaced, infrastructure preserved (made up values)
curl -X POST http://host:8209/scan \
  -H "Content-Type: application/json" \
  -d '{
    "files": {
      "config.yaml": "api_key: sk-proj-abc123xyz\nhost: 10.0.0.50\n"
    },
    "known_secrets": [
      {"pattern": "sk-proj-abc123xyz", "replacement": "${API_KEY}"}
    ],
    "llm_validate": true
  }'

# Public tier — secrets AND infrastructure replaced
curl -X POST http://host:8209/scan \
  -H "Content-Type: application/json" \
  -d '{
    "files": {
      "config.yaml": "api_key: sk-proj-abc123xyz\nhost: 10.0.0.50\n"
    },
    "known_secrets": [
      {"pattern": "sk-proj-abc123xyz", "replacement": "${API_KEY}"}
    ],
    "infrastructure_patterns": [
      {"pattern": "10.0.0.50", "replacement": "10.10.80.55"},
      {"pattern": "lab.internal", "replacement": "example.internal"}
    ],
    "llm_validate": true
  }'
```

### Response

```json
{
  "gitleaks_exit_code": 1,
  "total_findings": 3,
  "true_positives": 2,
  "false_positives": 1,
  "known_secrets_matched": 1,
  "files": {
    "config.yaml": "modified content with replacements applied..."
  },
  "replacements_applied": {
    "sk-proj-abc123xyz": "${API_KEY}",
    "10.0.0.50": "10.10.80.55"
  },
  "processing_time_seconds": 1.23,
  "model": "your-model-name"
}
```

### Other Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/` | Service info (version, model, endpoints) |
| `GET` | `/health` | Health check (Docker socket, gitleaks image, LLM) |
| `POST` | `/validate` | Validate pre-existing gitleaks findings via LLM |
| `POST` | `/replace` | Replace validated secrets in files (legacy) |

## Client Configuration

The project `.env` (gitignored) configures the client-side tools and integration tests:

```bash
GITLEAKS_VALIDATOR_URL=http://your-docker-host:8209
```

See [.env.example](.env.example) for the template.

## Server Environment Variables

These are set on the **validator container** (via `docker compose` environment or env_file):

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `GITLEAKS_SCAN_HOST_PATH` | **Yes** | — | Host-side path to the shared scan directory |
| `GITLEAKS_REPORTS_HOST_PATH` | **Yes** | — | Host-side path to the shared reports directory |
| `GITLEAKS_IMAGE` | **Yes** | `ghcr.io/gitleaks/gitleaks:latest` | Gitleaks container image to use |
| `VLLM_PRIMARY_BASE_URL` | No | — | OpenAI-compatible LLM endpoint (e.g. `http://host:8000/v1`) |
| `VLLM_PRIMARY_API_KEY` | No | — | API key for the LLM endpoint |
| `LLM_MODEL` | No | `auto` | Model name (or `auto` to detect from endpoint) |
| `GITLEAKS_CONFIG_HOST_PATH` | No | — | Host-side path for custom gitleaks TOML configs |
| `KNOWN_SECRETS` | No | — | Comma-separated secret values to auto-classify server-side |
| `MAX_WORKERS` | No | `4` | Max concurrent LLM validation calls |
| `LOG_LEVEL` | No | `INFO` | Logging level |

Without the LLM variables, the service still works — it just treats all gitleaks findings as true positives and applies replacements for any `known_secrets` you send per-request.

## Running Tests

```bash
cd /path/to/gitleaks-validator

# Unit + API tests (fast, no Docker/LLM needed)
PYTHONPATH=. python3 -m unittest discover tests -v

# Integration tests against live service (requires .env with endpoint URL)
python3 tools/check_validator.py --test

# Health check only
python3 tools/check_validator.py

# Full suite (health + integration)
python3 tools/check_validator.py --all
```

## Tooling

| Tool | Purpose |
|------|---------|
| `tools/check_validator.py` | Health check + integration tests |
| `tools/test_documents/` | Test corpus (clean, secrets, infra, mixed) |
| `@validator` agent | VS Code Copilot agent for health/test/scan |

## Project Structure

```
gitleaks-validator/
├── app.py                        # FastAPI endpoints
├── llm_client.py                 # Stdlib-only LLM client
├── gitleaks_parser.py            # Gitleaks JSON parser
├── gitleaks_runner.py            # Docker orchestrator
├── validator.py                  # LLM validation + known-secret fast-path
├── replacer.py                   # Secret replacement engine
├── infrastructure.py             # Infrastructure detection
├── requirements.txt              # Python deps
├── Dockerfile                    # python:3.11-slim + Docker CLI
├── .env.example                  # Client config template
├── .github/
│   ├── copilot-instructions.md   # Project rules and conventions
│   └── agents/
│       └── validator.agent.md    # @validator Copilot agent
├── tools/
│   ├── check_validator.py        # Health check + integration tests
│   └── test_documents/           # Test corpus
├── tests/
│   ├── test_core.py              # Unit tests (87 tests)
│   └── test_api.py               # FastAPI endpoint tests (8 tests)
└── LICENSE
```

## Ecosystem

This service is part of the [xarta](https://github.com/xarta) document analysis ecosystem — a set of Dockerised microservices built for a nested Proxmox homelab running local AI inference on an RTX 5090 and RTX 4000 Blackwell.

The project grew out of a practical need: AI-generated infrastructure code (Proxmox, LXC, Docker configs) is full of secrets and environment-specific details that make it unsafe to share and hard to reuse. These services clean, chunk, embed, and ingest that code into a vector database so AI agents can query it efficiently — and so sanitised versions can be published to GitHub.

All services delegate compute-heavy work (LLM chat, embeddings, reranking) to shared vLLM endpoints via OpenAI-compatible APIs, taking advantage of batched and parallel GPU operations rather than bundling models locally.

This is a work in progress, decomposing the original project that became too monolithic and difficult to develop into more manageable components.  The original project had many incomplete features that were proving difficult to implement with generative AI without impacting other features and so even when all components are migrated there will still be some development to do before the features originally envisaged are complete.

| Repository | Description |
|---|---|
| [Normalized-Semantic-Chunker](https://github.com/xarta/Normalized-Semantic-Chunker) | Embedding-based semantic text chunking with statistical token-size control. Lightweight fork — delegates embeddings to a remote vLLM endpoint. |
| [Agentic-Chunker](https://github.com/xarta/Agentic-Chunker) | LLM-driven proposition chunking — uses chat completions to semantically group content. Fork replacing Google Gemini with local vLLM. |
| [gitleaks-validator](https://github.com/xarta/gitleaks-validator) | Dockerised gitleaks wrapper — pattern-driven secret scanning and replacement via REST API. |
| [knowledge-service](https://github.com/xarta/knowledge-service) | Document ingestion into SeekDB (vector database) with RAG query interface. Composes chunking + embedding services. |
| [content-analyser](https://github.com/xarta/content-analyser) | Duplication detection and contradiction analysis across document sets. Composes chunking, embedding, and LLM services. |
| [file-service](https://github.com/xarta/file-service) | File operations REST API — read, write, archive, copy, move. Safety-constrained path access for containerised pipeline services. |
| [sanitiser-dashboard](https://github.com/xarta/sanitiser-dashboard) | Pipeline dashboard UI and logging API — receives structured events, timing, and request logs from pipeline services. |

## Licence

Released under the [MIT License](LICENSE).

This project was generated with AI assistance — see the
[AI-Generated Content Notice](#️-ai-generated-content-notice) above.
