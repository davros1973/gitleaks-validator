# gitleaks-validator — GitHub Copilot Instructions

## Project Overview

gitleaks-validator is a Dockerised FastAPI service that wraps the gitleaks secret scanner. It receives scan requests via HTTP, triggers the gitleaks container via Docker socket, validates findings with a local LLM, and returns file contents with caller-controlled replacements applied.

The caller controls output tiers by what patterns they send per request — there is no server-side public/private logic.

## Key Rules

- **Use `python3`** not `python`.
- **British spelling** — `sanitise`, `analyse`, `colour`, etc.
- **No real infrastructure in source** — never put real IPs, hostnames, LXC IDs, or API keys in committed code. All loaded from `.env` (gitignored).
- **TDD approach** — write tests first when implementing new features.
- **Stdlib LLM client** — `llm_client.py` uses `urllib.request` only. No `requests`, no `httpx` for LLM calls.
- **No gitleaks binary** — the validator calls the gitleaks **container** via `docker run`. Docker CLI is copied from `docker:27-cli` image.
- **FastAPI + pydantic** — web framework. Use `pydantic.BaseModel` for request/response models.
- **Run tests with unittest** — `python3 -m unittest discover tests -v` (or `PYTHONPATH=. python3 -m unittest discover tests -v` from project root).

## Project Structure

```
gitleaks-validator/
├── app.py                   # FastAPI endpoints: /, /health, /scan, /validate, /replace
├── llm_client.py            # Stdlib-only LLM client (urllib.request)
├── gitleaks_parser.py       # Gitleaks JSON → GitleaksFinding/GitleaksReport
├── gitleaks_runner.py       # Docker orchestrator: docker run, stage_files, generate_toml_rules
├── validator.py             # LLM-powered finding validation + known-secret fast-path
├── replacer.py              # Secret replacement engine (build_placeholder_name, replace_in_content)
├── infrastructure.py        # Config-driven infrastructure detection (RFC 1918, hostnames, VLANs)
├── requirements.txt         # Python deps (fastapi, uvicorn, pydantic)
├── Dockerfile               # python:3.11-slim + Docker CLI from docker:27-cli
├── .env                     # Real endpoints/secrets (GITIGNORED — never commit)
├── .env.example             # Template showing variable names
├── LICENSE                  # MIT
├── .gitignore
├── .dockerignore
├── .github/
│   ├── copilot-instructions.md   # This file
│   └── agents/
│       └── validator.agent.md    # @validator agent for health/test/scan
├── tools/
│   ├── check_validator.py        # Health check + integration tests
│   └── test_documents/           # Test corpus for integration tests
│       ├── clean_doc.md          # No secrets, no infrastructure
│       ├── obvious_secret.md     # Real-looking API key
│       ├── example_secret.md     # Placeholder/example (LLM should mark false positive)
│       ├── infra_details.md      # Infrastructure values to replace
│       └── mixed.md              # Secrets + infrastructure + clean content
└── tests/
    ├── __init__.py
    ├── test_core.py              # Unit tests: parser, validator, replacer, infra, toml gen
    └── test_api.py               # FastAPI endpoint tests (mocked gitleaks)
```

## Running Tests

```bash
# Unit + API tests (fast, no Docker/LLM needed)
PYTHONPATH=. python3 -m unittest discover tests -v

# Integration tests against live service (reads endpoint from .env)
python3 tools/check_validator.py --test

# Health check only
python3 tools/check_validator.py

# Full integration test suite
python3 tools/check_validator.py --all
```

## Pattern-Driven /scan API

The `/scan` endpoint accepts three pattern lists per request:

| Field | Purpose | LLM? | Replacement source |
|-------|---------|------|--------------------|
| `known_secrets` | Values caller knows are secrets | Skipped | Caller provides |
| `infrastructure_patterns` | Find-replace for infra values | N/A | Caller provides |
| `extra_patterns` | Additional gitleaks detection rules | Yes (if enabled) | Caller provides |

### Caller Controls Output Tiers

- **Private call**: send `known_secrets` only → secrets replaced, infrastructure preserved
- **Public call**: send `known_secrets` + `infrastructure_patterns` → everything replaced

The server doesn't know about "tiers" — the caller decides what to send.

### Replacement Order

1. Gitleaks scans with built-in 222 rules + `extra_patterns` (converted to TOML)
2. Findings matched against `known_secrets` → auto true-positive, caller's replacement
3. Remaining findings LLM-validated (if `llm_validate: true`)
4. Secret replacements applied to file content (longest first)
5. `infrastructure_patterns` find-replace applied on top (longest first)
6. Modified file contents returned in response `files` dict

### Pattern Specificity

When sending patterns, **order doesn't matter in the JSON** — the replacement engine sorts by length (longest first) to prevent partial matches. Example: `10.0.0.50` is always replaced before `10.0.0.` or `10.0.`.

## Environment Variables (.env)

The `.env` file (gitignored) provides real values for the tools and integration tests:

```
GITLEAKS_VALIDATOR_URL=http://your-docker-host:8103
```

See `.env.example` for variable names. The **server container** gets its env vars from the stack's `secrets.env` (injected at deploy time). The project `.env` is only for the client-side tools.

## Deployment

Build and deploy via the gitleaks stack (paths in per-host docs, not stored here):

```bash
# From the gitleaks stack directory:
bash build.sh      # Build + push to local registry
bash deploy.sh     # Deploy to Docker host
```

Health check:

```bash
python3 tools/check_validator.py
```

## Architecture Notes

- The validator container and gitleaks container share host volumes for scan data.
- The validator triggers gitleaks via `docker run` through the mounted Docker socket.
- Files to scan are sent via the API request body (`files` field) — the shared volume is an internal implementation detail.
- The validator stages API files to `/shared/scan`, triggers gitleaks, then returns modified content.
- **Shared volume ownership**: The Docker host LXC is unprivileged — container UID 0 maps to host UID 100000. The `deploy.sh` script sets correct ownership on shared directories. If `PermissionError` occurs during scan, check directory ownership on the host.
- The gitleaks image is pinned to the local registry for stability.
- LLM calls go to vLLM (OpenAI-compatible) — secrets never leave the network.
