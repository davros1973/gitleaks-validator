---
description: Test and interact with the gitleaks-validator service — health checks, scan requests, integration tests, and troubleshooting
name: Validator
tools: ['execute/runInTerminal', 'read/terminalLastCommand']
---

# Gitleaks Validator Agent

Interact with the gitleaks-validator service. This Dockerised FastAPI service wraps the gitleaks secret scanner, validates findings with a local LLM, and returns file contents with caller-controlled replacements applied.

The endpoint URL is configured in `.env` (see `.env.example` for the variable name). No infrastructure details are hardcoded.

## Health Check

Run from the gitleaks-validator project root:

    python3 tools/check_validator.py

Expected output when healthy:

    Gitleaks Validator Health Check
    ========================================

      [OK]     Service         gitleaks-validator v0.1.0       [Xms]
      [OK]     Docker          v28.x.x available               [Xms]
      [OK]     Gitleaks        image available                  [Xms]
      [OK]     LLM             model-name                       [Xms]

      4 up, 0 down
      Overall: HEALTHY

### JSON output

    python3 tools/check_validator.py --json

## Integration Tests

### Run all integration tests

    python3 tools/check_validator.py --test

This sends test documents (from `tools/test_documents/`) through the `/scan` endpoint with various pattern configurations and verifies:

- **Known secrets** are replaced with caller-specified values
- **Infrastructure patterns** are applied after secrets (specific before general — longest first)
- **Replacement ordering** prevents partial matches (e.g. `10.0.0.50` before `10.0.0.`)
- **LLM validation** correctly identifies obvious false positives (placeholder/example values)
- **Clean documents** pass through with no modifications
- **Mixed content** has secrets replaced and infrastructure handled correctly
- **Two-tier output** works: private (secrets only) vs public (secrets + infrastructure)

### Run everything (health + tests)

    python3 tools/check_validator.py --all

## API Quick Reference

### POST /scan — Full pipeline

```json
{
    "files": {
        "config.yaml": "api_key: secret-value\nhost: 10.0.0.50\n",
        "notes.md": "# Setup\nServer at pve999.local\n"
    },
    "llm_validate": true,
    "known_secrets": [
        {"pattern": "secret-value", "replacement": "${API_KEY}"}
    ],
    "infrastructure_patterns": [
        {"pattern": "10.0.0.50", "replacement": "10.10.80.55"}
    ],
    "extra_patterns": [
        {"pattern": "pve\\d{3}", "replacement": "${PVE_HOST}"}
    ]
}
```

**The `files` field is required** — all files are sent as `{filename: content}` in the request body.

**Caller controls tiers:**
- Private: send `known_secrets` only → secrets replaced, infra preserved
- Public: send `known_secrets` + `infrastructure_patterns` → everything replaced

### POST /validate — Validate existing findings

```json
{
    "findings": [{"RuleID": "generic-api-key", "Secret": "sk-123", "File": "f.txt", "StartLine": 1}],
    "file_contents": {"f.txt": "content..."}
}
```

### GET /health — Service health

Returns Docker, gitleaks image, and LLM status.

## Troubleshooting

### Service not responding

1. Check health: `python3 tools/check_validator.py`
2. Check container status on the Docker host: `docker ps --filter name=gitleaks-validator`
3. Check logs on the Docker host: `docker logs gitleaks-validator --tail 50`
4. Force restart on the Docker host: `cd /opt/stacks/gitleaks && docker compose up -d --force-recreate validator`

### Rebuild and redeploy

Use the build and deploy scripts from the gitleaks stack directory (paths in per-host docs):

```bash
bash build.sh    # Build + push to local registry
bash deploy.sh   # Deploy to Docker host
```

### LLM not available

Check that the vLLM instance is running and the model is loaded. The validator reads `VLLM_PRIMARY_BASE_URL` and `VLLM_PRIMARY_API_KEY` from its container environment (injected by deploy.sh from secrets.env).

### Gitleaks image not found

The image is pinned to the local registry. Check on the Docker host:

```bash
docker image ls | grep gitleaks
```

If missing, re-pull from the local registry (URL in per-host docs).
