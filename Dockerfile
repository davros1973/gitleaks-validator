# Gitleaks Validator — network wrapper around the gitleaks container.
# This container does NOT bundle gitleaks. It calls the companion
# gitleaks container via Docker API (mounted socket) and validates
# findings with a local LLM.
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

# Docker CLI — for triggering the companion gitleaks container.
# Copied from the official Docker image (just the binary, ~50MB).
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app.py .
COPY llm_client.py .
COPY gitleaks_parser.py .
COPY gitleaks_runner.py .
COPY validator.py .
COPY replacer.py .
COPY infrastructure.py .

RUN mkdir -p /app/logs

# Shared directories — mounted as host volumes at deploy time
# so gitleaks and validator share the same scan/reports directories.
RUN mkdir -p /shared/scan /shared/reports /shared/config \
    /shared/output/public /shared/output/private

# Environment
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
