# Stage 1: Builder — install dependencies
FROM python:3.11-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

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

# ---

# Stage 2: Final — runtime with gitleaks
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install gitleaks binary
ARG GITLEAKS_VERSION=8.24.3
RUN curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_amd64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && gitleaks version

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code from builder
COPY --from=builder /app/*.py ./
COPY --from=builder /app/logs /app/logs

# Create shared directories for gitleaks I/O
RUN mkdir -p /shared/scan /shared/reports /shared/config /shared/output/public /shared/output/private

# Environment
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GITLEAKS_COMMAND=gitleaks

# Non-root user
RUN groupadd -r appgroup && useradd -r -g appgroup -m -d /home/appuser -s /sbin/nologin appuser
RUN chown -R appuser:appgroup /app /home/appuser /shared && \
    chmod -R 755 /app && \
    chmod -R u+w /app/logs /shared

USER appuser

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
