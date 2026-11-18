# syntax=docker/dockerfile:1
# Multi-stage build: dependencies are installed in a builder stage, and the
# final image contains only the virtualenv and app code, running as non-root (C-47).

FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.4 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
# Optional name/place detection: docker build --build-arg PII_NLP_MODEL=en_core_web_sm .
# The model wheel is pinned by version and SHA-256 in uv.lock (the "ner" extra).
ARG PII_NLP_MODEL=blank
RUN if [ "$PII_NLP_MODEL" = "blank" ]; then EXTRA=""; else EXTRA="--extra ner"; fi \
 && uv sync --locked --no-dev --extra postgres $EXTRA --no-install-project
COPY app ./app

FROM python:3.12-slim AS runtime
ARG PII_NLP_MODEL=blank
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH" \
    PS_PII_NLP_MODEL=${PII_NLP_MODEL}
# Apply Debian security fixes released after the base image was built
# (e.g. CVE-2026-85091 in zlib1g, flagged by Trivy).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
WORKDIR /app
COPY --from=builder --chown=app:app /app /app
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"
# --proxy-headers so client IPs (used for rate limiting) come from the platform proxy.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
