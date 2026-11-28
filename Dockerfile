# syntax=docker/dockerfile:1.7
# AEGIS Audit image. Packaging only - the safety boundary is R6 (mock tools in code), not the container.
# Spec: docs/INFRASTRUCTURE.md. Base image pinned by digest (resolved 2026-11-28, docs/DECISIONS.md D-014).
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# ---------- runtime: what users run ----------
FROM ${PYTHON_IMAGE} AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AEGIS_HOME=/state/.aegis \
    AEGIS_CACHE_DIR=/state/.aegis_cache
RUN groupadd --system --gid 10001 aegis \
 && useradd --system --uid 10001 --gid aegis --home-dir /home/aegis --create-home --shell /usr/sbin/nologin aegis \
 && mkdir -p /state /app && chown aegis:aegis /state /app
WORKDIR /app
COPY pyproject.toml constraints.txt ./
COPY src ./src
RUN pip install -c constraints.txt .
COPY eval_data ./eval_data
COPY data ./data
USER aegis
ENTRYPOINT ["aegis"]
CMD ["--help"]

# ---------- dev: tests, lint, type check (used by `docker compose --profile check run check`) ----------
FROM runtime AS dev
USER root
RUN pip install -c constraints.txt ".[dev]"
COPY tests ./tests
COPY scripts ./scripts
COPY docs ./docs
COPY plans ./plans
COPY landing ./landing
COPY packaging ./packaging
COPY evidence ./evidence
COPY CLAUDE.md README.md ./
USER aegis
ENTRYPOINT []
# read-only root filesystem: no pytest cache
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
