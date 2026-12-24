# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create a non-root user for fail-closed container execution
RUN groupadd --gid 10001 manee \
    && useradd --uid 10001 --gid manee --shell /usr/sbin/nologin --create-home manee

COPY pyproject.toml SPEC.md ./
COPY manee ./manee

RUN pip install --upgrade pip \
    && pip install ".[redis]" \
    && chown -R manee:manee /app

USER manee

# Default health check verifying package import in Phase 1
CMD ["python", "-c", "import manee; print(f'Manee v{manee.__version__} ready')"]
