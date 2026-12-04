# syntax=docker/dockerfile:1
FROM node:26-bookworm-slim AS frontend

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY assets ./assets
COPY templates ./templates
RUN npm run build:css

# Local dev stack (shellui/dev): deps only; bind-mount source at /app.
# This stage is not published. Releases build the production stage below.
FROM python:3.14.10-slim AS dev

LABEL com.shellui.image-stage=dev

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    DEBUG=true

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/

COPY pyproject.toml uv.lock /app/
RUN uv sync --frozen --no-dev --no-install-project

ENV PATH="/opt/venv/bin:$PATH"

EXPOSE 8000

COPY tools/docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod +x /docker-entrypoint.sh

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["dev"]

# Published image. Keep this stage last so a build without --target still selects it.
FROM python:3.14.10-slim AS production

LABEL com.shellui.image-stage=production

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    SQLITE_PATH=/app/data/db.sqlite3 \
    DEBUG=false

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /bin/

COPY pyproject.toml uv.lock /app/
RUN uv sync --frozen --no-dev --no-install-project

COPY . /app
COPY --from=frontend /app/static/css/site.css /app/static/css/site.css

RUN DEBUG=true \
    SECRET_KEY=build-only-not-for-runtime \
    IDENTITY_JWKS_URL=http://localhost:8000/.well-known/jwks.json \
    uv run python manage.py collectstatic --noinput --skip-checks

# collectstatic above sets DEBUG for that command only. The image env stays false.
RUN test "$(printf '%s' "$DEBUG" | tr '[:upper:]' '[:lower:]')" = "false" \
    || { echo "production image must keep DEBUG=false" >&2; exit 1; }

RUN useradd --create-home --shell /bin/bash appuser \
    && chown -R appuser:appuser /app \
    && chmod +x /app/tools/docker-entrypoint.sh /app/tools/docker-healthcheck.sh

ENV PATH="/app/.venv/bin:$PATH"

VOLUME ["/app/data"]

EXPOSE 8000

# Liveness only (no DB or Redis). Passes in worker mode. See tools/healthcheck.py.
# tools/docker-healthcheck.sh uses setpriv only when the check is root. A container
# that already runs non-root runs the check as that user. The image has no USER
# instruction (Trivy DS-0002): the entrypoint must start as root to chown an existing
# data volume, then setpriv to appuser.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=5s --retries=3 \
  CMD ["/app/tools/docker-healthcheck.sh"]

# No USER. A blanket USER appuser skips chown and breaks root-owned Coolify volumes.
# tools/docker-entrypoint.sh is root only for chown and setpriv. gunicorn and Celery run as appuser.
ENTRYPOINT ["/app/tools/docker-entrypoint.sh"]
