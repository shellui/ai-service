#!/bin/sh
# Docker HEALTHCHECK. Drop to appuser only when this process is root.
# A container that already runs as a non-root user cannot setpriv; run as that user.
set -eu
if [ "$(id -u)" -eq 0 ]; then
  exec setpriv --reuid="${APP_USER:-appuser}" --regid="${APP_USER:-appuser}" --init-groups -- python /app/tools/healthcheck.py
fi
exec python /app/tools/healthcheck.py
