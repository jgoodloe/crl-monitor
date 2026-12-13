# CRL Monitor — single container (API + UI + scheduler in one process group)
FROM python:3.15-slim

# OpenSSL libs are present in the base image; the app uses the `cryptography`
# Python library for CRL parsing/verification, so no openssl CLI is required.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    PORT=8080

WORKDIR /app

# Patch the base image's OS packages to the latest security fixes available at
# build time (clears fixable CVEs the slim base ships with, e.g. zlib1g), then
# install curl for the container HEALTHCHECK. The release image CVE gate scans
# for fixable CRITICAL/HIGH, so keeping this upgrade step is what lets a tagged
# release publish; Dependabot's weekly base-image bump keeps the floor moving.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# Upgrade the base image's bundled build tooling before installing deps: the
# slim base ships an older setuptools/pip that the image CVE gate flags as a
# fixable HIGH (e.g. setuptools CVE-2025-47273, fixed in 78.1.1). Pulling the
# patched versions clears it so a release image can publish.
RUN pip install --no-cache-dir --upgrade "pip" "setuptools>=78.1.1" "wheel" \
    && pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# Drop privileges: run as a dedicated unprivileged user instead of root.
# Nothing in the app needs root — it binds the unprivileged port 8080 and the
# only path it writes at runtime is /data (the SQLite database). Running the
# web app, the scheduler, and every parse of remote/untrusted CRL data as a
# non-root uid keeps a code-execution bug in the parsing stack from yielding
# root inside the container. The application code under /app stays root-owned
# and therefore read-only to the runtime user.
#
# /data is created and handed to appuser BEFORE the VOLUME declaration so that
# a freshly-created named volume inherits appuser ownership (Docker seeds a new
# named volume from the image path, ownership included).
RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin appuser \
    && mkdir -p /data \
    && chown -R 10001:10001 /data
VOLUME ["/data"]
USER 10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT}${URL_PREFIX:-}/api/status" || exit 1

# Single gunicorn worker so the in-process scheduler runs exactly once.
# The work is I/O-bound (network CRL downloads), so threads give plenty of
# concurrency for a handful of monitors + the web UI.
CMD ["sh", "-c", "gunicorn --chdir app --workers 1 --threads 8 --timeout 120 --bind 0.0.0.0:${PORT} app:app"]
