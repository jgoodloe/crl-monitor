# CRL Monitor — single container (API + UI + scheduler in one process group)
#
# The base image is pinned by digest for reproducible builds (issue #27): the
# same Dockerfile always starts from the exact same bytes. The human-readable
# tag (python:3.15-slim) is kept alongside the digest for readability. The
# Dockerfile `docker` package-ecosystem in dependabot.yml bumps this digest (and
# tag) on a schedule. `apt-get upgrade` below still layers OS security fixes on
# top, so a digest-pinned base does NOT freeze OS-package CVE remediation.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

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
#
# requirements.txt is a fully pinned, hashed lockfile generated from
# requirements.in (see that file's header for the one-line regen command).
# Install it with --require-hashes so every runtime dependency — direct AND
# transitive — must match a recorded artifact hash: the Python layer becomes
# reproducible and tamper-evident (issue #27). A bumped pin with a missing or
# wrong hash fails the build here, before anything is published.
RUN pip install --no-cache-dir --upgrade "pip" "setuptools>=78.1.1" "wheel" \
    && pip install --no-cache-dir --require-hashes -r requirements.txt

COPY app/ ./app/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Run as a dedicated unprivileged user rather than root. Nothing in the app
# needs root — it binds the unprivileged port 8080 and the only path it writes
# at runtime is /data (the SQLite database) — so running the web app, the
# scheduler, and every parse of remote/untrusted CRL data as a non-root uid
# keeps a code-execution bug in the parsing stack from yielding root. The
# application code under /app stays root-owned, read-only to the runtime user.
#
# The user is created with a FIXED uid AND gid (10001:10001) so the two match
# what operators chown data volumes to (an earlier build let the gid default to
# an unrelated value, which was confusing). /data is chowned before the VOLUME
# line so a freshly-created named volume inherits appuser ownership.
#
# Privilege-dropping is done at runtime by docker-entrypoint.sh (Postgres-style)
# rather than a Dockerfile USER directive: the entrypoint starts as root only to
# migrate/verify the data dir — so a volume left root-owned by an older,
# root-running image is fixed automatically instead of crash-looping on a
# read-only database — then drops to 10001 via setpriv before exec'ing the app.
# (A container started with an explicit non-root user still works: the entrypoint
# detects it, skips the migration it can't do, and verifies writability instead.)
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --system --home-dir /home/appuser --shell /usr/sbin/nologin appuser \
    && mkdir -p /home/appuser \
    && chown 10001:10001 /home/appuser \
    && mkdir -p /data \
    && chown -R 10001:10001 /data \
    && chmod +x /usr/local/bin/docker-entrypoint.sh

# gunicorn 27's control server — and any library that writes under $HOME (caches,
# dotfiles) — needs a HOME the unprivileged appuser can write. Without this, HOME
# stays /root (the base-image default), which uid 10001 cannot write after the
# setpriv privilege drop, producing "[Errno 13] Permission denied: '/root/.gunicorn'"
# on every boot. setpriv passes the environment through unchanged, so this HOME
# survives the drop and reaches the running gunicorn process. A dedicated
# /home/appuser (not /data) keeps app caches out of the persistent data volume.
ENV HOME=/home/appuser
VOLUME ["/data"]

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT}${URL_PREFIX:-}/api/status" || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
# Single gunicorn worker so the in-process scheduler runs exactly once.
# The work is I/O-bound (network CRL downloads), so threads give plenty of
# concurrency for a handful of monitors + the web UI. The entrypoint execs this
# after dropping to uid 10001.
CMD ["sh", "-c", "gunicorn --chdir app --workers 1 --threads 8 --timeout 120 --bind 0.0.0.0:${PORT} app:app"]
