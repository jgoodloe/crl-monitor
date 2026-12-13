#!/bin/sh
# CRL Monitor container entrypoint.
#
# The application runs as the unprivileged appuser (uid/gid 10001). This wrapper
# lets the image stay non-root while still coping with data directories left
# root-owned by older, root-running images (the single-container app's SQLite DB
# lives on a mounted volume). The pattern mirrors the official Postgres image:
#
#   * Started as root  -> migrate ownership of the data dir to 10001:10001 when
#                         needed, verify it is writable, then drop privileges
#                         with setpriv and exec the app as 10001.
#   * Started non-root -> (e.g. Kubernetes runAsUser=10001, or `docker run
#                         --user`) verify writability and exec in place; nothing
#                         to migrate because we can't chown anyway.
#
# On a data dir the app user cannot write, it logs ONE actionable error and
# exits non-zero, instead of letting gunicorn crash-loop with an opaque
# "Worker failed to boot" (which is what a root-owned bind mount produced after
# the image went non-root).
set -eu

APP_UID=10001
APP_GID=10001
DATA_DIR="${DATA_DIR:-/data}"
DB_PATH="${DB_PATH:-$DATA_DIR/crl_monitor.db}"

fail_readonly() {
    _uid="$1"
    echo "[entrypoint] ERROR: data dir '$DATA_DIR' (database '$DB_PATH') is not writable by uid $_uid." >&2
    echo "[entrypoint]        Fix on the host: chown -R $APP_UID:$APP_GID <the directory bind-mounted to $DATA_DIR>" >&2
    echo "[entrypoint]        Or start the container once as root (remove any 'user:'/--user override) to migrate it automatically." >&2
    exit 3
}

# Return success if a writable temp file can be created in DATA_DIR. $1 is an
# optional command prefix (e.g. setpriv ...) under which to run the test.
can_write() {
    _probe="$DATA_DIR/.crlmon_write_test.$$"
    ${1:+$1 }sh -c "touch '$_probe' && rm -f '$_probe'" 2>/dev/null
}

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    # Migrate ownership only when something isn't already ours — a cheap no-op on
    # a correctly-owned or freshly-created volume, a one-time fix on an old
    # root-owned one.
    _dir_owner="$(stat -c %u "$DATA_DIR" 2>/dev/null || echo "")"
    _db_mismatch=0
    if [ -e "$DB_PATH" ] && [ "$(stat -c %u "$DB_PATH" 2>/dev/null || echo "$APP_UID")" != "$APP_UID" ]; then
        _db_mismatch=1
    fi
    if [ "$_dir_owner" != "$APP_UID" ] || [ "$_db_mismatch" = "1" ]; then
        echo "[entrypoint] migrating ownership of '$DATA_DIR' to $APP_UID:$APP_GID (was uid ${_dir_owner:-unknown})" >&2
        chown -R "$APP_UID:$APP_GID" "$DATA_DIR" 2>/dev/null || true
    fi
    can_write "setpriv --reuid=$APP_UID --regid=$APP_GID --init-groups" || fail_readonly "$APP_UID"
    exec setpriv --reuid="$APP_UID" --regid="$APP_GID" --init-groups "$@"
else
    mkdir -p "$DATA_DIR" 2>/dev/null || true
    can_write "" || fail_readonly "$(id -u)"
    exec "$@"
fi
