#!/usr/bin/env bash
# Boot test: the non-root image must auto-migrate a root-owned data volume and
# run as uid 10001.
#
# This guards the v1.4.0 -> v1.4.1 regression. When the image went non-root in
# v1.4.0, a data directory left root-owned by the previous root-running image
# became unwritable to uid 10001, so gunicorn crash-looped on a read-only SQLite
# DB. v1.4.1 moved privilege-dropping into docker-entrypoint.sh, which (when
# started as root) migrates ownership of the data dir to 10001:10001, verifies
# writability, then drops to 10001 via setpriv before exec'ing the app.
#
# The unit tests (tests/test_dockerfile_nonroot.py) only exercise the *non-root*
# start path -- the root migrate-and-drop path needs a real root container plus
# setpriv, which pytest cannot provide. This script fills that gap end to end
# against the actual built image and is run by the image-publish pipeline after
# the image is built but before it is pushed.
#
# Requires: docker and sudo (available on the CI runner). Argument $1 is the
# image ref to test (defaults to the rolling :latest tag).
set -euo pipefail

IMG="${1:-ghcr.io/jgoodloe/crl-monitor:latest}"

fail() { echo "::error::boot-test: $*"; exit 1; }

# Seed a data volume the way an OLD root-running image would have left it: a
# pre-existing SQLite DB in a directory owned by root (uid 0).
vol="$(mktemp -d)/data"
sudo mkdir -p "$vol"
sudo touch "$vol/crl_monitor.db"
sudo chown -R 0:0 "$vol"
echo "boot-test: seeded $vol owned by uid $(sudo stat -c %u "$vol") (simulating an old root-owned volume)"

# Run the entrypoint, then print the effective uid once privileges are dropped.
# The entrypoint's migration notice goes to stderr; `id -u` (the exec'd command)
# goes to stdout. Merge both so we can assert on each.
out="$(docker run --rm -v "$vol:/data" "$IMG" id -u 2>&1)" || fail "container exited non-zero:
$out"
echo "$out"

echo "$out" | grep -q "migrating ownership of '/data'" \
  || fail "entrypoint did not migrate the root-owned volume"
echo "$out" | tail -n1 | grep -qx "10001" \
  || fail "process did not run as uid 10001 after privilege drop (last line: '$(echo "$out" | tail -n1)')"
owner="$(sudo stat -c %u "$vol")"
[ "$owner" = "10001" ] \
  || fail "volume still owned by uid $owner after migration (expected 10001)"

# A second run on the now-migrated volume must be a clean no-op: still uid 10001,
# and no re-migration (ownership already correct, so the chown branch is skipped).
out2="$(docker run --rm -v "$vol:/data" "$IMG" id -u 2>&1)" || fail "second run exited non-zero:
$out2"
echo "$out2" | tail -n1 | grep -qx "10001" \
  || fail "second (idempotent) run did not run as uid 10001"
echo "$out2" | grep -q "migrating ownership" \
  && fail "second run re-migrated an already-correct volume (should be a no-op)" || true

# The assertions above override the image CMD with `id -u`, so they never start
# gunicorn. Boot the image with its REAL default command against the now-migrated
# volume and scan the startup log: a clean boot must contain NO privilege-denied
# or ERROR lines. This guards the $HOME regression — gunicorn 27's control server
# (and any lib writing under $HOME) fails with
# "[Errno 13] Permission denied: '/root/.gunicorn'" when HOME is left at the
# base-image default /root, which uid 10001 cannot write after the setpriv drop.
# A clean boot means ENV HOME points at a dir the app user owns.
#
# CRL_ALLOW_OPEN_MODE=true is required only so the app's fail-closed auth guard
# (which refuses to start when no OIDC / bootstrap-admin auth is configured) does
# not abort the boot — without it gunicorn exits before it ever touches $HOME, so
# the log would show auth-guard ERRORs that tell us nothing about the $HOME fix.
# Open mode lets the app boot normally so the privilege/ERROR scan below is a
# genuine check of the non-root runtime.
cid="$(docker run -d -e CRL_ALLOW_OPEN_MODE=true -v "$vol:/data" "$IMG")" || fail "could not start container with default command"
# Give the entrypoint + gunicorn time to boot and emit their startup log.
sleep 8
log="$(docker logs "$cid" 2>&1 || true)"
docker rm -f "$cid" >/dev/null 2>&1 || true
echo "----- startup log -----"
echo "$log"
echo "------------------------"

# Privilege-denied lines (the $HOME-not-writable symptom).
echo "$log" | grep -Eqi "permission denied|/root/\.gunicorn|\[errno 13\]" \
  && fail "startup log contains a privilege-denied error (is \$HOME writable by uid 10001?):
$(echo "$log" | grep -Ei "permission denied|/root/\.gunicorn|\[errno 13\]")" || true

# Any ERROR-level line (matches gunicorn's '[ERROR]' and the entrypoint's 'ERROR:').
echo "$log" | grep -Eq "(\[|[[:space:]])ERROR(\]|:|[[:space:]])" \
  && fail "startup log contains an ERROR line:
$(echo "$log" | grep -E "(\[|[[:space:]])ERROR(\]|:|[[:space:]])")" || true

echo "boot-test OK: root-owned volume migrated 0 -> 10001, process runs as uid 10001, re-run idempotent, clean startup log (no privilege-denied/ERROR lines)"
