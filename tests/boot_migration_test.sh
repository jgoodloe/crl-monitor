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

echo "boot-test OK: root-owned volume migrated 0 -> 10001, process runs as uid 10001, re-run idempotent"
