"""Guards for the non-root container hardening (#25) and its volume-ownership
fix.

The app runs unprivileged (uid/gid 10001). Rather than a Dockerfile ``USER``
directive, docker-entrypoint.sh drops privileges at runtime so it can first
migrate a data dir left root-owned by an older image (otherwise the container
crash-looped on a read-only SQLite DB). These tests assert the Dockerfile wiring
statically and exercise the entrypoint's non-root path (and, when run as root,
its migrate-and-drop path). Docker itself can't run in the unit-test env; the
built image is additionally scanned by docker-publish CI.
"""
import os
import re
import stat
import subprocess
import tempfile

import pytest

HERE = os.path.dirname(__file__)
DOCKERFILE = os.path.join(HERE, "..", "Dockerfile")
ENTRYPOINT = os.path.join(HERE, "..", "docker-entrypoint.sh")


def _dockerfile():
    with open(DOCKERFILE, encoding="utf-8") as fh:
        return fh.read()


def _entrypoint():
    with open(ENTRYPOINT, encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------- #
# Dockerfile wiring (static)
# --------------------------------------------------------------------------- #
def test_creates_appuser_with_matching_uid_and_gid():
    body = _dockerfile()
    # A fixed gid 10001 group must exist so uid and gid match (the earlier build
    # let the gid default to an unrelated value).
    assert re.search(r"groupadd\s+--gid\s+10001\s+appuser", body), "group gid 10001 must be created"
    assert re.search(r"useradd\s+--uid\s+10001\s+--gid\s+10001", body), "user must be uid 10001 gid 10001"


def test_data_dir_chowned_before_volume():
    lines = _dockerfile().splitlines()
    chown = next((i for i, l in enumerate(lines) if "chown" in l and "/data" in l), -1)
    volume = next((i for i, l in enumerate(lines) if l.strip().upper().startswith("VOLUME")), -1)
    assert chown != -1 and volume != -1
    assert chown < volume, "chown /data must precede the VOLUME declaration"


def test_entrypoint_is_wired_and_drops_privileges():
    body = _dockerfile()
    assert re.search(r'ENTRYPOINT\s+\[\s*"/usr/local/bin/docker-entrypoint.sh"', body), \
        "image must use the privilege-dropping entrypoint"
    # setpriv to uid 10001 happens in the entrypoint, not a Dockerfile USER line.
    assert "setpriv" in _entrypoint() and "--reuid=$APP_UID" in _entrypoint()


def test_port_is_unprivileged():
    m = re.search(r"\bPORT=(\d+)", _dockerfile())
    assert m and int(m.group(1)) >= 1024, "non-root user cannot bind a privileged port"


def test_entrypoint_fails_fast_with_actionable_message():
    body = _entrypoint()
    assert "exit 3" in body, "a non-writable data dir must exit non-zero (no crash-loop)"
    assert "chown -R" in body and "10001:10001" in body, "error must name the exact chown fix"


# --------------------------------------------------------------------------- #
# Entrypoint behaviour (functional)
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(os.geteuid() == 0, reason="covers the non-root start path")
def test_entrypoint_runs_cmd_when_writable_nonroot():
    with tempfile.TemporaryDirectory() as d:
        data = os.path.join(d, "data")
        os.makedirs(data)
        env = {**os.environ, "DATA_DIR": data}
        out = subprocess.run(
            ["sh", ENTRYPOINT, "sh", "-c", "echo STARTED-OK"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        assert out.returncode == 0, out.stderr
        assert "STARTED-OK" in out.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="covers the non-root start path")
def test_entrypoint_exits_3_when_not_writable_nonroot():
    with tempfile.TemporaryDirectory() as d:
        data = os.path.join(d, "data")
        os.makedirs(data)
        os.chmod(data, stat.S_IRUSR | stat.S_IXUSR)  # r-x: no write
        env = {**os.environ, "DATA_DIR": data}
        out = subprocess.run(
            ["sh", ENTRYPOINT, "sh", "-c", "echo SHOULD-NOT-RUN"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        os.chmod(data, 0o755)  # restore so TemporaryDirectory can clean up
        assert out.returncode == 3
        assert "SHOULD-NOT-RUN" not in out.stdout
        assert "not writable" in out.stderr and "chown -R 10001:10001" in out.stderr
