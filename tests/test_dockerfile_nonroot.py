"""Static guard for the container hardening in #25.

The image must drop privileges: a non-root ``USER`` directive, and ``/data``
handed to that user *before* the ``VOLUME`` line (so a freshly-created named
volume inherits non-root ownership rather than root's). We can't run Docker in
the unit-test environment, so this parses the Dockerfile and asserts the
invariants; the built image is additionally scanned by the docker-publish CI.
"""
import os
import re

DOCKERFILE = os.path.join(os.path.dirname(__file__), "..", "Dockerfile")


def _lines():
    with open(DOCKERFILE, encoding="utf-8") as fh:
        return fh.read().splitlines()


def _directive_line(lines, keyword):
    """1-based index of the last line whose first token is `keyword`, or -1."""
    idx = -1
    for i, ln in enumerate(lines, start=1):
        if ln.strip().upper().startswith(keyword + " "):
            idx = i
    return idx


def test_has_nonroot_user_directive():
    lines = _lines()
    users = [ln.strip() for ln in lines if ln.strip().upper().startswith("USER ")]
    assert users, "Dockerfile must set a non-root USER (see #25)"
    # The effective (last) USER must not be root / uid 0.
    effective = users[-1].split(None, 1)[1].strip()
    assert effective not in ("root", "0", "0:0"), f"USER must not be root, got {effective!r}"
    # It should be the dedicated uid we create.
    assert effective.startswith("10001"), f"expected USER 10001, got {effective!r}"


def test_creates_appuser():
    body = "\n".join(_lines())
    assert re.search(r"useradd[^\n]*--uid\s+10001", body), \
        "Dockerfile must create the appuser (uid 10001)"


def test_data_dir_owned_before_volume():
    lines = _lines()
    user_line = _directive_line(lines, "USER")
    volume_line = _directive_line(lines, "VOLUME")
    # chown of /data must happen before both the VOLUME declaration and USER
    # switch, so the volume is seeded with appuser ownership and the running
    # user can write the database.
    chown_line = -1
    for i, ln in enumerate(lines, start=1):
        if "chown" in ln and "/data" in ln:
            chown_line = i
    assert chown_line != -1, "Dockerfile must chown /data to the appuser"
    assert volume_line != -1 and user_line != -1
    assert chown_line < volume_line, "chown /data must precede the VOLUME declaration"
    assert chown_line < user_line, "chown /data must precede the USER switch"


def test_port_is_unprivileged():
    # Running as non-root requires the bind port to be >= 1024.
    body = "\n".join(_lines())
    m = re.search(r"\bPORT=(\d+)", body)
    assert m, "PORT env default should be declared in the Dockerfile"
    assert int(m.group(1)) >= 1024, "non-root user cannot bind a privileged port"
