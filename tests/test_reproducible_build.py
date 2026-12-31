"""Guards for reproducible, tamper-evident builds (#27).

The runtime image must build from a digest-pinned base and install a fully
pinned, hashed lockfile with ``pip --require-hashes``. These static checks keep
that wiring from regressing (e.g. a hand-edit that drops the digest, removes
``--require-hashes``, or leaves an unpinned/unhashed requirement). They parse
files only -- no network, no Docker.
"""
import os
import re

HERE = os.path.dirname(__file__)
ROOT = os.path.join(HERE, "..")
DOCKERFILE = os.path.join(ROOT, "Dockerfile")
REQ_LOCK = os.path.join(ROOT, "requirements.txt")
REQ_SRC = os.path.join(ROOT, "requirements.in")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------- #
# Dockerfile
# --------------------------------------------------------------------------- #
def test_base_image_pinned_by_digest():
    body = _read(DOCKERFILE)
    m = re.search(r"^FROM\s+python:[\w.-]+@sha256:([0-9a-f]{64})\b", body, re.MULTILINE)
    assert m, "base image must be pinned by a full sha256 digest (FROM python:...@sha256:<64 hex>)"


def test_requirements_installed_with_require_hashes():
    body = _read(DOCKERFILE)
    assert "--require-hashes" in body, "requirements must be installed with pip --require-hashes"
    # The hashed install must target the lockfile.
    assert re.search(r"--require-hashes[^\n]*requirements\.txt", body), \
        "--require-hashes must apply to the requirements.txt install"


# --------------------------------------------------------------------------- #
# Lockfile
# --------------------------------------------------------------------------- #
def _top_level_requirement_lines(text):
    # A pinned requirement starts at column 0 with the package name; hashes,
    # markers and comments are continuation (indented) or comment lines.
    out = []
    for line in text.splitlines():
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        out.append(line)
    return out


def test_lockfile_every_requirement_is_pinned_and_hashed():
    text = _read(REQ_LOCK)
    assert "--hash=sha256:" in text, "lockfile must carry artifact hashes"
    reqs = _top_level_requirement_lines(text)
    assert reqs, "lockfile has no requirements"
    for line in reqs:
        # Each top-level dependency must be exact-pinned with '=='.
        assert "==" in line, f"unpinned requirement in lockfile: {line!r}"


def test_lockfile_includes_transitive_closure():
    text = _read(REQ_LOCK).lower()
    # These are transitive deps (not listed in requirements.in); their presence
    # proves the lockfile is a compiled closure, not just the direct pins.
    for pkg in ("werkzeug==", "cffi==", "urllib3=="):
        assert pkg in text, f"expected transitive dependency {pkg!r} missing from lockfile"


def test_source_requirements_in_exists():
    # The human-edited source must exist so the lock can be regenerated.
    assert os.path.exists(REQ_SRC), "requirements.in (lock source) must exist"
    assert "uv pip compile" in _read(REQ_SRC), "requirements.in should document the regen command"


def test_lockfiles_resolved_for_ci_python_floor():
    # The locks must be compiled with an explicit '--python-version 3.12' floor:
    # CI (tests.yml, security.yml) runs 3.12 while the Docker image runs 3.15, and
    # --universal alone resolves for whatever interpreter generated the lock. Without
    # the pinned floor, uv silently omits deps conditional on older Pythons (e.g.
    # 'typing-extensions; python_version < "3.13"', required by Authlib 1.10.0),
    # which breaks 'pip install --require-hashes' on 3.12. uv records the exact
    # compile command in each lock's header, so guard that it carries the floor.
    for lock in (REQ_LOCK, os.path.join(ROOT, "requirements-dev.txt")):
        header = _read(lock).splitlines()[1] if len(_read(lock).splitlines()) > 1 else ""
        assert "--python-version 3.12" in header, (
            f"{os.path.basename(lock)} must be compiled with '--python-version 3.12' "
            f"(the oldest CI interpreter); regen per the .in header. Got: {header!r}"
        )


def test_dev_lock_is_also_hashed():
    # CI installs requirements.txt and requirements-dev.txt in one pip command;
    # because the runtime lock is hashed, pip runs in --require-hashes mode for
    # the whole install, so the dev lock must be fully pinned and hashed too
    # (otherwise the test + pip-audit jobs fail to install).
    dev_lock = os.path.join(ROOT, "requirements-dev.txt")
    assert os.path.exists(dev_lock), "requirements-dev.txt must exist"
    text = _read(dev_lock)
    assert "--hash=sha256:" in text, "requirements-dev.txt must be hash-pinned"
    for line in _top_level_requirement_lines(text):
        assert "==" in line, f"unpinned dev requirement in lockfile: {line!r}"
    assert os.path.exists(os.path.join(ROOT, "requirements-dev.in")), \
        "requirements-dev.in (dev lock source) must exist"
