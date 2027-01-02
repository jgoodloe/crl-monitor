"""Tests for three hardening features recently added to ``app/app.py``:

  * G1 — request body cap (CWE-770): ``CRL_MAX_CONTENT_LENGTH`` wires Flask's
    ``MAX_CONTENT_LENGTH`` so oversized bodies are rejected with 413 before a
    handler reads them.
  * G2 — bounded login-throttle map: the per-(ip, username) failure map is
    pruned of expired entries so a flood of distinct keys can't grow it without
    bound.
  * G3 — CRLF log-injection filter: ``_NoCRLFLogFilter`` flattens CR/LF in the
    rendered log message so operator-controlled strings can't forge log lines.

Each test loads a fresh copy of ``app/app.py`` via ``importlib.util`` with its
own throwaway DATA_DIR/DB_PATH, ``TRUSTED_PROXY_HOPS=0`` and open mode, mirroring
tests/test_metrics.py and tests/test_auth.py. The CSRF guard is satisfied with
the ``X-Requested-With`` header.
"""
import importlib.util
import logging
import os
import time
import uuid

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
CSRF = {"X-Requested-With": "XMLHttpRequest"}

# Env vars that steer these features / startup posture, cleared before each load.
_ENV_KEYS = [
    "CRL_MAX_CONTENT_LENGTH", "CRL_ALLOW_OPEN_MODE",
    "CRL_BOOTSTRAP_ADMIN_PASSWORD", "CRL_SESSION_SECRET",
    "CRL_OIDC_ISSUER", "CRL_OIDC_CLIENT_ID", "CRL_OIDC_CLIENT_SECRET",
]


def load_app(tmp_path, monkeypatch, env):
    """Load app/app.py fresh in open mode with a throwaway DB and the given env."""
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "hardening.db"))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    monkeypatch.setenv("CRL_ALLOW_OPEN_MODE", "true")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("app_hardening_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# G1 — request body cap (CWE-770)
# --------------------------------------------------------------------------- #
def test_g1_small_content_length_cap_is_wired(tmp_path, monkeypatch):
    """A small CRL_MAX_CONTENT_LENGTH set before import lands in app.config."""
    mod = load_app(tmp_path, monkeypatch, {"CRL_MAX_CONTENT_LENGTH": "1000"})
    assert mod.MAX_CONTENT_LENGTH == 1000
    assert mod.app.config["MAX_CONTENT_LENGTH"] == 1000


def test_g1_oversized_json_body_rejected_with_413(tmp_path, monkeypatch):
    """A JSON body larger than the cap is rejected with 413 at a JSON endpoint."""
    mod = load_app(tmp_path, monkeypatch, {"CRL_MAX_CONTENT_LENGTH": "1000"})
    c = mod.app.test_client()
    big = {"cert_pem": "A" * 5000}   # well over the 1000-byte cap
    r = c.post("/api/monitors", json=big, headers=CSRF)
    assert r.status_code == 413, r.get_data(as_text=True)


def test_g1_small_body_not_rejected_as_413(tmp_path, monkeypatch):
    """A body comfortably under the cap is not a 413 (may be 400/201/etc.)."""
    mod = load_app(tmp_path, monkeypatch, {"CRL_MAX_CONTENT_LENGTH": "1000"})
    c = mod.app.test_client()
    r = c.post("/api/monitors", json={"cert_pem": "x"}, headers=CSRF)
    assert r.status_code != 413, r.get_data(as_text=True)


# --------------------------------------------------------------------------- #
# G2 — bounded login-throttle map
# --------------------------------------------------------------------------- #
@pytest.fixture
def throttle_mod(tmp_path, monkeypatch):
    mod = load_app(tmp_path, monkeypatch, {})
    mod._LOGIN_FAILURES.clear()   # freshly loaded, but be explicit
    return mod


def test_g2_rate_limited_after_max_failures(throttle_mod):
    m = throttle_mod
    key = ("10.0.0.1", "admin")
    assert m._login_rate_limited(key) is False
    for _ in range(m._LOGIN_MAX_FAILURES):
        m._login_record_failure(key)
    assert m._login_rate_limited(key) is True


def test_g2_prune_drops_stale_entries_keeps_fresh(throttle_mod):
    m = throttle_mod
    now = time.monotonic()
    # Insert stale entries whose first-seen time is far outside the window.
    stale_first = now - 10000
    m._LOGIN_FAILURES[("stale", "a")] = (3, stale_first)
    m._LOGIN_FAILURES[("stale", "b")] = (5, stale_first)
    # ...and one fresh entry that must survive.
    m._LOGIN_FAILURES[("fresh", "c")] = (2, now)
    m._prune_login_failures(now)
    assert ("stale", "a") not in m._LOGIN_FAILURES
    assert ("stale", "b") not in m._LOGIN_FAILURES
    assert ("fresh", "c") in m._LOGIN_FAILURES


def test_g2_map_is_bounded_under_flood(throttle_mod):
    m = throttle_mod
    stale_first = time.monotonic() - 10000
    flood = m._LOGIN_PRUNE_THRESHOLD + 50
    for i in range(flood):
        m._LOGIN_FAILURES[("flood", i)] = (1, stale_first)
    before = len(m._LOGIN_FAILURES)
    assert before > m._LOGIN_PRUNE_THRESHOLD
    # Recording one more failure triggers the prune of all the stale keys.
    m._login_record_failure(("new", "client"))
    after = len(m._LOGIN_FAILURES)
    assert after < before


# --------------------------------------------------------------------------- #
# G3 — CRLF log-injection filter
# --------------------------------------------------------------------------- #
@pytest.fixture
def crlf_filter(tmp_path, monkeypatch):
    mod = load_app(tmp_path, monkeypatch, {})
    return mod._NoCRLFLogFilter()


def _record(msg, args=None):
    return logging.LogRecord(
        name="crl-monitor", level=logging.INFO,
        pathname=__file__, lineno=1, msg=msg, args=args, exc_info=None,
    )


def test_g3_literal_message_crlf_escaped(crlf_filter):
    rec = _record("line1\r\nforged: GET /admin")
    assert crlf_filter.filter(rec) is True
    rendered = rec.getMessage()
    assert "\n" not in rendered and "\r" not in rendered
    assert "\\r" in rendered and "\\n" in rendered


def test_g3_percent_args_crlf_escaped(crlf_filter):
    rec = _record("alias=%s", ("evil\r\nINJECTED-LINE",))
    assert crlf_filter.filter(rec) is True
    rendered = rec.getMessage()
    assert "\n" not in rendered and "\r" not in rendered
    assert "\\r" in rendered and "\\n" in rendered
    assert "INJECTED-LINE" in rendered


def test_g3_clean_message_passes_through(crlf_filter):
    rec = _record("a normal message with no control chars")
    assert crlf_filter.filter(rec) is True
    assert rec.getMessage() == "a normal message with no control chars"
