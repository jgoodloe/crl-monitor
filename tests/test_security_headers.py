"""Tests for the HTTP security headers set by the ``@app.after_request`` hook.

Two concerns are covered:

  * Presence/values — every defence-in-depth header is attached to responses
    (both the HTML index page and a JSON API response), and the baseline CSP
    keeps the directives the single-page UI depends on. These run against a
    single module-scoped app loaded in open mode (mirrors
    tests/test_metrics.py).
  * HSTS gating — ``Strict-Transport-Security`` is emitted only when the
    session cookie is marked Secure (i.e. the app believes it is served over
    HTTPS), and is absent otherwise. These load fresh app copies with specific
    ``CRL_SESSION_COOKIE_SECURE`` values (mirrors tests/test_auth.py).
"""
import importlib.util
import os
import sys
import uuid

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

# Headers that must appear on every response regardless of TLS posture.
_ALWAYS_PRESENT = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
}


# --------------------------------------------------------------------------- #
# Presence/values: one open-mode app (module-scoped).
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "secheaders_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    # Register in sys.modules before exec so Flask(__name__) resolves root_path
    # from __file__ and finds the templates directory (see tests/test_version.py).
    name = "crl_secheaders_under_test"
    spec = importlib.util.spec_from_file_location(name, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_index_has_all_security_headers(m):
    resp = m.app.test_client().get("/")
    assert resp.status_code == 200
    for name, value in _ALWAYS_PRESENT.items():
        assert resp.headers.get(name) == value, name
    assert "Content-Security-Policy" in resp.headers
    assert "Permissions-Policy" in resp.headers


def test_json_api_response_also_has_headers(m):
    # The after_request hook is global, so JSON endpoints get the headers too.
    resp = m.app.test_client().get("/api/monitors")
    assert resp.status_code == 200
    for name, value in _ALWAYS_PRESENT.items():
        assert resp.headers.get(name) == value, name
    assert "Content-Security-Policy" in resp.headers


def test_csp_is_a_locked_down_baseline(m):
    csp = m.app.test_client().get("/").headers["Content-Security-Policy"]
    # Locked-down directives (the high-value protections).
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "connect-src 'self'" in csp
    assert "form-action 'self'" in csp
    # Inline is intentionally permitted for script/style because the SPA uses
    # inline <script>/<style> and onclick handlers; a strict nonce policy would
    # break the UI. Assert the compromise explicitly so a future tightening is
    # a deliberate, test-visible change.
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert "style-src 'self' 'unsafe-inline'" in csp
    # No external origins are allowed anywhere in the policy.
    assert "http://" not in csp and "https://" not in csp


def test_permissions_policy_denies_sensitive_features(m):
    pp = m.app.test_client().get("/").headers["Permissions-Policy"]
    for feature in ("geolocation=()", "camera=()", "microphone=()"):
        assert feature in pp


# --------------------------------------------------------------------------- #
# HSTS gating: fresh app loads with specific TLS posture.
# --------------------------------------------------------------------------- #
def _load(tmp_path, monkeypatch, secure):
    for k in ("CRL_SESSION_SECRET", "CRL_SESSION_COOKIE_SECURE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CRL_ALLOW_OPEN_MODE", "true")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "hsts.db"))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    monkeypatch.setenv("CRL_SESSION_COOKIE_SECURE", "true" if secure else "false")
    name = "app_hsts_" + uuid.uuid4().hex
    spec = importlib.util.spec_from_file_location(name, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_hsts_present_when_cookie_secure(tmp_path, monkeypatch):
    mod = _load(tmp_path, monkeypatch, secure=True)
    hsts = mod.app.test_client().get("/").headers.get("Strict-Transport-Security")
    assert hsts is not None
    assert "max-age=31536000" in hsts
    assert "includeSubDomains" in hsts


def test_hsts_absent_when_cookie_insecure(tmp_path, monkeypatch):
    mod = _load(tmp_path, monkeypatch, secure=False)
    resp = mod.app.test_client().get("/")
    # Other headers are still present even over plain HTTP...
    assert resp.headers.get("X-Frame-Options") == "DENY"
    # ...but HSTS must not be advertised when we're not serving TLS.
    assert "Strict-Transport-Security" not in resp.headers
