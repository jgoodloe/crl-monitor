"""Tests for the read-only Prometheus/OpenMetrics `/metrics` endpoint (#70).

Two concerns are covered:

  * Rendering — content type, exposition format, every expected metric name,
    values that reflect the seeded DB rows, and label-value escaping. These run
    against a single module-scoped app loaded in open mode (mirrors
    tests/test_api_hardening.py).
  * Auth posture — `/metrics` is fail-closed: when authentication is active it
    requires a session unless CRL_METRICS_PUBLIC=true. These load fresh app
    copies with specific auth/metrics configs (mirrors tests/test_auth.py).
"""
import os
import uuid
import importlib.util

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
CSRF = {"X-Requested-With": "XMLHttpRequest"}

# Every metric family the endpoint must expose.
EXPECTED_METRICS = [
    "crl_monitor_build_info",
    "crl_monitor_scrape_monitors_total",
    "crl_monitor_up",
    "crl_monitor_last_check_age_seconds",
    "crl_monitor_response_time_ms",
    "crl_monitor_revoked_certificates",
    "crl_monitor_next_update_seconds",
    "crl_monitor_consecutive_failures",
]


# --------------------------------------------------------------------------- #
# Rendering: one open-mode app with a seeded DB (module-scoped).
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "metrics_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_metrics_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _insert_monitor(m, **cols):
    """Insert a monitor row and return its id. Required NOT NULL columns get
    sane defaults; `created_at`/`updated_at` use the app's own ISO clock."""
    row = {
        "cert_alias": "mon",
        "cert_pem": "P", "issuer_pem": "P",
        "status": "Unknown",
        "last_run": None, "next_update": None,
        "response_ms": None, "consecutive_failures": 0,
        "enabled": 0,  # seed disabled so the import-time scheduler can't mutate rows mid-test
    }
    row.update(cols)
    db = m.raw_db()
    cur = db.execute(
        "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, status, last_run, "
        "next_update, response_ms, consecutive_failures, enabled, created_at, updated_at) "
        "VALUES (:cert_alias, :cert_pem, :issuer_pem, :status, :last_run, "
        ":next_update, :response_ms, :consecutive_failures, :enabled, :c, :u)",
        {**row, "c": m.now_iso(), "u": m.now_iso()},
    )
    rid = cur.lastrowid
    db.commit()
    db.close()
    return rid


def _add_snapshot(m, monitor_id, revoked_count):
    db = m.raw_db()
    db.execute(
        "INSERT INTO crl_snapshots (monitor_id, captured_at, status, revoked_count) "
        "VALUES (?, ?, 'Valid', ?)",
        (monitor_id, m.now_iso(), revoked_count),
    )
    db.commit()
    db.close()


@pytest.fixture(scope="module")
def seeded(m):
    """A healthy monitor (with special chars in the alias for escaping) and an
    unhealthy one. Returns the healthy monitor's id."""
    healthy = _insert_monitor(
        m, cert_alias='we"ird\\ca', status="Valid",
        last_run=m.now_iso(), next_update="2099-01-01T00:00:00+00:00",
        response_ms=137, consecutive_failures=0,
    )
    _insert_monitor(m, cert_alias="broken", status="Error", consecutive_failures=4)
    _add_snapshot(m, healthy, revoked_count=9)
    return healthy


def _scrape(m):
    return m.app.test_client().get("/metrics")


def test_content_type_is_prometheus_004(m, seeded):
    r = _scrape(m)
    assert r.status_code == 200
    assert "text/plain" in r.headers["Content-Type"]
    assert "version=0.0.4" in r.headers["Content-Type"]


def test_openmetrics_format_help_and_type_lines(m, seeded):
    body = _scrape(m).get_data(as_text=True)
    for name in EXPECTED_METRICS:
        assert ("# HELP %s " % name) in body, name
        assert ("# TYPE %s gauge" % name) in body, name
    # Body is newline-terminated, as the text format requires.
    assert body.endswith("\n")


def test_all_expected_metric_names_present(m, seeded):
    body = _scrape(m).get_data(as_text=True)
    for name in EXPECTED_METRICS:
        assert name in body, "missing metric %s" % name


def test_values_reflect_seeded_rows(m, seeded):
    body = _scrape(m).get_data(as_text=True)
    lines = body.splitlines()

    def sample(prefix):
        return [ln for ln in lines if ln.startswith(prefix) and not ln.startswith("#")]

    # Build info is a constant 1 carrying the running version as a label.
    assert ('crl_monitor_build_info{version="%s"} 1' % m.__version__) in lines
    # The scrape counts every monitor row.
    total = [ln for ln in lines if ln.startswith("crl_monitor_scrape_monitors_total ")]
    assert total and int(total[0].rsplit(" ", 1)[1]) >= 2
    # Healthy monitor -> up 1; unhealthy -> up 0.
    ups = sample("crl_monitor_up{")
    assert any(ln.endswith(" 1") for ln in ups)
    assert any(ln.endswith(" 0") for ln in ups)
    # Observed response time and the latest snapshot's revoked count surface.
    assert any(ln.endswith(" 137") for ln in sample("crl_monitor_response_time_ms{"))
    assert any(ln.endswith(" 9") for ln in sample("crl_monitor_revoked_certificates{"))
    # The streak from the unhealthy monitor is exposed verbatim.
    assert any(ln.endswith(" 4") for ln in sample("crl_monitor_consecutive_failures{"))
    # A far-future nextUpdate yields a large positive remaining-seconds value.
    nus = sample("crl_monitor_next_update_seconds{")
    assert nus and any(int(ln.rsplit(" ", 1)[1]) > 0 for ln in nus)


def test_label_values_are_escaped(m, seeded):
    body = _scrape(m).get_data(as_text=True)
    # The alias 'we"ird\ca' must appear escaped: " -> \" and \ -> \\.
    assert r'alias="we\"ird\\ca"' in body
    # ...and never as the raw, unescaped form that would break a parser.
    assert 'alias="we"ird\\ca"' not in body


def test_no_secret_labels(m, seeded):
    """Only id/alias/version become labels; no push-URL/token material leaks."""
    body = _scrape(m).get_data(as_text=True)
    assert "uptime_kuma" not in body
    assert "token" not in body.lower()


# --------------------------------------------------------------------------- #
# Auth posture: fail-closed unless CRL_METRICS_PUBLIC is set.
# --------------------------------------------------------------------------- #
_AUTH_ENV_KEYS = [
    "CRL_ALLOW_OPEN_MODE", "CRL_METRICS_PUBLIC",
    "CRL_BOOTSTRAP_ADMIN_USERNAME", "CRL_BOOTSTRAP_ADMIN_PASSWORD",
    "CRL_SESSION_SECRET", "CRL_SESSION_COOKIE_SECURE", "CRL_LOCAL_LOGIN_ENABLED",
    "CRL_OIDC_ISSUER", "CRL_OIDC_CLIENT_ID", "CRL_OIDC_CLIENT_SECRET",
]


def _load_app(tmp_path, monkeypatch, env):
    for k in _AUTH_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "auth_metrics.db"))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("app_metrics_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_metrics_requires_auth_when_active_and_not_public(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {
        "CRL_BOOTSTRAP_ADMIN_PASSWORD": "s3cret-pw",
        "CRL_SESSION_SECRET": "x" * 40,
        "CRL_SESSION_COOKIE_SECURE": "false",
    })
    assert mod.auth_active() is True
    assert mod.METRICS_PUBLIC is False
    r = mod.app.test_client().get("/metrics")
    assert r.status_code == 401, r.get_data(as_text=True)


def test_metrics_public_flag_allows_anonymous_scrape_when_active(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {
        "CRL_BOOTSTRAP_ADMIN_PASSWORD": "s3cret-pw",
        "CRL_SESSION_SECRET": "x" * 40,
        "CRL_SESSION_COOKIE_SECURE": "false",
        "CRL_METRICS_PUBLIC": "true",
    })
    assert mod.auth_active() is True
    assert mod.METRICS_PUBLIC is True
    r = mod.app.test_client().get("/metrics")
    assert r.status_code == 200
    assert "version=0.0.4" in r.headers["Content-Type"]
    assert "crl_monitor_up" in r.get_data(as_text=True)


def test_metrics_authenticated_scrape_allowed_when_active(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {
        "CRL_BOOTSTRAP_ADMIN_PASSWORD": "s3cret-pw",
        "CRL_SESSION_SECRET": "x" * 40,
        "CRL_SESSION_COOKIE_SECURE": "false",
    })
    c = mod.app.test_client()
    assert c.post("/api/auth/login",
                  json={"username": "admin", "password": "s3cret-pw"},
                  headers=CSRF).status_code == 200
    assert c.get("/metrics").status_code == 200


def test_metrics_open_mode_is_anonymous(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {"CRL_ALLOW_OPEN_MODE": "true"})
    assert mod.auth_active() is False
    assert mod.app.test_client().get("/metrics").status_code == 200
