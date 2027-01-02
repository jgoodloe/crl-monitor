"""Tests for three observability/retention features added to app/app.py:

  * G5 — the `crl_monitor_uptime_ratio` metric family on GET /metrics: a
    gauge in [0,1] over a trailing `METRICS_UPTIME_WINDOW_HOURS` window
    (reusing `compute_uptime`). A monitor with data in the window emits a
    sample; a monitor with none emits NO sample (absent, not 0).
  * G6 — age-based status-history retention inside the status-change branch of
    `check_monitor` (CRL_HISTORY_RETENTION_DAYS, default 90; HISTORY_LIMIT now
    defaults to 10000). Old PLAIN rows are pruned, but rows carrying an operator
    comment or an uptime exclusion are preserved.
  * G7 — the per-check breakdown persisted in `history.checks`: a status change
    stores json.dumps(result.checks); GET /api/monitors/<id>/history returns a
    parsed `checks` list per row (legacy NULL rows return []).

Mirrors the fixture style of tests/test_metrics.py / test_latency_trends.py
(each module loads app/app.py fresh via importlib with its own DATA_DIR/DB_PATH,
TRUSTED_PROXY_HOPS=0, open mode) and the CRL-download stubbing of
tests/test_crl.py / test_reliability.py.
"""
import os
import uuid
import json
import importlib.util
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
DEFAULTS = ["cert_load", "crl_url", "reachable", "http_200", "crl_parse",
            "cert_status", "crl_signature", "issuer_match", "this_update", "next_update"]


# --------------------------------------------------------------------------- #
# Module-scoped open-mode app (used by the metrics + history-endpoint tests).
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "observability_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_observability_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Fresh-load helper for retention tests that need specific HISTORY_* env set
# BEFORE import. Mirrors tests/test_metrics.py::_load_app.
_ENV_KEYS = ["HISTORY_LIMIT", "CRL_HISTORY_RETENTION_DAYS", "CRL_ALLOW_OPEN_MODE"]


def _load_app(tmp_path, monkeypatch, env):
    for k in _ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CRL_ALLOW_OPEN_MODE", "true")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "retention.db"))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("app_retention_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Tiny PKI built on the fly (compact, local to this file).
# --------------------------------------------------------------------------- #
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(cn="Test CA"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(_name(cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(ca_key, ca_cert, cn="leaf", serial=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(ca_key, hashes.SHA256())
    )


def _make_crl(ca_key, ca_cert, revoked_serials=()):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(days=1))
        .next_update(now + timedelta(days=7))
    )
    for s in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(s)
            .revocation_date(now - timedelta(days=1))
            .build()
        )
    return builder.sign(ca_key, hashes.SHA256())


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _stub_download(m, monkeypatch, crl):
    der = crl.public_bytes(serialization.Encoding.DER)

    def fake(url, timeout, max_bytes):
        return 200, der, False

    monkeypatch.setattr(m, "_download_crl", fake)


# --------------------------------------------------------------------------- #
# Shared SQL insert helpers (insert rows directly, disabled so the import-time
# scheduler never touches them).
# --------------------------------------------------------------------------- #
def _insert_monitor(m, alias, **cols):
    db = m.raw_db()
    ts = m.now_iso()
    base = {"cert_pem": "P", "issuer_pem": "P", "enabled": 0}
    base.update(cols)
    keys = ["cert_alias"] + list(base.keys()) + ["created_at", "updated_at"]
    vals = [alias] + list(base.values()) + [ts, ts]
    placeholders = ",".join("?" for _ in keys)
    cur = db.execute(
        "INSERT INTO monitors (%s) VALUES (%s)" % (",".join(keys), placeholders),
        vals,
    )
    rid = cur.lastrowid
    db.commit()
    db.close()
    return rid


def _insert_history(m, rid, status, ts, message="", comment=None, uptime_excluded=0,
                    checks="__unset__"):
    db = m.raw_db()
    if checks == "__unset__":
        db.execute(
            "INSERT INTO history (monitor_id, status, message, timestamp, comment, "
            "uptime_excluded) VALUES (?,?,?,?,?,?)",
            (rid, status, message, ts, comment, uptime_excluded),
        )
    else:
        db.execute(
            "INSERT INTO history (monitor_id, status, message, timestamp, comment, "
            "uptime_excluded, checks) VALUES (?,?,?,?,?,?,?)",
            (rid, status, message, ts, comment, uptime_excluded, checks),
        )
    db.commit()
    db.close()


# =========================================================================== #
# G5 — crl_monitor_uptime_ratio
# =========================================================================== #
def _uptime_lines(body, rid):
    """uptime_ratio sample lines whose label set carries id="<rid>"."""
    needle = 'crl_monitor_uptime_ratio{'
    tag = 'id="%d"' % rid
    return [ln for ln in body.splitlines()
            if ln.startswith(needle) and tag in ln]


def test_uptime_ratio_family_is_exposed(m):
    rid = _insert_monitor(m, "g5-family")
    body = m.app.test_client().get("/metrics").get_data(as_text=True)
    assert "crl_monitor_uptime_ratio" in body
    assert "# HELP crl_monitor_uptime_ratio " in body
    assert "# TYPE crl_monitor_uptime_ratio gauge" in body


def test_uptime_ratio_sample_is_float_in_unit_interval(m):
    rid = _insert_monitor(m, "g5-has-data")
    now = datetime.now(timezone.utc)
    # Up for the first half of the window, down for the second half -> ~0.5.
    _insert_history(m, rid, "Valid", (now - timedelta(hours=20)).isoformat())
    _insert_history(m, rid, "Error", (now - timedelta(hours=10)).isoformat())

    body = m.app.test_client().get("/metrics").get_data(as_text=True)
    lines = _uptime_lines(body, rid)
    assert len(lines) == 1, lines
    value = float(lines[0].rsplit(" ", 1)[1])
    assert 0.0 <= value <= 1.0
    # The seeded 50/50 split should land squarely inside the interval.
    assert 0.3 <= value <= 0.7


def test_uptime_ratio_absent_when_no_data_in_window(m):
    # A monitor with no history at all has no up/down time in the window, so the
    # metric is omitted entirely rather than emitted as a misleading 0.
    rid = _insert_monitor(m, "g5-no-data")
    body = m.app.test_client().get("/metrics").get_data(as_text=True)
    assert _uptime_lines(body, rid) == []
    # Confirm the absence isn't a value of 0 hiding under a different format.
    assert ('crl_monitor_uptime_ratio{id="%d"' % rid) not in body


def test_metrics_uptime_window_hours_default(m):
    assert m.METRICS_UPTIME_WINDOW_HOURS == 24


# =========================================================================== #
# G6 — age-based status-history retention
# =========================================================================== #
def test_history_retention_constants_defaults(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {})  # no HISTORY_* env set
    assert mod.HISTORY_LIMIT == 10000
    assert mod.HISTORY_RETENTION_DAYS == 90


def test_history_retention_days_honors_env(tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {"CRL_HISTORY_RETENTION_DAYS": "1"})
    assert mod.HISTORY_RETENTION_DAYS == 1


def test_retention_prunes_old_plain_rows_but_keeps_commented_and_excluded(
        tmp_path, monkeypatch):
    mod = _load_app(tmp_path, monkeypatch, {"CRL_HISTORY_RETENTION_DAYS": "1"})
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca)
    old = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()

    rid = _insert_monitor(
        mod, "g6", cert_pem=_pem(leaf), issuer_pem=_pem(ca),
        crl_uri="http://crl.test/ca.crl", tests=",".join(DEFAULTS),
        frequency_min=60, status="Unknown",
    )
    # Old rows older than the 1-day retention window.
    _insert_history(mod, rid, "Error", old, message="old plain 1")
    _insert_history(mod, rid, "Error", old, message="old plain 2")
    _insert_history(mod, rid, "Error", old, message="commented", comment="investigated")
    _insert_history(mod, rid, "Error", old, message="excluded", uptime_excluded=1)

    # Drive a real status change (Unknown -> Valid) so the prune branch runs.
    _stub_download(mod, monkeypatch, _make_crl(ca_key, ca))
    with closing(mod.raw_db()) as db:
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        res = mod.check_monitor(db, row)
        assert res.status == "Valid", res.message
        rows = db.execute(
            "SELECT message, comment, uptime_excluded, timestamp FROM history "
            "WHERE monitor_id=? ORDER BY id", (rid,)
        ).fetchall()

    messages = [r["message"] for r in rows]
    # The two old PLAIN rows are gone.
    assert "old plain 1" not in messages
    assert "old plain 2" not in messages
    # The commented and uptime-excluded old rows survive.
    assert "commented" in messages
    assert "excluded" in messages
    # The fresh status-change row was written (and is within the window).
    assert any(r["comment"] is None and r["uptime_excluded"] == 0
               and r["timestamp"] >= old for r in rows
               if r["message"] not in ("commented", "excluded"))


# =========================================================================== #
# G7 — per-check breakdown in history
# =========================================================================== #
def test_history_endpoint_returns_parsed_checks_for_status_change(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca)
    rid = _insert_monitor(
        m, "g7-live", cert_pem=_pem(leaf), issuer_pem=_pem(ca),
        crl_uri="http://crl.test/ca.crl", tests=",".join(DEFAULTS),
        frequency_min=60, status="Unknown",
    )
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))
    with closing(m.raw_db()) as db:
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        res = m.check_monitor(db, row)
        assert res.status == "Valid", res.message

    data = m.app.test_client().get(f"/api/monitors/{rid}/history").get_json()
    assert isinstance(data, list) and len(data) == 1
    checks = data[0]["checks"]
    assert isinstance(checks, list) and len(checks) > 0
    for c in checks:
        assert isinstance(c, dict)
        assert {"key", "label", "status", "message"} <= set(c.keys())


def test_history_endpoint_legacy_null_checks_is_empty_list(m):
    rid = _insert_monitor(m, "g7-legacy", status="Unknown")
    # A legacy row predating the `checks` column -> checks IS NULL.
    _insert_history(m, rid, "Error", m.now_iso(), message="legacy", checks=None)
    data = m.app.test_client().get(f"/api/monitors/{rid}/history").get_json()
    assert len(data) == 1
    assert data[0]["message"] == "legacy"
    assert data[0]["checks"] == []
