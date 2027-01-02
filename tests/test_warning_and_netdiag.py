"""Tests for two newly-added features:

  * G8 — the degraded "Warning" monitor status and its `warning_mode` knob.
    A check that authenticated cleanly but raised an advisory warning (e.g. a
    certificate nearing expiry) yields status "Warning": an amber, degraded-but-
    up tier. `warning_mode` ("up"/"down", global default seeded from
    CRL_WARNING_MODE with an optional per-monitor override column) decides
    whether a Warning counts as up for uptime, the crl_monitor_up metric, and
    the Uptime Kuma push.

  * G9 — best-effort network diagnostics (`_network_detail`) captured into the
    history.net column and surfaced, parsed, by GET /api/monitors/<id>/history.

Mirrors the harness + PKI helpers in test_cert_expiry.py (validity windows are
parametrized so a leaf can be made near-expiry).
"""
import os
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


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "warning_netdiag_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_warning_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Tiny PKI (mirrors test_cert_expiry.py; validity windows parametrized).
# --------------------------------------------------------------------------- #
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(cn="Test CA", not_after_days=3650, not_before_days=1):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(_name(cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=not_after_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(ca_key, ca_cert, cn="leaf", serial=None,
               not_after_days=365, not_before_days=1):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now - timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=not_after_days))
        .sign(ca_key, hashes.SHA256())
    )


def _make_crl(signing_key, issuer_cert, revoked_serials=()):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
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
    return builder.sign(signing_key, hashes.SHA256())


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _stub_download(m, monkeypatch, crl, status=200, too_large=False):
    der = crl.public_bytes(serialization.Encoding.DER) if crl is not None else b""

    def fake(url, timeout, max_bytes):
        return status, der, too_large

    monkeypatch.setattr(m, "_download_crl", fake)


def _set_setting(db, key, value):
    db.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    db.commit()


def _insert_monitor(m, db, alias, status="Valid", warning_mode=None):
    ts = m.now_iso()
    cur = db.execute(
        "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, crl_uri, status, "
        "warning_mode, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
        (alias, "PEM", "PEM", "http://crl.test/ca.crl", status, warning_mode, ts, ts),
    )
    db.commit()
    return cur.lastrowid


FOUNDATIONAL = ["cert_load", "crl_url", "reachable", "http_200", "crl_parse"]


# =========================================================================== #
# G8 — _derive_status
# =========================================================================== #
def test_derive_status_warning_when_warn_but_no_fail(m):
    checks = [
        {"key": "crl_parse", "label": "Parse", "status": "pass", "message": ""},
        {"key": "cert_expiry", "label": "Expiry", "status": "warn",
         "message": "expires in 9 day(s)"},
    ]
    assert m._derive_status(checks, revoked=False) == "Warning"


def test_derive_status_valid_when_all_pass(m):
    checks = [
        {"key": "crl_parse", "label": "Parse", "status": "pass", "message": ""},
        {"key": "cert_status", "label": "Status", "status": "pass", "message": ""},
    ]
    assert m._derive_status(checks, revoked=False) == "Valid"


def test_derive_status_error_when_something_fails(m):
    checks = [
        {"key": "crl_parse", "label": "Parse", "status": "pass", "message": ""},
        {"key": "next_update", "label": "Next", "status": "fail", "message": "stale"},
        {"key": "cert_expiry", "label": "Expiry", "status": "warn", "message": "soon"},
    ]
    # A failing check dominates a mere warning.
    assert m._derive_status(checks, revoked=False) == "Error"


# =========================================================================== #
# G8 — end-to-end: near-expiry leaf yields Warning
# =========================================================================== #
def test_run_crl_check_near_expiry_is_warning(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, not_after_days=10)  # inside the 30-day window
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"])
    assert res.status == "Warning", res.message
    chk = next(c for c in res.checks if c["key"] == "cert_expiry")
    assert chk["status"] == "warn"


# =========================================================================== #
# G8 — _status_is_ok
# =========================================================================== #
def test_status_is_ok_mapping(m):
    assert m._status_is_ok("Valid", "up") is True
    assert m._status_is_ok("Warning", "up") is True
    assert m._status_is_ok("Warning", "down") is False
    assert m._status_is_ok("Error", "up") is False
    assert m._status_is_ok("Error", "down") is False
    assert m._status_is_ok("Revoked", "up") is False
    assert m._status_is_ok("Revoked", "down") is False


# =========================================================================== #
# G8 — resolve_warning_mode: per-monitor override wins over the global setting
# =========================================================================== #
def test_resolve_warning_mode_override_precedence(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, "wm-precedence", warning_mode="up")

        # Global says "down", but the monitor's own column "up" overrides it.
        _set_setting(db, "warning_mode", "down")
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert m.resolve_warning_mode(db, row) == "up"

        # Flip both: global "up", monitor "down" -> the override still wins.
        _set_setting(db, "warning_mode", "up")
        db.execute("UPDATE monitors SET warning_mode='down' WHERE id=?", (rid,))
        db.commit()
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert m.resolve_warning_mode(db, row) == "down"

        # No own override -> falls through to the global setting.
        db.execute("UPDATE monitors SET warning_mode=NULL WHERE id=?", (rid,))
        db.commit()
        _set_setting(db, "warning_mode", "down")
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert m.resolve_warning_mode(db, row) == "down"

        # Unknown own value falls back past it to the global setting.
        db.execute("UPDATE monitors SET warning_mode='bogus' WHERE id=?", (rid,))
        db.commit()
        _set_setting(db, "warning_mode", "up")
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert m.resolve_warning_mode(db, row) == "up"


# =========================================================================== #
# G8 — uptime impact of a Warning span under each warning_mode
# =========================================================================== #
def _seed_warning_history(m, db, rid, before):
    """One 'Warning' history row timestamped before the window so it seeds the
    whole span."""
    db.execute(
        "INSERT INTO history (monitor_id, status, message, timestamp) "
        "VALUES (?,?,?,?)",
        (rid, "Warning", "degraded", before.isoformat()),
    )
    db.commit()


def test_compute_uptime_warning_counts_up_by_default(m):
    now = datetime.now(timezone.utc)
    win_start, win_end = now - timedelta(hours=1), now
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, "uptime-up", warning_mode="up")
        _seed_warning_history(m, db, rid, now - timedelta(hours=2))
        rep = m.compute_uptime(db, rid, win_start, win_end)
    # warning_mode "up": the Warning span is treated as up -> ~100%.
    assert rep["uptime_pct"] == pytest.approx(100.0)


def test_compute_uptime_warning_counts_down_when_mode_down(m):
    now = datetime.now(timezone.utc)
    win_start, win_end = now - timedelta(hours=1), now
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, "uptime-down", warning_mode="down")
        _seed_warning_history(m, db, rid, now - timedelta(hours=2))
        rep = m.compute_uptime(db, rid, win_start, win_end)
    # Same Warning span, but warning_mode "down" -> it dents uptime.
    assert rep["uptime_pct"] is not None and rep["uptime_pct"] < 100.0


# =========================================================================== #
# G8 — /metrics crl_monitor_up honours the effective warning_mode
# =========================================================================== #
def _metric_up_for(text, rid):
    needle = 'crl_monitor_up{id="%d"' % rid
    for line in text.splitlines():
        if line.startswith(needle):
            return line.rsplit(" ", 1)[1]
    return None


def test_metrics_up_reflects_warning_mode(m):
    with closing(m.raw_db()) as db:
        rid_up = _insert_monitor(m, db, "metric-up", status="Warning", warning_mode="up")
        rid_down = _insert_monitor(m, db, "metric-down", status="Warning", warning_mode="down")

    text = m.app.test_client().get("/metrics").get_data(as_text=True)
    assert _metric_up_for(text, rid_up) == "1"
    assert _metric_up_for(text, rid_down) == "0"


# =========================================================================== #
# G8 — Uptime Kuma push maps kuma_up -> up/down param
# =========================================================================== #
def test_kuma_push_maps_kuma_up_flag(m, monkeypatch):
    captured = []

    def fake_once(url, pin_host, pin_ip, kuma_status, message, logging_enabled=True):
        captured.append(kuma_status)
        return "ok", False

    monkeypatch.setattr(m, "_kuma_push_once", fake_once)
    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda u: ("status.test", "93.184.216.34"))

    url = "https://status.test/api/push/TOKEN"
    # A degraded Warning under warning_mode=up (kuma_up=True) still pushes "up".
    assert m.push_to_uptime_kuma(url, "Warning", "msg", kuma_up=True) == "ok"
    assert captured[-1] == "up"
    # kuma_up=False -> "down", regardless of the textual status.
    assert m.push_to_uptime_kuma(url, "Warning", "msg", kuma_up=False) == "ok"
    assert captured[-1] == "down"


# =========================================================================== #
# G9 — _network_detail never raises; None for empty / hostless inputs
# =========================================================================== #
@pytest.mark.parametrize("uri", ["", "not a url", "http://"])
def test_network_detail_hostless_returns_none(m, uri):
    assert m._network_detail(uri) is None  # must not raise


def test_network_detail_resolvable_host(m, monkeypatch):
    def fake_gai(host, port, *a, **k):
        return [
            (2, 1, 6, "", ("10.0.0.1", port or 80)),
            (2, 1, 6, "", ("10.0.0.2", port or 80)),
        ]

    monkeypatch.setattr(m.socket, "getaddrinfo", fake_gai)
    monkeypatch.setattr(m, "validate_outbound_url", lambda u: ("crl.test", "10.0.0.1"))

    detail = m._network_detail("http://crl.test/ca.crl")
    assert detail is not None
    assert detail["host"] == "crl.test"
    assert detail["port"] == 80
    assert detail["resolved"] == ["10.0.0.1", "10.0.0.2"]
    assert detail["used_ip"] == "10.0.0.1"
    assert "probe" not in detail  # probing is opt-in


def test_network_detail_probe_maps_each_ip_to_bool(m, monkeypatch):
    def fake_gai(host, port, *a, **k):
        return [
            (2, 1, 6, "", ("10.0.0.1", port or 80)),
            (2, 1, 6, "", ("10.0.0.2", port or 80)),
        ]

    class _FakeSock:
        def close(self):
            pass

    def fake_connect(addr, timeout):
        if addr[0] == "10.0.0.2":
            raise OSError("connection refused")
        return _FakeSock()

    monkeypatch.setattr(m.socket, "getaddrinfo", fake_gai)
    monkeypatch.setattr(m.socket, "create_connection", fake_connect)
    monkeypatch.setattr(m, "validate_outbound_url", lambda u: ("crl.test", "10.0.0.1"))

    detail = m._network_detail("http://crl.test/ca.crl", probe=True)
    assert detail["probe"] == {"10.0.0.1": True, "10.0.0.2": False}


# =========================================================================== #
# G9 — history.net round-trips through the history endpoint
# =========================================================================== #
def test_history_endpoint_returns_parsed_net(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, "net-history")
        detail = {"host": "crl.test", "port": 80,
                  "resolved": ["10.0.0.1"], "used_ip": "10.0.0.1"}
        ts_with = (datetime.now(timezone.utc)).isoformat()
        ts_without = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        cur1 = db.execute(
            "INSERT INTO history (monitor_id, status, message, timestamp, net) "
            "VALUES (?,?,?,?,?)",
            (rid, "Error", "down", ts_with, json.dumps(detail)),
        )
        hid_with = cur1.lastrowid
        cur2 = db.execute(
            "INSERT INTO history (monitor_id, status, message, timestamp, net) "
            "VALUES (?,?,?,?,?)",
            (rid, "Valid", "ok", ts_without, None),
        )
        hid_without = cur2.lastrowid
        db.commit()

    rows = m.app.test_client().get("/api/monitors/%d/history" % rid).get_json()
    by_id = {r["id"]: r for r in rows}
    assert by_id[hid_with]["net"] == detail
    assert by_id[hid_without]["net"] is None
