"""Regression tests for the LOW-severity API/measurement hardening fixes:

  * #22 — integer request params: non-numeric `frequency_min` -> HTTP 400 (not
    500); a negative `?limit=` can't bypass the row cap (SQLite LIMIT -1 is
    unlimited).
  * #23 — the response-time test measures only the CRL download, not the whole
    check (cert/CRL parse or a slow/dead first distribution point).
  * #24 — the rate-limit token-bucket map is pruned so it can't grow unbounded.
"""
import os
import importlib.util
from datetime import datetime, timezone, timedelta

import pytest
import requests
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
CSRF = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "hardening_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_hardening_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# #22 — integer parameter helpers (unit)
# --------------------------------------------------------------------------- #
def test_positive_int_parses_clamps_and_falls_back(m):
    assert m._positive_int("5", 60) == 5
    assert m._positive_int("-3", 60) == 1       # clamped to >= 1
    assert m._positive_int("0", 60) == 1
    assert m._positive_int("abc", 60) == 60     # fall back to default
    assert m._positive_int(None, 60) == 60
    assert m._positive_int("", 60) == 60


def test_clamp_limit_bounds_and_rejects_negative(m):
    assert m._clamp_limit("75", 50, 200) == 75
    assert m._clamp_limit("-1", 50, 200) == 1    # never SQLite's "unlimited"
    assert m._clamp_limit("5000", 50, 200) == 200
    assert m._clamp_limit("abc", 50, 200) == 50  # fall back to default
    assert m._clamp_limit(None, 50, 200) == 50
    assert m._clamp_limit("", 50, 200) == 50


# --------------------------------------------------------------------------- #
# #22 — endpoints: 400 not 500, no cap bypass
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("bad", ["abc", -5, 0])
def test_create_monitor_bad_frequency_is_400(m, bad):
    client = m.app.test_client()
    r = client.post("/api/monitors",
                    json={"cert_alias": "x", "cert_pem": PEM, "issuer_pem": PEM,
                          "frequency_min": bad},
                    headers=CSRF)
    assert r.status_code == 400, r.get_data(as_text=True)


def test_update_monitor_bad_frequency_is_400(m):
    client = m.app.test_client()
    rid = client.post("/api/monitors",
                      json={"cert_alias": "u", "cert_pem": PEM, "issuer_pem": PEM},
                      headers=CSRF).get_json()["id"]
    r = client.put(f"/api/monitors/{rid}", json={"frequency_min": "nope"}, headers=CSRF)
    assert r.status_code == 400, r.get_data(as_text=True)


def test_history_and_crl_data_negative_limit_is_not_500(m):
    client = m.app.test_client()
    rid = client.post("/api/monitors",
                      json={"cert_alias": "h", "cert_pem": PEM, "issuer_pem": PEM},
                      headers=CSRF).get_json()["id"]
    for ep in (f"/api/monitors/{rid}/history", f"/api/monitors/{rid}/crl-data"):
        for q in ("?limit=-1", "?limit=abc", "?limit=999999"):
            r = client.get(ep + q)
            assert r.status_code == 200, f"{ep}{q} -> {r.status_code}"
            assert isinstance(r.get_json(), list)


# --------------------------------------------------------------------------- #
# #23 — response time measures the download, not a dead first CDP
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


def _make_leaf(ca_key, ca_cert, cdp_url=None, cn="leaf", serial=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
    )
    if cdp_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints([x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(cdp_url)],
                relative_name=None, reasons=None, crl_issuer=None)]),
            critical=False)
    return builder.sign(ca_key, hashes.SHA256())


def _make_crl(ca_key, ca_cert):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(days=1))
        .next_update(now + timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


DEFAULTS = ["cert_load", "crl_url", "reachable", "http_200", "crl_parse",
            "cert_status", "crl_signature", "issuer_match", "this_update", "next_update"]


def test_response_time_excludes_dead_first_cdp(m, monkeypatch):
    import time as _time
    ca_key, ca = _make_ca()
    # crl_uri (tried first) is dead and slow; the cert's CDP is live and instant.
    leaf = _make_leaf(ca_key, ca, cdp_url="http://live.test/ca.crl")
    der = _make_crl(ca_key, ca).public_bytes(serialization.Encoding.DER)

    def fake_download(url, timeout, max_bytes):
        if "dead" in url:
            _time.sleep(0.1)  # 100 ms spent on the dead first candidate
            raise requests.exceptions.ConnectionError("down")
        return 200, der, False

    monkeypatch.setattr(m, "_download_crl", fake_download)

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://dead.test/ca.crl", DEFAULTS)
    assert res.status == "Valid", res.message
    # Only the instant live download is counted; the 100 ms dead attempt is not.
    assert res.response_ms is not None and res.response_ms < 50, res.response_ms


# --------------------------------------------------------------------------- #
# #24 — rate-limit buckets are pruned
# --------------------------------------------------------------------------- #
def test_rate_limit_buckets_are_pruned(m):
    m._rl_buckets.clear()
    now = m.time.monotonic()
    # Fill well past the prune threshold with long-idle (fully refilled) buckets.
    for i in range(m._RL_PRUNE_THRESHOLD + 50):
        m._rl_buckets[(f"ip{i}", "b")] = (0.0, now - 10_000)
    # One recently-touched bucket must survive the prune.
    m._rl_buckets[("fresh", "b")] = (3.0, now)

    with m.app.test_request_context("/", environ_overrides={"REMOTE_ADDR": "9.9.9.9"}):
        assert m._rate_ok("test", 20) is True

    assert len(m._rl_buckets) < m._RL_PRUNE_THRESHOLD   # stale entries dropped
    assert ("fresh", "b") in m._rl_buckets              # fresh entry preserved
