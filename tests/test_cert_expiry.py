"""Tests for the cert_expiry / issuer_expiry evaluation tests (#73).

The selectable-test catalogue checks CRL freshness but never the monitored
certificate's or the issuer certificate's OWN expiry. These two opt-in
evaluation tests warn as a certificate approaches its ``notAfter`` and fail once
it has expired, using the tz-aware ``not_valid_after_utc`` accessor and the
``CRL_CERT_EXPIRY_WARN_DAYS`` threshold (default 30). This mirrors the harness
and PKI helpers in test_reliability.py, extended so a cert's validity window can
be set explicitly.
"""
import os
import importlib.util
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
    os.environ["DB_PATH"] = str(d / "cert_expiry_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_cert_expiry_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Tiny PKI (mirrors test_reliability.py, but validity windows are parametrized
# so a cert can be made near-expiry or already-expired).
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


# Foundational + the two expiry tests. cert_status etc. are left out so these
# tests isolate the expiry outcome from an unrelated failure.
FOUNDATIONAL = ["cert_load", "crl_url", "reachable", "http_200", "crl_parse"]


def _check(res, key):
    return next((c for c in res.checks if c["key"] == key), None)


# --------------------------------------------------------------------------- #
# Catalogue wiring
# --------------------------------------------------------------------------- #
def test_expiry_tests_in_catalog_and_opt_in(m):
    keys = m.ALL_TEST_KEYS
    assert "cert_expiry" in keys and "issuer_expiry" in keys
    # Grouped with the evaluation tests, not the foundational chain.
    assert m.test_group("cert_expiry") == "evaluation"
    assert m.test_group("issuer_expiry") == "evaluation"
    # Opt-in: not in the default-on set (consistent with response_time etc.).
    assert "cert_expiry" not in m.DEFAULT_TESTS
    assert "issuer_expiry" not in m.DEFAULT_TESTS
    # Labels exist so the UI catalogue can render them.
    assert "cert_expiry" in m.TEST_LABELS and "issuer_expiry" in m.TEST_LABELS


def test_api_tests_catalog_exposes_expiry(m):
    client = m.app.test_client()
    payload = client.get("/api/tests").get_json()
    keys = {t["key"] for t in payload}
    assert {"cert_expiry", "issuer_expiry"} <= keys


# --------------------------------------------------------------------------- #
# cert_expiry: not-near / near-threshold / already-expired
# --------------------------------------------------------------------------- #
def test_cert_expiry_not_near_passes(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, not_after_days=365)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"])
    chk = _check(res, "cert_expiry")
    assert chk["status"] == "pass", chk
    assert res.status == "Valid"
    assert "more day" in chk["message"]


def test_cert_expiry_near_threshold_warns(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, not_after_days=10)  # inside the 30-day window
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"])
    chk = _check(res, "cert_expiry")
    assert chk["status"] == "warn", chk
    # A warning does not FAIL the monitor, but it is surfaced as the degraded
    # "Warning" status (up, not an error) rather than a clean "Valid".
    assert res.status == "Warning", res.message
    assert "expires in 9 day(s)" in chk["message"]


def test_cert_expiry_already_expired_fails(m, monkeypatch):
    ca_key, ca = _make_ca()
    # Valid window entirely in the past: notBefore 10d ago, notAfter 5d ago.
    leaf = _make_leaf(ca_key, ca, not_after_days=-5, not_before_days=10)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"])
    chk = _check(res, "cert_expiry")
    assert chk["status"] == "fail", chk
    assert res.status == "Error", res.message
    assert "has expired" in chk["message"] and "day(s) ago" in chk["message"]


# --------------------------------------------------------------------------- #
# issuer_expiry: not-near / near-threshold / already-expired
# --------------------------------------------------------------------------- #
def test_issuer_expiry_not_near_passes(m, monkeypatch):
    ca_key, ca = _make_ca(not_after_days=3650)
    leaf = _make_leaf(ca_key, ca)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["issuer_expiry"])
    chk = _check(res, "issuer_expiry")
    assert chk["status"] == "pass", chk
    assert res.status == "Valid"
    assert "issuer certificate" in chk["message"]


def test_issuer_expiry_near_threshold_warns(m, monkeypatch):
    ca_key, ca = _make_ca(not_after_days=15)  # issuer within the 30-day window
    leaf = _make_leaf(ca_key, ca)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["issuer_expiry"])
    chk = _check(res, "issuer_expiry")
    assert chk["status"] == "warn", chk
    # Surfaced as the degraded "Warning" status (up, not an error).
    assert res.status == "Warning", res.message
    assert "issuer certificate" in chk["message"]
    assert "warning window" in chk["message"]


def test_issuer_expiry_already_expired_fails(m, monkeypatch):
    ca_key, ca = _make_ca(not_after_days=-3, not_before_days=20)
    leaf = _make_leaf(ca_key, ca)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["issuer_expiry"])
    chk = _check(res, "issuer_expiry")
    assert chk["status"] == "fail", chk
    assert res.status == "Error", res.message
    assert "issuer certificate has expired" in chk["message"]


# --------------------------------------------------------------------------- #
# Not selected -> not evaluated
# --------------------------------------------------------------------------- #
def test_expiry_skipped_when_not_selected(m, monkeypatch):
    ca_key, ca = _make_ca()
    # Both near-expiry, but neither test is selected, so neither appears.
    leaf = _make_leaf(ca_key, ca, not_after_days=1)
    ca_key2, ca2 = _make_ca(not_after_days=1)
    leaf2 = _make_leaf(ca_key2, ca2, not_after_days=1)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL)  # expiry tests deselected
    assert _check(res, "cert_expiry") is None
    assert _check(res, "issuer_expiry") is None
    assert res.status == "Valid", res.message

    # Sanity: with the issuer test selected on an independently near-expiry CA,
    # it does show up (guards against the "always skipped" false pass above).
    _stub_download(m, monkeypatch, _make_crl(ca_key2, ca2))
    res2 = m.run_crl_check(_pem(leaf2), _pem(ca2), "http://crl.test/ca.crl",
                           FOUNDATIONAL + ["issuer_expiry"])
    assert _check(res2, "issuer_expiry")["status"] == "warn"


# --------------------------------------------------------------------------- #
# Threshold is configurable, and the resolver honours DB-over-env.
# --------------------------------------------------------------------------- #
def test_threshold_controls_warn_window(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, not_after_days=20)
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))

    # With a 10-day window a 20-day cert is fine (pass)...
    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"], cert_expiry_warn_days=10)
    assert _check(res, "cert_expiry")["status"] == "pass"

    # ...but a 60-day window brings it inside (warn).
    _stub_download(m, monkeypatch, _make_crl(ca_key, ca))
    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl",
                          FOUNDATIONAL + ["cert_expiry"], cert_expiry_warn_days=60)
    assert _check(res, "cert_expiry")["status"] == "warn"


def test_resolver_reads_setting_over_default(m):
    from contextlib import closing

    def _put(db, value):
        db.execute("INSERT INTO settings (key, value) VALUES ('cert_expiry_warn_days', ?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (value,))
        db.commit()

    with closing(m.raw_db()) as db:
        assert m.resolve_cert_expiry_warn_days(db) == m.CERT_EXPIRY_WARN_DAYS
        _put(db, "45")
        assert m.resolve_cert_expiry_warn_days(db) == 45
        # Invalid / negative values fall back to the default.
        _put(db, "-7")
        assert m.resolve_cert_expiry_warn_days(db) == m.CERT_EXPIRY_WARN_DAYS
        _put(db, "nope")
        assert m.resolve_cert_expiry_warn_days(db) == m.CERT_EXPIRY_WARN_DAYS


# --------------------------------------------------------------------------- #
# Graceful degradation when notAfter can't be read (fail-closed).
# --------------------------------------------------------------------------- #
def test_unreadable_notafter_fails_closed(m):
    class _NoDates:
        pass  # neither not_valid_after_utc nor not_valid_after

    status, msg = m._eval_cert_expiry(_NoDates(), 30, "certificate")
    assert status == "fail"
    assert "could not be read" in msg


def test_cert_not_after_prefers_utc_accessor(m):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, not_after_days=100)
    na = m._cert_not_after(leaf)
    assert na is not None and na.tzinfo is not None
    assert na == leaf.not_valid_after_utc
