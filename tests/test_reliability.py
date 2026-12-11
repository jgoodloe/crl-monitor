"""Regression tests for the reliability + correctness fixes:

  * #18 — an out-of-range / non-numeric URL port raises UnsafeURLError (a type
    callers catch), not a bare ValueError that escapes the whole check.
  * #19 — _download_crl enforces an overall wall-clock budget, so a slow-drip
    endpoint can't stall the single scheduler thread forever.
  * #20 — check_monitor serializes per monitor and re-reads the row inside the
    lock, so the scheduler and a manual check can't double-count history/pushes.
  * #28 — a "Revoked" verdict is not trusted when the CRL failed to
    authenticate (bad signature / issuer mismatch).

Each test guards the exact behaviour a fix introduced, so a future edit that
reintroduces the flaw fails CI.
"""
import os
import importlib.util
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest
import requests
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "reliability_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_reliability_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Tiny PKI built on the fly (kept minimal and local to this file)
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


def _make_crl(signing_key, issuer_cert, revoked_serials=()):
    """A CRL whose issuer name is taken from ``issuer_cert`` but which is signed
    by ``signing_key`` — pass a foreign key to forge an unauthenticated CRL
    while keeping the issuer name matching."""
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


def _stub_download(m, monkeypatch, crl, status=200, too_large=False, raise_exc=None):
    der = crl.public_bytes(serialization.Encoding.DER) if crl is not None else b""

    def fake(url, timeout, max_bytes):
        if raise_exc is not None:
            raise raise_exc
        return status, der, too_large

    monkeypatch.setattr(m, "_download_crl", fake)


DEFAULTS = ["cert_load", "crl_url", "reachable", "http_200", "crl_parse",
            "cert_status", "crl_signature", "issuer_match", "this_update", "next_update"]


# --------------------------------------------------------------------------- #
# #18 — out-of-range / non-numeric port
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("url", [
    "http://crl.test:99999/ca.crl",   # port > 65535
    "http://crl.test:70000/ca.crl",   # port > 65535
    "http://crl.test:abc/ca.crl",     # non-numeric port
])
def test_bad_port_raises_unsafe_not_bare_valueerror(m, url):
    # UnsafeURLError subclasses ValueError, so this asserts the *specific*
    # policy error — a bare ValueError would not match and would fail the test.
    with pytest.raises(m.UnsafeURLError):
        m.validate_outbound_url(url)


def test_bad_port_url_is_error_not_exception(m):
    # The port is parsed before any DNS lookup, so this needs no network: the
    # candidate loop must catch UnsafeURLError and report Error, not crash.
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca)
    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test:99999/ca.crl", DEFAULTS)
    assert res.status == "Error", res.message
    reach = next(c for c in res.checks if c["key"] == "reachable")
    assert reach["status"] == "fail"


# --------------------------------------------------------------------------- #
# #19 — overall download deadline
# --------------------------------------------------------------------------- #
def test_download_deadline_aborts_slow_drip(m, monkeypatch):
    import itertools

    class _FakeResp:
        status_code = 200

        def iter_content(self, _n):
            while True:          # a trickle endpoint that never ends
                yield b"x"

        def close(self):
            pass

    monkeypatch.setattr(m, "validate_outbound_url", lambda url: ("crl.test", "93.184.216.34"))
    monkeypatch.setattr(m, "_pinned_request", lambda *a, **k: _FakeResp())
    # Make the monotonic clock jump well past the budget on the first read.
    clock = itertools.count(0.0, 1000.0)
    monkeypatch.setattr(m.time, "monotonic", lambda: next(clock))

    with pytest.raises(requests.exceptions.RequestException):
        m._download_crl("http://crl.test/ca.crl", timeout=30, max_bytes=16 * 1024 * 1024)


def test_download_size_cap_still_enforced(m, monkeypatch):
    # The deadline must not weaken the existing size cap.
    class _FakeResp:
        status_code = 200

        def iter_content(self, _n):
            yield b"A" * 1024
            yield b"B" * 1024

        def close(self):
            pass

    monkeypatch.setattr(m, "validate_outbound_url", lambda url: ("crl.test", "93.184.216.34"))
    monkeypatch.setattr(m, "_pinned_request", lambda *a, **k: _FakeResp())
    status, content, too_large = m._download_crl("http://crl.test/ca.crl",
                                                 timeout=30, max_bytes=1500)
    assert too_large is True


# --------------------------------------------------------------------------- #
# #20 — per-monitor serialization + row re-read
# --------------------------------------------------------------------------- #
def test_check_monitor_rereads_row_no_duplicate_history(m, monkeypatch):
    with closing(m.raw_db()) as db:
        ts = m.now_iso()
        cur = db.execute(
            "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, crl_uri, status, "
            "created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
            ("race", "PEM", "PEM", "http://crl.test/ca.crl", "Valid", ts, ts),
        )
        db.commit()
        rid = cur.lastrowid
        stale = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()

        def fake_run(*a, **k):
            return m.CRLResult(status="Error", message="down", response_ms=1, checks=[])

        monkeypatch.setattr(m, "run_crl_check", fake_run)
        monkeypatch.setattr(m, "push_to_uptime_kuma", lambda *a, **k: "ok")

        # First run: Valid -> Error, one history row. Second run is handed the
        # SAME stale row (status "Valid"), but the re-read inside the lock sees
        # the persisted "Error", so no second transition row is written.
        m.check_monitor(db, stale)
        m.check_monitor(db, stale)

        n = db.execute(
            "SELECT COUNT(*) FROM history WHERE monitor_id=?", (rid,)
        ).fetchone()[0]
    assert n == 1


def test_monitor_lock_is_stable_per_id(m):
    assert m._monitor_lock(4321) is m._monitor_lock(4321)
    assert m._monitor_lock(4321) is not m._monitor_lock(8765)


# --------------------------------------------------------------------------- #
# #28 — a "Revoked" verdict requires an authenticated CRL
# --------------------------------------------------------------------------- #
def test_derive_status_revoked_requires_authentication(m):
    bad = [
        {"key": "cert_status", "status": "fail", "message": ""},
        {"key": "crl_signature", "status": "fail", "message": ""},
        {"key": "issuer_match", "status": "pass", "message": ""},
    ]
    assert m._derive_status(bad, revoked=True) == "Error"

    good = [
        {"key": "cert_status", "status": "fail", "message": ""},
        {"key": "crl_signature", "status": "pass", "message": ""},
        {"key": "issuer_match", "status": "pass", "message": ""},
    ]
    assert m._derive_status(good, revoked=True) == "Revoked"


def test_forged_crl_listing_serial_is_error_not_revoked(m, monkeypatch):
    ca_key, ca = _make_ca("Real CA")
    other_key, _ = _make_ca("Other CA")
    leaf = _make_leaf(ca_key, ca, serial=12345)
    # CRL claims issuer "Real CA" (name matches) but is signed by a foreign key.
    forged = _make_crl(other_key, ca, revoked_serials=[12345])
    _stub_download(m, monkeypatch, forged)

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl", DEFAULTS)
    assert res.status == "Error", res.message
    sig = next(c for c in res.checks if c["key"] == "crl_signature")
    assert sig["status"] == "fail"
    # issuer name matched, proving it's specifically the signature gate at work.
    issuer = next(c for c in res.checks if c["key"] == "issuer_match")
    assert issuer["status"] == "pass"


def test_properly_signed_revocation_still_reports_revoked(m, monkeypatch):
    ca_key, ca = _make_ca()
    leaf = _make_leaf(ca_key, ca, serial=777)
    crl = _make_crl(ca_key, ca, revoked_serials=[777])
    _stub_download(m, monkeypatch, crl)

    res = m.run_crl_check(_pem(leaf), _pem(ca), "http://crl.test/ca.crl", DEFAULTS)
    assert res.status == "Revoked", res.message
