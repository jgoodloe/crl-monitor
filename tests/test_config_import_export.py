"""Tests for bulk import/export & backup of monitor configuration (#74).

Covers:
  * the export JSON shape (config fields in, runtime/ids/secrets out);
  * a round-trip export -> wipe -> import that reproduces the monitors;
  * per-record import results (a malformed record fails on its own while the
    others succeed; the batch is never aborted by one bad record);
  * alias-keyed upsert idempotency (a second import updates, never duplicates);
  * admin-only gating (401 unauthenticated, 403 for a non-admin user).

The module-scoped ``m`` fixture mirrors ``tests/test_api_hardening.py``: it
imports ``app/app.py`` via importlib after setting DATA_DIR/DB_PATH and runs in
open mode (conftest sets CRL_ALLOW_OPEN_MODE=true), where the synthetic
anonymous principal is an admin.
"""
import importlib.util
import json
import os
import uuid

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
CSRF = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "import_export_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_import_export_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wipe_monitors(m):
    with __import__("contextlib").closing(m.raw_db()) as db:
        db.execute("DELETE FROM monitors")
        db.commit()


def _create(client, alias, **extra):
    body = {"cert_alias": alias, "cert_pem": PEM, "issuer_pem": PEM}
    body.update(extra)
    r = client.post("/api/monitors", json=body, headers=CSRF)
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()


# --------------------------------------------------------------------------- #
# Export shape + secret exclusion
# --------------------------------------------------------------------------- #
def test_export_shape_excludes_secrets_ids_and_runtime(m):
    _wipe_monitors(m)
    client = m.app.test_client()
    _create(client, "alpha", crl_uri="http://crl.test/a.crl", frequency_min=30,
            tests=["cert_status", "crl_signature"], retry_min=7,
            schedule_mode="next_update", safety_window_min=45,
            uptime_kuma_url="http://push.test/api/push/TOKEN123?status=up")

    r = client.get("/api/monitors/export")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.mimetype == "application/json"
    assert "attachment; filename=" in r.headers.get("Content-Disposition", "")

    doc = r.get_json()
    assert doc["format"] == "crl-monitor-config"
    assert doc["version"] == m.CONFIG_EXPORT_VERSION
    assert "exported_at" in doc and "app_version" in doc
    assert isinstance(doc["settings"], dict) and "default_tests" in doc["settings"]

    assert len(doc["monitors"]) == 1
    mon = doc["monitors"][0]
    # Config fields present.
    assert mon["cert_alias"] == "alpha"
    assert mon["cert_pem"] == PEM and mon["issuer_pem"] == PEM
    assert mon["crl_uri"] == "http://crl.test/a.crl"
    assert mon["frequency_min"] == 30
    assert mon["enabled"] is True
    assert mon["tests"] == ["cert_status", "crl_signature"]
    assert mon["schedule_mode"] == "next_update"
    assert mon["safety_window_min"] == 45
    assert mon["retry_min"] == 7
    # The push URL is a secret: only the boolean "is one set" is exported.
    assert mon["uptime_kuma_url_set"] is True
    blob = json.dumps(doc)
    assert "TOKEN123" not in blob
    assert "uptime_kuma_url" not in mon  # the value key is absent entirely
    # Internal ids and runtime state are not exported.
    for forbidden in ("id", "status", "last_run", "next_run", "last_checks",
                      "consecutive_failures", "last_message", "response_ms"):
        assert forbidden not in mon, forbidden


# --------------------------------------------------------------------------- #
# Round-trip
# --------------------------------------------------------------------------- #
def test_round_trip_reproduces_monitors(m):
    _wipe_monitors(m)
    client = m.app.test_client()
    _create(client, "r1", crl_uri="http://crl.test/1.crl", frequency_min=15,
            tests=["cert_status"], enabled=True)
    _create(client, "r2", frequency_min=120, enabled=False, retry_min=3)

    exported = client.get("/api/monitors/export").get_json()
    _wipe_monitors(m)
    assert client.get("/api/monitors").get_json() == []

    r = client.post("/api/monitors/import", json=exported, headers=CSRF)
    assert r.status_code == 200, r.get_data(as_text=True)
    summary = r.get_json()
    assert summary["created"] == 2 and summary["updated"] == 0 and summary["failed"] == 0

    after = {mon["cert_alias"]: mon for mon in client.get("/api/monitors/export").get_json()["monitors"]}
    assert set(after) == {"r1", "r2"}
    assert after["r1"]["crl_uri"] == "http://crl.test/1.crl"
    assert after["r1"]["frequency_min"] == 15
    assert after["r1"]["tests"] == ["cert_status"]
    assert after["r1"]["enabled"] is True
    assert after["r2"]["frequency_min"] == 120
    assert after["r2"]["enabled"] is False
    assert after["r2"]["retry_min"] == 3


# --------------------------------------------------------------------------- #
# Per-record results: one bad record does not abort the batch
# --------------------------------------------------------------------------- #
def test_import_partial_failure_per_record(m):
    _wipe_monitors(m)
    client = m.app.test_client()
    payload = {"monitors": [
        {"cert_alias": "good1", "cert_pem": PEM, "issuer_pem": PEM},
        {"cert_alias": "bad-no-pem", "cert_pem": "not a pem", "issuer_pem": PEM},
        {"cert_alias": "", "cert_pem": PEM, "issuer_pem": PEM},   # missing alias
        {"cert_alias": "good2", "cert_pem": PEM, "issuer_pem": PEM},
    ]}
    r = client.post("/api/monitors/import", json=payload, headers=CSRF)
    assert r.status_code == 200, r.get_data(as_text=True)
    s = r.get_json()
    assert s["total"] == 4
    assert s["created"] == 2
    assert s["failed"] == 2
    by_status = [x["status"] for x in s["results"]]
    assert by_status == ["created", "failed", "failed", "created"]
    # The good records really landed despite the bad ones in the same batch.
    aliases = {mon["cert_alias"] for mon in client.get("/api/monitors").get_json()}
    assert {"good1", "good2"} <= aliases
    assert "bad-no-pem" not in aliases
    # Failures carry a human-readable reason.
    assert s["results"][1]["reason"]


# --------------------------------------------------------------------------- #
# Alias upsert idempotency
# --------------------------------------------------------------------------- #
def test_import_alias_upsert_is_idempotent(m):
    _wipe_monitors(m)
    client = m.app.test_client()
    doc = {"monitors": [
        {"cert_alias": "dup", "cert_pem": PEM, "issuer_pem": PEM, "frequency_min": 10},
    ]}

    first = client.post("/api/monitors/import", json=doc, headers=CSRF).get_json()
    assert first["created"] == 1 and first["updated"] == 0

    # Second import of the same alias updates the existing row; no duplicate.
    doc["monitors"][0]["frequency_min"] = 99
    second = client.post("/api/monitors/import", json=doc, headers=CSRF).get_json()
    assert second["created"] == 0 and second["updated"] == 1
    assert second["results"][0]["status"] == "updated"

    rows = client.get("/api/monitors").get_json()
    dups = [x for x in rows if x["cert_alias"] == "dup"]
    assert len(dups) == 1
    assert dups[0]["frequency_min"] == 99   # the update took effect


# --------------------------------------------------------------------------- #
# Input shape tolerance / rejection
# --------------------------------------------------------------------------- #
def test_import_accepts_bare_array(m):
    _wipe_monitors(m)
    client = m.app.test_client()
    r = client.post("/api/monitors/import",
                    json=[{"cert_alias": "bare", "cert_pem": PEM, "issuer_pem": PEM}],
                    headers=CSRF)
    assert r.status_code == 200
    assert r.get_json()["created"] == 1


def test_import_rejects_object_without_monitors(m):
    client = m.app.test_client()
    r = client.post("/api/monitors/import", json={"nope": 1}, headers=CSRF)
    assert r.status_code == 400


# --------------------------------------------------------------------------- #
# Admin-only gating (401 unauthenticated, 403 for a non-admin)
# --------------------------------------------------------------------------- #
_AUTH_ENV_KEYS = [
    "CRL_ALLOW_OPEN_MODE", "CRL_BOOTSTRAP_ADMIN_USERNAME", "CRL_BOOTSTRAP_ADMIN_PASSWORD",
    "CRL_SESSION_SECRET", "CRL_SESSION_COOKIE_SECURE", "CRL_LOCAL_LOGIN_ENABLED",
    "CRL_OIDC_ISSUER", "CRL_OIDC_CLIENT_ID", "CRL_OIDC_CLIENT_SECRET", "CRL_OIDC_SCOPES",
    "CRL_OIDC_GROUP_CLAIM", "CRL_OIDC_ALLOWED_GROUPS", "CRL_PUBLIC_BASE_URL",
]


class _FakeOIDCClient:
    """Non-admin user (is_admin defaults to 0 for provisioned OIDC users)."""
    claims = {"sub": "non-admin-1", "email": "u@example.com", "name": "U"}

    def authorize_redirect(self, redirect_uri):
        from flask import redirect
        return redirect("https://idp.example.com/authorize")

    def authorize_access_token(self):
        return {"userinfo": dict(self.claims)}


def test_export_import_require_admin(tmp_path, monkeypatch):
    for k in _AUTH_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "gate.db"))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    monkeypatch.setenv("CRL_OIDC_ISSUER", "https://idp.example.com/o/")
    monkeypatch.setenv("CRL_OIDC_CLIENT_ID", "cid")
    monkeypatch.setenv("CRL_OIDC_CLIENT_SECRET", "secret")
    monkeypatch.setenv("CRL_SESSION_SECRET", "z" * 40)
    monkeypatch.setenv("CRL_SESSION_COOKIE_SECURE", "false")
    spec = importlib.util.spec_from_file_location("app_gate_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "_oidc_client", lambda: _FakeOIDCClient())
    assert mod.auth_active() is True

    c = mod.app.test_client()
    # Unauthenticated -> 401 (the login-required guard runs first).
    assert c.get("/api/monitors/export").status_code == 401
    assert c.post("/api/monitors/import", json={"monitors": []}, headers=CSRF).status_code == 401

    # Authenticated but NOT an admin -> 403 from the admin gate.
    c.get("/api/auth/oidc/callback?state=s&code=c")
    assert c.get("/api/auth/me").get_json()["is_admin"] is False
    assert c.get("/api/monitors/export").status_code == 403
    r = c.post("/api/monitors/import", json={"monitors": []}, headers=CSRF)
    assert r.status_code == 403
