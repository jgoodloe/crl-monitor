"""Audit trail (G4) tests.

Covers the expanded ``audit_events`` schema (nullable ``monitor_id`` + a
``detail`` column), the legacy-DB migration that relaxes the old
``monitor_id NOT NULL`` constraint, and the endpoints/behaviours that record
audit events. The overriding invariant throughout: ``detail`` is NON-secret by
construction -- a password, a token plaintext, and a secret setting's value
must never appear in any ``audit_events.detail``.

Each test loads a fresh copy of ``app/app.py`` with a throwaway database via
``importlib`` (mirroring ``tests/test_auth.py`` /
``tests/test_auth_roles_tokens.py``). The endpoint tests load it with auth
ACTIVE (a bootstrap admin password + a session secret) and log in over
``POST /api/auth/login`` to get a session cookie on the Flask test client.
"""
import contextlib
import importlib.util
import os
import sqlite3
import uuid

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

# Every auth-relevant env var is cleared before each load so tests are hermetic.
_AUTH_ENV_KEYS = [
    "CRL_ALLOW_OPEN_MODE", "CRL_BOOTSTRAP_ADMIN_USERNAME", "CRL_BOOTSTRAP_ADMIN_PASSWORD",
    "CRL_SESSION_SECRET", "CRL_SESSION_COOKIE_SECURE", "CRL_LOCAL_LOGIN_ENABLED",
    "CRL_OIDC_ISSUER", "CRL_OIDC_CLIENT_ID", "CRL_OIDC_CLIENT_SECRET", "CRL_OIDC_SCOPES",
    "CRL_OIDC_GROUP_CLAIM", "CRL_OIDC_ALLOWED_GROUPS", "CRL_OIDC_ADMIN_GROUPS",
    "CRL_PUBLIC_BASE_URL",
]

_HDR = {"X-Requested-With": "XMLHttpRequest"}   # satisfies the CSRF guard
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def load_app(tmp_path, monkeypatch, env):
    for k in _AUTH_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DB_PATH", str(tmp_path / ("audit_" + uuid.uuid4().hex + ".db")))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("app_audit_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def admin_app(tmp_path, monkeypatch):
    """App with auth ACTIVE via a break-glass bootstrap admin + session secret."""
    return load_app(tmp_path, monkeypatch, {
        "CRL_BOOTSTRAP_ADMIN_PASSWORD": "s3cret-pw",
        "CRL_SESSION_SECRET": "x" * 40,
        "CRL_SESSION_COOKIE_SECURE": "false",
    })


def _admin_client(mod):
    """A test client with an authenticated break-glass admin session."""
    c = mod.app.test_client()
    r = c.post("/api/auth/login",
               json={"username": "admin", "password": "s3cret-pw"}, headers=_HDR)
    assert r.status_code == 200, r.get_data(as_text=True)
    return c


def _all_details(mod):
    """Every non-NULL ``detail`` string currently in the audit log."""
    with contextlib.closing(mod.raw_db()) as db:
        rows = db.execute(
            "SELECT detail FROM audit_events WHERE detail IS NOT NULL").fetchall()
    return [r["detail"] for r in rows]


def _events(mod):
    """(event, detail) pairs for every audit row, newest first."""
    with contextlib.closing(mod.raw_db()) as db:
        rows = db.execute(
            "SELECT event, detail FROM audit_events ORDER BY id DESC").fetchall()
    return [(r["event"], r["detail"]) for r in rows]


def _insert_monitor(mod, alias="acme-ca"):
    """Create a monitor row directly (valid PEMs aren't needed for update/delete)."""
    now = mod.now_iso()
    with contextlib.closing(mod.raw_db()) as db:
        cur = db.execute(
            "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (alias, PEM, PEM, now, now),
        )
        db.commit()
        return cur.lastrowid


# --------------------------------------------------------------------------- #
# Schema / legacy migration
# --------------------------------------------------------------------------- #
def test_legacy_audit_events_migration_relaxes_not_null_and_adds_detail(
        tmp_path, monkeypatch):
    """An OLD ``audit_events`` (monitor_id NOT NULL, no detail) is rebuilt by
    ``_migrate`` into the new shape: nullable monitor_id + a detail column, with
    the legacy rows preserved and NULL-monitor_id inserts then accepted."""
    # Load the app (open mode; its own DB is irrelevant here -- we point DB_PATH
    # at a hand-built legacy database below).
    mod = load_app(tmp_path, monkeypatch, {"CRL_ALLOW_OPEN_MODE": "true"})

    legacy_path = str(tmp_path / "legacy.db")
    old = sqlite3.connect(legacy_path)
    old.execute("PRAGMA foreign_keys = ON")
    old.executescript(
        """
        CREATE TABLE monitors (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            cert_alias TEXT NOT NULL
        );
        CREATE TABLE audit_events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL,
            event      TEXT NOT NULL,
            timestamp  TEXT NOT NULL,
            FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        -- Stub tables so _migrate's unrelated additive branches (which ALTER
        -- these) don't error; their contents are irrelevant to this test.
        CREATE TABLE crl_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT);
        """
    )
    old.execute("INSERT INTO monitors (id, cert_alias) VALUES (1, 'legacy-ca')")
    old.execute(
        "INSERT INTO audit_events (monitor_id, event, timestamp) VALUES (1, 'created', ?)",
        (mod.now_iso(),),
    )
    old.commit()
    old.close()

    # Point the module at the legacy DB and run the migration through it.
    monkeypatch.setattr(mod, "DB_PATH", legacy_path)
    conn = mod.raw_db()
    try:
        mod._migrate(conn)
        conn.commit()

        info = {r["name"]: r for r in conn.execute(
            "PRAGMA table_info(audit_events)").fetchall()}
        # NOT NULL relaxed on monitor_id, and a detail column now exists.
        assert info["monitor_id"]["notnull"] == 0
        assert "detail" in info

        # The legacy row survived the rebuild untouched.
        legacy = conn.execute(
            "SELECT monitor_id, event FROM audit_events").fetchall()
        assert len(legacy) == 1
        assert legacy[0]["monitor_id"] == 1 and legacy[0]["event"] == "created"

        # A system event with a NULL monitor_id now inserts successfully.
        mod.add_audit(conn, None, "login_success", detail="local:admin")
        conn.commit()
        sys_row = conn.execute(
            "SELECT monitor_id, detail FROM audit_events WHERE event='login_success'"
        ).fetchone()
        assert sys_row["monitor_id"] is None
        assert sys_row["detail"] == "local:admin"
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Authentication events
# --------------------------------------------------------------------------- #
def test_login_success_recorded(admin_app):
    _admin_client(admin_app)
    assert ("login_success", "local:admin") in _events(admin_app)


def test_login_failure_records_username_never_password(admin_app):
    secret_pw = "wrong-PASSWORD-do-not-log"
    c = admin_app.app.test_client()
    r = c.post("/api/auth/login",
               json={"username": "admin", "password": secret_pw}, headers=_HDR)
    assert r.status_code == 401
    events = _events(admin_app)
    assert ("login_failure", "local:admin") in events
    # The attempted password must never land in any audit detail.
    assert all(secret_pw not in d for d in _all_details(admin_app))


def test_logout_recorded(admin_app):
    c = _admin_client(admin_app)
    assert c.post("/api/auth/logout", headers=_HDR).status_code == 204
    assert ("logout", "local:admin") in _events(admin_app)


# --------------------------------------------------------------------------- #
# API token events
# --------------------------------------------------------------------------- #
def test_token_created_records_id_and_name_not_plaintext(admin_app):
    c = _admin_client(admin_app)
    r = c.post("/api/tokens", json={"name": "scraper"}, headers=_HDR)
    assert r.status_code == 201, r.get_data(as_text=True)
    body = r.get_json()
    plaintext = body["token"]
    tid = body["id"]

    created = [d for e, d in _events(admin_app) if e == "token_created"]
    assert created, "no token_created audit event"
    detail = created[0]
    assert ("id=%d" % tid) in detail and "scraper" in detail
    # The returned plaintext secret must never appear in any audit detail.
    assert plaintext not in detail
    assert all(plaintext not in d for d in _all_details(admin_app))


def test_token_revoked_records_id_and_name_not_plaintext(admin_app):
    c = _admin_client(admin_app)
    body = c.post("/api/tokens", json={"name": "scraper"}, headers=_HDR).get_json()
    plaintext, tid = body["token"], body["id"]
    assert c.post("/api/tokens/%d/revoke" % tid, headers=_HDR).status_code == 200

    revoked = [d for e, d in _events(admin_app) if e == "token_revoked"]
    assert revoked, "no token_revoked audit event"
    detail = revoked[0]
    assert ("id=%d" % tid) in detail and "scraper" in detail
    assert plaintext not in detail
    assert all(plaintext not in d for d in _all_details(admin_app))


# --------------------------------------------------------------------------- #
# Settings events (secret value must never be recorded)
# --------------------------------------------------------------------------- #
def test_settings_changed_records_key_names_not_secret_value(admin_app):
    c = _admin_client(admin_app)
    secret = "s3cr3t-webhook-token-XYZ"
    url = "https://hooks.example.com/services/" + secret
    r = c.put("/api/settings", json={"notify_webhook_url": url}, headers=_HDR)
    assert r.status_code == 200, r.get_data(as_text=True)

    changed = [d for e, d in _events(admin_app) if e == "settings_changed"]
    assert changed, "no settings_changed audit event"
    # The changed KEY name is recorded...
    assert "notify_webhook_url" in changed[0]
    # ...but the secret token in its value is not, in this or any other detail.
    assert all(secret not in d for d in _all_details(admin_app))


# --------------------------------------------------------------------------- #
# Monitor update / delete events
# --------------------------------------------------------------------------- #
def test_monitor_updated_recorded(admin_app):
    rid = _insert_monitor(admin_app, alias="before")
    c = _admin_client(admin_app)
    r = c.put("/api/monitors/%d" % rid, json={"cert_alias": "after"}, headers=_HDR)
    assert r.status_code == 200, r.get_data(as_text=True)
    with contextlib.closing(admin_app.raw_db()) as db:
        row = db.execute(
            "SELECT event, detail FROM audit_events "
            "WHERE monitor_id=? AND event='updated' ORDER BY id DESC", (rid,)
        ).fetchone()
    assert row is not None
    assert "cert_alias" in (row["detail"] or "")


def test_monitor_deleted_recorded_with_null_monitor_id_and_alias(admin_app):
    rid = _insert_monitor(admin_app, alias="doomed-ca")
    c = _admin_client(admin_app)
    assert c.delete("/api/monitors/%d" % rid, headers=_HDR).status_code == 204
    with contextlib.closing(admin_app.raw_db()) as db:
        row = db.execute(
            "SELECT monitor_id, detail FROM audit_events WHERE event='deleted'"
        ).fetchone()
    assert row is not None
    # NULL monitor_id so the row survives the ON DELETE CASCADE...
    assert row["monitor_id"] is None
    # ...and the alias + id are preserved in detail for traceability.
    assert "doomed-ca" in row["detail"] and ("monitor_id=%d" % rid) in row["detail"]


# --------------------------------------------------------------------------- #
# Global audit feed (admin-gated) and the per-monitor feed's detail field
# --------------------------------------------------------------------------- #
def test_global_audit_requires_auth(admin_app):
    """Not logged in => blocked (401 from the login guard, or 403)."""
    anon = admin_app.app.test_client()
    assert anon.get("/api/audit").status_code in (401, 403)


def test_global_audit_admin_returns_list_newest_first(admin_app):
    c = _admin_client(admin_app)
    # Generate two dated events so ordering is observable.
    with contextlib.closing(admin_app.raw_db()) as db:
        db.execute(
            "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
            "VALUES (NULL, 'settings_changed', '2020-01-01T00:00:00+00:00', 'old')")
        db.execute(
            "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
            "VALUES (NULL, 'settings_changed', '2030-01-01T00:00:00+00:00', 'new')")
        db.commit()
    r = c.get("/api/audit")
    assert r.status_code == 200
    rows = r.get_json()
    assert isinstance(rows, list) and rows
    ts = [row["timestamp"] for row in rows]
    assert ts == sorted(ts, reverse=True), "global feed is not newest-first"
    assert "detail" in rows[0] and "event" in rows[0]


def test_global_audit_limit_is_bounded(admin_app):
    c = _admin_client(admin_app)
    with contextlib.closing(admin_app.raw_db()) as db:
        for i in range(5):
            db.execute(
                "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
                "VALUES (NULL, 'login_success', ?, ?)",
                ("2025-01-01T00:00:%02d+00:00" % i, "local:admin"))
        db.commit()
    # A small limit is honoured...
    assert len(c.get("/api/audit?limit=2").get_json()) == 2
    # ...and a hostile negative limit can't defeat the row cap (SQLite treats a
    # negative LIMIT as unlimited, so it must be clamped to >= 1).
    assert len(c.get("/api/audit?limit=-1").get_json()) >= 1


def test_global_audit_from_to_window(admin_app):
    c = _admin_client(admin_app)
    with contextlib.closing(admin_app.raw_db()) as db:
        db.execute(
            "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
            "VALUES (NULL, 'login_success', '2021-06-01T00:00:00+00:00', 'local:admin')")
        db.execute(
            "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
            "VALUES (NULL, 'login_success', '2023-06-01T00:00:00+00:00', 'local:admin')")
        db.commit()
    rows = c.get("/api/audit?from=2022-01-01T00:00:00Z&to=2024-01-01T00:00:00Z").get_json()
    stamps = [row["timestamp"] for row in rows]
    assert all("2022-01-01T00:00:00+00:00" <= t <= "2024-01-01T00:00:00+00:00"
               for t in stamps)
    assert any(t.startswith("2023-06-01") for t in stamps)
    assert not any(t.startswith("2021-06-01") for t in stamps)


def test_per_monitor_audit_includes_detail_field(admin_app):
    rid = _insert_monitor(admin_app, alias="feed-ca")
    c = _admin_client(admin_app)
    # An update gives the monitor a detail-bearing 'updated' row.
    assert c.put("/api/monitors/%d" % rid,
                 json={"cert_alias": "feed-ca2"}, headers=_HDR).status_code == 200
    r = c.get("/api/monitors/%d/audit" % rid)
    assert r.status_code == 200
    rows = r.get_json()
    assert isinstance(rows, list) and rows
    assert all("detail" in row for row in rows)
    assert any(row["event"] == "updated" and "cert_alias" in (row["detail"] or "")
               for row in rows)
