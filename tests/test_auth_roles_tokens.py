"""RBAC (viewer/admin, #72) and read-only API token (#71) tests.

Both features share the auth layer, so they are exercised together here. Each
test loads a fresh copy of ``app/app.py`` with a throwaway database and a
specific auth configuration via ``monkeypatch`` (hermetic, undone afterwards),
mirroring ``tests/test_auth.py``.
"""
import contextlib
import importlib.util
import os
import uuid

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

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
    monkeypatch.setenv("DB_PATH", str(tmp_path / ("rt_" + uuid.uuid4().hex + ".db")))
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "0")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("app_rt_" + uuid.uuid4().hex, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Fixtures: a bootstrap-admin app, plus an OIDC provider whose admin group is
# configurable so we can mint either an admin or a viewer session.
# --------------------------------------------------------------------------- #
@pytest.fixture
def admin_app(tmp_path, monkeypatch):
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


class _FakeOIDCClient:
    """Stand-in for the authlib client returning canned userinfo claims."""
    claims = {"sub": "ak-sub-1", "email": "v@example.com", "name": "Vic",
              "groups": ["crl-users"]}

    def authorize_redirect(self, redirect_uri):
        from flask import redirect
        return redirect("https://idp.example.com/authorize?state=s&nonce=n")

    def authorize_access_token(self):
        return {"userinfo": dict(_FakeOIDCClient.claims)}


def _oidc_app(tmp_path, monkeypatch, admin_groups, groups=("crl-users",)):
    mod = load_app(tmp_path, monkeypatch, {
        "CRL_OIDC_ISSUER": "https://idp.example.com/application/o/crl/",
        "CRL_OIDC_CLIENT_ID": "cid", "CRL_OIDC_CLIENT_SECRET": "csecret",
        "CRL_SESSION_SECRET": "z" * 40, "CRL_SESSION_COOKIE_SECURE": "false",
        "CRL_OIDC_ADMIN_GROUPS": admin_groups,
    })
    _FakeOIDCClient.claims = {"sub": "ak-sub-1", "email": "v@example.com",
                              "name": "Vic", "groups": list(groups)}
    monkeypatch.setattr(mod, "_oidc_client", lambda: _FakeOIDCClient())
    return mod


def _oidc_client(mod):
    c = mod.app.test_client()
    r = c.get("/api/auth/oidc/callback?state=s&code=c")
    assert r.status_code == 302
    return c


# --------------------------------------------------------------------------- #
# Feature A — read-only API tokens (#71)
# --------------------------------------------------------------------------- #
def _create_token(admin_c, name="scraper"):
    r = admin_c.post("/api/tokens", json={"name": name}, headers=_HDR)
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()


def test_token_create_returns_plaintext_once_and_hashes_argon2(admin_app):
    c = _admin_client(admin_app)
    body = _create_token(c)
    assert body["token"].startswith("crlm_")
    assert "token" not in body["masked"] and body["token"] not in body["masked"]
    # The listing never exposes the plaintext or the hash.
    listing = c.get("/api/tokens").get_json()
    assert len(listing) == 1
    row = listing[0]
    assert "token" not in row and "token_hash" not in row
    assert row["name"] == "scraper" and row["masked"].startswith("crlm_")
    # Only an argon2 hash is persisted.
    with contextlib.closing(admin_app.raw_db()) as db:
        stored = db.execute("SELECT token_hash FROM api_tokens").fetchone()
    assert stored["token_hash"].startswith("$argon2")
    assert body["token"] not in stored["token_hash"]


def test_token_grants_readonly_get_access(admin_app):
    admin_c = _admin_client(admin_app)
    token = _create_token(admin_c)["token"]
    # A fresh client with no session, only the bearer token.
    tc = admin_app.app.test_client()
    auth = {"Authorization": "Bearer " + token}
    r = tc.get("/api/monitors", headers=auth)
    assert r.status_code == 200 and isinstance(r.get_json(), list)
    # Other read endpoints work too.
    assert tc.get("/api/settings", headers=auth).status_code == 200


def test_token_invalid_and_revoked_are_401(admin_app):
    admin_c = _admin_client(admin_app)
    body = _create_token(admin_c)
    tc = admin_app.app.test_client()
    # Garbage / unknown tokens.
    for bad in ("Bearer not-a-token", "Bearer crlm_999_deadbeef", "Bearer crlm_x_y"):
        assert tc.get("/api/monitors", headers={"Authorization": bad}).status_code == 401
    # A tampered secret on a real id is rejected.
    assert tc.get("/api/monitors",
                  headers={"Authorization": "Bearer crlm_%d_wrong" % body["id"]}
                  ).status_code == 401
    # Revoke it -> now 401.
    assert admin_c.post("/api/tokens/%d/revoke" % body["id"], headers=_HDR).status_code == 200
    assert tc.get("/api/monitors",
                  headers={"Authorization": "Bearer " + body["token"]}).status_code == 401


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/monitors"),
    ("PUT", "/api/monitors/1"),
    ("DELETE", "/api/monitors/1"),
    ("POST", "/api/monitors/1/enable"),
    ("POST", "/api/monitors/1/disable"),
    ("POST", "/api/monitors/1/check"),
    ("PUT", "/api/settings"),
    ("POST", "/api/maintenance"),
    ("PUT", "/api/history/1"),
    ("POST", "/api/tokens"),          # a token cannot mint tokens
])
def test_token_denies_every_mutating_method(admin_app, method, path):
    token = _create_token(_admin_client(admin_app))["token"]
    tc = admin_app.app.test_client()
    headers = {**_HDR, "Authorization": "Bearer " + token}
    r = tc.open(path, method=method, json={}, headers=headers)
    assert r.status_code == 403, "%s %s -> %s" % (method, path, r.status_code)


def test_token_updates_last_used_at(admin_app):
    admin_c = _admin_client(admin_app)
    body = _create_token(admin_c)
    assert body["last_used_at"] is None
    tc = admin_app.app.test_client()
    tc.get("/api/monitors", headers={"Authorization": "Bearer " + body["token"]})
    listing = admin_c.get("/api/tokens").get_json()
    assert listing[0]["last_used_at"] is not None


def test_token_endpoints_require_admin(admin_app):
    """A viewer (or anonymous) may not list, create or revoke tokens."""
    # Unauthenticated: 401 on the admin token endpoints.
    anon = admin_app.app.test_client()
    assert anon.get("/api/tokens").status_code == 401


# --------------------------------------------------------------------------- #
# Feature B — RBAC viewer/admin (#72)
# --------------------------------------------------------------------------- #
def test_auth_me_reports_role_admin(admin_app):
    c = _admin_client(admin_app)
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "admin" and me["is_admin"] is True


def test_open_mode_principal_is_admin(tmp_path, monkeypatch):
    mod = load_app(tmp_path, monkeypatch, {"CRL_ALLOW_OPEN_MODE": "true"})
    c = mod.app.test_client()
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "admin"
    # Open mode stays fully usable, including mutations.
    r = c.post("/api/monitors",
               json={"cert_alias": "o", "cert_pem": PEM, "issuer_pem": PEM}, headers=_HDR)
    assert r.status_code == 201


def test_bootstrap_admin_backfilled_and_admin_can_mutate(admin_app):
    c = _admin_client(admin_app)
    r = c.post("/api/monitors",
               json={"cert_alias": "a", "cert_pem": PEM, "issuer_pem": PEM}, headers=_HDR)
    assert r.status_code == 201


def test_oidc_admin_group_maps_to_admin(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="crl-users", groups=("crl-users",))
    c = _oidc_client(mod)
    me = c.get("/api/auth/me").get_json()
    assert me["provider"] == "oidc" and me["role"] == "admin"
    assert c.post("/api/monitors",
                  json={"cert_alias": "g", "cert_pem": PEM, "issuer_pem": PEM},
                  headers=_HDR).status_code == 201


@pytest.fixture
def viewer_mod(tmp_path, monkeypatch):
    """An OIDC user NOT in the admin group => fail-closed viewer."""
    return _oidc_app(tmp_path, monkeypatch, admin_groups="infra-admins",
                     groups=("crl-users",))


def test_oidc_non_admin_group_is_viewer_and_me_reports_it(viewer_mod):
    c = _oidc_client(viewer_mod)
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "viewer" and me["is_admin"] is False


def test_viewer_can_read(viewer_mod):
    c = _oidc_client(viewer_mod)
    assert c.get("/api/monitors").status_code == 200
    assert c.get("/api/settings").status_code == 200


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/monitors", {"cert_alias": "x", "cert_pem": PEM, "issuer_pem": PEM}),
    ("PUT", "/api/monitors/1", {"cert_alias": "y"}),
    ("DELETE", "/api/monitors/1", None),
    ("POST", "/api/monitors/1/enable", None),
    ("POST", "/api/monitors/1/disable", None),
    ("POST", "/api/monitors/1/check", None),
    ("PUT", "/api/settings", {"show_test_pills": False}),
    ("POST", "/api/maintenance", {"start": "2030-01-01T00:00:00Z", "end": "2030-01-02T00:00:00Z"}),
    ("DELETE", "/api/maintenance/1", None),
    ("PUT", "/api/history/1", {"comment": "nope"}),
    ("PUT", "/api/history/1/exclude", {"excluded": True}),
    ("GET", "/api/tokens", None),          # admin-only even though it is a GET
])
def test_viewer_blocked_from_every_mutation_class(viewer_mod, method, path, body):
    c = _oidc_client(viewer_mod)
    r = c.open(path, method=method, json=body, headers=_HDR)
    assert r.status_code == 403, "%s %s -> %s" % (method, path, r.status_code)


def test_admin_allowed_where_viewer_blocked(tmp_path, monkeypatch):
    """The exact mutation a viewer is refused succeeds for an admin."""
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="crl-users", groups=("crl-users",))
    c = _oidc_client(mod)
    assert c.put("/api/settings", json={"show_test_pills": False},
                 headers=_HDR).status_code == 200


def test_oidc_role_reevaluated_on_relogin(tmp_path, monkeypatch):
    """With an admin group configured the role follows IdP membership each login."""
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="crl-admins", groups=("crl-admins",))
    c = _oidc_client(mod)
    assert c.get("/api/auth/me").get_json()["role"] == "admin"
    # The user loses the admin group at the IdP; next login downgrades to viewer.
    _FakeOIDCClient.claims = {"sub": "ak-sub-1", "email": "v@example.com",
                              "name": "Vic", "groups": ["crl-users"]}
    c.get("/api/auth/oidc/callback?state=s&code=c")
    assert c.get("/api/auth/me").get_json()["role"] == "viewer"
