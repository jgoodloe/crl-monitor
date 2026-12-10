# Auth setup checklist (crlmonitor.goodloe.xyz)

A one-page, copy-paste companion to [AUTH.md](AUTH.md) for turning on OIDC SSO +
local login. Only **authentik** strictly needs changes; **Cloudflare** and
**Nginx Proxy Manager** are verify-only unless noted.

The one value to reuse everywhere — the **redirect/callback URI** (https, no
trailing slash):

```
https://crlmonitor.goodloe.xyz/api/auth/oidc/callback
```

---

## 1. authentik — REQUIRED

**Provider** → *Create* → **OAuth2/OpenID Provider**

| Field | Value |
|---|---|
| Name | `crl-monitor` |
| Authorization flow | your default `authorization-implicit-consent` (or explicit) |
| Client type | **Confidential** |
| Client ID | *(auto — copy it)* → `CRL_OIDC_CLIENT_ID` |
| Client Secret | *(auto — copy it)* → `CRL_OIDC_CLIENT_SECRET` |
| Redirect URIs | `https://crlmonitor.goodloe.xyz/api/auth/oidc/callback` (Strict) |
| Scopes | `openid`, `email`, `profile` |
| Subject mode | **Based on the User's hashed ID** (stable `sub`) |

**Application** → *Create*

| Field | Value |
|---|---|
| Name | `CRL Monitor` |
| Slug | `crl` *(whatever you choose — it sets the issuer)* |
| Provider | the `crl-monitor` provider above |

→ Your **issuer** is: `https://<authentik-host>/application/o/<slug>/`
(e.g. `https://auth.goodloe.xyz/application/o/crl/`) → `CRL_OIDC_ISSUER`.
The issuer must belong to the **same** application whose client id/secret you use.

**(Optional) restrict who may sign in** — this app has no roles, so access is
all-or-nothing. To limit it, create authentik group(s) (e.g. `crl-operators`),
add users, and set `CRL_OIDC_ALLOWED_GROUPS` below. authentik's default
`profile` scope already emits group **names** in the `groups` claim.

---

## 2. Deployment `.env` — REQUIRED

Generate the session secret (do not reuse one, do not commit it):

```bash
openssl rand -hex 32
```

Add to the deployment's `.env` (keep it gitignored, `chmod 600`):

```ini
# Signs session cookies (stable value required in production)
CRL_SESSION_SECRET=<paste the openssl output>

# OIDC (from authentik, step 1)
CRL_OIDC_ISSUER=https://<authentik-host>/application/o/<slug>/
CRL_OIDC_CLIENT_ID=<from the provider>
CRL_OIDC_CLIENT_SECRET=<from the provider>
CRL_OIDC_SCOPES=openid email profile
CRL_PUBLIC_BASE_URL=https://crlmonitor.goodloe.xyz

# Break-glass local admin (first admin + recovery; works if the IdP is down)
CRL_BOOTSTRAP_ADMIN_USERNAME=admin
CRL_BOOTSTRAP_ADMIN_PASSWORD=<a strong password>

# Keep these at their secure defaults behind HTTPS
CRL_SESSION_COOKIE_SECURE=true
TRUSTED_PROXY_HOPS=1          # number of proxies in front of the app

# Optional: SSO-only (break-glass admin still works)   -> CRL_LOCAL_LOGIN_ENABLED=false
# Optional: group allowlist                             -> CRL_OIDC_ALLOWED_GROUPS=crl-operators
```

Apply (a plain `restart` does NOT reload env):

```bash
docker compose up -d --force-recreate crl-monitor
```

---

## 3. Cloudflare — VERIFY (usually no change)

- [ ] DNS for `crlmonitor.goodloe.xyz` unchanged (still points at your edge/tunnel).
- [ ] **No "Cache Everything" / page rule on `/api/*`** — auth & session responses
      must not be cached (default config is fine).
- [ ] **No Bot Fight / WAF challenge on `/api/auth/*`** — the OIDC return is a plain
      browser redirect carrying `?code=...&state=...`; don't let a rule block it.
- [ ] TLS stays end-to-end (you already serve https) — that's what lets the
      `Secure` cookie work.
- [ ] **If Cloudflare Access (Zero Trust) already fronts this hostname:** you'd then
      have SSO at the edge *and* app-level OIDC (two logins). Pick one, or keep both
      knowingly; if you keep Access, make sure its policy allows the callback return.

## 4. Nginx Proxy Manager — VERIFY (almost certainly no change)

- [ ] It already proxies the whole site, so `/api/auth/*` is forwarded — no new
      location needed.
- [ ] Standard forwarded headers on (NPM sends `X-Forwarded-Proto/Host/For` by
      default). Match `TRUSTED_PROXY_HOPS` to the proxy chain.
- [ ] No caching enabled on this proxy host. (WebSockets not needed.)

## 5. Container egress — VERIFY

- [ ] The crl-monitor container can reach the **authentik issuer URL** server-side
      (Authlib fetches `<issuer>/.well-known/openid-configuration` and the token
      endpoint directly; this is NOT subject to the app's CRL SSRF controls). If
      authentik is internal, confirm reachability; if only public, the container
      needs outbound internet (it has it).

---

## 6. Verify it works

```bash
# Auth is on and OIDC is wired:
curl -s https://crlmonitor.goodloe.xyz/api/auth/config
#   -> {"auth_required":true,"local_login_enabled":true,"oidc_enabled":true,...}

# Health stays public (used by the container HEALTHCHECK):
curl -s -o /dev/null -w '%{http_code}\n' https://crlmonitor.goodloe.xyz/api/status   # 200

# API is protected:
curl -s -o /dev/null -w '%{http_code}\n' https://crlmonitor.goodloe.xyz/api/monitors # 401
```

Then in a browser: load the site → you should see the local login form **and** a
**"Sign in with SSO"** button → complete one real authentik login round-trip.

## 7. If you get locked out

Change `CRL_BOOTSTRAP_ADMIN_PASSWORD` in `.env` and
`docker compose up -d --force-recreate crl-monitor` — the local admin password is
reset from the env on every start.

---

### Troubleshooting
- **No SSO button:** one of `CRL_OIDC_ISSUER` / `CRL_OIDC_CLIENT_ID` /
  `CRL_OIDC_CLIENT_SECRET` is blank or duplicated in `.env`; or you ran `restart`
  instead of `up -d --force-recreate`.
- **Button works, login fails:** the issuer doesn't match the application that
  issued the client id/secret, or the redirect URI in authentik isn't exactly
  `https://crlmonitor.goodloe.xyz/api/auth/oidc/callback`.
- **Redirected to `/?auth_error=1`:** token exchange failed, the response had no
  `sub`, or (if set) the user isn't in `CRL_OIDC_ALLOWED_GROUPS`.
