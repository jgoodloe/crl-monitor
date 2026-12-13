# CRL Monitor (single-container edition)

A lightweight tool for monitoring X.509 **Certificate Revocation Lists (CRLs)**.
It periodically downloads the CRL for each certificate you configure, verifies
the CRL's signature against the issuer, checks its `thisUpdate` / `nextUpdate`
freshness window, looks up the certificate's serial in the revoked list, records
the result (valid / revoked / error), tracks download time, keeps a history of
status changes, and can push results to Uptime Kuma.

It is a sibling of [ocsp-monitor](https://github.com/jgoodloe/ocsp-monitor) and
follows the same single-container concept, but checks **CRLs** instead of OCSP
responders. The CRL verification logic is adapted from
[OCSPTesting](https://github.com/jgoodloe/OCSPTesting), reimplemented in-process
with the `cryptography` library (no `openssl` CLI / `subprocess`).

The UI and API are served by the same Flask process on the same origin, and
every request the browser makes is **relative**, so the app works behind a
reverse proxy — including under a subpath — with no URL configuration.

## Screenshots

### Dashboard
Monitors at a glance — status, the per-check result pills (toggleable in
**Settings**), download time, next update, and per-monitor actions.

![CRL Monitor dashboard](docs/screenshots/dashboard.png)

### Uptime reports
Time-weighted uptime over a window, with a downtime list, editable comments, and
the ability to **exclude** (or re-include) an individual outage from the
calculation.

![Uptime report with per-outage exclusion](docs/screenshots/reports.png)

### Add / edit a monitor
Certificate and issuer PEMs, scheduling, and the individually selectable
verification tests.

![Add or edit monitor form](docs/screenshots/edit-monitor.png)

### CRL data history
Per-check snapshots of the CRL metadata — issuing CA, CRL number, revoked
count, time remaining, and next update.

![CRL data history](docs/screenshots/crl-data.png)

### Status history
The record of status changes, each with the reason for the change.

![Status-change history](docs/screenshots/history.png)

## Why single-container

- **One upstream for your reverse proxy.** No CORS, no cross-service routing, no
  separate API port to expose.
- **No external database.** State lives in SQLite on a Docker volume. Fine for
  the intended scale of **fewer than ~30 monitors**.
- **Built-in scheduler.** A background thread runs due checks; no cron, no job
  queue, no worker container.

## Quick start

```bash
git clone https://github.com/jgoodloe/crl-monitor.git
cd crl-monitor
cp .env.example .env        # optional; defaults are sensible
docker compose up -d --build
```

Open <http://localhost:8080>. Click **+ Add monitor** and provide:

- **Alias** — a name for the dashboard.
- **Certificate to check (PEM)** — the cert whose revocation status you want.
- **Issuer certificate (PEM)** — the CA cert that issued it (required to verify
  the CRL signature and match the CRL issuer).
- **CRL URL** — optional. If left blank, the app uses the CRL distribution point
  embedded in the certificate's `CRLDistributionPoints` extension.
- **Frequency**, **Uptime Kuma URL**, **Enabled** — as needed.
- **Scheduling** — choose how the next check is timed (see below).

The first check runs immediately; subsequent checks run on the schedule. Use
**Check** on any row to run an on-demand check, or **Clone** to open the form
pre-filled from an existing monitor as a new copy (handy for monitoring several
certs from the same CA / CRL).

### Scheduling modes

Each monitor can be scheduled one of two ways (per-monitor, or inheriting a
global default set in **Settings**):

- **Fixed frequency** — re-check every *N* minutes (the monitor's frequency).
- **From CRL nextUpdate** — re-check at the CRL's own `nextUpdate` plus a
  **safety window** (minutes). This polls in step with the CA's publication
  cycle instead of on a fixed clock; the safety window allows for the CA
  publishing the fresh CRL and for propagation. If a CRL has no usable
  `nextUpdate`, or the computed time is already in the past (a stale CRL), the
  monitor falls back to its fixed frequency so it keeps polling.

Both the mode and the safety window can be configured globally (**Settings**)
and overridden per monitor; leaving a monitor's value blank inherits the global
default.

### Retry on failure

When a check **fails** (status `Error`), the monitor re-checks after a dedicated
**retry interval** instead of waiting for the normal schedule, so a transient
outage recovers quickly. With **exponential backoff** enabled the interval
doubles per consecutive failure up to a cap; the streak resets on the first
successful check. The retry interval is configurable globally and per monitor
(`0` disables it, falling back to the normal schedule); backoff and its cap are
global.

Failures are **classified** so each kind is handled appropriately rather than
retried identically:

- **Permanent** (malformed/unparseable CRL, bad signature, issuer mismatch,
  invalid URL, or a reachable endpoint returning a 4xx) — **not** fast-retried;
  the monitor falls back to its normal schedule and logs the reason once. A
  configuration fix or a newly published valid CRL clears it.
- **Temporary** (unreachable, timeout, DNS failure, connection refused, HTTP
  5xx/429) — retried with the backoff above, now with **±jitter**
  (`CRL_RETRY_JITTER`) so many monitors failing at once don't resynchronize onto
  the same tick. After `CRL_SPARSE_FAILURE_THRESHOLD` consecutive temporary
  failures the source is treated as **seldom-online**: the retry cap widens to
  `CRL_SPARSE_RETRY_MAX_MIN` so it keeps being polled at a slow cadence instead
  of being hammered or given up on.
- **Stale** (reachable and authenticated, but past the CRL's own `nextUpdate`) —
  with `CRL_STALE_GRACE_MIN > 0` the monitor keeps its **last-known-good** status
  and re-checks sooner, escalating to a failure only once the CRL is overdue by
  more than the grace window. Default `0` fails immediately, as before.

The failure category (including the HTTP status code) is used only internally
for retry policy and logging — client-facing error messages stay
category-level, so they can't be used as an SSRF reconnaissance oracle.

### CRL data retention

On every check the monitor captures a snapshot of the CRL's metadata: the
issuing **CA** (CRL issuer DN), **CRL number**, **number of revoked
certificates**, **time remaining** until expiry (`nextUpdate` minus the capture
time, returned as `time_remaining_sec`), **nextUpdate**, plus `thisUpdate`,
status, and response time. Snapshots are retained for a configurable number of
days (**Settings → Keep CRL data for**; `0` keeps them indefinitely) and are
viewable per monitor via the **CRL Data** button or the
`GET /api/monitors/<id>/crl-data` endpoint.

The per-check **response time** stored in those snapshots also powers a latency
trend: the dashboard draws a small inline-SVG sparkline of each monitor's recent
response times (in the Download column), and the raw series is available via
`GET /api/monitors/<id>/response-times` (oldest-first). This reuses the same
`crl_snapshots` history — no separate storage — so it is bounded by the same
retention window.

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | Port the app listens on inside the container. |
| `URL_PREFIX` | *(empty)* | Subpath to mount under, e.g. `/crl`. Leave empty for root or a dedicated (sub)domain. |
| `SCHEDULER_INTERVAL` | `30` | How often (seconds) the scheduler looks for due checks. |
| `CRL_TIMEOUT` | `30` | Per-request CRL HTTP timeout (seconds). |
| `MAX_CRL_BYTES` | `16777216` | Default maximum CRL download size (bytes). Larger CRLs are rejected. Overridable at runtime in **Settings** (e.g. raise it for large US-government CRLs). |
| `CRL_RETRY_JITTER` | `0.15` | ±fraction of jitter applied to every failure-retry interval (`0` disables). Spreads simultaneous failures across ticks. |
| `CRL_SPARSE_FAILURE_THRESHOLD` | `5` | Consecutive **temporary** failures after which a source is treated as seldom-online and its retry cap widens (`0` disables). |
| `CRL_SPARSE_RETRY_MAX_MIN` | `1440` | Widened retry cap (minutes) for a seldom-online source. |
| `CRL_STALE_GRACE_MIN` | `0` | Grace (minutes) to keep the last-known-good status for a reachable, authentic but **stale** CRL before failing. `0` fails immediately. |
| `CRL_KUMA_PUSH_RETRIES` | `2` | Extra Uptime Kuma push attempts on a transient failure (network error / HTTP 5xx/429). `0` = single attempt. |
| `CRL_KUMA_PUSH_BACKOFF` | `0.5` | Base seconds for the jittered push-retry backoff. |
| `CRL_KUMA_PUSH_MAX_WAIT` | `4` | Hard cap (seconds) on cumulative push-retry sleep, so the scheduler isn't stalled. |
| `HISTORY_LIMIT` | `200` | Status-history rows retained per monitor. |
| `LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR`. |
| `DATA_DIR` | `/data` | Where the SQLite DB is stored (mount a volume here). |
| `TRUSTED_PROXY_HOPS` | `1` | Proxy hops to trust for `X-Forwarded-*`. Set `0` to disable `ProxyFix` when exposed directly. |
| `CRL_BLOCK_PRIVATE` | `true` | Block RFC 1918 / unique-local destinations for CRL and Kuma fetches. |
| `CRL_ALLOWED_HOSTS` | *(empty)* | Comma-separated hostnames / IPs / CIDRs that bypass the private-range block. |
| `MAX_PEM_BYTES` | `32768` | Maximum accepted size per PEM field. |
| `MAX_MONITORS` | `100` | Maximum monitors (0 = unlimited). |
| `RATE_LIMIT_MUTATE` | `60` | Per-IP create/update/delete/settings requests per minute (0 = off). |
| `RATE_LIMIT_CHECK` | `20` | Per-IP on-demand check requests per minute (0 = off). |
| `CRL_METRICS_PUBLIC` | `false` | Allow **unauthenticated** scrapes of the Prometheus [`/metrics`](#metrics) endpoint. Default fail-closed: when auth is active `/metrics` needs a session like the rest of the API. Set `true` so a Prometheus server (which cannot log in) can scrape it anonymously — only when the endpoint is reachable solely by trusted collectors. No effect in open mode, where every route is already anonymous. |

### Notification channels (environment variables)

All of these seed the initial DB defaults and are then editable in **Settings**
(DB value wins over the env), *except* the two SMTP credentials, which are
**secrets** read only from the environment — they are never stored in the DB,
returned by the API, or logged.

| Variable | Default | Secret? | Description |
|---|---|---|---|
| `CRL_ALERT_FAILURE_THRESHOLD` | `2` | no | Consecutive failing checks before a **down** alert fires (flap suppression). `1` alerts on the first failure. |
| `CRL_EMAIL_ENABLED` | `false` | no | Enable the email (SMTP) channel. |
| `CRL_SMTP_HOST` | *(empty)* | no | SMTP server host. Validated against the same egress/SSRF policy as outbound URLs. |
| `CRL_SMTP_PORT` | `587` | no | SMTP server port. |
| `CRL_SMTP_SECURITY` | `starttls` | no | Transport security: `starttls`, `smtps` (implicit TLS), or `none`. |
| `CRL_SMTP_FROM` | *(empty)* | no | Envelope / header `From` address. |
| `CRL_SMTP_TO` | *(empty)* | no | Comma-separated recipient addresses. |
| `CRL_SMTP_TIMEOUT` | `10` | no | SMTP connection timeout (seconds). |
| `CRL_SMTP_USERNAME` | *(empty)* | **yes** | SMTP auth username. **Env-only secret.** Omit to send without auth. |
| `CRL_SMTP_PASSWORD` | *(empty)* | **yes** | SMTP auth password. **Env-only secret.** |
| `CRL_WEBHOOK_ENABLED` | `false` | no | Enable the generic webhook channel. |
| `CRL_WEBHOOK_URL` | *(empty)* | token-bearing | Webhook endpoint (POST JSON). May embed a token: stored **masked**, revealed only via a CSRF-guarded admin endpoint, never logged in full. |

## Upgrading

The container runs the app as the unprivileged user **uid/gid `10001`**. Its
data directory (`$DATA_DIR`, default `/data`) must be writable by that user.

- **Fresh deployments** — nothing to do; the volume is created with the right
  ownership.
- **Existing deployments that bind-mount a host directory** created by an older
  **root**-running image (v1.3.x and earlier) — the directory is root-owned and
  uid 10001 can't write it. As of **v1.4.1** the entrypoint **migrates this
  automatically**: start the container normally (as root — i.e. no `user:` in
  compose and no `--user` flag) and it will `chown` the data directory to
  `10001:10001` on boot, then drop to uid 10001 to run the app. No manual step
  is needed.
  - If the data directory is on a genuinely **read-only** mount, or the chown
    can't be applied (e.g. root-squashed NFS), the container logs one error
    naming the exact fix and exits — it does **not** crash-loop. Apply it on the
    host: `chown -R 10001:10001 <the directory you mount to $DATA_DIR>`.
  - If you pin the container to a **non-root** user yourself (e.g. Kubernetes
    `securityContext.runAsUser: 10001`), pre-`chown` the volume to `10001:10001`;
    the entrypoint can't migrate it in that case and will exit with the same
    clear error if it isn't writable.

> **Note on v1.4.0:** that release made the container non-root but did **not**
> auto-migrate, so deployments bind-mounting an old root-owned directory
> crash-looped on a read-only database. Upgrade straight to **v1.4.1**, which
> fixes this. If you already worked around it with a manual `chown`, no further
> action is needed.

## Security

This app has **built-in authentication** (OIDC SSO + a local admin fallback) —
see [Authentication](#authentication). It is **off by default**, and when off the
app **refuses to start** unless you explicitly opt into open mode, so it is never
unauthenticated on a network by accident. The hardening below applies regardless
of how access control is handled.

- **SSRF egress controls.** The CRL URL, the URLs from a certificate's
  `CRLDistributionPoints` extension, and the Uptime Kuma push URL are all
  validated before any server-side fetch: only `http`/`https` is allowed,
  redirects are disabled, and loopback / link-local (incl. the
  `169.254.169.254` cloud-metadata address) / multicast / reserved destinations
  are always blocked. Private (RFC 1918 / ULA) ranges are blocked too unless you
  set `CRL_BLOCK_PRIVATE=false` — internal-PKI users fetching CRLs from private
  hosts should instead allowlist them via `CRL_ALLOWED_HOSTS` (hostnames, IPs, or
  CIDRs). Connections are pinned to the validated IP to limit DNS rebinding.
- **Download cap.** CRL downloads are capped at the configured maximum size
  (streamed) so a hostile or oversized endpoint can't exhaust memory. The cap
  defaults to `MAX_CRL_BYTES` and can be adjusted at runtime in **Settings**.
- **CSRF.** State-changing API requests require an `X-Requested-With` header and
  a JSON content type, which browsers can't send cross-origin without a CORS
  preflight the app never grants.
- **Secrets.** The Uptime Kuma push URL embeds a token. It is stored in SQLite
  and never logged. The bulk list endpoint returns it **masked**, but the
  single-monitor detail view (used by the edit/clone form) returns it in full so
  the operator can verify it — keep the app behind your reverse proxy. The
  **webhook URL** is handled the same way: stored masked and revealed only via a
  CSRF-guarded admin endpoint, never logged in full. The **SMTP
  username/password** are stronger secrets still: they are read only from the
  environment (`CRL_SMTP_USERNAME` / `CRL_SMTP_PASSWORD`), never persisted to the
  database, never returned by the API, and never logged.
- **Error messages.** Network/parse errors are returned to clients as generic,
  category-level messages (full detail is logged server-side) so they can't be
  used as an SSRF reconnaissance oracle.
- **Abuse limits.** Per-IP rate limits on mutating and on-demand-check
  endpoints, a cap on PEM size, and a cap on monitor count.
- **Direct exposure.** `docker-compose.yml` binds to `127.0.0.1`. If you expose
  the container directly, set `TRUSTED_PROXY_HOPS=0` so clients can't spoof
  `X-Forwarded-*` headers.
- **Non-root container.** The app runs as a dedicated unprivileged user
  (`appuser`, uid/gid `10001`), not root, so a code-execution bug while parsing
  untrusted CRL data can't immediately yield root in the container. Port `8080`
  is unprivileged and the only runtime write is `/data`. Privileges are dropped
  by `docker-entrypoint.sh` at startup (see [Upgrading](#upgrading)), so a data
  directory left root-owned by an older image is migrated automatically rather
  than causing a crash-loop.
- **HTTP security headers.** Every response carries a set of defence-in-depth
  headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, a
  restrictive `Permissions-Policy`, and a locked-down `Content-Security-Policy`
  (`default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`,
  `base-uri 'none'`). The CSP keeps `'unsafe-inline'` for scripts/styles because
  the UI uses inline handlers, so it hardens framing and resource injection
  rather than inline-script XSS. `Strict-Transport-Security` is sent only when
  `CRL_SESSION_COOKIE_SECURE` is true (i.e. you're serving over HTTPS).

## Authentication

Sign-in is supported via **OIDC single sign-on** (e.g. authentik) and a **local
username/password** fallback. Users are identified by the stable OIDC `sub` claim
(never email); local passwords are hashed with **argon2id**; the app issues its
own signed, `HttpOnly` session cookie (the browser never holds the IdP's tokens).

Two **roles** are enforced server-side: **admin** (full access) and **viewer**
(read-only — every `GET` works, but any state-changing request returns HTTP 403).
OIDC group membership maps to admin via `CRL_OIDC_ADMIN_GROUPS` (fail-closed to
viewer); an optional IdP-group allowlist narrows who may sign in at all.

Non-interactive read-only clients can authenticate with a **bearer API token**
(`Authorization: Bearer crlm_<id>_<secret>`) instead of a session — `GET`-only, so
a token can never change anything. Admins mint and revoke tokens from the **API
Tokens** button; the plaintext is shown once and only its argon2 hash is stored.

**Fail-closed:** auth is off by default, and with no auth configured the app
**refuses to start** unless `CRL_ALLOW_OPEN_MODE=true` is set (for an isolated,
single-user box). Turn auth on with a session secret and a break-glass admin:

```ini
CRL_SESSION_SECRET=$(openssl rand -hex 32)
CRL_BOOTSTRAP_ADMIN_PASSWORD=change-me
```

then sign in with `admin` / that password, or wire up OIDC. **Full setup — the
authentik application/provider, the exact redirect URI
(`https://crlmonitor.goodloe.xyz/api/auth/oidc/callback`), every environment
variable, and the first-admin bootstrap — is in [docs/AUTH.md](docs/AUTH.md).**

## Reverse proxy

The app trusts `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and
`X-Forwarded-Prefix` (one proxy hop) via Werkzeug's `ProxyFix`.

### Own (sub)domain at root — simplest

Leave `URL_PREFIX` empty.

**nginx:**
```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

### Under a subpath, e.g. `https://host/crl`

Set `URL_PREFIX=/crl` (in `.env` or compose). The UI uses relative paths, so it
adapts automatically; setting the prefix makes the app respond at `/crl/...`
and correctly 404 elsewhere.

**nginx (no trailing slash on `proxy_pass`, so the `/crl` prefix is preserved):**
```nginx
location /crl/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /crl;
}
```

### Traefik (labels)

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.crl.rule=Host(`crl.example.com`)"
  - "traefik.http.services.crl.loadbalancer.server.port=8080"
```

## How a check works

For each enabled monitor whose `next_run` is due, the app:

1. Loads the certificate and issuer from stored PEM.
2. Resolves a CRL distribution point — an explicit override URL, otherwise the
   URLs in the certificate's `CRLDistributionPoints` extension.
3. Downloads the CRL (streamed, size-capped, HTTP redirects disabled) and parses
   it as DER (falling back to PEM) with the `cryptography` library.
4. Verifies the CRL signature against the issuer, confirms the CRL issuer matches
   the issuer certificate, checks `thisUpdate` / `nextUpdate` freshness, and looks
   up the certificate's serial number in the revoked list.
5. Stores status, message, download time, and the update window; appends a
   history row **only when the status changes**; optionally pushes to Uptime
   Kuma.

No `openssl` CLI is invoked — it's all in-process via `cryptography`.

## Enabling / disabling a monitor

Each monitor can be enabled or disabled from its row (or the edit form). A
disabled monitor is skipped by the scheduler. Every enable/disable (and the
initial create) is written to an **audit log** with a timestamp, both for the
trail (`GET /api/monitors/{id}/audit`) and so uptime reports can account for the
periods a monitor was intentionally off.

## Uptime reports & maintenance windows

Open **Reports** in the toolbar. Pick a time frame (quick ranges or custom
from/to) and, optionally, specific monitors (none selected = all). Three views:

- **Uptime** — per-monitor uptime %, with a breakdown of up / down / maintenance
  / disabled / excluded / no-data time, and the list of downtimes in range. Each
  downtime shows the **reason** and an editable **comment** stored on the
  status-change event for future reports. Each downtime also has an
  **Exclude / Re-include** button that drops (or restores) that single outage
  from the uptime calculation; the choice is persisted on the status-change row,
  so it carries across future reports.
- **All downtimes** — a single chronological list of every downtime across the
  selected monitors for the period.
- **Maintenance windows** — define windows (per monitor or for all monitors)
  whose time is **excluded** from uptime calculations. While a check falls
  inside an active window (one scoped to that monitor, or a global window with
  no monitor), the outbound **Uptime Kuma push is suppressed** — the check still
  runs and its status/history are recorded as usual, but no heartbeat is sent,
  so planned work doesn't trip the external alert. The suppressed push is shown
  per monitor as *Uptime Kuma: suppressed (maintenance window)* and recorded as
  a `maint` push outcome.

Uptime is **time-weighted**: each status holds from its change until the next,
and the percentage is up-time ÷ (up + down) over the window. Three options are
chosen *at report time*:

- **Down counts as** — *anything not Valid* (Revoked/Error count as down) or
  *only errors* (Revoked is treated as “answered” = up).
- **Disabled periods** — *excluded* from totals, *counted as downtime*, or
  *ignored* (use whatever status was last recorded).
- **Exclude maintenance** — whether maintenance-window time is removed from
  totals (downtimes inside a window are shown but flagged as excluded).

Individually **excluded** outages (via each downtime's Exclude button) are
dropped from the calculation regardless of the options above and are flagged
in the list; the excluded time is surfaced in the per-monitor breakdown.

## Notifications

Besides the Uptime Kuma heartbeat, the app has two **native** alert channels,
both configured in **Settings** (seeded from the `CRL_*` env vars in the
[notification table](#notification-channels-environment-variables)):

- **Email (SMTP).** STARTTLS, implicit-TLS (SMTPS) or plain transport, with
  configurable host/port/from/to/timeout. The SMTP host is validated against the
  same SSRF/egress policy as every other outbound connection before the socket
  is opened. SMTP **username/password are env-only secrets** — set
  `CRL_SMTP_USERNAME` / `CRL_SMTP_PASSWORD` in the environment; they are never
  stored in the database, returned by the API, or written to the logs.
- **Webhook.** POSTs a small JSON payload
  (`event`, `monitor_id`, `alias`, `status`, `message`, `crl_uri`, `timestamp`)
  through the same validated, IP-pinned outbound path as CRL/Kuma fetches, so it
  cannot be pointed at internal/blocked addresses. The webhook URL may carry a
  token, so it is stored **masked**; the full value is shown only via a
  CSRF-guarded reveal endpoint and is never logged in full.

Alerts fire on status **transitions**, not on every check:

- A **down** alert is sent only once the failing streak reaches
  `CRL_ALERT_FAILURE_THRESHOLD` consecutive failing checks (flap suppression);
  intermediate flaps below the threshold send nothing.
- A **recovered** alert is sent once when the monitor returns to Valid.
- During an active **maintenance window** the alert state machine is *held* and
  no notification is sent, so planned work can't raise a false alarm — the same
  behaviour as the suppressed Uptime Kuma push.

Each channel is **fail-closed**: if it is disabled or not fully configured it is
simply a no-op. Use the **Send test** button in Settings to exercise every
configured channel.

## Selectable verification tests

Every step of a check is an individually selectable **test**, in two groups.

**Foundational tests** form a dependency chain — each one is a prerequisite for
the next. When one fails the check can't continue, so the dependent tests are
skipped. They're all on by default; deselecting one means its failure is still
recorded but no longer flips the monitor to an error.

| Foundational test | What it checks |
|---|---|
| **Certificate & issuer load** | Both PEMs parse into valid X.509 certificates. |
| **CRL URL available** | A URL was supplied or found in the cert's CRL Distribution Points. |
| **CRL distribution point reachable** | The HTTP GET to a distribution point succeeds. |
| **HTTP 200 response** | A distribution point returns status code 200. |
| **CRL parses (DER/PEM)** | The body decodes as a DER (or PEM) X.509 CRL. |

**Evaluation tests** inspect a successfully parsed CRL:

| Evaluation test | What it checks |
|---|---|
| **Certificate revocation status** | The certificate's serial is **not** present in the CRL's revoked list. When revoked, the message includes the revocation date and (if present) the CRLReason code (e.g. `keyCompromise`). |
| **CRL signature verification** | The CRL is cryptographically signed by the issuer certificate. |
| **CRL issuer match** | The CRL's `issuer` matches the issuer certificate's subject. |
| **thisUpdate sanity** | `thisUpdate` (last update) is present and not future-dated (5 min skew). |
| **nextUpdate freshness** | `nextUpdate` is present and not already in the past (stale CRL). |
| **CRL Number** | The `cRLNumber` extension is present and has not regressed below the last value seen for this monitor (a rollback can indicate a replayed/stale CRL). Off by default. |
| **Signature algorithm strength** | The CRL is signed with a modern algorithm — fails on a weak hash (MD5 / SHA-1). EdDSA and SHA-256+ pass. Off by default. |
| **Issuing Distribution Point** | The CRL's `issuingDistributionPoint` scope is consistent with the certificate (user/CA/attribute-cert scope) and the fetched URL. An absent IDP passes (the extension is optional). Off by default. |
| **Delta CRL** | Follows the **Freshest CRL** pointer, fetches and verifies the delta CRL (Delta CRL Indicator + signature), and applies its entries over the base when determining revocation. Passes when no delta is referenced. Off by default. |
| **Response-time threshold** | The CRL download round-trip is under a configurable limit (ms). Off by default. |
| **Monitored certificate expiry** | The monitored certificate's own `notAfter` (read via the tz-aware accessor). **Warns** while it expires within `CRL_CERT_EXPIRY_WARN_DAYS` (default 30) and **fails** once it has expired; the message reports the days remaining (or days overdue). A warning does not fail the monitor's overall status; an expired certificate does. Off by default. |
| **Issuer certificate expiry** | The same check applied to the issuer certificate — warn as it approaches `notAfter`, fail once expired. Off by default. |

The expiry warning window is set globally by the `CRL_CERT_EXPIRY_WARN_DAYS`
environment variable (default `30`) and can be overridden at runtime via the
`cert_expiry_warn_days` setting (DB-over-env, like the other defaults).

Selection works at two levels:

- **Global default** (Settings → *Default verification tests*) applies to every
  monitor that doesn't override it. Stored in the `default_tests` setting. The
  default set is everything *except* **CRL Number**, **Signature algorithm
  strength**, **Issuing Distribution Point**, **Delta CRL**,
  **Response-time threshold**, **Monitored certificate expiry**, and
  **Issuer certificate expiry**, which are opt-in.
- **Per monitor** (Add/Edit → *Verification tests*) either inherits the global
  default or pins its own set.

The dashboard shows a coloured pill per test on each monitor's row (green =
pass, amber = warn, red = fail, grey = skipped), and the overall status reflects only the
tests you enabled — e.g. disabling **Certificate revocation status** means a
revoked cert won't flip the monitor to `Revoked`. These per-check pills can be
hidden globally with **Settings → Show the tests that were run** (the
`show_test_pills` setting; on by default).

> **Note:** This tool is aimed at PKIs where CRLs are published and required —
> e.g. federal PIV/PIV-I — and works against any HTTP(S)-published RFC 5280 CRL.

## API

All endpoints are under `<prefix>/api`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | Health check (used by Docker HEALTHCHECK). |
| GET | `/api/monitors` | List monitors (no PEM payload). |
| POST | `/api/monitors` | Create a monitor. |
| GET | `/api/monitors/{id}` | Get one monitor (includes PEM). |
| PUT | `/api/monitors/{id}` | Update a monitor. |
| DELETE | `/api/monitors/{id}` | Delete a monitor. |
| GET | `/api/monitors/export` | **Admin:** download all monitor config as portable JSON (no secrets). |
| POST | `/api/monitors/import` | **Admin:** upsert monitors from that JSON (keyed by `cert_alias`). |
| POST | `/api/monitors/{id}/check` | Run a check now. |
| POST | `/api/monitors/{id}/enable` | Enable the monitor (audited). |
| POST | `/api/monitors/{id}/disable` | Disable the monitor (audited). |
| GET | `/api/monitors/{id}/history?limit=N` | Status-change history (with `id` + `comment`). |
| GET | `/api/monitors/{id}/crl-data?limit=N` | Captured CRL-metadata snapshots over time (newest first). |
| GET | `/api/monitors/{id}/response-times?limit=N` | Recent per-check response-time samples (`{timestamp, response_ms, status}`), oldest-first; feeds the dashboard latency sparkline. |
| GET | `/api/monitors/{id}/audit` | Enable/disable/create audit log. |
| PUT | `/api/history/{id}` | Set/clear the comment on a status-change row. |
| PUT | `/api/history/{id}/exclude` | Exclude/re-include that outage from uptime (`{"excluded": bool}`). |
| GET/POST | `/api/maintenance` | List / create maintenance windows. |
| DELETE | `/api/maintenance/{id}` | Delete a maintenance window. |
| GET | `/api/reports/uptime` | Per-monitor uptime + downtimes for a window. |
| GET | `/api/reports/downtimes` | Flat downtime list across selected monitors. |
| GET | `/api/tests` | Catalogue of selectable verification tests (`key` + `label`). |
| GET/PUT | `/api/settings` | Logging settings and the global `default_tests`. |

The report endpoints accept `from`/`to` (ISO 8601), `monitor_ids` (CSV; empty
= all), `down_mode` (`not_valid`|`error_only`), `disabled_mode`
(`exclude`|`down`|`ignore`), and `exclude_maintenance` (`true`|`false`).

Monitor objects carry a `tests` field: `null` means "inherit the global default
set", and an array of test keys (e.g. `["cert_status","crl_signature"]`) pins
that monitor's own selection. A `response_time_ms` field (or `null` to inherit
the global default) sets the limit for the response-time test. The most recent
per-test outcomes are returned in `last_checks`. The `uptime_kuma_url` field is
returned in full by the single-monitor `GET /api/monitors/<id>` and **masked**
in the `GET /api/monitors` list; a boolean `uptime_kuma_url_set` indicates
whether one is configured.

State-changing requests (`POST`/`PUT`/`DELETE`) must include an
`X-Requested-With` header and a JSON body, and are rate-limited per client IP.

## Metrics

`GET /metrics` (note: **not** under `/api`) serves a read-only
Prometheus/OpenMetrics exposition in the text format
(`Content-Type: text/plain; version=0.0.4`). It is hand-rendered straight from
the database — it never triggers a check and never emits secrets. Point a
Prometheus scrape job at `<prefix>/metrics`.

Per-monitor gauges are labelled by `id` and `alias` (label values are escaped):

| Metric | Meaning |
|---|---|
| `crl_monitor_up` | `1` if the monitor's last status was `Valid`, else `0`. |
| `crl_monitor_last_check_age_seconds` | Seconds since the monitor was last checked. |
| `crl_monitor_response_time_ms` | CRL download time (ms) observed on the last check. |
| `crl_monitor_revoked_certificates` | Revoked entries in the latest captured CRL snapshot. |
| `crl_monitor_next_update_seconds` | Seconds until the current CRL's `nextUpdate` (negative once overdue). |
| `crl_monitor_consecutive_failures` | Current consecutive-failure streak. |

Plus `crl_monitor_build_info{version="…"}` (constant `1`) and
`crl_monitor_scrape_monitors_total` (number of monitors in the scrape).

**Auth:** fail-closed. When authentication is active, `/metrics` requires a
session like the rest of the API unless `CRL_METRICS_PUBLIC=true`, which permits
anonymous scrapes (a Prometheus server cannot log in). In open mode it is
anonymous like everything else.

## Data & backup

Everything is in the `crl_data` volume at `/data/crl_monitor.db`. Back it up
with:

```bash
docker compose exec crl-monitor sh -c "cat /data/crl_monitor.db" > backup.db
```

### Config import / export

The **Settings** dialog (and the `GET /api/monitors/export` /
`POST /api/monitors/import` endpoints) let an admin snapshot and restore every
monitor's **configuration** as portable JSON — handy for backup, review in git,
or migrating between instances.

The export document looks like:

```json
{
  "format": "crl-monitor-config",
  "version": 1,
  "app_version": "1.x.y",
  "exported_at": "2026-01-01T00:00:00+00:00",
  "monitors": [
    {
      "cert_alias": "example",
      "cert_pem": "-----BEGIN CERTIFICATE-----\n…",
      "issuer_pem": "-----BEGIN CERTIFICATE-----\n…",
      "crl_uri": "http://crl.example/ca.crl",
      "frequency_min": 60,
      "enabled": true,
      "tests": ["cert_status", "crl_signature"],
      "response_time_ms": null,
      "schedule_mode": null,
      "safety_window_min": null,
      "retry_min": null,
      "uptime_kuma_url_set": true
    }
  ],
  "settings": { "...non-secret global settings..." }
}
```

What is **not** exported: internal database ids, all runtime/measurement state
(status, last run, failure counters, last CRL number, …), and **any secret**.
In particular the **Uptime Kuma push URL embeds a secret token**, so its value
is never exported — only the boolean `uptime_kuma_url_set` tells you one was
configured, and you must re-enter it after an import. Auth credentials and the
session secret are environment-only and never touch the database or an export.
The global `settings` block is included for reference only; **import ignores it
and only upserts monitors**.

Import validates every record the same way the create form does and **upserts
idempotently keyed by `cert_alias`** (update if the alias already exists, else
create). A malformed record is reported as `failed` with a reason and does
**not** abort the batch — the response is a per-record result list plus
`created` / `updated` / `failed` counts. It accepts either an export document
or a bare JSON array of monitor objects.

> **Access control.** Import/export are gated to administrators (the user
> `is_admin` flag; in open/single-user mode the implicit anonymous principal is
> an admin). The app has no full role model yet — when RBAC lands, the
> `_require_admin()` helper is the single place that tightens this.

## Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest -q
```

`tests/test_crl.py` builds a throwaway CA, certificate and signed CRL in memory
and drives the check engine end to end (valid, revoked, bad signature, stale,
unreachable). `tests/test_security.py` guards the SSRF egress controls,
IP-pinned fetch, CSRF requirement, and XSS-safe rendering.

## Versioning & releases

This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with a `v` prefix (`vMAJOR.MINOR.PATCH`, e.g. `v1.2.0`):

- **MAJOR** — breaking changes
- **MINOR** — new backward-compatible features
- **PATCH** — backward-compatible bug fixes

Commits use [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:` → minor, `fix:` → patch, `feat!:` / `BREAKING CHANGE:` → major;
`chore:`, `docs:`, `refactor:`, `test:`, `ci:` carry no version bump). Notable
changes are recorded in [CHANGELOG.md](CHANGELOG.md) in
[Keep a Changelog](https://keepachangelog.com/) format (Added / Changed / Fixed
/ Removed).

Releases are cut by tagging an annotated `vX.Y.Z` tag on `main`. Pushing the tag
builds and publishes the Docker image to GHCR tagged with both the version
(`:vX.Y.Z`) and `:latest`.

## Notes

- Run with a **single** gunicorn worker (the Dockerfile does this) so the
  in-process scheduler runs exactly once. Concurrency for the handful of
  monitors + UI comes from threads, which is plenty for I/O-bound CRL downloads.
- For more than a few dozen monitors — or very large CRLs — you'd want a real
  scheduler/queue and a client/server database; out of scope here by design.
