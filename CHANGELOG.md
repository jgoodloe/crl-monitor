# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with a `v` prefix (e.g. `v1.2.0`).

## [Unreleased]

## [v1.5.0] - 2027-01-02

This release brings crl-monitor to feature/security parity with the sibling
ocsp-monitor: a security-hardening batch, a complete audit trail, richer
observability, and a degraded **Warning** status tier. All changes follow the
established patterns (additive SQLite migrations, `CRL_*` env seeding with
DB-over-env resolution, fail-closed defaults, strict CSP, no new runtime
dependencies).

### Added
- **Complete audit trail + global audit view.** The `audit_events` table (and a
  new admin-only `GET /api/audit` feed) now records the security-relevant
  actions that previously went unrecorded: **auth** — `login_success` /
  `login_failure` / `logout` for both local and OIDC logins (a failed login
  records the attempted username, **never** the password); **API tokens** —
  `token_created` / `token_revoked` (by id and name only, never the plaintext
  token or its hash); **settings** — `settings_changed` (the changed **key
  names only**, never a secret value such as the webhook URL); and **monitors**
  — `updated` and `deleted`, complementing the existing create/enable/disable
  events. A new optional non-secret `detail` column carries the subject / key
  names / token id+name and is designed so a secret can never land in the trail.
  The global feed is admin-gated, newest-first, with a bounded `limit` (capped
  by `CRL_AUDIT_LIMIT_MAX`, default 1000) and optional `from`/`to` window. A
  lightweight migration relaxes the legacy `monitor_id NOT NULL` constraint (so
  system events use a NULL monitor_id) and adds `detail`. The dashboard gains an
  admin-only **Audit** button; the per-monitor audit feed now includes `detail`.
- **Degraded "Warning" status.** A check whose CRL was fetched and authenticated
  but raised one or more advisory warnings (a certificate/issuer nearing expiry,
  a weak signature algorithm) now yields an amber, degraded-but-up **Warning**
  status instead of a clean `Valid`. A new `warning_mode` (`up` default, or
  `down`) — a global default (`CRL_WARNING_MODE`, DB-over-env) with an optional
  per-monitor override — controls whether a Warning counts against uptime %,
  fires a down-alert, pushes Uptime Kuma "down", and zeroes `crl_monitor_up`.
  With the `up` default, a Warning is treated exactly like `Valid` for uptime,
  alerting, the Kuma push and the metric — only the label (and the surfaced
  advisory) changes — so existing deployments are unaffected. Surfaced in the
  dashboard (amber pill) and the add/edit-monitor and Settings forms.
- **Uptime / SLA metric.** `/metrics` gains `crl_monitor_uptime_ratio` (0–1),
  a maintenance-aware uptime ratio over a trailing window
  (`CRL_METRICS_UPTIME_WINDOW_HOURS`, default 24h), reusing the uptime report
  computation so Grafana/Alertmanager can alert on an SLA breach rather than
  only instantaneous up/down. A monitor with no data in the window emits no
  sample (absent, not a misleading `0`).
- **Per-check breakdown in status History.** Each status-change event now stores
  its per-test `PASS`/`FAIL`/`SKIP` breakdown (new `history.checks` column), so a
  History row expands into the individual check results instead of only the
  composed summary line. Rows recorded before this version simply have no
  breakdown. Exposed via the history API's parsed `checks` array.
- **Network diagnostics in History detail.** A status-change event now records
  the check's network detail (the CRL host, the addresses DNS resolved to, and
  the IP the egress policy pins); on an unreachable/transient failure each
  resolved IP is additionally TCP-probed so the detail shows which addresses
  answer a connection at all (host down vs. DNS pointing somewhere dead). New
  `history.net` column, shown **only** in the authenticated History view — the
  client-facing status message stays category-level so it can't be an SSRF
  reconnaissance oracle.

### Changed
- **Status-history retention is now primarily by age.** Retention was a fixed
  200-row-per-monitor cap, which for a frequently-checked monitor could be only
  hours of data and made the 7/30-day uptime views look like they "lost"
  history. Status history is now kept **90 days** (`CRL_HISTORY_RETENTION_DAYS`),
  pruned on write; the per-monitor row ceiling remains as a safety net against
  runaway growth but its default is raised (`HISTORY_LIMIT` 200 → 10000). Rows
  carrying an operator comment **or an uptime exclusion** are never pruned by
  either mechanism (the exclusion is now also protected, closing a latent gap
  where an excluded-but-uncommented outage row could be trimmed).

### Fixed
- **gunicorn control-server error under the non-root runtime.** The image ran
  gunicorn 27 as uid 10001 (via `setpriv`) but left `HOME=/root` (the base-image
  default), so gunicorn 27's control server — and any library writing under
  `$HOME` — failed with `[Errno 13] Permission denied: '/root/.gunicorn'` on
  every boot (the app still served, but logged an error each start). The image
  now provisions a writable `/home/appuser` and sets `ENV HOME` to it, which
  `setpriv` passes through the privilege drop. The CI boot test now also fails
  on any privilege-denied or `ERROR` line in the startup log.

### Security
- **Request-body cap** (CWE-770): a global `MAX_CONTENT_LENGTH`
  (`CRL_MAX_CONTENT_LENGTH`, default 16 MiB; 0 disables) rejects an oversized
  body with `413` before any handler reads it, complementing the existing
  per-PEM and monitor-count limits.
- **Bounded login-throttle map** (CWE-770): the per-`(ip, username)` failed-login
  map is now pruned of expired entries once it grows past a cap, so a flood of
  distinct keys can't grow it without bound (mirrors the request rate-limiter's
  existing bound).
- **Log/CRLF-injection guard** (CWE-117): a logging filter flattens CR/LF in
  rendered log messages, so an operator-controlled value (a monitor alias or CRL
  URL) can't forge extra log lines. Exception tracebacks are unaffected.

## [v1.4.3] - 2026-12-31

### Changed
- Bumped Authlib 1.9.12 → 1.10.0.
- **Lockfiles now resolve for Python 3.12** (the oldest interpreter any consumer
  uses — CI runs 3.12, the Docker image runs 3.15). The `requirements.txt` /
  `requirements-dev.txt` regen commands now pass `uv pip compile … --python-version
  3.12`, and the regenerated locks include dependencies that are conditional on
  older Pythons — notably `typing-extensions; python_version < "3.13"`, newly
  required by Authlib 1.10.0. Without the pinned floor, `uv` resolved the lock for
  whatever interpreter happened to generate it (3.13+), silently omitting that
  dependency and breaking `pip install --require-hashes` on CI's Python 3.12.

### Security
- Refreshed the digest-pinned base image (`python:3.15-slim`
  `614f360…` → `0f67aa5…`), pulling the latest upstream Debian/Python security
  updates into the published container (#98).

## [v1.4.2] - 2026-12-20

### Added
- CI boot test (`tests/boot_migration_test.sh`), run in the image-publish
  pipeline after the image is built but before it is pushed: it seeds a
  root-owned data volume, runs the built image, and asserts the entrypoint
  auto-migrates ownership to uid 10001 and the process drops to that uid. This
  is a regression guard for the v1.4.0 crash-loop fixed in v1.4.1, exercising
  the one entrypoint path the unit tests can't (the root migrate-and-drop path,
  which needs a real root container plus `setpriv`).

### Changed
- **Reproducible, tamper-evident builds** (#27). Runtime dependencies are now a
  fully pinned, hashed lockfile: `requirements.in` holds the human-edited direct
  deps, and `requirements.txt` is generated from it (`uv pip compile
  --generate-hashes --universal`) with the complete transitive closure and
  per-artifact hashes. Test/CI dependencies are locked the same way
  (`requirements-dev.in` → hashed `requirements-dev.txt`), since CI installs both
  files together and the hashed runtime lock puts pip in `--require-hashes` mode
  for the whole install. The Dockerfile installs the runtime lock with `pip
  install --require-hashes`, and the base image is pinned by digest
  (`python:3.15-slim@sha256:…`) instead of a floating tag. Dependabot bumps both
  the pins and the digest; `apt-get upgrade` still layers OS security fixes on
  top, so OS-package CVE remediation is unaffected.

## [v1.4.1] - 2026-12-13

### Fixed
- **Container no longer crash-loops on a data dir left root-owned by an older
  image** (regression from #25 in v1.4.0). When the image went non-root
  (`USER 10001`), existing deployments that bind-mount a host data directory
  created by the previous root-running image could not write their SQLite
  database (`attempt to write a readonly database`), so the worker failed to
  boot and the container restarted indefinitely. The image now drops privileges
  via a small `docker-entrypoint.sh` (Postgres-style) instead of a static
  `USER` directive:
  - started as root, it **migrates** ownership of `$DATA_DIR` (and the DB) to
    `10001:10001` when needed, then drops to uid 10001 with `setpriv` before
    exec'ing gunicorn — so old root-owned volumes fix themselves automatically;
  - if the data dir still isn't writable (e.g. a genuinely read-only mount), it
    logs **one** actionable error naming the exact `chown` and **exits non-zero**
    instead of crash-looping with an opaque "Worker failed to boot";
  - a container started with an explicit non-root user (e.g. Kubernetes
    `runAsUser: 10001`) is detected, skips the migration it can't perform, and
    verifies writability in place.
  The app still runs as the unprivileged uid 10001; only the brief entrypoint
  prologue runs as root. The user is now created with a **matching uid and gid**
  (`10001:10001`) — the earlier build left the gid at an unrelated default.
  Operators who already applied the manual `chown` from the v1.4.0 notes need do
  nothing further.

## [v1.4.0] - 2026-12-13

### Added
- **CRL failure classification with class-aware retry** (#16). CRL check
  failures are now classified as **permanent** (malformed, unparseable, bad
  signature, issuer mismatch, misconfigured or invalid URL, or a reachable
  endpoint returning a 4xx), **temporary** (endpoint unreachable, timeout, DNS,
  connection refused, or an HTTP 5xx/429), or **stale** (reachable and
  authenticated but past the CRL's own `nextUpdate`). Previously every failure
  collapsed to a single `Error` and was retried identically. Now:
  - **Permanent** failures are **not fast-retried** — they fall back to the
    normal schedule and are logged once, so a wrong URL or forged CRL isn't
    hammered; a config fix or a newly published valid CRL clears them.
  - **Temporary** failures keep the bounded exponential backoff, and every
    retry interval now gets **±jitter** (`CRL_RETRY_JITTER`, default 15%) so a
    shared distribution point going down doesn't resynchronize all monitors
    onto the same tick.
  - **Sparse-availability**: after `CRL_SPARSE_FAILURE_THRESHOLD` (default 5)
    consecutive temporary failures a source is treated as seldom-online — the
    retry cap widens to `CRL_SPARSE_RETRY_MAX_MIN` (default 24 h) so it's polled
    at a slow cadence instead of being hammered or given up on.
  - **Stale grace** (`CRL_STALE_GRACE_MIN`, default `0` = off): while a CRL is
    reachable and authentic but merely late, the monitor keeps its
    last-known-good status and re-checks sooner, escalating to a failure only
    once the CRL is overdue by more than the grace window.
  The failure category is derived internally (including the HTTP status code)
  for retry policy and logging; the client-facing message stays category-level
  so it can't be used as an SSRF reconnaissance oracle.
- **Retry failed Uptime Kuma pushes** (#15). A heartbeat push that fails
  transiently — a network error, or an HTTP 5xx/429 from the push endpoint — is
  now retried up to `CRL_KUMA_PUSH_RETRIES` extra times (default 2) with a
  short, jittered exponential backoff whose cumulative sleep is capped at
  `CRL_KUMA_PUSH_MAX_WAIT` seconds, so the single serial scheduler thread is
  never stalled for long. A blocked (egress-policy) push and a 4xx other than
  429 are terminal and never retried. The final outcome is still surfaced in the
  UI / check response and logged. Set `CRL_KUMA_PUSH_RETRIES=0` to restore the
  previous single-attempt behaviour.

### Changed
- **Container runs as a non-root user** (#25). The image now creates a
  dedicated `appuser` (uid `10001`) and switches to it with a `USER` directive;
  the Flask app, the background scheduler, and every parse of remote/untrusted
  CRL data now run as uid `10001` instead of root. `/data` is created and
  `chown`ed to the user before the `VOLUME` declaration so freshly-created named
  volumes inherit non-root ownership. Nothing in the app needs root — port
  `8080` is unprivileged and the only runtime write is the SQLite database under
  `/data` — so this is a pure blast-radius reduction. Application code under
  `/app` stays root-owned and read-only to the runtime user.
  - **Upgrade note:** an *existing* named volume (e.g. `crl_data`) still holds
    root-owned files, which uid `10001` cannot write. Fix ownership once before
    starting the upgraded container:
    `docker compose run --rm --user root crl-monitor chown -R 10001:10001 /data`
    (or, without compose: `docker run --rm -v crl_data:/data busybox chown -R
    10001:10001 /data`). Fresh deployments need no action.

## [v1.3.1] - 2026-12-12

### Security
- **HTTP security headers** on every response, via an `@app.after_request`
  hook. Adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, a
  restrictive `Permissions-Policy` (denies geolocation/camera/microphone/
  payment/usb), and a locked-down baseline `Content-Security-Policy`
  (`default-src 'self'`; `frame-ancestors 'none'`; `object-src 'none'`;
  `base-uri 'none'`; `connect-src`/`form-action`/`img-src`/`font-src` scoped to
  `'self'`, with `img-src` also allowing `data:`). `script-src`/`style-src`
  keep `'unsafe-inline'` because the single-page UI relies on inline scripts,
  styles, and `onclick` handlers — the CSP therefore hardens framing and
  resource injection rather than inline-script XSS (tightening to a nonce
  policy would require removing the inline handlers first). HTTP Strict
  Transport Security (`max-age=31536000; includeSubDomains`) is emitted only
  when `CRL_SESSION_COOKIE_SECURE` is true, so it is never advertised on a
  plain-HTTP deployment. Each header uses `setdefault`, so a route may still
  override it. No new dependency is added.

## [v1.3.0] - 2026-12-12

### Added
- **Prometheus/OpenMetrics `/metrics` endpoint** (#70). A new read-only
  `GET /metrics` route hand-renders the Prometheus text exposition format
  (`text/plain; version=0.0.4`) straight from the database — it never triggers
  a check and never emits secrets. It exposes per-monitor gauges labelled by
  `id` and `alias` (label values are escaped): `crl_monitor_up`,
  `crl_monitor_last_check_age_seconds`, `crl_monitor_response_time_ms`,
  `crl_monitor_revoked_certificates` (from the latest snapshot),
  `crl_monitor_next_update_seconds`, and `crl_monitor_consecutive_failures`,
  plus `crl_monitor_build_info` and `crl_monitor_scrape_monitors_total`. The
  endpoint is fail-closed: when authentication is active it requires a session
  like the rest of the API unless the new `CRL_METRICS_PUBLIC=true` opt-in is
  set, which permits anonymous scrapes (e.g. by a Prometheus server that cannot
  log in). No new dependency is added.
- **Certificate & issuer expiry warning tests** (#73). Two new opt-in evaluation
  tests, `cert_expiry` and `issuer_expiry`, check the monitored certificate's
  and the issuer certificate's own `notAfter` (read via the tz-aware
  `not_valid_after_utc` accessor). Each **warns** while the certificate expires
  within `CRL_CERT_EXPIRY_WARN_DAYS` (default 30) and **fails** once it has
  expired, with the days remaining (or days overdue) in the check message. A
  warning does not fail the monitor's status; an expired certificate does. The
  window is configurable at runtime via the `cert_expiry_warn_days` setting
  (DB-over-env). Off by default, like the other threshold-driven tests.
- **Bulk import/export & backup of monitor configuration** (#74). A new
  admin-only `GET /api/monitors/export` downloads a portable JSON snapshot of
  every monitor's configuration (alias, certificate/issuer PEMs, CRL URL,
  schedule mode + safety window, selected tests, frequency, retry, enabled)
  plus the non-secret global settings, with a download-friendly
  `Content-Disposition`. `POST /api/monitors/import` upserts monitors from that
  document, idempotently keyed by `cert_alias` (update if the alias exists,
  else create), validating every record through the normal create/update path
  and returning a per-record result list (created/updated/failed + reason)
  without aborting the whole batch on a single bad record. **Export and Import**
  buttons are available in the Settings dialog. Secrets are never exported — in
  particular the token-bearing Uptime Kuma push URL is omitted (only a boolean
  `uptime_kuma_url_set` is reported). Gated to administrators via the existing
  `is_admin` flag; a comment/README note marks where RBAC will tighten this.
- **Read-only API tokens** (#71). Non-interactive clients can authenticate with a
  bearer token (`Authorization: Bearer crlm_<id>_<secret>`) instead of a session.
  A valid, non-revoked token grants **`GET`-only** access to the JSON API; any
  mutating method is refused with HTTP 403. Admins create and revoke tokens from
  the new **API Tokens** UI (and the admin-only `GET/POST /api/tokens`,
  `POST /api/tokens/<id>/revoke` endpoints). The plaintext is shown exactly once
  at creation; only an **argon2id** hash is stored, and listings never expose the
  hash or plaintext. `last_used_at` is tracked per token.
- **Viewer / admin roles (RBAC)** (#72). Accounts now have an **admin**
  (full access) or **viewer** (read-only) role, enforced **server-side** — viewers
  may read but every create/update/delete, enable/disable, settings change,
  maintenance and history edit is refused with HTTP 403. OIDC group membership
  maps to admin via the new `CRL_OIDC_ADMIN_GROUPS` (fail-closed: not in a listed
  group ⇒ viewer; re-evaluated each login when configured). The break-glass admin
  is always an admin, and existing accounts are backfilled to admin once on
  upgrade to preserve current behavior. `/api/auth/me` now reports the role, and
  the UI hides admin-only controls for viewers (server enforcement is
  authoritative). Open mode is unchanged (the anonymous principal is a full admin).
- **Native notification channels: email (SMTP) and a generic webhook** (#69).
  Beyond the Uptime Kuma heartbeat, the app can now send its own alerts on a
  monitor going **down** and **recovering**.
  - Alerts fire only on status **transitions**, not on every check, and are
    flap-suppressed: a "down" alert fires only after a configurable number of
    consecutive failing checks (`CRL_ALERT_FAILURE_THRESHOLD`, default `2`), a
    "recovered" alert fires once when it returns, and intermediate flaps are
    swallowed. The decision is a pure function (`compute_alert_transition`) with
    its state persisted on each monitor (new `alert_failures` / `alert_active`
    columns, migrated additively).
  - **Maintenance-aware:** during an active maintenance window the flap state
    machine is *held* (it does not advance toward a "down" alert) and no
    notification is sent — the same choke point that already suppresses the
    Uptime Kuma push.
  - **Email:** `smtplib` with STARTTLS, implicit-TLS (SMTPS) and plain
    transports; host/port/from/to/timeout/security are editable in **Settings**
    (seeded from `CRL_SMTP_*` env vars). The SMTP host is validated against the
    same SSRF/egress policy as outbound URLs before connecting. SMTP
    **username/password are env-only secrets** and are never stored in the DB,
    returned by the API, or logged.
  - **Webhook:** POSTs a JSON payload through the same `validate_outbound_url` +
    pinned-IP path as every other outbound request (so internal/blocked targets
    are refused). The webhook URL may carry a token, so it is stored **masked**
    and revealed only via a CSRF-guarded admin endpoint; it is never logged in
    full.
  - A **Send test** button and endpoint exercise each configured channel.
- **Per-check response-time history (latency trends)** (#75). A new
  `GET /api/monitors/{id}/response-times?limit=N` endpoint returns a bounded
  series of recent samples (`{timestamp, response_ms, status}`), ordered
  oldest-first (chronological) so it plots left-to-right. It reuses the existing
  `crl_snapshots` time series (which already records a `response_ms` per check),
  so no new storage was added; checks that measured no download are omitted.
  `limit` defaults to 100 and is clamped to `[1, 1000]`. The dashboard now draws
  a small dependency-free inline-SVG latency sparkline in each monitor's
  Download column.

### Fixed
- **The scheduler no longer hot-loops on a bad monitor URL** (#18). A CRL or
  Uptime Kuma URL with an out-of-range or non-numeric port raised an uncaught
  `ValueError`, so the monitor was retried every scheduler tick and a manual
  check returned HTTP 500. The port is now parsed into the normal policy error
  (treated as unreachable), and the scheduler pushes a monitor's `next_run`
  forward if a check ever raises unexpectedly.
- **A slow-drip CRL endpoint can no longer stall all monitoring** (#19).
  `_download_crl` now enforces an overall wall-clock budget in addition to the
  per-read timeout, so a trickling or black-holed distribution point is treated
  as unreachable instead of pinning the single scheduler thread indefinitely
  (which silently stopped every monitor while `/api/status` still reported ok).
- **A manual check no longer races the scheduler** (#20). Checks are serialized
  per monitor and the row is re-read inside the lock, preventing duplicate
  history rows (double-counted outages), double Uptime Kuma pushes, and lost
  `consecutive_failures` updates when a manual check overlaps a scheduled one.
- **Invalid integer request parameters are handled cleanly** (#22). A
  non-numeric `frequency_min` now returns HTTP 400 instead of 500, and the
  `?limit=` on the history / CRL-data endpoints is clamped to a positive value
  so `?limit=-1` can no longer bypass the row cap (SQLite treats a negative
  `LIMIT` as unlimited).
- **The response-time test measures only the CRL download** (#23). Timing now
  covers the successful download alone, not certificate/CRL parsing or earlier
  dead-distribution-point attempts, so a slow or dead first CDP can't make a
  fast download fail the configured threshold.
- **Rate-limit buckets are now bounded** (#24). The per-client-IP token-bucket
  map is pruned of fully-refilled idle entries once it grows large, so it can
  no longer grow without bound over a long-running container's lifetime.
- **Maintenance windows now suppress the Uptime Kuma push** (#68). A check whose
  time falls inside an active maintenance window (scoped to that monitor, or a
  global window) no longer sends an outbound Uptime Kuma heartbeat, so planned
  work doesn't register as downtime in the external monitor. The check still
  runs and its status/history are recorded; the suppressed push is recorded as
  a `maint` outcome and shown in the UI. A reusable `_in_maintenance_window`
  helper is the single choke point for this, so future notification channels
  share one definition of "in maintenance".

### Security
- **A forged or unsigned CRL can no longer force a false "Revoked"** (#28). A
  `Revoked` verdict is now trusted only when the CRL authenticated; if the
  signature or issuer-match test failed, the overall status is `Error` instead
  of reporting an attacker-supplied revocation as authoritative. (The reverse
  direction was already safe — a CRL that omits the serial never yields a false
  `Valid`.)

## [v1.2.1] - 2026-12-11

### Added
- **See the running version on the page.** The web UI header now shows the
  running application version next to the "CRL Monitor" title (e.g. `v1.2.1`), so
  you can confirm at a glance which build is serving the page — useful after a
  deploy, or when more than one instance is in play.
- **Version in the status API.** `/api/status` now returns a `version` field for
  scripted and monitoring checks (e.g.
  `{"status":"ok","database":"connected","version":"1.2.1"}`). The page and the
  API both read it from a single server-side source of truth (`__version__`), so
  the header, the API response, and the published image tag always agree.

## [v1.2.0] - 2026-12-11

### Added
- **Authentication.** Optional OIDC single sign-on (Authlib) against a standard
  issuer such as authentik, plus a local username/password fallback hashed with
  argon2id. Users are identified by the stable OIDC `sub` claim (never email), and
  the app issues its own signed, `HttpOnly`, `SameSite=Lax` session cookie (the
  browser never holds the IdP's tokens). There are no roles — any authenticated
  user has full access — with an optional `CRL_OIDC_ALLOWED_GROUPS` IdP-group
  allowlist. A break-glass local admin is provisioned from the environment.
  Everything is configured via `CRL_*` environment variables; see `docs/AUTH.md`.

### Security
- **Fail-closed startup.** With no authentication configured, the app now refuses
  to start unless `CRL_ALLOW_OPEN_MODE=true` is explicitly set — so it is never
  silently unauthenticated on a network.

### Changed
- Dependency and base-image maintenance since v1.1.3 (including the container base
  image moving to `python:3.15-slim`) — see the
  [commit history](https://github.com/jgoodloe/crl-monitor/compare/v1.1.3...HEAD).

## [v1.1.3] - 2026-11-11

- Dependency updates and maintenance since v1.1.2 — see the
  [commit history](https://github.com/jgoodloe/crl-monitor/compare/v1.1.2...v1.1.3).

## [v1.1.2] - 2026-06-17

### Fixed
- Uptime Kuma push URLs are normalized before sending (#14): a repeated slash in
  the path (e.g. `…//api/push/…`, which Uptime Kuma sometimes emits) is collapsed
  to a single slash, and any `status`/`msg`/`ping` query params pasted into the
  URL are dropped so they can't duplicate or override the values the app sends.

## [v1.1.1] - 2026-06-17

### Added
- Uptime Kuma push outcome is now recorded and surfaced: `push_to_uptime_kuma`
  checks for the `{"ok":true}` acknowledgement and returns `ok` / `blocked` /
  `error` / `failed`. The manual **Check** reports it, and each monitor row shows
  the last push result (stored in `monitors.last_kuma_push`).

## [v1.1.0] - 2026-06-17

### Changed
- Uptime Kuma push messages now include the CRL metadata captured for the CRL
  Data history — issuing CA, CRL number, revoked count, time remaining, and next
  update — appended to the status summary (falls back to the summary alone when
  no CRL was parsed).

### Added
- README screenshots (dashboard, uptime reports, add/edit monitor, CRL data
  history, status history).

## [v1.0.0] - 2026-06-17

Initial release of **CRL Monitor** — a single-container monitor for
HTTP(S)-published RFC 5280 CRLs, with a dashboard, selectable conformance
checks, uptime reporting, and CRL-metadata history.

### Added
- Core CRL checking: resolve CRL distribution points (or an explicit URL),
  download and parse the CRL (DER/PEM), verify its signature against the issuer,
  validate `thisUpdate`/`nextUpdate` freshness, and look up the certificate's
  revocation status (with revocation date and CRLReason code).
- SSRF-safe outbound fetching: URL validation plus DNS-rebinding-safe IP
  pinning, and a runtime-configurable maximum CRL download size.
- Selectable verification tests (foundational + evaluation), configurable
  globally and per monitor: CRL Number extension (rollback detection),
  weak signature-algorithm detection, Issuing Distribution Point scope,
  delta CRL / Freshest CRL support, and a response-time threshold.
- Scheduling: fixed-frequency or CRL `nextUpdate`-based scheduling with a
  safety window, plus a configurable retry/backoff policy after failed checks.
- CRL data history: per-check snapshots capturing the issuing CA, CRL number,
  number of revoked certificates, time remaining, `nextUpdate`, status, and
  response time, retained for a configurable period.
- Uptime reports and maintenance windows: time-weighted uptime, a downtime list
  with editable comments, maintenance windows, and per-outage exclusion from the
  uptime calculation (persisted across reports).
- Dashboard with per-check result pills (globally show/hide), status history,
  Uptime Kuma push integration, and a settings UI.
- Security hardening: CSRF protection and per-IP rate limiting on
  state-changing API requests; XSS-safe rendering.
- Packaging: Docker image published to GHCR and a `docker-compose.yml` for a
  single-container deployment.

[Unreleased]: https://github.com/jgoodloe/crl-monitor/compare/v1.4.3...HEAD
[v1.4.3]: https://github.com/jgoodloe/crl-monitor/compare/v1.4.2...v1.4.3
[v1.4.2]: https://github.com/jgoodloe/crl-monitor/compare/v1.4.1...v1.4.2
[v1.4.1]: https://github.com/jgoodloe/crl-monitor/compare/v1.4.0...v1.4.1
[v1.4.0]: https://github.com/jgoodloe/crl-monitor/compare/v1.3.1...v1.4.0
[v1.3.1]: https://github.com/jgoodloe/crl-monitor/compare/v1.3.0...v1.3.1
[v1.3.0]: https://github.com/jgoodloe/crl-monitor/compare/v1.2.1...v1.3.0
[v1.2.1]: https://github.com/jgoodloe/crl-monitor/compare/v1.2.0...v1.2.1
[v1.2.0]: https://github.com/jgoodloe/crl-monitor/compare/v1.1.3...v1.2.0
[v1.1.3]: https://github.com/jgoodloe/crl-monitor/compare/v1.1.2...v1.1.3
[v1.1.2]: https://github.com/jgoodloe/crl-monitor/compare/v1.1.1...v1.1.2
[v1.1.1]: https://github.com/jgoodloe/crl-monitor/compare/v1.1.0...v1.1.1
[v1.1.0]: https://github.com/jgoodloe/crl-monitor/compare/v1.0.0...v1.1.0
[v1.0.0]: https://github.com/jgoodloe/crl-monitor/releases/tag/v1.0.0
