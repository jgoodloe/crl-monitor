"""
CRL Monitor — single-container edition.

A Flask app that serves both the JSON API and the web UI from one process on
one port, with no separate frontend/backend services and no external database.
Designed to sit cleanly behind a reverse proxy (nginx, Traefik, NPM, pfSense)
including under a URL subpath, and to manage fewer than ~30 monitored
certificates / CRLs.

State is stored in SQLite. Checks run on a background scheduler thread using
the `cryptography` library to download and verify real X.509 CRLs (no shelling
out to the openssl binary). For each monitored certificate the app resolves a
CRL distribution point (an explicit override, or the cert's CRLDistributionPoints
extension), downloads the CRL, verifies its signature against the issuer, checks
its thisUpdate/nextUpdate freshness, and looks up the certificate's serial in the
revoked list.
"""

import os
import re
import json
import socket
import ipaddress
import smtplib
import sqlite3
import secrets
import threading
import time
import random
import logging
from contextlib import closing
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import requests
from flask import (
    Flask, request, jsonify, g, render_template, session, redirect, url_for
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.wrappers import Response

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa, ed25519, ed448

from authlib.integrations.flask_client import OAuth
from passlib.context import CryptContext

# Project version (single source of truth). The release-cut workflow bumps this
# and the release job checks it against the git tag, so a stale version string
# can never ship. Keep it a plain double-quoted string literal on its own line
# below (the release tooling reads it with a regex, taking the first match).
__version__ = "1.5.0"

# --------------------------------------------------------------------------- #
# Configuration (all via environment variables)
# --------------------------------------------------------------------------- #
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "crl_monitor.db"))
PORT = int(os.environ.get("PORT", "8080"))
# URL prefix for running behind a reverse proxy subpath, e.g. "/crl".
URL_PREFIX = os.environ.get("URL_PREFIX", "").rstrip("/")
# How often (seconds) the scheduler wakes up to look for due checks.
SCHEDULER_INTERVAL = int(os.environ.get("SCHEDULER_INTERVAL", "30"))
# How far to push a monitor's next_run when a check raises an unexpected
# exception, so a persistent error can't re-run it every tick (defense in depth).
SCHEDULER_ERROR_BACKOFF_MIN = int(os.environ.get("SCHEDULER_ERROR_BACKOFF_MIN", "5"))
# Per-request CRL HTTP timeout (seconds).
CRL_TIMEOUT = int(os.environ.get("CRL_TIMEOUT", "30"))
# Status-history retention. Primary retention is by AGE
# (CRL_HISTORY_RETENTION_DAYS, default 90): a status-change row is pruned once
# it is older than this, so the 7/30-day uptime views always have real data to
# draw on. HISTORY_LIMIT is now a per-monitor row CEILING kept only as a
# safety net against runaway growth (0 = unlimited); it is deliberately large so
# it does not trim a frequently-flapping monitor's recent history the way the
# old default of 200 did. Rows carrying an operator comment or an uptime
# exclusion are NEVER pruned by either mechanism (reports reference them).
HISTORY_LIMIT = int(os.environ.get("HISTORY_LIMIT", "10000"))
HISTORY_RETENTION_DAYS = int(os.environ.get("CRL_HISTORY_RETENTION_DAYS", "90"))
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()


def _env_bool(name, default):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


# --- SSRF egress controls --------------------------------------------------- #
# Block RFC 1918 / unique-local (private) destinations. Loopback, link-local
# (incl. 169.254 cloud-metadata), multicast, reserved and unspecified addresses
# are ALWAYS blocked regardless of this flag. Internal-PKI deployments that
# legitimately fetch CRLs from private hosts can set this false (and/or use
# CRL_ALLOWED_HOSTS to permit specific hosts/CIDRs).
CRL_BLOCK_PRIVATE = _env_bool("CRL_BLOCK_PRIVATE", True)
# Comma-separated hostnames, IPs, or CIDRs that bypass the private-range block.
CRL_ALLOWED_HOSTS = [
    h.strip() for h in os.environ.get("CRL_ALLOWED_HOSTS", "").split(",") if h.strip()
]

# --- Native notification channels ------------------------------------------- #
# Alerts fire on status TRANSITIONS (not every check), after a consecutive-failure
# threshold, with recovery alerts, and are held/suppressed during maintenance
# windows. All of the settings below are NON-secret and DB-over-env editable in
# Settings (these env values only seed the initial DB defaults).
#
# Number of consecutive failing checks before a "down" alert fires (flap
# suppression). 1 alerts on the first failure.
ALERT_FAILURE_THRESHOLD = int(os.environ.get("CRL_ALERT_FAILURE_THRESHOLD", "2"))
# Email / SMTP channel (non-secret config).
EMAIL_ENABLED = _env_bool("CRL_EMAIL_ENABLED", False)
SMTP_HOST = os.environ.get("CRL_SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("CRL_SMTP_PORT", "587"))
SMTP_FROM = os.environ.get("CRL_SMTP_FROM", "").strip()
SMTP_TO = os.environ.get("CRL_SMTP_TO", "").strip()  # comma-separated recipients
# Transport security: "starttls" (default), "smtps" (implicit TLS) or "none".
SMTP_SECURITY = (os.environ.get("CRL_SMTP_SECURITY", "starttls").strip().lower() or "starttls")
SMTP_TIMEOUT = int(os.environ.get("CRL_SMTP_TIMEOUT", "10"))
# SMTP auth credentials are SECRETS: env-only, never stored in the DB, never
# returned by the API and never logged.
SMTP_USERNAME = os.environ.get("CRL_SMTP_USERNAME", "")
SMTP_PASSWORD = os.environ.get("CRL_SMTP_PASSWORD", "")
# Generic webhook channel. The URL may embed a token, so it is stored like the
# Uptime Kuma push URL: masked in the API and revealed only via a CSRF-guarded
# admin endpoint; it is never logged in full.
WEBHOOK_ENABLED = _env_bool("CRL_WEBHOOK_ENABLED", False)
WEBHOOK_URL = os.environ.get("CRL_WEBHOOK_URL", "").strip()

# --- Reverse-proxy trust ---------------------------------------------------- #
# Number of proxy hops to trust for X-Forwarded-* headers. 0 disables ProxyFix
# entirely (correct when the app is exposed directly, not behind a proxy).
TRUSTED_PROXY_HOPS = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))

# --- Abuse / resource limits ------------------------------------------------ #
# Max accepted size (bytes) for each PEM field.
MAX_PEM_BYTES = int(os.environ.get("MAX_PEM_BYTES", "32768"))
# Max number of monitors that may exist (0 = unlimited).
MAX_MONITORS = int(os.environ.get("MAX_MONITORS", "100"))
# Max CRL download size (bytes). CRLs can be large; cap the download so a
# hostile/huge endpoint can't exhaust memory. Default 16 MiB.
MAX_CRL_BYTES = int(os.environ.get("MAX_CRL_BYTES", str(16 * 1024 * 1024)))
# Hard cap on request body size (bytes); Flask returns 413 above it (CWE-770).
# Guards the JSON endpoints (notably /api/monitors/import) and PEM uploads from
# an oversized body exhausting memory before per-field/per-row limits apply.
# 0 = no cap. Default 16 MiB comfortably fits a full export of MAX_MONITORS
# monitors with their certificate/issuer PEMs.
MAX_CONTENT_LENGTH = int(os.environ.get("CRL_MAX_CONTENT_LENGTH", str(16 * 1024 * 1024)))
# Token-bucket rate limits per client IP (requests per minute; 0 = unlimited).
RATE_LIMIT_MUTATE = int(os.environ.get("RATE_LIMIT_MUTATE", "60"))
RATE_LIMIT_CHECK = int(os.environ.get("RATE_LIMIT_CHECK", "20"))

# --- Authentication --------------------------------------------------------- #
# Auth is OFF by default (single-user/dev). It turns ON when OIDC is configured
# or a break-glass local admin password is set. When OFF, the app refuses to
# start unless CRL_ALLOW_OPEN_MODE is explicitly set (fail-closed; see bottom).
# Secrets come only from the environment and are never logged.
SESSION_SECRET = os.environ.get("CRL_SESSION_SECRET", "").strip()
SESSION_TTL_SECONDS = int(os.environ.get("CRL_SESSION_TTL_SECONDS", str(8 * 3600)))
SESSION_COOKIE_NAME = (os.environ.get("CRL_SESSION_COOKIE_NAME", "crlmonitor_session").strip()
                       or "crlmonitor_session")
# Secure flag on the session cookie (HTTPS). Default true; set false only for
# plain-HTTP local testing.
SESSION_COOKIE_SECURE = _env_bool("CRL_SESSION_COOKIE_SECURE", True)
# Local username/password login (the break-glass admin below).
LOCAL_LOGIN_ENABLED = _env_bool("CRL_LOCAL_LOGIN_ENABLED", True)
# Break-glass local admin, created/refreshed at startup from the env. This is
# also the local fallback that keeps the app usable when the IdP is down.
BOOTSTRAP_ADMIN_USERNAME = (os.environ.get("CRL_BOOTSTRAP_ADMIN_USERNAME", "admin").strip()
                            or "admin")
BOOTSTRAP_ADMIN_PASSWORD = os.environ.get("CRL_BOOTSTRAP_ADMIN_PASSWORD", "")
# Explicit opt-in to run with NO authentication (anyone who can reach the port
# has full access). Only safe on an isolated/single-user box.
ALLOW_OPEN_MODE = _env_bool("CRL_ALLOW_OPEN_MODE", False)
# Allow unauthenticated scrapes of the read-only Prometheus /metrics endpoint.
# Fail-closed default (false): when auth is active /metrics needs a session like
# any other route. Set true so a Prometheus server (which cannot log in) can
# scrape it anonymously — do this only when the endpoint is reachable solely by
# trusted collectors. In open mode every route is already anonymous, so this
# flag has no additional effect there.
METRICS_PUBLIC = _env_bool("CRL_METRICS_PUBLIC", False)
# Trailing window (hours) over which the /metrics uptime-ratio gauge is
# computed. Reuses the maintenance-aware uptime report math, so Grafana /
# Alertmanager can alert on an SLA breach rather than only instantaneous
# up/down. Default 24h; clamped to >= 1.
METRICS_UPTIME_WINDOW_HOURS = max(1, int(os.environ.get("CRL_METRICS_UPTIME_WINDOW_HOURS", "24")))
# Path of the metrics endpoint (after any URL_PREFIX is stripped by the
# dispatcher), referenced by the auth gate below.
_METRICS_PATH = "/metrics"
# Prometheus text exposition format, version 0.0.4.
_METRICS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
# OIDC (authentik or any standard issuer). All three of issuer/client_id/
# client_secret must be set to enable the SSO button.
OIDC_ISSUER = os.environ.get("CRL_OIDC_ISSUER", "").strip()
OIDC_CLIENT_ID = os.environ.get("CRL_OIDC_CLIENT_ID", "").strip()
OIDC_CLIENT_SECRET = os.environ.get("CRL_OIDC_CLIENT_SECRET", "")
OIDC_SCOPES = (os.environ.get("CRL_OIDC_SCOPES", "openid email profile").strip()
               or "openid email profile")
# Claim carrying group names, for the optional login allowlist below.
OIDC_GROUP_CLAIM = os.environ.get("CRL_OIDC_GROUP_CLAIM", "groups").strip() or "groups"
# Optional: restrict OIDC logins to members of at least one of these groups.
# Empty => any authenticated IdP user may log in.
OIDC_ALLOWED_GROUPS = [
    g.strip() for g in os.environ.get("CRL_OIDC_ALLOWED_GROUPS", "").split(",") if g.strip()
]
# Optional: OIDC group(s) whose members are provisioned as *admins*. A user in
# none of these groups becomes a read-only *viewer* (fail-closed). When this is
# empty the admin/viewer role of OIDC users is not driven by the IdP: existing
# users keep their stored role and newly provisioned ones default to viewer.
OIDC_ADMIN_GROUPS = [
    g.strip() for g in os.environ.get("CRL_OIDC_ADMIN_GROUPS", "").split(",") if g.strip()
]
# Absolute public URL (e.g. https://crlmonitor.goodloe.xyz) used to build the
# OIDC redirect URI. When empty it is derived from the (proxy-forwarded) request.
PUBLIC_BASE_URL = os.environ.get("CRL_PUBLIC_BASE_URL", "").strip()

OIDC_ENABLED = bool(OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_CLIENT_SECRET)


def auth_active():
    """True when authentication is enforced: OIDC configured, or a break-glass
    local admin password is set. Otherwise the app runs open (single-user/dev)."""
    return bool(OIDC_ENABLED or BOOTSTRAP_ADMIN_PASSWORD)

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("crl-monitor")


class _NoCRLFLogFilter(logging.Filter):
    """Neutralize log/CRLF injection (CWE-117).

    Some records interpolate operator-controlled strings (a monitor alias or a
    CRL URL) with ``%s``; a value containing a newline/carriage return could
    forge extra log lines. This flattens CR/LF in the *rendered message* to
    their escaped forms. It runs before the formatter appends any traceback, so
    multi-line exception tracebacks (from ``log.exception``) are unaffected.
    """

    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return True
        if "\r" in msg or "\n" in msg:
            record.msg = msg.replace("\r", "\\r").replace("\n", "\\n")
            record.args = ()
        return True


log.addFilter(_NoCRLFLogFilter())

os.makedirs(DATA_DIR, exist_ok=True)

# --------------------------------------------------------------------------- #
# Selectable verification tests
# --------------------------------------------------------------------------- #
# Each CRL check always performs the foundational steps (resolve a CRL URL,
# reach the distribution point, get HTTP 200, parse the CRL) because without
# them there is nothing to evaluate. Beyond that, these named tests can be
# individually enabled per monitor (or via a global default).
FOUNDATIONAL_TESTS = [
    ("cert_load",  "Certificate & issuer load"),
    ("crl_url",    "CRL URL available"),
    ("reachable",  "CRL distribution point reachable"),
    ("http_200",   "HTTP 200 response"),
    ("crl_parse",  "CRL parses (DER/PEM)"),
]
EVAL_TESTS = [
    ("cert_status",   "Certificate revocation status (not revoked)"),
    ("crl_signature", "CRL signature verification"),
    ("issuer_match",  "CRL issuer matches the issuer certificate"),
    ("this_update",   "thisUpdate sanity (present, not future-dated)"),
    ("next_update",   "nextUpdate freshness (present, not in the past)"),
    ("crl_number",    "CRL Number present and not regressed (no rollback)"),
    ("weak_signature", "Signature algorithm strength (no MD5/SHA-1)"),
    ("idp",           "Issuing Distribution Point scope consistency"),
    ("delta_crl",     "Delta CRL fetched and applied (Freshest CRL)"),
    ("response_time", "Response-time threshold (download under the limit)"),
    ("cert_expiry",   "Monitored certificate expiry (warn before, fail once expired)"),
    ("issuer_expiry", "Issuer certificate expiry (warn before, fail once expired)"),
]
# Foundational tests are prerequisites in a chain (each enables the next); when
# one fails the check cannot continue and dependent tests are skipped. Whether
# that failure marks the monitor as an error depends on whether the test is
# selected — deselect it and its failure is recorded but no longer fails the
# status. They default ON, preserving the obvious behaviour. Evaluation tests
# inspect a successfully parsed CRL.
TESTS = FOUNDATIONAL_TESTS + EVAL_TESTS
ALL_TEST_KEYS = [k for k, _ in TESTS]
TEST_LABELS = dict(TESTS)
FOUNDATIONAL_KEYS = [k for k, _ in FOUNDATIONAL_TESTS]


def test_group(key):
    return "foundational" if key in FOUNDATIONAL_KEYS else "evaluation"


# Default set for new installs: every foundational step, plus the core CRL
# evaluation tests. The threshold-driven / specialised tests (`response_time`,
# `cert_expiry`, `issuer_expiry`) and the advisory ones (`crl_number`,
# `weak_signature`, `idp`, `delta_crl`) are opt-in.
DEFAULT_TESTS = FOUNDATIONAL_KEYS + [
    "cert_status", "crl_signature", "issuer_match", "this_update", "next_update",
]
# Fallback response-time threshold (ms) when neither monitor nor global set.
DEFAULT_RESPONSE_TIME_MS = 5000
# How many days before a certificate's own notAfter the cert_expiry /
# issuer_expiry tests begin to WARN (they FAIL once the cert has expired).
# Env-configurable (CRL_ prefix), overridable at runtime via the
# `cert_expiry_warn_days` setting (DB-over-env, see resolve_cert_expiry_warn_days).
CERT_EXPIRY_WARN_DAYS = int(os.environ.get("CRL_CERT_EXPIRY_WARN_DAYS", "30"))

# --------------------------------------------------------------------------- #
# Scheduling modes
# --------------------------------------------------------------------------- #
# "frequency"   — re-check every `frequency_min` minutes (the classic behaviour).
# "next_update" — re-check shortly after the CRL's own nextUpdate, i.e. at
#                 nextUpdate + a safety window (minutes) to allow for the CA
#                 publishing the fresh CRL and for propagation. Falls back to the
#                 frequency interval when the CRL has no usable nextUpdate or the
#                 computed time is already in the past.
SCHEDULE_FREQUENCY = "frequency"
SCHEDULE_NEXT_UPDATE = "next_update"
SCHEDULE_MODES = (SCHEDULE_FREQUENCY, SCHEDULE_NEXT_UPDATE)
DEFAULT_SCHEDULE_MODE = SCHEDULE_FREQUENCY
# --- Degraded "Warning" status ---------------------------------------------- #
# A check whose CRL was fetched and authenticated but raised one or more
# advisory warnings (e.g. a certificate/issuer nearing expiry, a weak signature
# algorithm) yields a monitor status of "Warning" instead of "Valid" — an
# amber, degraded-but-up tier. `warning_mode` controls how a Warning is treated
# by the notification/availability signals:
#   "up"   (default) — the CRL answered (degraded): it counts as up for uptime,
#                       does not fire a down alert, and pushes Uptime Kuma "up".
#   "down"           — treat a Warning like a failure: it dents uptime %, fires
#                       the down alert, and pushes Uptime Kuma "down".
# It is a global default (seeded from CRL_WARNING_MODE; DB-over-env) with an
# optional per-monitor override column, mirroring schedule_mode.
WARNING_MODES = ("up", "down")
DEFAULT_WARNING_MODE = (os.environ.get("CRL_WARNING_MODE", "up").strip().lower()
                        if os.environ.get("CRL_WARNING_MODE", "up").strip().lower() in WARNING_MODES
                        else "up")
# Fallback safety window (minutes) added after nextUpdate when neither monitor
# nor global sets one.
DEFAULT_SAFETY_WINDOW_MIN = 60
# Failure-retry defaults: after a failed check, re-check after this interval
# (instead of the normal schedule). With backoff enabled the interval doubles
# per consecutive failure, capped at the max. retry_min <= 0 disables retry and
# falls back to the normal schedule.
DEFAULT_RETRY_MIN = 5
DEFAULT_RETRY_MAX_MIN = 120
# --- Outbound resilience (#16): classify CRL failures and retry accordingly --- #
# Jitter applied to every failure-retry interval, as a +/- fraction. Spreads the
# retries of many monitors that fail at the same moment (e.g. a shared CDP going
# down) so they don't all resynchronize onto the same scheduler tick. 0 disables.
RETRY_JITTER = max(0.0, min(1.0, float(os.environ.get("CRL_RETRY_JITTER", "0.15"))))
# Sparse-availability handling: after this many consecutive TEMPORARY failures a
# source is treated as seldom-online — the retry cap widens to
# SPARSE_RETRY_MAX_MIN so it is polled at a slow cadence (and keeps its
# last-known-good state) instead of being hammered or given up on. 0 disables.
SPARSE_FAILURE_THRESHOLD = int(os.environ.get("CRL_SPARSE_FAILURE_THRESHOLD", "5"))
SPARSE_RETRY_MAX_MIN = int(os.environ.get("CRL_SPARSE_RETRY_MAX_MIN", "1440"))  # 24h
# Stale-CRL grace (minutes): when a CRL is reachable and authenticated but its
# nextUpdate has passed (the source simply hasn't published a fresh CRL yet),
# keep the last-known-good status and re-check sooner, escalating to a failure
# only once the CRL is overdue by more than this grace. 0 = fail immediately
# (the pre-#16 behaviour).
STALE_GRACE_MIN = int(os.environ.get("CRL_STALE_GRACE_MIN", "0"))
# Uptime Kuma push retry (#15): extra attempts after the first on a transient
# failure (network error or HTTP 5xx/429). Short backoff with jitter, bounded by
# a hard total-wait cap so the single serial scheduler thread is never stalled.
# CRL_KUMA_PUSH_RETRIES=0 restores the single-attempt behaviour.
KUMA_PUSH_RETRIES = max(0, int(os.environ.get("CRL_KUMA_PUSH_RETRIES", "2")))
KUMA_PUSH_BACKOFF = max(0.0, float(os.environ.get("CRL_KUMA_PUSH_BACKOFF", "0.5")))
KUMA_PUSH_MAX_WAIT = max(0.0, float(os.environ.get("CRL_KUMA_PUSH_MAX_WAIT", "4")))
# Days of CRL-metadata snapshots to retain (crl_snapshots); 0 keeps them forever.
DEFAULT_CRL_DATA_RETENTION_DAYS = 90


def parse_tests(value):
    """Parse a stored tests value into a clean list of known test keys.

    Returns None to mean "not set" (inherit the global default). Accepts a JSON
    array string or a comma-separated string; unknown keys are dropped and
    original ordering (per ALL_TEST_KEYS) is preserved.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        items = list(value)
    else:
        s = str(value).strip()
        if s == "":
            return None
        try:
            parsed = json.loads(s)
            items = parsed if isinstance(parsed, list) else [parsed]
        except (ValueError, TypeError):
            items = [p.strip() for p in s.split(",")]
    selected = {str(i).strip() for i in items}
    return [k for k in ALL_TEST_KEYS if k in selected]


# --------------------------------------------------------------------------- #
# Database helpers
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS monitors (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_alias      TEXT NOT NULL,
    cert_pem        TEXT NOT NULL,
    issuer_pem      TEXT NOT NULL,
    crl_uri         TEXT NOT NULL DEFAULT '',
    frequency_min   INTEGER NOT NULL DEFAULT 60,
    enabled         INTEGER NOT NULL DEFAULT 1,
    uptime_kuma_url TEXT NOT NULL DEFAULT '',
    tests           TEXT,
    response_time_ms INTEGER,
    -- NULL on both => inherit the global scheduling defaults.
    schedule_mode    TEXT,
    -- Per-monitor degraded-Warning impact ("up"|"down"); NULL inherits global.
    warning_mode     TEXT,
    safety_window_min INTEGER,
    -- Retry interval (minutes) applied after a failed check; NULL inherits the
    -- global default. consecutive_failures tracks the current failure streak
    -- for exponential backoff (reset to 0 on the first non-error result).
    retry_min        INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    -- Notification flap state machine (independent of consecutive_failures,
    -- which drives retry/backoff). alert_failures is the current failing streak
    -- seen by compute_alert_transition; alert_active is 1 while a "down" alert is
    -- outstanding (set when the threshold is crossed, cleared on recovery). Both
    -- are HELD unchanged during a maintenance window so an intentional outage
    -- doesn't advance into a "down" alert.
    alert_failures   INTEGER NOT NULL DEFAULT 0,
    alert_active     INTEGER NOT NULL DEFAULT 0,
    -- Last observed CRL Number (cRLNumber ext), kept as a decimal string since
    -- it can exceed 64 bits; used to detect a rolled-back/replayed CRL.
    last_crl_number  TEXT,
    last_checks     TEXT,
    last_run        TEXT,
    next_run        TEXT,
    status          TEXT NOT NULL DEFAULT 'Unknown',
    last_message    TEXT NOT NULL DEFAULT 'Configuration created.',
    response_ms     INTEGER,
    this_update     TEXT,
    next_update     TEXT,
    -- Outcome of the most recent Uptime Kuma push: ok | blocked | error |
    -- failed, or NULL when no push URL is configured.
    last_kuma_push  TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id   INTEGER NOT NULL,
    status       TEXT NOT NULL,
    message      TEXT NOT NULL DEFAULT '',
    timestamp    TEXT NOT NULL,
    comment      TEXT,
    -- Operator flag (0/1): exclude this outage from uptime calculations.
    -- Persisted here so the choice is remembered across future reports.
    uptime_excluded INTEGER NOT NULL DEFAULT 0,
    -- Per-check PASS/FAIL/SKIP breakdown (JSON) captured at this status change,
    -- so a History row can expand into the individual test results. NULL on
    -- rows recorded before this column existed.
    checks       TEXT,
    -- Network diagnostics (JSON) for this status change: the CRL host, the
    -- addresses it resolved to, and (on an unreachable change) a per-IP TCP
    -- probe. Shown ONLY in the authenticated History view — the client-facing
    -- status message stays generic so it can't be an SSRF reconnaissance oracle.
    net          TEXT,
    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_history_monitor
    ON history(monitor_id, timestamp DESC);

-- Audit log of security-relevant events. Per-monitor events (create / enable /
-- disable / updated) carry a monitor_id and also drive the uptime report's
-- "disabled" exclusion. System events (login/logout, token create/revoke,
-- settings changes, monitor deletion) use a NULL monitor_id and record the
-- subject / changed-key names / token id+name in the optional `detail` column.
-- `detail` is NON-secret by construction: it never carries a password, a token
-- plaintext/hash, or a secret setting's value.
CREATE TABLE IF NOT EXISTS audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id   INTEGER,                -- NULL for system (non-monitor) events
    event        TEXT NOT NULL,          -- 'created'|'enabled'|'disabled'|'updated'|'deleted'|'login_success'|'login_failure'|'logout'|'token_created'|'token_revoked'|'settings_changed'
    timestamp    TEXT NOT NULL,
    detail       TEXT,                   -- non-secret subject / key names / token id+name
    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_audit_monitor
    ON audit_events(monitor_id, timestamp);

-- Operator-defined maintenance windows excluded from uptime calculations.
-- monitor_id NULL means the window applies to every monitor.
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id   INTEGER,
    start_ts     TEXT NOT NULL,
    end_ts       TEXT NOT NULL,
    comment      TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_maint_monitor
    ON maintenance_windows(monitor_id, start_ts);

-- Time series of CRL metadata captured on each check, retained for a
-- configurable period (crl_data_retention_days). Distinct from `history`,
-- which only records status *changes*.
CREATE TABLE IF NOT EXISTS crl_snapshots (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id   INTEGER NOT NULL,
    captured_at  TEXT NOT NULL,
    status       TEXT NOT NULL,
    this_update  TEXT,
    next_update  TEXT,
    crl_number   TEXT,
    crl_issuer   TEXT,
    revoked_count INTEGER,
    response_ms  INTEGER,
    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_snap_monitor
    ON crl_snapshots(monitor_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Authentication: local (username/password) and OIDC (matched on the stable
-- `sub` claim, never email) users. Uniquely identified by (provider, subject).
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    provider      TEXT NOT NULL,           -- 'local' | 'oidc'
    subject       TEXT NOT NULL,           -- local username, or the OIDC `sub`
    email         TEXT,
    display_name  TEXT,
    password_hash TEXT,                    -- argon2id (local accounts only)
    is_admin      INTEGER NOT NULL DEFAULT 0,
    -- RBAC role: 'admin' (full access) or 'viewer' (read-only). New rows default
    -- to the fail-closed 'viewer'; callers set 'admin' explicitly (break-glass
    -- admin, or an OIDC admin-group member). is_admin is kept in sync for the API.
    role          TEXT NOT NULL DEFAULT 'viewer',
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login_at TEXT,
    UNIQUE(provider, subject)
);

-- Read-only API tokens. Only the argon2 hash of the secret is stored; the
-- plaintext is shown exactly once at creation and never recoverable. The token
-- id is carried in the plaintext (crlm_<id>_<secret>) so a presented token is
-- looked up directly and verified against its own hash.
CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL,           -- argon2id of the secret portion
    created_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);
"""

DEFAULT_SETTINGS = {
    "debug_logging": "false",
    "log_only_failures": "false",
    "uptime_kuma_logging": "true",
    # Global default set of verification tests, applied to any monitor that
    # does not specify its own. Stored as comma-separated test keys.
    "default_tests": ",".join(DEFAULT_TESTS),
    # Global default response-time threshold (ms) for the response_time test,
    # used by any monitor that doesn't set its own.
    "default_response_time_ms": str(DEFAULT_RESPONSE_TIME_MS),
    # Days before a certificate's notAfter that the cert_expiry / issuer_expiry
    # tests start to WARN. Defaults to the CRL_CERT_EXPIRY_WARN_DAYS env value.
    "cert_expiry_warn_days": str(CERT_EXPIRY_WARN_DAYS),
    # Global default scheduling mode ("frequency" | "next_update") and the safety
    # window (minutes) added after a CRL's nextUpdate in next_update mode. Applied
    # to any monitor that doesn't set its own.
    "default_schedule_mode": DEFAULT_SCHEDULE_MODE,
    "warning_mode": DEFAULT_WARNING_MODE,
    "default_safety_window_min": str(DEFAULT_SAFETY_WINDOW_MIN),
    # Failure-retry policy. default_retry_min is the base retry interval after a
    # failed check (per monitor override via retry_min); retry_backoff enables
    # exponential growth per consecutive failure, capped at retry_max_min.
    "default_retry_min": str(DEFAULT_RETRY_MIN),
    "retry_backoff": "false",
    "retry_max_min": str(DEFAULT_RETRY_MAX_MIN),
    # How long (days) to retain captured CRL-metadata snapshots; 0 = forever.
    "crl_data_retention_days": str(DEFAULT_CRL_DATA_RETENTION_DAYS),
    # UI: show the per-check result pills under each monitor's status message.
    "show_test_pills": "true",
    # Maximum accepted CRL download size (bytes). Configurable at runtime so an
    # operator can raise it for large CRLs (e.g. some US-government CAs publish
    # CRLs of tens of MiB). Defaults to the MAX_CRL_BYTES env value.
    "max_crl_bytes": str(MAX_CRL_BYTES),
    # --- Native notification channels (all non-secret; DB-over-env) --------- #
    # Consecutive failing checks before a "down" alert fires (flap suppression).
    "alert_failure_threshold": str(ALERT_FAILURE_THRESHOLD),
    # Email / SMTP channel.
    "notify_email_enabled": "true" if EMAIL_ENABLED else "false",
    "notify_smtp_host": SMTP_HOST,
    "notify_smtp_port": str(SMTP_PORT),
    "notify_smtp_from": SMTP_FROM,
    "notify_smtp_to": SMTP_TO,
    "notify_smtp_security": SMTP_SECURITY,
    "notify_smtp_timeout": str(SMTP_TIMEOUT),
    # Generic webhook channel. notify_webhook_url is token-bearing: stored here
    # (seeded from CRL_WEBHOOK_URL) but masked in the API; the SMTP username /
    # password are NOT settings keys — they stay env-only secrets.
    "notify_webhook_enabled": "true" if WEBHOOK_ENABLED else "false",
    "notify_webhook_url": WEBHOOK_URL,
}


def get_db():
    """Per-request connection (also usable standalone via closing())."""
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    return db


def raw_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _migrate(db):
    """Add columns introduced after the initial schema to pre-existing DBs.

    CREATE TABLE IF NOT EXISTS won't alter an existing table, so additive
    columns are applied here. Each is nullable, so old rows simply inherit the
    global defaults until edited."""
    have = {r["name"] for r in db.execute("PRAGMA table_info(monitors)").fetchall()}
    for col, ddl in (
        ("schedule_mode", "ALTER TABLE monitors ADD COLUMN schedule_mode TEXT"),
        ("warning_mode", "ALTER TABLE monitors ADD COLUMN warning_mode TEXT"),
        ("safety_window_min", "ALTER TABLE monitors ADD COLUMN safety_window_min INTEGER"),
        ("last_crl_number", "ALTER TABLE monitors ADD COLUMN last_crl_number TEXT"),
        ("retry_min", "ALTER TABLE monitors ADD COLUMN retry_min INTEGER"),
        ("consecutive_failures",
         "ALTER TABLE monitors ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0"),
        ("last_kuma_push", "ALTER TABLE monitors ADD COLUMN last_kuma_push TEXT"),
        ("alert_failures",
         "ALTER TABLE monitors ADD COLUMN alert_failures INTEGER NOT NULL DEFAULT 0"),
        ("alert_active",
         "ALTER TABLE monitors ADD COLUMN alert_active INTEGER NOT NULL DEFAULT 0"),
    ):
        if col not in have:
            db.execute(ddl)

    # crl_snapshots gained issuer/revoked-count columns for the CRL history.
    snap_have = {r["name"]
                 for r in db.execute("PRAGMA table_info(crl_snapshots)").fetchall()}
    for col, ddl in (
        ("crl_issuer", "ALTER TABLE crl_snapshots ADD COLUMN crl_issuer TEXT"),
        ("revoked_count", "ALTER TABLE crl_snapshots ADD COLUMN revoked_count INTEGER"),
    ):
        if col not in snap_have:
            db.execute(ddl)

    # history gained a per-outage "exclude from uptime" flag (reports).
    hist_have = {r["name"] for r in db.execute("PRAGMA table_info(history)").fetchall()}
    if "uptime_excluded" not in hist_have:
        db.execute(
            "ALTER TABLE history ADD COLUMN uptime_excluded INTEGER NOT NULL DEFAULT 0")
    if "checks" not in hist_have:
        db.execute("ALTER TABLE history ADD COLUMN checks TEXT")
    if "net" not in hist_have:
        db.execute("ALTER TABLE history ADD COLUMN net TEXT")

    # RBAC: users gained a viewer/admin role. On a pre-existing DB every account
    # predates roles and had full access, so backfill them all to 'admin' to
    # preserve current behavior. New rows default to the fail-closed 'viewer';
    # this one-time backfill runs only when the column is first added.
    user_have = {r["name"] for r in db.execute("PRAGMA table_info(users)").fetchall()}
    if user_have and "role" not in user_have:
        db.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")
        db.execute("UPDATE users SET role='admin'")

    # audit_events gained a `detail` column and relaxed the legacy
    # `monitor_id NOT NULL` constraint so system (non-monitor) events — auth,
    # tokens, settings, monitor deletion — can be recorded with a NULL
    # monitor_id. Relaxing NOT NULL needs a table rebuild in SQLite; rebuild
    # only when the old constraint is still present (detected via table_info).
    ai = {r["name"]: r for r in db.execute("PRAGMA table_info(audit_events)").fetchall()}
    if ai and ai["monitor_id"]["notnull"]:
        had_detail = "detail" in ai
        sel_detail = "detail" if had_detail else "NULL"
        db.execute(
            "CREATE TABLE audit_events__new ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " monitor_id INTEGER,"
            " event TEXT NOT NULL,"
            " timestamp TEXT NOT NULL,"
            " detail TEXT,"
            " FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE)"
        )
        db.execute(
            "INSERT INTO audit_events__new (id, monitor_id, event, timestamp, detail) "  # nosec B608 - sel_detail is a fixed literal ("detail"|"NULL"), never external input
            f"SELECT id, monitor_id, event, timestamp, {sel_detail} FROM audit_events"
        )
        db.execute("DROP TABLE audit_events")
        db.execute("ALTER TABLE audit_events__new RENAME TO audit_events")
        db.execute("CREATE INDEX IF NOT EXISTS idx_audit_monitor "
                   "ON audit_events(monitor_id, timestamp)")
    elif ai and "detail" not in ai:
        db.execute("ALTER TABLE audit_events ADD COLUMN detail TEXT")


def init_db():
    with closing(raw_db()) as db:
        db.executescript(SCHEMA)
        _migrate(db)
        for k, v in DEFAULT_SETTINGS.items():
            db.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (k, v),
            )
        db.commit()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def get_setting(db, key, default="false"):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def add_audit(db, monitor_id, event, ts=None, detail=None):
    """Record an audit event. `monitor_id` is NULL for system (non-monitor)
    events. `detail` is an optional NON-secret string (subject, changed-key
    names, token id+name) — never a password, token value, or secret setting."""
    db.execute(
        "INSERT INTO audit_events (monitor_id, event, timestamp, detail) "
        "VALUES (?, ?, ?, ?)",
        (monitor_id, event, ts or now_iso(), detail),
    )


def _audit_subject(u=None):
    """Identify an audit subject as 'provider:subject' (e.g. 'local:admin' or
    'oidc:<sub>'), never leaking a credential. Falls back to the current
    request principal."""
    u = u if u is not None else getattr(g, "principal", None)
    if not u:
        return "unknown"
    try:
        return f"{u['provider']}:{u['subject']}"
    except Exception:
        return "unknown"


# --------------------------------------------------------------------------- #
# Outbound URL safety (SSRF egress controls)
# --------------------------------------------------------------------------- #
class UnsafeURLError(ValueError):
    """Raised when an outbound URL is rejected by the egress policy."""


def _host_in_allowlist(hostname, ip):
    """True if the hostname or resolved IP matches a CRL_ALLOWED_HOSTS entry."""
    for entry in CRL_ALLOWED_HOSTS:
        if hostname and hostname.lower() == entry.lower():
            return True
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            pass  # entry was a hostname, not a CIDR/IP
    return False


def validate_outbound_url(url):
    """Validate a URL we are about to fetch server-side.

    Enforces an http/https scheme and rejects addresses that should never be
    reached from the server: loopback, link-local (incl. 169.254 cloud
    metadata), multicast, reserved and unspecified are always blocked; private
    / unique-local are blocked when CRL_BLOCK_PRIVATE is set, unless the host
    is explicitly allowlisted. Returns (hostname, pinned_ip) — the caller must
    connect to pinned_ip so the host cannot re-resolve to a blocked address
    after this check (DNS rebinding). Raises UnsafeURLError.
    """
    if not url or not url.strip():
        raise UnsafeURLError("empty URL")
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https"):
        raise UnsafeURLError("scheme must be http or https")
    hostname = parts.hostname
    if not hostname:
        raise UnsafeURLError("missing host")

    # urlsplit defers port parsing to attribute access: an out-of-range or
    # non-numeric port raises a bare ValueError here, which our callers (which
    # only expect UnsafeURLError / RequestException) would not catch — turning a
    # typo'd port into an uncaught exception that escapes the whole check.
    try:
        port = parts.port
    except ValueError:
        raise UnsafeURLError("invalid port in URL")

    # Resolve every address the host maps to and check each one.
    try:
        infos = socket.getaddrinfo(hostname, port or 0, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeURLError(f"hostname does not resolve: {e}")

    seen = set()
    validated = []
    for info in infos:
        addr = info[4][0].split("%")[0]  # strip any IPv6 zone id
        if addr in seen:
            continue
        seen.add(addr)
        ip = ipaddress.ip_address(addr)
        allowed = _host_in_allowlist(hostname, ip)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast \
                or ip.is_reserved or ip.is_unspecified:
            if not allowed:
                raise UnsafeURLError(f"destination {addr} is not permitted")
        elif ip.is_private and CRL_BLOCK_PRIVATE and not allowed:
            raise UnsafeURLError(f"destination {addr} is in a private range")
        validated.append(addr)
    if not validated:
        raise UnsafeURLError("hostname does not resolve to any address")
    # Pin to an address we just validated. The caller dials this IP directly so
    # a hostile resolver can't swap in a blocked address between now and the
    # request (DNS rebinding).
    return hostname, validated[0]


def _network_detail(crl_uri, probe=False, probe_timeout=2.0):
    """Best-effort network diagnostics for a CRL URL, for the authenticated
    History detail only (never the client-facing message — it's an SSRF recon
    oracle). Returns a small dict {host, port, resolved:[...], used_ip, probe:
    {ip: bool}} or None when nothing useful could be gathered. Pure diagnostics:
    it resolves the host and, only when `probe` is set (an unreachable change),
    opens a short TCP connect to each resolved IP to show which addresses answer
    at all (host down vs. DNS pointing somewhere dead). Never raises."""
    try:
        parts = urlsplit((crl_uri or "").strip())
        host = parts.hostname
        if not host:
            return None
        try:
            port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        except ValueError:
            port = 443 if parts.scheme.lower() == "https" else 80
        resolved = []
        try:
            for info in socket.getaddrinfo(host, port or 0, proto=socket.IPPROTO_TCP):
                addr = info[4][0].split("%")[0]
                if addr not in resolved:
                    resolved.append(addr)
        except socket.gaierror:
            resolved = []
        detail = {"host": host, "port": port, "resolved": resolved}
        # The IP the egress policy would pin (first validated address), if any.
        try:
            _h, used = validate_outbound_url(crl_uri)
            detail["used_ip"] = used
        except Exception:
            detail["used_ip"] = None
        if probe and resolved:
            probes = {}
            for addr in resolved[:8]:  # bound the work
                try:
                    with closing(socket.create_connection((addr, port), probe_timeout)):
                        probes[addr] = True
                except Exception:
                    probes[addr] = False
            detail["probe"] = probes
        return detail
    except Exception:
        return None


def validate_smtp_host(host, port=None):
    """Apply the same egress/SSRF policy as validate_outbound_url() to an SMTP
    host before we open a (non-HTTP) smtplib connection to it.

    SMTP is not http/https so it skips the scheme/URL machinery, but every
    address the host resolves to must still clear the same loopback / link-local
    / multicast / reserved / (optionally) private-range checks and allowlist.
    Raises UnsafeURLError when the host is empty, unresolvable, or maps to a
    blocked/internal address. Returns the (stripped) host on success."""
    if not host or not host.strip():
        raise UnsafeURLError("empty SMTP host")
    host = host.strip()
    try:
        infos = socket.getaddrinfo(host, port or 0, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeURLError(f"SMTP host does not resolve: {e}")
    saw = False
    for info in infos:
        addr = info[4][0].split("%")[0]  # strip any IPv6 zone id
        ip = ipaddress.ip_address(addr)
        allowed = _host_in_allowlist(host, ip)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast \
                or ip.is_reserved or ip.is_unspecified:
            if not allowed:
                raise UnsafeURLError(f"destination {addr} is not permitted")
        elif ip.is_private and CRL_BLOCK_PRIVATE and not allowed:
            raise UnsafeURLError(f"destination {addr} is in a private range")
        saw = True
    if not saw:
        raise UnsafeURLError("SMTP host does not resolve to any address")
    return host


# --------------------------------------------------------------------------- #
# Outbound fetch pinned to a pre-validated IP (DNS-rebinding safe)
# --------------------------------------------------------------------------- #
class _PinnedIPAdapter(requests.adapters.HTTPAdapter):
    """Connect only to the IP that validate_outbound_url() already vetted.

    The request URL's host is rewritten to the pinned IP so no second DNS
    lookup happens, while the original Host header (and, for TLS, the SNI /
    certificate hostname) is preserved so virtual hosting and cert verification
    still behave normally.
    """

    def __init__(self, hostname, pinned_ip, is_https, **kwargs):
        self._hostname = hostname
        self._pinned_ip = pinned_ip
        self._is_https = is_https
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self._is_https:
            # Verify the cert against, and send SNI for, the real hostname even
            # though the socket connects to the pinned IP. (These pool kwargs
            # are only valid for HTTPS pools, hence the scheme guard.)
            kwargs["assert_hostname"] = self._hostname
            kwargs["server_hostname"] = self._hostname
        super().init_poolmanager(*args, **kwargs)

    def send(self, request, **kwargs):
        parts = urlsplit(request.url)
        if (parts.hostname or "").lower() == self._hostname.lower():
            host_header = parts.netloc  # original host[:port], for the Host hdr
            netloc = f"[{self._pinned_ip}]" if ":" in self._pinned_ip else self._pinned_ip
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            request.url = parts._replace(netloc=netloc).geturl()
            request.headers["Host"] = host_header
        return super().send(request, **kwargs)


def _pinned_request(method, url, hostname, pinned_ip, **kwargs):
    """Issue a request that connects only to `pinned_ip` for `hostname`."""
    scheme = urlsplit(url).scheme.lower()
    adapter = _PinnedIPAdapter(hostname, pinned_ip, scheme == "https")
    with requests.Session() as session:
        session.mount(f"{scheme}://", adapter)
        return session.request(method, url, **kwargs)


# --------------------------------------------------------------------------- #
# CRL check core (uses `cryptography`, not the openssl CLI)
# --------------------------------------------------------------------------- #
class CRLResult:
    def __init__(self, status, message, response_ms=None,
                 this_update=None, next_update=None, checks=None,
                 crl_number=None, crl_issuer=None, revoked_count=None,
                 http_status=None):
        self.status = status            # Valid | Revoked | Error | Unknown
        self.message = message
        self.response_ms = response_ms
        self.this_update = this_update
        self.next_update = next_update
        # The CRL Number (int) observed this run, or None when absent/unparsed.
        # Carried out so the worker can persist it for rollback detection.
        self.crl_number = crl_number
        # The issuing CA (CRL issuer distinguished name) and the count of
        # revoked certificates in the CRL, captured for the CRL history.
        self.crl_issuer = crl_issuer
        self.revoked_count = revoked_count
        # Per-test outcomes: list of {key, label, status, message} where status
        # is one of pass | warn | fail | skip (warn is non-failing, e.g. a cert
        # approaching expiry).
        self.checks = checks or []
        # Last HTTP status observed while fetching the CRL (or None). Used only
        # internally for failure classification / logging (#16) — it is never
        # surfaced in the client-facing message, which stays category-level so it
        # can't be used as an SSRF reconnaissance oracle.
        self.http_status = http_status


def _load_cert(pem_text, label):
    pem_bytes = pem_text.strip().encode("utf-8")
    if b"BEGIN CERTIFICATE" not in pem_bytes:
        raise ValueError(f"{label} is not valid PEM (missing BEGIN CERTIFICATE).")
    return x509.load_pem_x509_certificate(pem_bytes)


def _crl_urls_from_cert(cert):
    """Pull http/https CRL distribution point URLs from the cert's CDP extension."""
    urls = []
    try:
        cdp = cert.extensions.get_extension_for_class(
            x509.CRLDistributionPoints
        ).value
    except x509.ExtensionNotFound:
        return urls
    for dp in cdp:
        for name in (dp.full_name or []):
            if isinstance(name, x509.UniformResourceIdentifier):
                v = name.value
                if v and v.lower().startswith(("http://", "https://")):
                    urls.append(v)
    return urls


def _load_crl(content):
    """Parse CRL bytes as DER, falling back to PEM."""
    try:
        return x509.load_der_x509_crl(content)
    except Exception:
        return x509.load_pem_x509_crl(content)


def _crl_number(crl):
    """Return the CRL Number (int) from the cRLNumber extension, or None when
    the extension is absent or cannot be read."""
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None
    except Exception:
        return None


def _crl_issuer(crl):
    """Return the CRL issuer (issuing CA) distinguished name as an RFC 4514
    string, or None when it cannot be read."""
    try:
        return crl.issuer.rfc4514_string()
    except Exception:
        return None


def _revoked_count(crl):
    """Return the number of revoked certificates listed in the CRL, or None
    when the count cannot be determined.

    The work here is bounded by the CRL download size cap (`max_crl_bytes`):
    the CRL is already fully fetched and size-limited before we count, so the
    number of revoked entries is proportional to the accepted payload. Keep any
    future per-entry processing bounded by that same cap (see issue #13)."""
    try:
        return len(crl)
    except Exception:
        try:
            return sum(1 for _ in crl)
        except Exception:
            return None


def _revocation_reason(revoked_entry):
    """The RFC 5280 reason string (e.g. 'keyCompromise') from a revoked entry's
    CRLReason extension, or None when the (optional) extension is absent."""
    try:
        return revoked_entry.extensions.get_extension_for_class(
            x509.CRLReason).value.reason.value
    except x509.ExtensionNotFound:
        return None
    except Exception:
        return None


def _freshest_crl_urls(obj):
    """http/https delta-CRL URLs from a cert's or CRL's Freshest CRL extension."""
    try:
        ext = obj.extensions.get_extension_for_class(x509.FreshestCRL).value
    except x509.ExtensionNotFound:
        return []
    except Exception:
        return []
    urls = []
    for dp in ext:
        for name in (dp.full_name or []):
            if isinstance(name, x509.UniformResourceIdentifier):
                v = name.value
                if v and v.lower().startswith(("http://", "https://")):
                    urls.append(v)
    return urls


def _resolve_delta(cert, base_crl, issuer, timeout, max_bytes):
    """Locate, fetch and validate a delta CRL referenced by the base CRL or the
    certificate's Freshest CRL pointer. Returns (delta_or_None, ok, message);
    `delta` is non-None only when the delta is valid and applicable to the base.
    """
    urls = _freshest_crl_urls(base_crl) or _freshest_crl_urls(cert)
    if not urls:
        return None, True, "No delta CRL referenced (no Freshest CRL pointer)."
    base_crl_num = _crl_number(base_crl)
    last = "delta CRL distribution point unreachable."
    for url in urls:
        try:
            status, content, too_large = _download_crl(url, timeout, max_bytes)
        except UnsafeURLError as e:
            log.warning("[CRL] blocked delta URL %r: %s", url, e)
            last = "delta CRL URL blocked by egress policy."
            continue
        except requests.exceptions.RequestException as e:
            log.warning("[CRL] delta CRL request failed for %r: %s", url, e)
            continue
        if status != 200:
            last = "delta CRL distribution point did not return HTTP 200."
            continue
        if too_large:
            return None, False, "Delta CRL exceeds the maximum download size."
        try:
            delta = _load_crl(content)
        except Exception:
            return None, False, "Delta CRL could not be parsed as DER or PEM."
        ok_sig, _ = _verify_crl_signature(delta, issuer)
        if not ok_sig:
            return None, False, "Delta CRL signature does not verify against the issuer."
        try:
            base_number = delta.extensions.get_extension_for_class(
                x509.DeltaCRLIndicator).value.crl_number
        except x509.ExtensionNotFound:
            return None, False, "Delta CRL lacks a Delta CRL Indicator (not a delta)."
        if base_crl_num is not None and base_crl_num < base_number:
            return None, False, (f"Base CRL number {base_crl_num} predates the delta's "
                                 f"base {base_number}; delta not applicable.")
        return delta, True, f"Delta CRL fetched and applied (delta base #{base_number})."
    return None, False, last


def _parse_crl_number(value):
    """Decode a stored CRL Number (decimal string) to int, or None."""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# Hash algorithms considered too weak for a CRL signature. SHA-1 and the MD
# family are deprecated for signing; SHA-256 and above (and EdDSA, which carries
# its own hash) are acceptable.
WEAK_SIGNATURE_HASHES = frozenset({"md5", "md2", "md4", "sha1"})


def _signature_hash_name(crl):
    """Lowercase name of the CRL's signature hash, or None for EdDSA (which
    carries its own hash and exposes no separate hash algorithm)."""
    try:
        alg = crl.signature_hash_algorithm
    except Exception:
        return None
    return alg.name.lower() if alg is not None else None


def _cert_is_ca(cert):
    """True when the certificate asserts cA=TRUE in BasicConstraints."""
    try:
        return bool(cert.extensions.get_extension_for_class(
            x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False
    except Exception:
        return False


def _check_idp(crl, cert, crl_url):
    """Validate the CRL's Issuing Distribution Point against the certificate and
    the URL we fetched. Returns (ok, message). An absent IDP is acceptable
    (the extension is optional)."""
    try:
        idp = crl.extensions.get_extension_for_class(
            x509.IssuingDistributionPoint).value
    except x509.ExtensionNotFound:
        return True, "No Issuing Distribution Point extension (optional)."
    except Exception as e:
        return False, f"Issuing Distribution Point could not be read ({e})."

    problems = []
    is_ca = _cert_is_ca(cert)
    if idp.only_contains_attribute_certs:
        problems.append("CRL is scoped to attribute certificates only.")
    if idp.only_contains_user_certs and is_ca:
        problems.append("CRL is scoped to end-entity certs but the checked cert is a CA.")
    if idp.only_contains_ca_certs and not is_ca:
        problems.append("CRL is scoped to CA certs but the checked cert is an end-entity cert.")
    # The distribution point we fetched should be named by the IDP, when it
    # lists URI distribution points.
    uris = [n.value for n in (idp.full_name or [])
            if isinstance(n, x509.UniformResourceIdentifier)]
    if crl_url and uris and crl_url not in uris:
        problems.append("the fetched CRL URL is not listed in the IDP distribution point.")

    if problems:
        return False, "IDP scope mismatch: " + " ".join(problems)
    notes = []
    if idp.only_some_reasons:
        notes.append("partial CRL (only some reasons)")
    if idp.indirect_crl:
        notes.append("indirect CRL")
    suffix = f" ({'; '.join(notes)})" if notes else ""
    return True, f"Issuing Distribution Point scope is consistent{suffix}."


# Allow a little clock skew before calling a thisUpdate "future-dated".
_CLOCK_SKEW = timedelta(minutes=5)


def _aware(dt):
    """Return a timezone-aware UTC datetime (treat naive as UTC)."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _pubkey_verify(cert, signature, data, hash_alg):
    """Verify `signature` over `data` using `cert`'s public key.

    Raises InvalidSignature on mismatch, or ValueError for unsupported keys.
    """
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signature, data, ec.ECDSA(hash_alg))
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pub.verify(signature, data)  # Ed* carry their own hash
    else:
        raise ValueError(f"unsupported key type {type(pub).__name__}")


def _verify_crl_signature(crl, issuer):
    """Verify the CRL signature against the issuer certificate. Returns
    (ok, message)."""
    try:
        _pubkey_verify(issuer, crl.signature, crl.tbs_certlist_bytes,
                       crl.signature_hash_algorithm)
        return True, "CRL signature verified against the issuer certificate."
    except InvalidSignature:
        return False, "CRL signature does not verify against the issuer certificate."
    except Exception as e:
        return False, f"CRL signature could not be verified ({e})."


def _cert_not_after(cert):
    """Return the certificate's notAfter as an aware UTC datetime.

    Prefers the timezone-aware ``not_valid_after_utc`` accessor (cryptography
    >= 42) and falls back to the deprecated naive ``not_valid_after`` (coerced
    to UTC) on older versions. Returns None when neither can be read, so the
    caller can degrade gracefully / fail closed.
    """
    try:
        na = cert.not_valid_after_utc
    except AttributeError:
        try:
            na = cert.not_valid_after
        except AttributeError:
            return None
    return _aware(na)


def _eval_cert_expiry(cert, warn_days, subject):
    """Evaluate a certificate's own expiry against the warn-day threshold.

    Returns (status, message) where status is ``pass`` | ``warn`` | ``fail``:
    FAIL once the cert has expired, WARN while it expires within ``warn_days``,
    PASS otherwise. Fails closed with a clear message if notAfter is unreadable.
    The days remaining (or days overdue) are included in the message.
    """
    now = datetime.now(timezone.utc)
    not_after = _cert_not_after(cert)
    if not_after is None:
        return "fail", f"The {subject}'s expiry date (notAfter) could not be read."
    remaining = not_after - now
    secs = remaining.total_seconds()
    if secs <= 0:
        overdue = int(-secs // 86400)
        return "fail", (f"The {subject} has expired: notAfter {not_after.isoformat()} "
                        f"({overdue} day(s) ago).")
    days_left = int(secs // 86400)
    if remaining <= timedelta(days=max(0, warn_days)):
        return "warn", (f"The {subject} expires in {days_left} day(s) "
                        f"(notAfter {not_after.isoformat()}), within the "
                        f"{warn_days}-day warning window.")
    return "pass", (f"The {subject} is valid for {days_left} more day(s) "
                    f"(notAfter {not_after.isoformat()}).")


def _crl_update_window(crl):
    """Return (last_update, next_update) as aware UTC datetimes."""
    try:
        lu, nu = crl.last_update_utc, crl.next_update_utc
    except AttributeError:  # older cryptography
        lu, nu = crl.last_update, crl.next_update
    return _aware(lu), _aware(nu)


def _evaluate_tests(enabled, crl, this_update, next_update, issuer, cert,
                    elapsed_ms=None, threshold_ms=0,
                    crl_number=None, prev_crl_number=None, crl_url=None,
                    delta_crl=None, delta_eval=None,
                    cert_expiry_warn_days=CERT_EXPIRY_WARN_DAYS):
    """Run the enabled selectable tests against a successfully parsed CRL.

    Returns (checks, revoked) where `revoked` is True when the certificate's
    serial appears in the CRL's revoked list. `crl_number` is this CRL's
    cRLNumber (or None) and `prev_crl_number` is the last one seen for this
    monitor, used for the rollback check. When `delta_crl` is provided the
    revocation lookup is merged over it (a delta entry with removeFromCRL clears
    the revocation); `delta_eval` is the precomputed (ok, message) for the
    delta_crl test.
    """
    now = datetime.now(timezone.utc)
    revoked_entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    revoked = revoked_entry is not None
    # Apply the delta CRL over the base when one was fetched: a later entry wins,
    # and a removeFromCRL reason lifts a (certificateHold) revocation.
    if delta_crl is not None:
        d_entry = delta_crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if d_entry is not None:
            if _revocation_reason(d_entry) == "removeFromCRL":
                revoked, revoked_entry = False, None
            else:
                revoked, revoked_entry = True, d_entry
    checks = []

    def add(key, ok, message, status=None):
        # `status` lets a test record a non-binary outcome (e.g. "warn");
        # otherwise it's the usual pass/fail from the boolean.
        checks.append({
            "key": key, "label": TEST_LABELS[key],
            "status": status or ("pass" if ok else "fail"), "message": message,
        })

    if "cert_status" in enabled:
        if not revoked:
            add("cert_status", True,
                "Certificate serial is not present in the CRL (not revoked).")
        else:
            try:
                rdate = revoked_entry.revocation_date_utc
            except AttributeError:
                rdate = _aware(revoked_entry.revocation_date)
            reason = _revocation_reason(revoked_entry)
            reason_txt = f" Reason: {reason}." if reason else ""
            add("cert_status", False,
                f"Certificate is revoked. Revocation date: "
                f"{rdate.isoformat() if rdate else 'N/A'}.{reason_txt}")

    if "crl_signature" in enabled:
        try:
            ok, msg = _verify_crl_signature(crl, issuer)
        except Exception as e:
            ok, msg = False, f"CRL signature could not be verified ({e})."
        add("crl_signature", ok, msg)

    if "issuer_match" in enabled:
        if crl.issuer == issuer.subject:
            add("issuer_match", True,
                "CRL issuer matches the issuer certificate's subject.")
        else:
            add("issuer_match", False,
                "CRL issuer does not match the issuer certificate's subject.")

    if "this_update" in enabled:
        if this_update is None:
            add("this_update", False, "CRL has no thisUpdate (last update) field.")
        elif this_update > now + _CLOCK_SKEW:
            add("this_update", False,
                f"thisUpdate {this_update.isoformat()} is in the future.")
        else:
            add("this_update", True, "thisUpdate is present and not future-dated.")

    if "next_update" in enabled:
        if next_update is None:
            add("next_update", False, "CRL has no nextUpdate field.")
        elif next_update < now:
            add("next_update", False,
                f"CRL is stale (nextUpdate {next_update.isoformat()} is in the past).")
        else:
            add("next_update", True, "nextUpdate is present and not in the past.")

    if "crl_number" in enabled:
        if crl_number is None:
            add("crl_number", False, "CRL has no CRL Number extension (cRLNumber).")
        elif prev_crl_number is not None and crl_number < prev_crl_number:
            add("crl_number", False,
                f"CRL Number regressed (was {prev_crl_number}, now {crl_number}); "
                f"a rollback can indicate a replayed or stale CRL.")
        else:
            suffix = "" if prev_crl_number is None else f" (>= previous {prev_crl_number})"
            add("crl_number", True, f"CRL Number is {crl_number}{suffix}.")

    if "weak_signature" in enabled:
        hname = _signature_hash_name(crl)
        if hname is None:
            add("weak_signature", True,
                "CRL uses a modern signature (EdDSA / no legacy hash).")
        elif hname in WEAK_SIGNATURE_HASHES:
            add("weak_signature", False,
                f"CRL is signed with a weak hash ({hname}); SHA-256 or stronger "
                f"is recommended.")
        else:
            add("weak_signature", True,
                f"CRL signature hash ({hname}) is acceptable.")

    if "idp" in enabled:
        ok, msg = _check_idp(crl, cert, crl_url)
        add("idp", ok, msg)

    if "delta_crl" in enabled:
        ok, msg = delta_eval if delta_eval else (True, "Delta CRL not evaluated.")
        add("delta_crl", ok, msg)

    if "response_time" in enabled:
        limit = int(threshold_ms or 0)
        if elapsed_ms is None:
            add("response_time", False, "Response time was not measured.")
        elif limit <= 0:
            add("response_time", True,
                f"Response time {elapsed_ms} ms (no threshold configured).")
        elif elapsed_ms > limit:
            add("response_time", False,
                f"Response time {elapsed_ms} ms exceeds the {limit} ms threshold.")
        else:
            add("response_time", True,
                f"Response time {elapsed_ms} ms is within the {limit} ms threshold.")

    if "cert_expiry" in enabled:
        status, msg = _eval_cert_expiry(cert, cert_expiry_warn_days, "certificate")
        add("cert_expiry", status == "pass", msg, status=status)

    if "issuer_expiry" in enabled:
        status, msg = _eval_cert_expiry(issuer, cert_expiry_warn_days,
                                        "issuer certificate")
        add("issuer_expiry", status == "pass", msg, status=status)

    return checks, revoked


def _derive_status(checks, revoked):
    """Overall monitor status from the per-test check dicts.

    A ``Revoked`` verdict is only trustworthy when the CRL actually
    authenticated: the ``revoked`` flag comes straight from a serial lookup in
    the CRL body, so if the signature or issuer-match test failed, that hit came
    from unauthenticated data. A forged/unsigned CRL (e.g. a MITM on a plain
    http:// distribution point) could otherwise force a false ``Revoked``. When
    authentication failed, fall through to ``Error`` instead. The reverse is
    already safe: a forged CRL that omits the serial yields ``revoked=False``.
    """
    failed = [c for c in checks if c["status"] == "fail"]
    by_key = {c["key"]: c for c in checks}
    sig = by_key.get("crl_signature")
    issuer = by_key.get("issuer_match")
    auth_failed = (sig is not None and sig["status"] == "fail") or \
                  (issuer is not None and issuer["status"] == "fail")
    cert_check = by_key.get("cert_status")
    cert_failed = cert_check is not None and cert_check["status"] == "fail"
    if cert_failed and revoked and not auth_failed:
        return "Revoked"
    if failed:
        return "Error"
    # No failing check, but one or more advisory warnings (e.g. certificate /
    # issuer nearing expiry, weak signature algorithm): degraded-but-up.
    if any(c["status"] == "warn" for c in checks):
        return "Warning"
    return "Valid"


def _status_is_ok(status, warning_mode):
    """True when `status` should count as 'up/ok' for the Uptime Kuma push,
    alert suppression and the crl_monitor_up metric. Valid is always ok; a
    degraded Warning is ok unless warning_mode == 'down'."""
    if status == "Valid":
        return True
    if status == "Warning":
        return warning_mode != "down"
    return False


def _compose_message(checks, enabled):
    failed = [c for c in checks if c["status"] == "fail"]
    warned = [c for c in checks if c["status"] == "warn"]
    skipped = [c for c in checks if c["status"] == "skip"]
    if not enabled:
        return "No verification tests selected."
    if failed:
        return (f"{len(failed)} of {len(enabled)} checks failed: "
                + " ".join(c["message"] for c in failed))
    if warned:
        # A warning doesn't fail the status (see _derive_status) but should be
        # surfaced — e.g. a certificate approaching its expiry.
        return (f"{len(warned)} of {len(enabled)} checks warned: "
                + " ".join(c["message"] for c in warned))
    if skipped:
        # A deselected prerequisite step failed: nothing failed the status, but
        # the dependent tests could not run.
        passed = len(enabled) - len(skipped)
        return (f"A prerequisite step was not met (and not selected); "
                f"{len(skipped)} dependent check(s) skipped, {passed} passed.")
    return f"All {len(enabled)} selected checks passed."


# Failing checks that indicate a PERMANENT problem — the CRL or its
# configuration is wrong, so retrying quickly won't help (a fix or a newly
# published, valid CRL is required). Kept module-level for reuse in tests.
_PERMANENT_CHECK_KEYS = frozenset((
    "cert_load", "crl_url", "crl_parse", "crl_signature", "issuer_match",
))
# Failing checks that mean the CRL is simply out of date (reachable and
# authenticated, but past its own nextUpdate).
_STALE_CHECK_KEYS = frozenset(("this_update", "next_update"))


def classify_crl_result(result):
    """Classify a CRLResult for retry policy (#16). Pure — derives only from the
    result's status, per-test checks, and (internally captured) HTTP status.

    Returns one of:
      * ``"ok"``        — not a failure (Valid / Revoked); schedule normally.
      * ``"permanent"`` — malformed/forged/misconfigured CRL; do not fast-retry.
      * ``"temporary"`` — transient fetch failure (endpoint down, timeout, DNS,
                          5xx/429); retry with bounded backoff.
      * ``"stale"``     — reachable and authenticated but past nextUpdate; the
                          source hasn't published a fresh CRL yet.
    """
    if result.status != "Error":
        return "ok"
    failed = {c["key"] for c in (result.checks or []) if c.get("status") == "fail"}
    if not failed:
        # An Error with no identified failing check: unknown cause — retry safely.
        return "temporary"
    if failed & _PERMANENT_CHECK_KEYS:
        return "permanent"
    if "http_200" in failed:
        # A reachable endpoint that didn't return 200. A 4xx (except 429) is a
        # standing problem (wrong URL, gone); 5xx/429/unknown are transient.
        code = getattr(result, "http_status", None)
        if code is not None and 400 <= code < 500 and code != 429:
            return "permanent"
        return "temporary"
    if "reachable" in failed:
        return "temporary"
    if failed <= _STALE_CHECK_KEYS:
        return "stale"
    return "temporary"


def _crl_overdue_minutes(next_update_iso, now):
    """Minutes a CRL is past its own nextUpdate (>=0), or None if unknown."""
    nu = _parse_ts(next_update_iso)
    if nu is None:
        return None
    delta = (now - nu).total_seconds() / 60.0
    return max(0.0, delta)


def _download_crl(url, timeout, max_bytes):
    """Validate egress, pin the IP, GET the CRL (capped). Returns
    (status_code, content, too_large). Raises UnsafeURLError / RequestException."""
    pin_host, pin_ip = validate_outbound_url(url)
    # A scalar requests timeout caps the connect and the per-read idle time, not
    # the total transfer: a trickle endpoint that sends a little data every few
    # seconds stays under the idle timeout indefinitely and, because the
    # scheduler runs checks serially on one thread, stalls all monitoring while
    # /api/status still reports ok. Enforce an overall wall-clock budget too.
    budget = max(timeout * 2, timeout + 30)
    deadline = time.monotonic() + budget
    resp = _pinned_request(
        "GET", url, pin_host, pin_ip,
        headers={"Accept": "application/pkix-crl, application/x-pkcs7-crl, */*"},
        timeout=timeout, allow_redirects=False, stream=True,
    )
    try:
        status = resp.status_code
        content = b""
        too_large = False
        for chunk in resp.iter_content(65536):
            content += chunk
            if len(content) > max_bytes:
                too_large = True
                break
            if time.monotonic() > deadline:
                # Surface as a RequestException so callers treat it as an
                # unreachable endpoint (Error), the same as a timeout.
                raise requests.exceptions.ConnectionError(
                    f"CRL download exceeded the total time budget ({int(budget)}s)")
    finally:
        resp.close()
    return status, content, too_large


def run_crl_check(cert_pem, issuer_pem, crl_uri, enabled_tests=None,
                  timeout=CRL_TIMEOUT, threshold_ms=0, max_bytes=MAX_CRL_BYTES,
                  prev_crl_number=None, cert_expiry_warn_days=CERT_EXPIRY_WARN_DAYS):
    """Resolve a CRL distribution point, download the CRL, parse it, and
    evaluate the selected verification tests.

    Every test — foundational and evaluation — is individually selectable via
    `enabled_tests` (see ALL_TEST_KEYS). The foundational steps form a
    dependency chain; when one fails the check cannot continue and the dependent
    tests are skipped. A failed foundational step only fails the overall status
    when that step is selected. `threshold_ms` is the response-time limit and
    `max_bytes` caps the CRL download size.
    """
    enabled = [k for k in ALL_TEST_KEYS if k in (enabled_tests or [])]
    enabled_set = set(enabled)
    checks = []

    def record(key, ok, message):
        """Record a foundational step's outcome, but only if it's selected."""
        if key in enabled_set:
            checks.append({"key": key, "label": TEST_LABELS[key],
                           "status": "pass" if ok else "fail", "message": message})

    # Last HTTP status seen while trying the candidate CRL URLs (internal; feeds
    # failure classification only — never the client-facing message).
    last_http_status = None

    def finish(response_ms=None, this_update=None, next_update=None, revoked=False,
               crl_number=None, crl_issuer=None, revoked_count=None):
        # Any selected test we never reached couldn't run -> skip.
        done = {c["key"] for c in checks}
        for k in enabled:
            if k not in done:
                checks.append({"key": k, "label": TEST_LABELS[k], "status": "skip",
                               "message": "Not evaluated (a prerequisite step did not pass)."})
        order = {k: i for i, k in enumerate(ALL_TEST_KEYS)}
        checks.sort(key=lambda c: order.get(c["key"], 999))
        return CRLResult(
            _derive_status(checks, revoked),
            _compose_message(checks, enabled),
            response_ms=response_ms, this_update=this_update,
            next_update=next_update, checks=checks, crl_number=crl_number,
            crl_issuer=crl_issuer, revoked_count=revoked_count,
            http_status=last_http_status,
        )

    # 1. Load the certificate and issuer.
    try:
        cert = _load_cert(cert_pem, "Certificate")
        issuer = _load_cert(issuer_pem, "Issuer certificate")
    except Exception as e:
        log.info("[CRL] certificate load failed: %s", e)
        record("cert_load", False, "Certificate or issuer PEM could not be parsed.")
        return finish()
    record("cert_load", True, "Certificate and issuer loaded.")

    # 2. Resolve the CRL URL(s): an explicit override first, then the cert's
    #    CRLDistributionPoints extension. The cert-derived URLs are
    #    attacker-controlled too, so each is validated the same way before fetch.
    candidates = []
    if (crl_uri or "").strip():
        candidates.append(crl_uri.strip())
    for u in _crl_urls_from_cert(cert):
        if u not in candidates:
            candidates.append(u)
    if not candidates:
        record("crl_url", False,
               "No CRL URL provided and none found in the certificate's "
               "CRLDistributionPoints extension.")
        return finish()
    record("crl_url", True, "CRL URL resolved.")

    # 3. Try each candidate until one is reachable and returns HTTP 200.
    #    Redirects are disabled so an endpoint can't bounce us to an internal
    #    address that bypassed validation.
    reached_any = False
    chosen = None  # (url, status, content, too_large)
    chosen_ms = 0  # download time of the chosen CRL only (feeds response_time)
    for url in candidates:
        dl_start = time.monotonic()
        try:
            status, content, too_large = _download_crl(url, timeout, max_bytes)
        except UnsafeURLError as e:
            log.warning("[CRL] blocked outbound URL %r: %s", url, e)
            continue
        except requests.exceptions.RequestException as e:
            # Generic client-facing message: the detailed exception (connection
            # refused vs. timeout vs. DNS) is an SSRF reconnaissance oracle.
            log.warning("[CRL] CRL request failed for %r: %s", url, e)
            continue
        dl_ms = int((time.monotonic() - dl_start) * 1000)
        reached_any = True
        last_http_status = status  # closed over by finish() for classification
        if status == 200:
            chosen = (url, status, content, too_large)
            chosen_ms = dl_ms
            break

    if not reached_any:
        record("reachable", False, "CRL distribution point is unreachable.")
        return finish()
    record("reachable", True, "CRL distribution point reachable.")

    if chosen is None:
        record("http_200", False, "CRL distribution point did not return HTTP 200.")
        return finish()
    record("http_200", True, "CRL distribution point returned HTTP 200.")

    url, status, content, too_large = chosen
    # The response-time test measures the CRL download alone — not cert/CRL
    # parsing or earlier dead-CDP attempts — so a slow or dead first CDP can't
    # make a fast download fail the threshold.
    elapsed_ms = chosen_ms

    # 4. Parse the CRL (DER, then PEM).
    if too_large:
        record("crl_parse", False,
               f"CRL exceeds the maximum download size ({max_bytes} bytes).")
        return finish(response_ms=elapsed_ms)
    try:
        crl = _load_crl(content)
    except Exception as e:
        log.info("[CRL] CRL parse failed: %s", e)
        record("crl_parse", False, "CRL could not be parsed as DER or PEM.")
        return finish(response_ms=elapsed_ms)
    record("crl_parse", True, "CRL parsed.")

    def _fmt(dt):
        return dt.isoformat() if dt else None

    this_update, next_update = _crl_update_window(crl)
    crl_number = _crl_number(crl)
    crl_issuer = _crl_issuer(crl)
    revoked_count = _revoked_count(crl)

    # Delta CRL support is opt-in: only fetch the delta when the test is enabled.
    delta_crl, delta_eval = None, None
    if "delta_crl" in enabled_set:
        delta_crl, ok, msg = _resolve_delta(cert, crl, issuer, timeout, max_bytes)
        delta_eval = (ok, msg)

    eval_checks, revoked = _evaluate_tests(
        enabled, crl, this_update, next_update, issuer, cert,
        elapsed_ms=elapsed_ms, threshold_ms=threshold_ms,
        crl_number=crl_number, prev_crl_number=prev_crl_number, crl_url=url,
        delta_crl=delta_crl, delta_eval=delta_eval,
        cert_expiry_warn_days=cert_expiry_warn_days,
    )
    checks.extend(eval_checks)

    return finish(response_ms=elapsed_ms, this_update=_fmt(this_update),
                  next_update=_fmt(next_update), revoked=revoked,
                  crl_number=crl_number, crl_issuer=crl_issuer,
                  revoked_count=revoked_count)


# --------------------------------------------------------------------------- #
# Uptime Kuma passive push
# --------------------------------------------------------------------------- #
def _kuma_cn(dn):
    """The CN (or first RDN) of a CRL issuer DN, for compact display — mirrors
    the dashboard's crlIssuerCN()."""
    if not dn:
        return None
    m = re.search(r"CN=([^,]+)", dn, re.IGNORECASE)
    return (m.group(1) if m else dn.split(",")[0]).strip()


def _format_remaining(next_update_iso, now=None):
    """Human 'time remaining' until nextUpdate (e.g. '21h 10m', or '-5m' when
    already past), or None when there is no nextUpdate. Matches the CRL Data
    history's time-remaining presentation."""
    nu = _parse_ts(next_update_iso)
    if nu is None:
        return None
    secs = int((nu - (now or datetime.now(timezone.utc))).total_seconds())
    sign, secs = ("-", -secs) if secs < 0 else ("", secs)
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    mnt = rem // 60
    body = f"{d}d {h}h" if d else (f"{h}h {mnt}m" if h else f"{mnt}m")
    return sign + body


def _kuma_message(result):
    """Compose the Uptime Kuma push message from the same CRL metadata captured
    for the CRL Data history — issuing CA, CRL number, revoked count, time
    remaining, and next update — appended to the status summary. Fields that are
    unavailable (e.g. on a failed/unparsed CRL) are omitted."""
    parts = []
    cn = _kuma_cn(result.crl_issuer)
    if cn:
        parts.append(f"CA={cn}")
    if result.crl_number is not None:
        parts.append(f"CRL#={result.crl_number}")
    if result.revoked_count is not None:
        parts.append(f"revoked={result.revoked_count}")
    rem = _format_remaining(result.next_update)
    if rem is not None:
        parts.append(f"remaining={rem}")
    if result.next_update:
        parts.append(f"nextUpdate={result.next_update}")
    meta = "; ".join(parts)
    return f"{result.message} — {meta}" if meta else result.message


def _normalize_kuma_url(url):
    """Normalize an Uptime Kuma push URL so it works regardless of how it was
    pasted (issue #14):

      * Collapse repeated slashes in the path — Uptime Kuma sometimes emits
        '.../api//push/...' or '...//api/push/...'; the extra slash 404s.
      * Drop any status / msg / ping query params the user pasted in. The app
        sets those itself when pushing, and duplicates would confuse Uptime
        Kuma (e.g. two 'status' values, with the wrong one winning).

    Any other query params are preserved. The result is the base push URL the
    app then sends status/msg/ping to."""
    if not url or not url.strip():
        return url
    p = urlsplit(url.strip())
    path = re.sub(r"/{2,}", "/", p.path)
    kept = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
            if k.lower() not in ("status", "msg", "ping")]
    return urlunsplit((p.scheme, p.netloc, path, urlencode(kept), p.fragment))


def _kuma_push_once(url, pin_host, pin_ip, kuma_status, message, logging_enabled=True):
    """A single Uptime Kuma push attempt. Returns ``(outcome, retryable)`` where
    outcome is ``'ok'`` / ``'error'`` / ``'failed'`` and ``retryable`` is True
    only for a transient failure — a network error or an HTTP 5xx/429. A 4xx
    (other than 429) or a 200 that wasn't acknowledged are terminal: retrying
    won't change them."""
    try:
        if logging_enabled:
            log.info("[UptimeKuma] push status=%s msg=%s", kuma_status, message)
        resp = _pinned_request(
            "GET", url, pin_host, pin_ip,
            params={"status": kuma_status, "msg": message, "ping": ""},
            timeout=5,
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        # Don't log the exception — it can contain the full URL (token).
        log.warning("[UptimeKuma] push failed (network error).")
        return "error", True
    # Uptime Kuma answers HTTP 200 with {"ok":true} on success.
    try:
        ok = resp.status_code == 200 and bool(resp.json().get("ok"))
    except ValueError:
        ok = False
    if ok:
        if logging_enabled:
            log.info("[UptimeKuma] push acknowledged (ok).")
        return "ok", False
    code = resp.status_code
    retryable = code >= 500 or code == 429
    # Log the status code only (never the URL/token).
    log.warning("[UptimeKuma] push not acknowledged (HTTP %s).", code)
    return "failed", retryable


def push_to_uptime_kuma(url, status, message, logging_enabled=True, max_retries=None,
                        kuma_up=None):
    """Push a heartbeat to Uptime Kuma. Returns a short outcome token so callers
    can surface success/failure: None (no URL configured), 'ok' (200 {"ok":true}),
    'blocked' (egress policy), 'error' (network failure), or 'failed' (reached but
    not acknowledged).

    Transient failures (a network error, or an HTTP 5xx/429 from the endpoint)
    are retried up to ``max_retries`` extra times — default ``KUMA_PUSH_RETRIES``
    — with a short, jittered exponential backoff whose cumulative sleep is capped
    at ``KUMA_PUSH_MAX_WAIT`` seconds so the single serial scheduler thread is
    never stalled for long. A 'blocked' egress result and a 4xx (other than 429)
    are terminal and never retried. The returned token reflects the final
    attempt; set ``CRL_KUMA_PUSH_RETRIES=0`` to restore single-attempt behaviour."""
    if not url or not url.strip():
        return None
    # Accept whatever push-URL format the user pasted; fix it before sending.
    url = _normalize_kuma_url(url)
    # The push URL carries a secret token and is attacker-influenceable, so it
    # is subject to the same egress policy and is never logged in full.
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError as e:
        log.warning("[UptimeKuma] push URL blocked by egress policy: %s", e)
        return "blocked"
    # `kuma_up`, when given, is the caller's up/down decision (so a degraded
    # Warning under warning_mode=up pushes "up"); otherwise fall back to Valid.
    up = (status == "Valid") if kuma_up is None else bool(kuma_up)
    kuma_status = "up" if up else "down"
    extra = KUMA_PUSH_RETRIES if max_retries is None else max(0, int(max_retries))
    attempts = 1 + extra
    waited = 0.0
    outcome = "error"
    attempt = 0
    for attempt in range(attempts):
        outcome, retryable = _kuma_push_once(
            url, pin_host, pin_ip, kuma_status, message, logging_enabled)
        if outcome == "ok" or not retryable:
            break
        # More attempts left and still retryable: back off with jitter, but never
        # exceed the total-wait budget (stop early if it's spent).
        if attempt < attempts - 1 and KUMA_PUSH_BACKOFF > 0:
            delay = KUMA_PUSH_BACKOFF * (2 ** attempt) * (1.0 + random.uniform(0, 0.25))
            delay = min(delay, max(0.0, KUMA_PUSH_MAX_WAIT - waited))
            if delay <= 0:
                break
            time.sleep(delay)
            waited += delay
    if outcome != "ok":
        log.warning("[UptimeKuma] push unsuccessful after %d attempt(s) (%s).",
                    attempt + 1, outcome)
    return outcome


# --------------------------------------------------------------------------- #
# Native notification channels (email / webhook): transition + flap suppression
# --------------------------------------------------------------------------- #
def compute_alert_transition(prev_failures, alert_active, is_failing, threshold):
    """Pure flap-suppression state machine for status-transition alerting.

    Given the prior failing streak, whether a "down" alert is already
    outstanding, whether this check is failing, and the consecutive-failure
    threshold, return ``(new_failures, new_alert_active, event)`` where ``event``
    is one of ``None`` / ``"down"`` / ``"recovered"``.

    - A "down" alert fires once, only when the failing streak first reaches the
      threshold (intermediate flaps below it produce no event).
    - While an alert is active, further failing checks repeat no event.
    - A non-failing check clears the streak and fires "recovered" exactly once if
      an alert was active, otherwise produces no event.

    Pure: no I/O, no clock — the caller persists the returned state.
    """
    prev_failures = int(prev_failures or 0)
    alert_active = bool(alert_active)
    threshold = max(1, int(threshold or 1))
    if is_failing:
        new_failures = prev_failures + 1
        if not alert_active and new_failures >= threshold:
            return new_failures, True, "down"
        return new_failures, alert_active, None
    # Recovered / healthy check: streak resets to 0.
    if alert_active:
        return 0, False, "recovered"
    return 0, False, None


def resolve_alert_threshold(db):
    """The consecutive-failure threshold before a "down" alert fires: the
    configured setting, falling back to the env-seeded default. Clamped >= 1."""
    try:
        return max(1, int(get_setting(db, "alert_failure_threshold",
                                      str(ALERT_FAILURE_THRESHOLD))))
    except (TypeError, ValueError):
        return max(1, ALERT_FAILURE_THRESHOLD)


def _alert_subject_body(row, result, event):
    """Human-readable subject + body for an email alert. Carries no secrets."""
    alias = row["cert_alias"]
    verb = "RECOVERED" if event == "recovered" else "DOWN"
    subject = f"[CRL Monitor] {alias} {verb} ({result.status})"
    body = (
        f"Monitor: {alias}\n"
        f"Event:   {event}\n"
        f"Status:  {result.status}\n"
        f"Message: {result.message}\n"
        f"CRL URI: {row['crl_uri']}\n"
        f"Time:    {datetime.now(timezone.utc).isoformat()}\n"
    )
    return subject, body


def _alert_payload(row, result, event):
    """JSON body POSTed to the webhook. Carries no secrets."""
    return {
        "event": event,                       # "down" | "recovered"
        "monitor_id": row["id"],
        "alias": row["cert_alias"],
        "status": result.status,
        "message": result.message,
        "crl_uri": row["crl_uri"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def send_email_notification(db, subject, body):
    """Send one alert email via SMTP (STARTTLS / implicit-TLS / plain).

    Fail-closed: returns None when the channel is disabled or not fully
    configured (no host / sender / recipients). The SMTP host is validated
    against the same egress policy as outbound URLs before connecting. Auth
    credentials are read from the environment only and are never logged.

    Returns a short outcome token: None (not configured), 'ok', 'blocked'
    (egress policy) or 'error' (SMTP/network failure)."""
    if get_setting(db, "notify_email_enabled") != "true":
        return None
    host = (get_setting(db, "notify_smtp_host", SMTP_HOST) or "").strip()
    sender = (get_setting(db, "notify_smtp_from", SMTP_FROM) or "").strip()
    recipients = [r.strip() for r in
                  (get_setting(db, "notify_smtp_to", SMTP_TO) or "").split(",") if r.strip()]
    if not host or not sender or not recipients:
        return None  # fail-closed: incomplete configuration is a no-op
    try:
        port = int(get_setting(db, "notify_smtp_port", str(SMTP_PORT)))
    except (TypeError, ValueError):
        port = SMTP_PORT
    try:
        timeout = int(get_setting(db, "notify_smtp_timeout", str(SMTP_TIMEOUT)))
    except (TypeError, ValueError):
        timeout = SMTP_TIMEOUT
    security = (get_setting(db, "notify_smtp_security", SMTP_SECURITY) or "starttls").lower()
    if security not in ("starttls", "smtps", "none"):
        security = "starttls"

    try:
        validate_smtp_host(host, port)
    except UnsafeURLError as e:
        log.warning("[Notify] SMTP host blocked by egress policy: %s", e)
        return "blocked"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)
    try:
        if security == "smtps":
            with smtplib.SMTP_SSL(host, port, timeout=timeout) as s:
                if SMTP_USERNAME:
                    s.login(SMTP_USERNAME, SMTP_PASSWORD)
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as s:
                if security == "starttls":
                    s.starttls()
                if SMTP_USERNAME:
                    s.login(SMTP_USERNAME, SMTP_PASSWORD)
                s.send_message(msg)
    except Exception:
        # Never log the exception — it can echo credentials/host detail.
        log.warning("[Notify] email send failed (SMTP error).")
        return "error"
    log.info("[Notify] alert email sent to %d recipient(s).", len(recipients))
    return "ok"


def send_webhook_notification(db, payload):
    """POST a JSON alert payload to the configured webhook.

    Fail-closed: returns None when disabled or no URL is set. The request always
    goes through validate_outbound_url() + the pinned-IP path (never a raw
    requests call), and the URL (which may carry a token) is never logged.

    Returns: None (not configured), 'ok' (2xx), 'blocked' (egress policy),
    'error' (network failure) or 'failed' (reached but non-2xx)."""
    if get_setting(db, "notify_webhook_enabled") != "true":
        return None
    url = (get_setting(db, "notify_webhook_url", WEBHOOK_URL) or "").strip()
    if not url:
        return None
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError as e:
        log.warning("[Notify] webhook URL blocked by egress policy: %s", e)
        return "blocked"
    try:
        resp = _pinned_request(
            "POST", url, pin_host, pin_ip,
            json=payload, timeout=5, allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        # Don't log the exception — it can contain the full URL (token).
        log.warning("[Notify] webhook POST failed (network error).")
        return "error"
    if 200 <= resp.status_code < 300:
        log.info("[Notify] webhook delivered (HTTP %s).", resp.status_code)
        return "ok"
    log.warning("[Notify] webhook not accepted (HTTP %s).", resp.status_code)
    return "failed"


def dispatch_notifications(db, row, result, event):
    """Fan an alert out to every enabled native channel. Each channel is isolated
    so one failing channel can't break the check or the others. Returns a dict of
    per-channel outcome tokens (see the send_* functions)."""
    subject, body = _alert_subject_body(row, result, event)
    payload = _alert_payload(row, result, event)
    outcomes = {}
    try:
        outcomes["email"] = send_email_notification(db, subject, body)
    except Exception:
        log.exception("[Notify] email dispatch raised")
        outcomes["email"] = "error"
    try:
        outcomes["webhook"] = send_webhook_notification(db, payload)
    except Exception:
        log.exception("[Notify] webhook dispatch raised")
        outcomes["webhook"] = "error"
    return outcomes


# --------------------------------------------------------------------------- #
# Worker: run a single monitor's check and persist results
# --------------------------------------------------------------------------- #
def resolve_tests(db, row):
    """The tests to run for this monitor: its own set if it has one,
    otherwise the global default."""
    own = parse_tests(row["tests"] if "tests" in row.keys() else None)
    if own is not None:
        return own
    return parse_tests(get_setting(db, "default_tests", ",".join(DEFAULT_TESTS))) or []


def resolve_threshold_ms(db, row):
    """The response-time threshold (ms) for this monitor: its own if set,
    otherwise the global default."""
    own = row["response_time_ms"] if "response_time_ms" in row.keys() else None
    if own is not None:
        try:
            return int(own)
        except (TypeError, ValueError):
            pass
    try:
        return int(get_setting(db, "default_response_time_ms",
                               str(DEFAULT_RESPONSE_TIME_MS)))
    except (TypeError, ValueError):
        return DEFAULT_RESPONSE_TIME_MS


def resolve_cert_expiry_warn_days(db):
    """The warn-ahead window (days) for the cert_expiry / issuer_expiry tests:
    the configured `cert_expiry_warn_days` setting, falling back to the
    CERT_EXPIRY_WARN_DAYS default when unset, invalid, or negative."""
    try:
        n = int(get_setting(db, "cert_expiry_warn_days", str(CERT_EXPIRY_WARN_DAYS)))
        return n if n >= 0 else CERT_EXPIRY_WARN_DAYS
    except (TypeError, ValueError):
        return CERT_EXPIRY_WARN_DAYS


def resolve_max_crl_bytes(db):
    """The maximum CRL download size (bytes): the configured `max_crl_bytes`
    setting, falling back to the MAX_CRL_BYTES default when unset or invalid."""
    try:
        n = int(get_setting(db, "max_crl_bytes", str(MAX_CRL_BYTES)))
        return n if n > 0 else MAX_CRL_BYTES
    except (TypeError, ValueError):
        return MAX_CRL_BYTES


def resolve_schedule_mode(db, row):
    """The scheduling mode for this monitor: its own if set, else the global
    default, else "frequency". Unknown values fall back to the default."""
    own = row["schedule_mode"] if "schedule_mode" in row.keys() else None
    if own in SCHEDULE_MODES:
        return own
    glob = get_setting(db, "default_schedule_mode", DEFAULT_SCHEDULE_MODE)
    return glob if glob in SCHEDULE_MODES else DEFAULT_SCHEDULE_MODE


def resolve_warning_mode(db, row):
    """How a degraded Warning is treated for this monitor: its own override if
    set, else the global `warning_mode` setting, else the default. Unknown
    values fall back to the default."""
    own = (row["warning_mode"] if "warning_mode" in row.keys() else None)
    if own in WARNING_MODES:
        return own
    glob = get_setting(db, "warning_mode", DEFAULT_WARNING_MODE)
    return glob if glob in WARNING_MODES else DEFAULT_WARNING_MODE


def resolve_warning_mode_for(db, rid):
    """resolve_warning_mode by monitor id (used where only the id is handy)."""
    row = db.execute("SELECT warning_mode FROM monitors WHERE id=?", (rid,)).fetchone()
    return resolve_warning_mode(db, row) if row is not None else \
        (get_setting(db, "warning_mode", DEFAULT_WARNING_MODE)
         if get_setting(db, "warning_mode", DEFAULT_WARNING_MODE) in WARNING_MODES
         else DEFAULT_WARNING_MODE)


def resolve_safety_window_min(db, row):
    """The safety window (minutes, >= 0) added after nextUpdate: the monitor's
    own if set, else the global default."""
    own = row["safety_window_min"] if "safety_window_min" in row.keys() else None
    if own is not None:
        try:
            return max(0, int(own))
        except (TypeError, ValueError):
            pass
    try:
        return max(0, int(get_setting(db, "default_safety_window_min",
                                      str(DEFAULT_SAFETY_WINDOW_MIN))))
    except (TypeError, ValueError):
        return DEFAULT_SAFETY_WINDOW_MIN


def _compute_next_run(now, mode, frequency_min, safety_window_min, next_update_iso):
    """When the next check should run.

    In "next_update" mode, schedule at the CRL's nextUpdate plus the safety
    window. Fall back to the frequency interval when nextUpdate is missing /
    unparseable, or when the computed time is already in the past (a stale CRL),
    so a stale or nextUpdate-less monitor keeps polling rather than stalling.
    """
    freq = now + timedelta(minutes=max(1, int(frequency_min or 1)))
    if mode != SCHEDULE_NEXT_UPDATE:
        return freq
    nu = _parse_ts(next_update_iso)
    if nu is None:
        return freq
    candidate = nu + timedelta(minutes=max(0, int(safety_window_min or 0)))
    return candidate if candidate > now else freq


def resolve_retry_min(db, row):
    """The failure-retry interval (minutes) for this monitor: its own if set,
    else the global default. 0 (or less) means 'no special retry'."""
    own = row["retry_min"] if "retry_min" in row.keys() else None
    if own is not None:
        try:
            return int(own)
        except (TypeError, ValueError):
            pass
    try:
        return int(get_setting(db, "default_retry_min", str(DEFAULT_RETRY_MIN)))
    except (TypeError, ValueError):
        return DEFAULT_RETRY_MIN


def _compute_retry_run(now, consecutive_failures, retry_min, backoff, retry_max_min,
                       jitter=None):
    """Next-run time after a failed check. With backoff the interval doubles per
    consecutive failure (1-based), capped at retry_max_min. A +/- ``jitter``
    fraction (default ``RETRY_JITTER``) is then applied so simultaneous failures
    across monitors don't resynchronize onto the same tick; the jittered
    interval is still floored at 1 minute and never exceeds the cap."""
    base = max(1, int(retry_min))
    if backoff:
        cap = max(base, int(retry_max_min or base))
        interval = min(base * (2 ** max(0, int(consecutive_failures) - 1)), cap)
    else:
        cap = base
        interval = base
    frac = RETRY_JITTER if jitter is None else jitter
    if frac:
        interval = interval * (1.0 + random.uniform(-frac, frac))
    interval = max(1.0, min(float(interval), float(cap)))
    return now + timedelta(minutes=interval)


def _record_crl_snapshot(db, rid, now, result):
    """Append a CRL-metadata snapshot for this check and prune snapshots older
    than the configured retention window (crl_data_retention_days; 0 = keep
    forever)."""
    db.execute(
        "INSERT INTO crl_snapshots (monitor_id, captured_at, status, this_update, "
        "next_update, crl_number, crl_issuer, revoked_count, response_ms) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (rid, now.isoformat(), result.status, result.this_update, result.next_update,
         str(result.crl_number) if result.crl_number is not None else None,
         result.crl_issuer, result.revoked_count,
         result.response_ms),
    )
    try:
        days = int(get_setting(db, "crl_data_retention_days",
                               str(DEFAULT_CRL_DATA_RETENTION_DAYS)))
    except (TypeError, ValueError):
        days = DEFAULT_CRL_DATA_RETENTION_DAYS
    if days > 0:
        cutoff = (now - timedelta(days=days)).isoformat()
        db.execute(
            "DELETE FROM crl_snapshots WHERE monitor_id=? AND captured_at < ?",
            (rid, cutoff),
        )


_check_locks = {}
_check_locks_guard = threading.Lock()


def _monitor_lock(rid):
    """Return a per-monitor lock, created on first use. Bounded by the number
    of monitors (documented scale < ~30), so it needs no pruning."""
    with _check_locks_guard:
        return _check_locks.setdefault(rid, threading.Lock())


def check_monitor(db, row):
    """Run a check for one monitor, serialized per monitor id.

    The scheduler thread and a manual ``POST /api/monitors/<id>/check`` would
    otherwise run this for the same monitor concurrently; both read the row
    before the check and write stale values after it, producing duplicate
    history rows (double-counted outages), double Uptime Kuma pushes, and lost
    ``consecutive_failures`` updates. Serialize per monitor and re-read the row
    inside the lock so each run reflects the one before it.
    """
    rid = row["id"]
    with _monitor_lock(rid):
        fresh = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        if fresh is None:  # deleted between selection and acquiring the lock
            return None
        return _run_monitor_check(db, fresh)


def _run_monitor_check(db, row):
    rid = row["id"]
    alias = row["cert_alias"]
    debug = get_setting(db, "debug_logging") == "true"
    log_only_failures = get_setting(db, "log_only_failures") == "true"
    kuma_logging = get_setting(db, "uptime_kuma_logging") == "true"

    enabled_tests = resolve_tests(db, row)
    threshold_ms = resolve_threshold_ms(db, row)
    max_bytes = resolve_max_crl_bytes(db)
    cert_expiry_warn_days = resolve_cert_expiry_warn_days(db)
    schedule_mode = resolve_schedule_mode(db, row)
    safety_window_min = resolve_safety_window_min(db, row)
    if debug:
        log.info("[Worker] checking '%s' (id=%s) uri=%s tests=%s threshold=%sms "
                 "max_bytes=%s schedule=%s safety=%smin",
                 alias, rid, row["crl_uri"], ",".join(enabled_tests) or "none",
                 threshold_ms, max_bytes, schedule_mode, safety_window_min)

    prev_crl_number = _parse_crl_number(
        row["last_crl_number"] if "last_crl_number" in row.keys() else None)

    result = run_crl_check(
        row["cert_pem"], row["issuer_pem"], row["crl_uri"], enabled_tests,
        threshold_ms=threshold_ms, max_bytes=max_bytes,
        prev_crl_number=prev_crl_number,
        cert_expiry_warn_days=cert_expiry_warn_days,
    )

    now = datetime.now(timezone.utc)
    prev_status = row["status"]
    # Compute the maintenance state once: it both suppresses the Uptime Kuma push
    # below and HOLDS the notification flap state machine, so an intentional
    # window can't advance a monitor into a "down" alert.
    in_maint = _in_maintenance_window(db, rid, now)
    # Failure-retry (#16): classify the outcome and schedule accordingly.
    #   ok        -> normal schedule, streak reset.
    #   permanent -> normal (slow) schedule, NOT fast-retried (a config fix or a
    #                newly published valid CRL is needed); logged once.
    #   temporary -> bounded backoff retry; after SPARSE_FAILURE_THRESHOLD
    #                consecutive failures the cap widens (seldom-online source).
    #   stale     -> re-check soon; within the stale grace the last-known-good
    #                status is held instead of flipping the monitor to failing.
    prev_failures = row["consecutive_failures"] if "consecutive_failures" in row.keys() else 0
    retry_min = resolve_retry_min(db, row)
    backoff = get_setting(db, "retry_backoff") == "true"
    try:
        retry_max = int(get_setting(db, "retry_max_min", str(DEFAULT_RETRY_MAX_MIN)))
    except (TypeError, ValueError):
        retry_max = DEFAULT_RETRY_MAX_MIN

    fclass = classify_crl_result(result)
    effective_status = result.status
    effective_message = result.message

    def _normal_next_run():
        return _compute_next_run(
            now, schedule_mode, row["frequency_min"], safety_window_min,
            result.next_update,
        )

    if fclass == "ok":
        consecutive = 0
        next_run_dt = _normal_next_run()
    elif fclass == "permanent":
        consecutive = (prev_failures or 0) + 1
        if (prev_failures or 0) == 0:
            log.warning("[Worker] '%s' CRL permanently failing (%s); not "
                        "fast-retrying until the configuration is fixed or a "
                        "valid CRL is published", alias, result.message)
        next_run_dt = _normal_next_run()
    elif fclass == "stale":
        consecutive = (prev_failures or 0) + 1
        overdue = _crl_overdue_minutes(result.next_update, now)
        try:
            grace = int(get_setting(db, "crl_stale_grace_min", str(STALE_GRACE_MIN)))
        except (TypeError, ValueError):
            grace = STALE_GRACE_MIN
        if grace > 0 and overdue is not None and overdue <= grace and prev_status == "Valid":
            # Hold the last-known-good status: the CRL is authentic, just late.
            effective_status = "Valid"
            effective_message = (
                f"Last-known-good CRL retained: the source has not published an "
                f"updated CRL yet (overdue {int(overdue)} min, within the "
                f"{int(grace)} min grace).")
            log.info("[Worker] '%s' stale CRL held within grace (%s)",
                     alias, effective_message)
        next_run_dt = (_compute_retry_run(now, consecutive, retry_min, backoff, retry_max)
                       if retry_min > 0 else _normal_next_run())
    else:  # temporary
        if retry_min > 0:
            consecutive = (prev_failures or 0) + 1
            eff_backoff, eff_cap = backoff, retry_max
            if SPARSE_FAILURE_THRESHOLD and consecutive >= SPARSE_FAILURE_THRESHOLD:
                eff_backoff = True
                eff_cap = max(retry_max, SPARSE_RETRY_MAX_MIN)
                if consecutive == SPARSE_FAILURE_THRESHOLD:
                    log.warning("[Worker] '%s' treated as seldom-online after %d "
                                "consecutive temporary failures; widening retry "
                                "cap to %d min", alias, consecutive, eff_cap)
            next_run_dt = _compute_retry_run(now, consecutive, retry_min, eff_backoff, eff_cap)
        else:
            consecutive = (prev_failures or 0) + 1
            next_run_dt = _normal_next_run()
    next_run = next_run_dt.isoformat()
    # Persist the newly observed CRL Number; keep the prior value on a run that
    # produced none (failed/unparsed CRL) so rollback detection survives blips.
    stored_crl_number = (str(result.crl_number) if result.crl_number is not None
                         else (row["last_crl_number"]
                               if "last_crl_number" in row.keys() else None))

    # How this monitor treats a degraded Warning for the notification/availability
    # signals below ("up" default, or "down").
    warn_mode = resolve_warning_mode(db, row)
    status_ok = _status_is_ok(effective_status, warn_mode)
    # Notification flap state machine. "Failing" mirrors the Uptime Kuma up/down
    # mapping (a Warning is up unless warning_mode=down). During a maintenance
    # window we HOLD the state unchanged and fire nothing, so a planned outage
    # neither advances toward a "down" alert nor emits a spurious "recovered".
    prev_alert_failures = row["alert_failures"] if "alert_failures" in row.keys() else 0
    prev_alert_active = row["alert_active"] if "alert_active" in row.keys() else 0
    is_failing = not status_ok
    if in_maint:
        new_alert_failures = int(prev_alert_failures or 0)
        new_alert_active = int(bool(prev_alert_active))
        alert_event = None
    else:
        new_alert_failures, new_alert_active, alert_event = compute_alert_transition(
            prev_alert_failures, prev_alert_active, is_failing,
            resolve_alert_threshold(db),
        )

    db.execute(
        """UPDATE monitors
              SET last_run=?, next_run=?, status=?, last_message=?,
                  response_ms=?, this_update=?, next_update=?, last_checks=?,
                  last_crl_number=?, consecutive_failures=?,
                  alert_failures=?, alert_active=?, updated_at=?
            WHERE id=?""",
        (
            now.isoformat(), next_run, effective_status, effective_message,
            result.response_ms, result.this_update, result.next_update,
            json.dumps(result.checks), stored_crl_number, consecutive,
            new_alert_failures, 1 if new_alert_active else 0,
            now.isoformat(), rid,
        ),
    )

    # Capture a CRL-metadata snapshot and prune beyond the retention window. The
    # snapshot records the *actual* CRL status (e.g. stale), not a held value.
    _record_crl_snapshot(db, rid, now, result)

    if prev_status != effective_status:
        # Network diagnostics for the authenticated History detail. TCP-probe the
        # resolved IPs only when this change is an unreachable/transient failure,
        # to show host-down vs. DNS-pointing-somewhere-dead.
        net_detail = _network_detail(row["crl_uri"],
                                     probe=(effective_status == "Error" and fclass == "temporary"))
        db.execute(
            "INSERT INTO history (monitor_id, status, message, timestamp, checks, net) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rid, effective_status, effective_message, now.isoformat(),
             json.dumps(result.checks),
             json.dumps(net_detail) if net_detail else None),
        )
        # Retention. A row carrying an operator comment or an uptime exclusion is
        # NEVER pruned (reports reference it). Otherwise:
        #   1) age-based (primary): drop rows older than HISTORY_RETENTION_DAYS;
        #   2) row ceiling (backstop): keep only the newest HISTORY_LIMIT.
        if HISTORY_RETENTION_DAYS > 0:
            cutoff = (now - timedelta(days=HISTORY_RETENTION_DAYS)).isoformat()
            db.execute(
                """DELETE FROM history
                    WHERE monitor_id=?
                      AND (comment IS NULL OR comment='')
                      AND uptime_excluded=0
                      AND timestamp < ?""",
                (rid, cutoff),
            )
        if HISTORY_LIMIT > 0:
            db.execute(
                """DELETE FROM history
                    WHERE monitor_id=?
                      AND (comment IS NULL OR comment='')
                      AND uptime_excluded=0
                      AND id NOT IN (
                          SELECT id FROM history WHERE monitor_id=?
                          ORDER BY timestamp DESC LIMIT ?
                      )""",
                (rid, rid, HISTORY_LIMIT),
            )
        log.info("[Worker] '%s' status changed %s -> %s", alias, prev_status, effective_status)

    db.commit()

    if not log_only_failures or effective_status != "Valid":
        log.info("[Worker] '%s' -> %s (%s ms)", alias, effective_status, result.response_ms)

    # Push the CRL metadata (CA, CRL number, revoked count, time remaining,
    # next update) — the same data captured for the CRL Data history — and
    # record the push outcome so it can be surfaced in the UI / check response.
    #
    # An active maintenance window suppresses the outbound push entirely (the
    # check above, including its history/status row, is still recorded). This is
    # the single choke point for maintenance-aware notifications: the native
    # channels below reuse the same ``in_maint`` decision rather than re-querying.
    if in_maint:
        kuma_result = "maint"
        if debug:
            log.info("[Worker] '%s' in maintenance window; suppressing Uptime Kuma push",
                     alias)
    else:
        kuma_result = push_to_uptime_kuma(row["uptime_kuma_url"], effective_status,
                                          _kuma_message(result), kuma_logging,
                                          kuma_up=status_ok)
    db.execute("UPDATE monitors SET last_kuma_push=? WHERE id=?", (kuma_result, rid))
    db.commit()
    result.kuma_push = kuma_result
    # Reflect a stale-grace hold in the returned object so a manual check shows
    # the same held status the monitor now carries (no-op unless grace engaged).
    result.status = effective_status
    result.message = effective_message

    # Native notification channels: fire only on a status TRANSITION detected by
    # the flap state machine above, and never while in a maintenance window
    # (alert_event is forced None there). Isolated so a channel failure can't
    # break the check loop.
    if alert_event and not in_maint:
        try:
            dispatch_notifications(db, row, result, alert_event)
        except Exception:
            log.exception("[Notify] dispatch failed for id=%s", rid)
    return result


# --------------------------------------------------------------------------- #
# Background scheduler thread
# --------------------------------------------------------------------------- #
_scheduler_started = False
_scheduler_lock = threading.Lock()


def scheduler_loop():
    log.info("[Scheduler] started; tick every %ss", SCHEDULER_INTERVAL)
    while True:
        try:
            with closing(raw_db()) as db:
                now = now_iso()
                due = db.execute(
                    "SELECT * FROM monitors WHERE enabled=1 "
                    "AND (next_run IS NULL OR next_run <= ?)",
                    (now,),
                ).fetchall()
                for row in due:
                    try:
                        check_monitor(db, row)
                    except Exception as e:  # never let one bad row kill the loop
                        log.exception("[Scheduler] check failed for id=%s: %s", row["id"], e)
                        # Defense in depth: check_monitor normally advances
                        # next_run itself; if it raised before doing so, push
                        # next_run forward so an unexpected error can't hot-loop
                        # this monitor every tick.
                        try:
                            backoff = (datetime.now(timezone.utc)
                                       + timedelta(minutes=SCHEDULER_ERROR_BACKOFF_MIN)).isoformat()
                            db.execute("UPDATE monitors SET next_run=? WHERE id=?",
                                       (backoff, row["id"]))
                            db.commit()
                        except Exception:
                            log.exception("[Scheduler] could not back off id=%s", row["id"])
        except Exception as e:
            log.exception("[Scheduler] loop error: %s", e)
        time.sleep(SCHEDULER_INTERVAL)


def start_scheduler():
    global _scheduler_started
    with _scheduler_lock:
        if _scheduler_started:
            return
        t = threading.Thread(target=scheduler_loop, name="crl-scheduler", daemon=True)
        t.start()
        _scheduler_started = True


# --------------------------------------------------------------------------- #
# Uptime reporting engine
# --------------------------------------------------------------------------- #
# Status is recorded only on change, so each history row's status holds from its
# timestamp until the next row. Uptime is the time-weighted fraction spent in an
# "up" state over the window, with maintenance windows and (optionally) disabled
# periods excluded. All interval math is on timezone-aware UTC datetimes.
def _parse_ts(s):
    if not s:
        return None
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        # A '+' in a query string can arrive decoded as a space (e.g.
        # "...00:00 00:00"); recover the offset rather than silently failing.
        try:
            dt = datetime.fromisoformat(s.replace(" ", "+"))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _merge(intervals):
    """Merge a list of (start, end) into sorted, non-overlapping intervals."""
    ivs = sorted((s, e) for s, e in intervals if e > s)
    out = []
    for s, e in ivs:
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _subtract(base, cut):
    """base minus cut (lists of (start, end))."""
    cut = _merge(cut)
    out = []
    for s, e in _merge(base):
        cur = s
        for cs, ce in cut:
            if ce <= cur or cs >= e:
                continue
            if cs > cur:
                out.append((cur, min(cs, e)))
            cur = max(cur, ce)
            if cur >= e:
                break
        if cur < e:
            out.append((cur, e))
    return out


def _intersect(a, b):
    a, b = _merge(a), _merge(b)
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        s = max(a[i][0], b[j][0])
        e = min(a[i][1], b[j][1])
        if e > s:
            out.append((s, e))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def _dur(intervals):
    return sum((e - s).total_seconds() for s, e in intervals)


def _clip_intervals(intervals, lo, hi):
    out = []
    for s, e in intervals:
        s2, e2 = max(s, lo), min(e, hi)
        if e2 > s2:
            out.append((s2, e2))
    return _merge(out)


def _disabled_intervals(db, rid, win_start, win_end):
    """Spans during which the monitor was disabled, clipped to the window."""
    events = db.execute(
        "SELECT event, timestamp FROM audit_events WHERE monitor_id=? "
        "AND event IN ('enabled','disabled') ORDER BY timestamp",
        (rid,),
    ).fetchall()
    spans, state, since = [], None, None
    for ev in events:
        t = _parse_ts(ev["timestamp"])
        if t is None:
            continue
        if ev["event"] == "disabled":
            if state != "disabled":
                since, state = t, "disabled"
        else:
            if state == "disabled" and since is not None:
                spans.append((since, t))
                since = None
            state = "enabled"
    if state == "disabled" and since is not None:
        spans.append((since, win_end))  # still disabled now
    return _clip_intervals(spans, win_start, win_end)


def _in_maintenance_window(db, monitor_id, at=None):
    """True when ``at`` falls inside an active maintenance window for this
    monitor or a global window (``monitor_id IS NULL``).

    ``at`` defaults to now (UTC); a naive datetime is treated as UTC. Mirrors
    ``_maintenance_intervals``' query of ``maintenance_windows`` and its
    start_ts/end_ts timezone handling (``_parse_ts``), and treats a window as
    the closed span ``[start, end]``. Kept standalone so the check path and
    future notification channels share one definition of "in maintenance".
    """
    if at is None:
        at = datetime.now(timezone.utc)
    elif at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    rows = db.execute(
        "SELECT start_ts, end_ts FROM maintenance_windows "
        "WHERE monitor_id=? OR monitor_id IS NULL",
        (monitor_id,),
    ).fetchall()
    for r in rows:
        s, e = _parse_ts(r["start_ts"]), _parse_ts(r["end_ts"])
        if s and e and s <= at <= e:
            return True
    return False


def _maintenance_intervals(db, rid, win_start, win_end):
    rows = db.execute(
        "SELECT start_ts, end_ts FROM maintenance_windows "
        "WHERE monitor_id=? OR monitor_id IS NULL",
        (rid,),
    ).fetchall()
    spans = []
    for r in rows:
        s, e = _parse_ts(r["start_ts"]), _parse_ts(r["end_ts"])
        if s and e:
            spans.append((s, e))
    return _clip_intervals(spans, win_start, win_end)


def _status_segments(db, rid, win_start, win_end):
    """List of (start, end, row) over the window; row is None for no-data gaps."""
    rows = db.execute(
        "SELECT id, status, message, timestamp, comment, uptime_excluded "
        "FROM history WHERE monitor_id=? ORDER BY timestamp",
        (rid,),
    ).fetchall()
    seed, mids = None, []
    for r in rows:
        t = _parse_ts(r["timestamp"])
        if t is None:
            continue
        if t <= win_start:
            seed = r
        elif t < win_end:
            mids.append((t, r))
    segs, cursor, cur = [], win_start, seed
    for t, r in mids:
        segs.append((cursor, t, cur))
        cursor, cur = t, r
    segs.append((cursor, win_end, cur))
    return segs


def _is_up(status, down_mode, warn_mode="up"):
    if status is None:
        return None
    if status == "Valid":
        return True
    if status == "Warning":
        # Degraded-but-up: counts as up unless the operator set warning_mode=down.
        return warn_mode != "down"
    if down_mode == "error_only":
        return status != "Error"   # Revoked / Unknown count as "up" (answered)
    return False                   # not_valid: anything other than Valid is down


def compute_uptime(db, rid, win_start, win_end, down_mode="not_valid",
                   exclude_maintenance=True, disabled_mode="exclude"):
    """Time-weighted uptime over [win_start, win_end] for one monitor."""
    # A degraded Warning counts as up unless this monitor's warning_mode=down.
    warn_mode = resolve_warning_mode_for(db, rid)
    up, down, nodata, downtimes = [], [], [], []
    for s, e, row in _status_segments(db, rid, win_start, win_end):
        if row is None:
            nodata.append((s, e))
            continue
        if _is_up(row["status"], down_mode, warn_mode):
            up.append((s, e))
        else:
            down.append((s, e))
            downtimes.append({
                "hist_id": row["id"], "status": row["status"],
                "reason": row["message"], "comment": row["comment"],
                # Whether the operator has excluded this specific outage from
                # the uptime calculation (persisted history.uptime_excluded).
                "user_excluded": bool(row["uptime_excluded"]),
                "_start": s, "_end": e,
            })

    maint = _maintenance_intervals(db, rid, win_start, win_end) if exclude_maintenance else []
    disabled = _disabled_intervals(db, rid, win_start, win_end)

    disabled_excluded = []
    if disabled_mode == "exclude":
        disabled_excluded = disabled
        up, down = _subtract(up, disabled), _subtract(down, disabled)
    elif disabled_mode == "down":
        moved = _intersect(up, disabled)      # "up" time while disabled -> down
        up = _subtract(up, disabled)
        down = _merge(down + moved)
    # "ignore": leave classification untouched

    if maint:
        up, down = _subtract(up, maint), _subtract(down, maint)
        disabled_excluded = _subtract(disabled_excluded, maint)
        nodata = _subtract(nodata, maint)

    # Operator-excluded individual outages are dropped from the calculation
    # entirely (neither up nor down), like a maintenance window, and the choice
    # is persisted (history.uptime_excluded) so it carries across reports.
    user_excl = _merge([(d["_start"], d["_end"]) for d in downtimes
                        if d["user_excluded"]])
    if user_excl:
        up, down = _subtract(up, user_excl), _subtract(down, user_excl)
        disabled_excluded = _subtract(disabled_excluded, user_excl)
        nodata = _subtract(nodata, user_excl)

    up_s, down_s = _dur(up), _dur(down)
    denom = up_s + down_s
    uptime_pct = round(100.0 * up_s / denom, 4) if denom > 0 else None

    # Flag downtimes fully inside excluded (maintenance / disabled) time.
    flag_excl = _merge(maint + (disabled if disabled_mode == "exclude" else []))
    for d in downtimes:
        visible = _subtract([(d["_start"], d["_end"])], flag_excl)
        d["excluded"] = _dur(visible) == 0
        d["duration_s"] = (d["_end"] - d["_start"]).total_seconds()
        d["start"], d["end"] = d.pop("_start").isoformat(), d.pop("_end").isoformat()

    return {
        "uptime_pct": uptime_pct,
        "up_seconds": up_s,
        "down_seconds": down_s,
        "maintenance_seconds": _dur(maint),
        "disabled_seconds": _dur(disabled_excluded) if disabled_mode == "exclude" else 0.0,
        # Time removed from the calculation by per-outage operator exclusions.
        "excluded_seconds": _dur(user_excl),
        "nodata_seconds": _dur(nodata),
        "downtimes": downtimes,
    }


# --------------------------------------------------------------------------- #
# Flask app
# --------------------------------------------------------------------------- #
app = Flask(__name__)
# Reject oversized request bodies up front (413) before any handler reads them.
if MAX_CONTENT_LENGTH > 0:
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
# Trust X-Forwarded-* only for the configured number of proxy hops. Setting
# TRUSTED_PROXY_HOPS=0 disables ProxyFix, which is the correct choice when the
# app is exposed directly (otherwise clients can spoof X-Forwarded-* to forge
# source IPs and influence generated URLs). Match the count to your topology.
if TRUSTED_PROXY_HOPS > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=TRUSTED_PROXY_HOPS, x_proto=TRUSTED_PROXY_HOPS,
        x_host=TRUSTED_PROXY_HOPS, x_prefix=TRUSTED_PROXY_HOPS,
    )


# --------------------------------------------------------------------------- #
# Lightweight per-IP token-bucket rate limiting (single-process, in-memory)
# --------------------------------------------------------------------------- #
_rl_lock = threading.Lock()
_rl_buckets = {}  # (ip, name) -> [tokens, last_refill_monotonic]
# Once the dict grows past this many entries, drop buckets that have sat idle
# long enough to have fully refilled, so it can't grow without bound (one entry
# per unique client IP per bucket would otherwise leak for the process' life).
_RL_PRUNE_THRESHOLD = 1024
_RL_IDLE_SECONDS = 120


def _rate_ok(name, capacity):
    """Token bucket: `capacity` requests per 60s per client IP. 0 = unlimited."""
    if capacity <= 0:
        return True
    ip = request.remote_addr or "unknown"
    now = time.monotonic()
    rate = capacity / 60.0
    with _rl_lock:
        if len(_rl_buckets) > _RL_PRUNE_THRESHOLD:
            # A bucket untouched for _RL_IDLE_SECONDS has fully refilled to
            # capacity, so forgetting it is indistinguishable from keeping it.
            stale = [k for k, (_, last) in _rl_buckets.items()
                     if now - last > _RL_IDLE_SECONDS]
            for k in stale:
                del _rl_buckets[k]
        tokens, last = _rl_buckets.get((ip, name), (capacity, now))
        tokens = min(capacity, tokens + (now - last) * rate)
        if tokens < 1:
            _rl_buckets[(ip, name)] = (tokens, now)
            return False
        _rl_buckets[(ip, name)] = (tokens - 1, now)
        return True


@app.before_request
def _guard_requests():
    """CSRF + rate-limit guard for state-changing API requests.

    Cross-site form posts can't set a custom header without triggering a CORS
    preflight (which we don't answer), so requiring X-Requested-With blocks
    forged requests from other origins. We also require a JSON content type for
    requests with a body and apply per-IP rate limits.
    """
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return None
    if not request.path.startswith("/api/"):
        return None

    if not request.headers.get("X-Requested-With"):
        return jsonify({"message": "Missing X-Requested-With header."}), 403

    if request.method in ("POST", "PUT", "PATCH") and request.get_data():
        ctype = (request.content_type or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return jsonify({"message": "Content-Type must be application/json."}), 415

    limit = RATE_LIMIT_CHECK if request.path.endswith("/check") else RATE_LIMIT_MUTATE
    bucket = "check" if request.path.endswith("/check") else "mutate"
    if not _rate_ok(bucket, limit):
        return jsonify({"message": "Rate limit exceeded. Slow down."}), 429
    return None


# --------------------------------------------------------------------------- #
# Authentication (local argon2 + OIDC SSO)
# --------------------------------------------------------------------------- #
# The session cookie is signed by Flask (itsdangerous). A stable CRL_SESSION_SECRET
# must be set in production; without one an ephemeral key is used and sessions do
# not survive a restart. The browser only ever holds this app's signed session —
# never the IdP's tokens.
app.secret_key = SESSION_SECRET or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_NAME=SESSION_COOKIE_NAME,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=SESSION_TTL_SECONDS,
)
if auth_active() and not SESSION_SECRET:
    log.warning("[Auth] CRL_SESSION_SECRET is not set; using an ephemeral key "
                "(sessions won't survive a restart). Set it in production.")

# --------------------------------------------------------------------------- #
# HTTP security headers
# --------------------------------------------------------------------------- #
# Defence-in-depth headers set on every response. The Content-Security-Policy
# is a locked-down baseline rather than a strict nonce policy: the UI is a
# single-page template that relies on inline <script>/<style> blocks and inline
# event-handler attributes (onclick=...), so 'unsafe-inline' is required for
# script-src/style-src to avoid breaking the interface. Everything else is
# constrained — no external origins, no framing, no plugins, no <base> hijack —
# which still buys the high-value protections (clickjacking, resource
# injection, MIME sniffing). Tightening script-src to nonces would require
# removing the inline handlers first (future work).
_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
])
_PERMISSIONS_POLICY = ", ".join([
    "geolocation=()",
    "camera=()",
    "microphone=()",
    "payment=()",
    "usb=()",
    "interest-cohort=()",
])


@app.after_request
def _set_security_headers(resp):
    # setdefault so a route that deliberately sets its own value wins.
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", _CSP)
    resp.headers.setdefault("Permissions-Policy", _PERMISSIONS_POLICY)
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    # HSTS only makes sense when the app is served over HTTPS. Gate it on the
    # same flag that marks the session cookie Secure so we never advertise HSTS
    # on a plain-HTTP deployment (which would wedge clients onto a port that
    # isn't serving TLS).
    if SESSION_COOKIE_SECURE:
        resp.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    return resp


_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

# OIDC client (authlib). Registered only when OIDC is configured; the provider
# metadata is discovered lazily from the issuer at login time. authlib stores the
# CSRF `state` and the `nonce` in the session and validates both on callback.
_oauth = OAuth(app)
if OIDC_ENABLED:
    _oauth.register(
        name="oidc",
        client_id=OIDC_CLIENT_ID,
        client_secret=OIDC_CLIENT_SECRET,
        server_metadata_url=OIDC_ISSUER.rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs={"scope": OIDC_SCOPES},
    )


def _oidc_client():
    return _oauth.create_client("oidc")


def hash_password(password):
    return _pwd_context.hash(password)


def verify_password(password, password_hash):
    if not password_hash:
        return False
    try:
        return _pwd_context.verify(password, password_hash)
    except Exception:
        return False


def ensure_bootstrap_admin():
    """Create (or refresh the password of) the break-glass local admin from the
    env. Never logs the password. No-op when CRL_BOOTSTRAP_ADMIN_PASSWORD is unset."""
    if not BOOTSTRAP_ADMIN_PASSWORD:
        return
    with closing(raw_db()) as db:
        row = db.execute(
            "SELECT id FROM users WHERE provider='local' AND subject=?",
            (BOOTSTRAP_ADMIN_USERNAME,),
        ).fetchone()
        ph = hash_password(BOOTSTRAP_ADMIN_PASSWORD)
        if row is None:
            db.execute(
                "INSERT INTO users (provider, subject, display_name, password_hash, "
                "is_admin, role, is_active, created_at) "
                "VALUES ('local', ?, ?, ?, 1, 'admin', 1, ?)",
                (BOOTSTRAP_ADMIN_USERNAME, BOOTSTRAP_ADMIN_USERNAME, ph, now_iso()),
            )
            log.info("[Auth] created break-glass admin %r", BOOTSTRAP_ADMIN_USERNAME)
        else:
            # The break-glass admin is always a full admin (the recovery path).
            db.execute(
                "UPDATE users SET password_hash=?, is_admin=1, role='admin', "
                "is_active=1 WHERE id=?",
                (ph, row["id"]),
            )
        db.commit()


def _oidc_role_for(groups):
    """The role an OIDC login maps to, or None to leave the role unmanaged.

    When CRL_OIDC_ADMIN_GROUPS is configured the role is driven by the IdP on
    every login (fail-closed: a member of an admin group is 'admin', anyone else
    'viewer'). When it is empty the IdP does not manage roles, so this returns
    None: existing users keep their stored role and new users default to viewer.
    """
    if not OIDC_ADMIN_GROUPS:
        return None
    return "admin" if (set(groups) & set(OIDC_ADMIN_GROUPS)) else "viewer"


def get_or_create_oidc_user(db, subject, email, display_name, role=None):
    """Match on the stable OIDC `sub` (never email); provision on first login and
    refresh the mutable display fields (email/name) on subsequent logins.

    `role` is 'admin'/'viewer' when the IdP drives roles (see `_oidc_role_for`),
    or None to leave the role unmanaged. A newly provisioned user with no managed
    role falls back to the fail-closed 'viewer'."""
    row = db.execute(
        "SELECT * FROM users WHERE provider='oidc' AND subject=?", (subject,)
    ).fetchone()
    now = now_iso()
    if row is None:
        new_role = role or "viewer"
        db.execute(
            "INSERT INTO users (provider, subject, email, display_name, role, "
            "is_admin, is_active, created_at, last_login_at) "
            "VALUES ('oidc', ?, ?, ?, ?, ?, 1, ?, ?)",
            (subject, email, display_name or email or subject, new_role,
             1 if new_role == "admin" else 0, now, now),
        )
        log.info("[Auth] provisioned OIDC user sub=%s role=%s", subject, new_role)
    elif role is not None:
        # The IdP manages roles: re-apply the mapped role on every login.
        db.execute(
            "UPDATE users SET email=COALESCE(?, email), "
            "display_name=COALESCE(?, display_name), role=?, is_admin=?, "
            "last_login_at=? WHERE id=?",
            (email, display_name, role, 1 if role == "admin" else 0, now, row["id"]),
        )
    else:
        db.execute(
            "UPDATE users SET email=COALESCE(?, email), "
            "display_name=COALESCE(?, display_name), last_login_at=? WHERE id=?",
            (email, display_name, now, row["id"]),
        )
    db.commit()
    return db.execute(
        "SELECT * FROM users WHERE provider='oidc' AND subject=?", (subject,)
    ).fetchone()


def _role_of(u):
    """The RBAC role of a principal mapping, tolerating rows without the column."""
    try:
        role = u["role"]
    except (KeyError, IndexError, TypeError):
        role = None
    if role:
        return role
    # Fall back to the legacy is_admin flag if a role is somehow absent.
    try:
        return "admin" if u["is_admin"] else "viewer"
    except (KeyError, IndexError, TypeError):
        return "viewer"


def _is_admin(u):
    """True when the principal is an admin. A None principal or a (read-only) API
    token principal is never an admin."""
    return bool(u) and _role_of(u) == "admin"


def _user_public(u):
    """Non-sensitive user fields for the API (never the password hash)."""
    role = _role_of(u)
    return {
        "id": u["id"], "provider": u["provider"], "subject": u["subject"],
        "email": u["email"], "display_name": u["display_name"],
        "is_admin": role == "admin", "role": role,
    }


# Synthetic principal returned in open mode so single-user deployments keep
# working with zero ceremony. Open mode has no roles — the anonymous principal
# is a full admin.
_ANONYMOUS_USER = {
    "id": 0, "provider": "local", "subject": "__anonymous__",
    "email": None, "display_name": "Anonymous", "is_admin": 1, "role": "admin",
}


def _current_user():
    """The authenticated user (as a mapping), or None. In open mode returns the
    synthetic anonymous admin."""
    if not auth_active():
        return _ANONYMOUS_USER
    uid = session.get("uid")
    if not uid:
        return None
    row = get_db().execute(
        "SELECT * FROM users WHERE id=? AND is_active=1", (uid,)
    ).fetchone()
    return dict(row) if row is not None else None


def _require_admin():
    """Admin-only gate for privileged bulk operations (config import/export).

    Returns None when the caller may proceed, or a (response, status) tuple to
    return otherwise. `main` has a single `is_admin` flag rather than full RBAC,
    so "admin" is exactly that flag today; in open mode the synthetic anonymous
    principal is an admin, so single-user deployments keep working. When a role
    model lands, this is the one place to tighten (e.g. a dedicated role)."""
    u = _current_user()
    if u is None:
        return jsonify({"message": "Authentication required"}), 401
    if not u.get("is_admin"):
        return jsonify({"message": "Administrator privileges are required."}), 403
    return None


def _login_user(user_id):
    session.clear()
    session["uid"] = user_id
    session.permanent = True


# --------------------------------------------------------------------------- #
# Read-only API tokens
# --------------------------------------------------------------------------- #
# A token is `crlm_<id>_<secret>`: the id is a public row lookup, the secret is a
# high-entropy value whose argon2 hash is all that is stored. A valid, non-revoked
# token grants GET-only access to the JSON API (any mutating method is refused).
_API_TOKEN_PREFIX = "crlm"


def _generate_api_token(db, name):
    """Create a token row and return (row_id, plaintext). The plaintext is shown
    to the caller exactly once; only its argon2 hash is persisted."""
    secret = secrets.token_urlsafe(32)
    cur = db.execute(
        "INSERT INTO api_tokens (name, token_hash, created_at) VALUES (?, ?, ?)",
        (name, hash_password(secret), now_iso()),
    )
    db.commit()
    tid = cur.lastrowid
    return tid, f"{_API_TOKEN_PREFIX}_{tid}_{secret}"


def _parse_api_token(raw):
    """Split `crlm_<id>_<secret>` into (int id, secret); (None, None) if malformed.
    maxsplit keeps the secret intact even though it may contain underscores."""
    if not raw:
        return None, None
    parts = raw.split("_", 2)
    if len(parts) != 3 or parts[0] != _API_TOKEN_PREFIX or not parts[1].isdigit():
        return None, None
    return int(parts[1]), parts[2]


def _authenticate_api_token(raw):
    """Return a synthetic read-only token principal for a valid, non-revoked
    token, else None. Updates last_used_at on success."""
    tid, secret = _parse_api_token(raw)
    if tid is None:
        return None
    db = get_db()
    row = db.execute(
        "SELECT * FROM api_tokens WHERE id=? AND revoked_at IS NULL", (tid,)
    ).fetchone()
    if row is None or not verify_password(secret, row["token_hash"]):
        return None
    db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (now_iso(), tid))
    db.commit()
    # Read-only principal: never an admin, carries no session identity.
    return {
        "id": None, "provider": "token", "subject": "token:" + row["name"],
        "email": None, "display_name": row["name"], "is_admin": 0, "role": "token",
        "token_id": tid,
    }


def _api_token_public(row):
    """Non-sensitive token fields for listings: name + masked id, never the hash
    or plaintext secret."""
    return {
        "id": row["id"], "name": row["name"],
        "masked": f"{_API_TOKEN_PREFIX}_{row['id']}_" + ("•" * 8),
        "created_at": row["created_at"], "last_used_at": row["last_used_at"],
        "revoked_at": row["revoked_at"], "revoked": row["revoked_at"] is not None,
    }


def _oidc_redirect_uri():
    """The absolute callback URL registered with the IdP. Prefer the configured
    public base URL; otherwise derive it from the (proxy-forwarded) request, which
    requires ProxyFix to trust the reverse proxy for X-Forwarded-Proto/Host."""
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL.rstrip("/") + (URL_PREFIX or "") + "/api/auth/oidc/callback"
    return url_for("oidc_callback", _external=True)


# Small per-(ip, username) login throttle for the local password path.
_LOGIN_FAILURES = {}
_LOGIN_MAX_FAILURES = 5
_LOGIN_WINDOW = 300.0
# Once the map grows past this many entries, drop keys whose window has fully
# expired, so a flood of distinct (ip, username) keys can't grow it without
# bound (CWE-770) — mirrors the request rate-limiter's bound above.
_LOGIN_PRUNE_THRESHOLD = 4096


def _login_rate_limited(key):
    count, first = _LOGIN_FAILURES.get(key, (0, 0.0))
    return count >= _LOGIN_MAX_FAILURES and (time.monotonic() - first) < _LOGIN_WINDOW


def _prune_login_failures(now):
    """Drop entries whose throttle window has elapsed (they're inert). Only run
    when the map is large, so the common path stays O(1)."""
    stale = [k for k, (_c, first) in _LOGIN_FAILURES.items()
             if (now - first) >= _LOGIN_WINDOW]
    for k in stale:
        _LOGIN_FAILURES.pop(k, None)


def _login_record_failure(key):
    now = time.monotonic()
    if len(_LOGIN_FAILURES) > _LOGIN_PRUNE_THRESHOLD:
        _prune_login_failures(now)
    count, first = _LOGIN_FAILURES.get(key, (0, 0.0))
    if (now - first) >= _LOGIN_WINDOW:
        count, first = 0, now
    _LOGIN_FAILURES[key] = (count + 1, first or now)


# Endpoints reachable without a session: the auth endpoints themselves and the
# health check (used by the container HEALTHCHECK). `/api/status` must stay open
# or the container is marked unhealthy once auth is on.
_AUTH_PUBLIC_PATHS = frozenset({
    "/api/auth/config", "/api/auth/login", "/api/auth/logout",
    "/api/auth/oidc/login", "/api/auth/oidc/callback", "/api/status",
})


# Methods that never mutate state (safe to expose to read-only principals).
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Mutating paths that must stay reachable regardless of role (the auth flow).
_ROLE_EXEMPT_PATHS = frozenset({"/api/auth/login", "/api/auth/logout"})


@app.before_request
def _require_login():
    """Authenticate the request and expose the principal on `g`. Enforces that a
    Bearer API token is read-only. API calls without a valid principal get a 401;
    the SPA shell ('/') is allowed through so its login gate can render.

    Role (admin/viewer) enforcement for mutations happens in `_enforce_role`,
    which runs after this. Keeping authentication and authorization in separate
    before-request hooks keeps each one simple and fail-closed."""
    g.principal = None
    g.auth_method = None
    if not auth_active():
        g.principal = _ANONYMOUS_USER
        g.auth_method = "open"
        return None

    # Bearer API token: a stateless, strictly read-only credential.
    header = request.headers.get("Authorization", "")
    if header[:7].lower() == "bearer ":
        token_user = _authenticate_api_token(header[7:].strip())
        if token_user is None:
            return jsonify({"message": "Invalid or revoked API token."}), 401
        g.principal = token_user
        g.auth_method = "token"
        if request.method not in _SAFE_METHODS:
            return jsonify({"message": "API tokens are read-only."}), 403
        return None

    # Session cookie.
    path = request.path
    g.auth_method = "session"
    user = _current_user()
    g.principal = user
    if path in _AUTH_PUBLIC_PATHS:
        return None
    if user is not None:
        return None
    # /metrics is fail-closed when auth is active: an anonymous scrape is only
    # allowed with the explicit CRL_METRICS_PUBLIC opt-in (Prometheus can't log
    # in). Without it, treat an unauthenticated scrape like any other API call.
    if path == _METRICS_PATH:
        if METRICS_PUBLIC:
            return None
        return Response("Authentication required\n", status=401,
                        mimetype="text/plain")
    if path.startswith("/api/"):
        return jsonify({"message": "Authentication required"}), 401
    return None


@app.before_request
def _enforce_role():
    """Authorize mutations: viewers are read-only, only admins may change state.
    Server-side and authoritative (the UI gating is advisory). Runs after
    `_require_login`, so `g.principal` is already resolved."""
    if not auth_active():
        return None  # open mode: the anonymous principal is a full admin
    if request.method in _SAFE_METHODS:
        return None
    if not request.path.startswith("/api/"):
        return None
    if request.path in _ROLE_EXEMPT_PATHS:
        return None
    principal = getattr(g, "principal", None)
    if principal is None:
        return None  # unauthenticated: _require_login already returned a 401
    if not _is_admin(principal):
        return jsonify({"message": "Admin role required."}), 403
    return None


@app.route("/api/auth/config", methods=["GET"])
def auth_config():
    prefix = URL_PREFIX or ""
    return jsonify({
        "auth_required": auth_active(),
        "local_login_enabled": LOCAL_LOGIN_ENABLED,
        "oidc_enabled": OIDC_ENABLED,
        "oidc_login_url": (prefix + "/api/auth/oidc/login") if OIDC_ENABLED else None,
    })


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    u = _current_user()
    if u is None:
        return jsonify({"message": "Authentication required"}), 401
    return jsonify(_user_public(u))


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    """Local username/password login (argon2), used by the break-glass admin."""
    if not LOCAL_LOGIN_ENABLED:
        return jsonify({"message": "Local login is disabled."}), 403
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    key = (request.remote_addr or "unknown", username)
    if _login_rate_limited(key):
        return jsonify({"message": "Too many login attempts; try again later."}), 429
    db = get_db()
    row = db.execute(
        "SELECT * FROM users WHERE provider='local' AND subject=?", (username,)
    ).fetchone()
    if row is None or not row["is_active"] or not verify_password(password, row["password_hash"]):
        _login_record_failure(key)
        log.info("[Auth] local login failed for %r", username)
        # Record the attempted username, NEVER the password.
        add_audit(db, None, "login_failure", detail="local:" + username)
        db.commit()
        return jsonify({"message": "Invalid username or password."}), 401
    _LOGIN_FAILURES.pop(key, None)
    db.execute("UPDATE users SET last_login_at=? WHERE id=?", (now_iso(), row["id"]))
    add_audit(db, None, "login_success", detail="local:" + username)
    db.commit()
    _login_user(row["id"])
    return jsonify(_user_public(row))


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    # Record the logout before the session is cleared, attributed to the
    # session principal only (an API-token or anonymous principal is skipped).
    principal = getattr(g, "principal", None)
    if auth_active() and principal and getattr(g, "auth_method", None) == "session":
        db = get_db()
        add_audit(db, None, "logout", detail=_audit_subject(principal))
        db.commit()
    session.clear()
    return ("", 204)


@app.route("/api/auth/oidc/login", methods=["GET"])
def oidc_login():
    if not OIDC_ENABLED:
        return jsonify({"message": "OIDC is not configured."}), 404
    # authlib generates + stores state and nonce in the session, then redirects
    # to the IdP's authorization endpoint.
    return _oidc_client().authorize_redirect(_oidc_redirect_uri())


@app.route("/api/auth/oidc/callback", methods=["GET"], endpoint="oidc_callback")
def oidc_callback():
    if not OIDC_ENABLED:
        return jsonify({"message": "OIDC is not configured."}), 404
    try:
        # Exchanges the code and validates state + nonce; raises on any mismatch.
        token = _oidc_client().authorize_access_token()
    except Exception as exc:  # network / validation failures
        log.warning("[Auth] OIDC token exchange failed: %s", exc)
        return redirect((URL_PREFIX or "") + "/?auth_error=1")
    claims = (token or {}).get("userinfo") or {}
    sub = claims.get("sub")
    if not sub:
        log.warning("[Auth] OIDC response missing 'sub' claim")
        return redirect((URL_PREFIX or "") + "/?auth_error=1")
    groups = claims.get(OIDC_GROUP_CLAIM) or []
    if isinstance(groups, str):
        groups = [groups]
    groups = [str(x) for x in groups]
    if OIDC_ALLOWED_GROUPS and not (set(groups) & set(OIDC_ALLOWED_GROUPS)):
        log.info("[Auth] OIDC login denied for sub=%s (no allowed group)", sub)
        db = get_db()
        add_audit(db, None, "login_failure", detail="oidc:" + str(sub))
        db.commit()
        return redirect((URL_PREFIX or "") + "/?auth_error=1")
    # Map the IdP groups to an admin/viewer role (fail-closed; see _oidc_role_for).
    db = get_db()
    user = get_or_create_oidc_user(
        db, str(sub), claims.get("email"), claims.get("name"),
        role=_oidc_role_for(groups),
    )
    add_audit(db, None, "login_success", detail="oidc:" + str(sub))
    db.commit()
    _login_user(user["id"])
    return redirect((URL_PREFIX or "") + "/")


def _admin_guard():
    """Return a 403 response when the current principal is not an admin, else
    None. Used to protect admin-only GET endpoints (which `_enforce_role`, scoped
    to mutations, does not cover)."""
    if not auth_active():
        return None
    if not _is_admin(getattr(g, "principal", None)):
        return jsonify({"message": "Admin role required."}), 403
    return None


# ---- Read-only API tokens (admin-managed) ---- #
@app.route("/api/tokens", methods=["GET"])
def list_api_tokens():
    """List tokens (admin only). Never exposes the hash or plaintext secret."""
    guard = _admin_guard()
    if guard:
        return guard
    rows = get_db().execute(
        "SELECT * FROM api_tokens ORDER BY revoked_at IS NOT NULL, id DESC"
    ).fetchall()
    return jsonify([_api_token_public(r) for r in rows])


@app.route("/api/tokens", methods=["POST"])
def create_api_token():
    """Create a token (admin only). Returns the plaintext exactly once."""
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"message": "A token name is required."}), 400
    if len(name) > 100:
        return jsonify({"message": "Token name too long (max 100)."}), 400
    db = get_db()
    tid, plaintext = _generate_api_token(db, name)
    # Record by id and name only — never the plaintext token or its hash.
    add_audit(db, None, "token_created", detail=f"id={tid} name={name}")
    db.commit()
    row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
    out = _api_token_public(row)
    # The one and only time the plaintext is returned; it is never stored.
    out["token"] = plaintext
    return jsonify(out), 201


@app.route("/api/tokens/<int:tid>/revoke", methods=["POST"])
def revoke_api_token(tid):
    """Revoke a token (admin only). Idempotent; a revoked token stops working."""
    db = get_db()
    row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
    if row is None:
        return jsonify({"message": "Not found"}), 404
    if row["revoked_at"] is None:
        db.execute("UPDATE api_tokens SET revoked_at=? WHERE id=?", (now_iso(), tid))
        # Record by id and name only — never the token value or its hash.
        add_audit(db, None, "token_revoked", detail=f"id={tid} name={row['name']}")
        db.commit()
        row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
    return jsonify(_api_token_public(row))


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def _mask_secret_url(url):
    """Mask the token-bearing path/query of a push URL, keeping scheme+host."""
    if not url:
        return ""
    try:
        p = urlsplit(url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}/…/••••"
    except ValueError:
        pass
    return "••••"


def _load_checks(value):
    """Decode the stored last_checks JSON into a list (empty on error/None)."""
    if not value:
        return []
    try:
        data = json.loads(value)
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []


def monitor_to_dict(row, include_pem=True):
    d = {
        "id": row["id"],
        "cert_alias": row["cert_alias"],
        "crl_uri": row["crl_uri"],
        "frequency_min": row["frequency_min"],
        "enabled": bool(row["enabled"]),
        # The push URL embeds a secret token. The single-monitor detail view
        # (include_pem=True), used by the edit/clone form, returns it verbatim
        # so the operator can verify and clone it; the bulk list stays masked to
        # avoid spraying every token across one response.
        "uptime_kuma_url": (row["uptime_kuma_url"] if include_pem
                            else _mask_secret_url(row["uptime_kuma_url"])),
        "uptime_kuma_url_set": bool((row["uptime_kuma_url"] or "").strip()),
        # None means "inherit the global default set".
        "tests": parse_tests(row["tests"] if "tests" in row.keys() else None),
        # None means "inherit the global default threshold".
        "response_time_ms": (row["response_time_ms"]
                             if "response_time_ms" in row.keys() else None),
        # None on either means "inherit the global scheduling default".
        "schedule_mode": (row["schedule_mode"]
                          if "schedule_mode" in row.keys() else None),
        # None means "inherit the global warning_mode".
        "warning_mode": (row["warning_mode"]
                         if "warning_mode" in row.keys() else None),
        "safety_window_min": (row["safety_window_min"]
                              if "safety_window_min" in row.keys() else None),
        # None means "inherit the global retry interval".
        "retry_min": (row["retry_min"] if "retry_min" in row.keys() else None),
        # Read-only diagnostics.
        "consecutive_failures": (row["consecutive_failures"]
                                 if "consecutive_failures" in row.keys() else 0),
        # Read-only: notification flap state (streak + whether a "down" alert is
        # currently outstanding for this monitor).
        "alert_failures": (row["alert_failures"]
                           if "alert_failures" in row.keys() else 0),
        "alert_active": bool(row["alert_active"]
                             if "alert_active" in row.keys() else 0),
        # Read-only: the last observed CRL Number (decimal string), or None.
        "last_crl_number": (row["last_crl_number"]
                            if "last_crl_number" in row.keys() else None),
        "last_checks": _load_checks(row["last_checks"] if "last_checks" in row.keys() else None),
        # Outcome of the most recent Uptime Kuma push (ok|blocked|error|failed),
        # or None when no push URL is configured.
        "last_kuma_push": (row["last_kuma_push"]
                           if "last_kuma_push" in row.keys() else None),
        "last_run": row["last_run"],
        "next_run": row["next_run"],
        "status": row["status"],
        "last_message": row["last_message"],
        "response_ms": row["response_ms"],
        "this_update": row["this_update"],
        "next_update": row["next_update"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if include_pem:
        d["cert_pem"] = row["cert_pem"]
        d["issuer_pem"] = row["issuer_pem"]
    return d


# ---- UI ---- #
@app.route("/")
def index():
    # The single-page shell carries the JS that talks to the API, so never let
    # a browser serve a stale copy against a newer backend (e.g. a cached page
    # that predates the X-Requested-With requirement).
    resp = app.make_response(render_template("index.html", app_version=__version__))
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


# ---- Health ---- #
@app.route("/api/status")
def api_status():
    try:
        get_db().execute("SELECT 1")
        return jsonify({"status": "ok", "database": "connected", "version": __version__})
    except Exception as e:
        log.error("[Health] database check failed: %s", e)
        return jsonify({"status": "error", "database": "unavailable", "version": __version__}), 500


# ---- Prometheus metrics ---- #
def _metric_escape(value):
    """Escape a Prometheus label value: backslash, double-quote, and newline
    are the only characters the text format reserves inside a value."""
    return (str(value).replace("\\", "\\\\")
                      .replace('"', '\\"')
                      .replace("\n", "\\n"))


def _render_metrics(db):
    """Render the Prometheus text-format exposition (version 0.0.4) straight
    from the database. Pure read: it never triggers a check and never emits a
    secret (only the numeric id and the operator-chosen alias become labels)."""
    now = datetime.now(timezone.utc)
    monitors = db.execute(
        "SELECT id, cert_alias, status, last_run, next_update, response_ms, "
        "consecutive_failures, warning_mode FROM monitors ORDER BY id"
    ).fetchall()
    # Global warning_mode default, resolved once; a monitor's own override wins.
    glob_warn = get_setting(db, "warning_mode", DEFAULT_WARNING_MODE)
    if glob_warn not in WARNING_MODES:
        glob_warn = DEFAULT_WARNING_MODE
    # Revoked count from each monitor's most recent snapshot (newest row has the
    # highest id). One grouped query rather than one per monitor.
    revoked = {}
    for r in db.execute(
        "SELECT monitor_id, revoked_count FROM crl_snapshots "
        "WHERE id IN (SELECT MAX(id) FROM crl_snapshots GROUP BY monitor_id)"
    ).fetchall():
        revoked[r["monitor_id"]] = r["revoked_count"]

    # Trailing-window uptime ratio (0..1), maintenance-aware, reusing the report
    # computation. A monitor with no data in the window emits no sample (absent,
    # not a misleading 0).
    win_end = now
    win_start = now - timedelta(hours=METRICS_UPTIME_WINDOW_HOURS)

    up, age, resp_ms, revoked_series, next_update, failures, uptime = ([] for _ in range(7))
    for mon in monitors:
        labels = 'id="%s",alias="%s"' % (mon["id"], _metric_escape(mon["cert_alias"]))
        wm = mon["warning_mode"] if mon["warning_mode"] in WARNING_MODES else glob_warn
        up.append((labels, 1 if _status_is_ok(mon["status"], wm) else 0))
        failures.append((labels, int(mon["consecutive_failures"] or 0)))
        try:
            rep = compute_uptime(db, mon["id"], win_start, win_end)
            if rep.get("uptime_pct") is not None:
                uptime.append((labels, round(rep["uptime_pct"] / 100.0, 6)))
        except Exception:
            pass
        if mon["response_ms"] is not None:
            resp_ms.append((labels, int(mon["response_ms"])))
        rc = revoked.get(mon["id"])
        if rc is not None:
            revoked_series.append((labels, int(rc)))
        lr = _parse_ts(mon["last_run"])
        if lr is not None:
            age.append((labels, int((now - lr).total_seconds())))
        nu = _parse_ts(mon["next_update"])
        if nu is not None:
            next_update.append((labels, int((nu - now).total_seconds())))

    families = [
        ("crl_monitor_build_info",
         "Build information (always 1); the version is carried as a label.",
         [('version="%s"' % _metric_escape(__version__), 1)]),
        ("crl_monitor_scrape_monitors_total",
         "Number of monitors included in this scrape.",
         [("", len(monitors))]),
        ("crl_monitor_up",
         "1 if the monitor's last check status was Valid, else 0.", up),
        ("crl_monitor_last_check_age_seconds",
         "Seconds since the monitor was last checked.", age),
        ("crl_monitor_response_time_ms",
         "CRL download time in milliseconds observed on the last check.", resp_ms),
        ("crl_monitor_revoked_certificates",
         "Revoked entries in the monitor's latest captured CRL snapshot.",
         revoked_series),
        ("crl_monitor_next_update_seconds",
         "Seconds until the current CRL's nextUpdate (negative once overdue).",
         next_update),
        ("crl_monitor_consecutive_failures",
         "Current consecutive-failure streak for the monitor.", failures),
        ("crl_monitor_uptime_ratio",
         "Maintenance-aware uptime ratio (0..1) over the trailing %dh window; "
         "absent for a monitor with no data in the window." % METRICS_UPTIME_WINDOW_HOURS,
         uptime),
    ]

    lines = []
    for name, help_text, series in families:
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s gauge" % name)
        for label_str, value in series:
            braces = "{%s}" % label_str if label_str else ""
            lines.append("%s%s %s" % (name, braces, value))
    return "\n".join(lines) + "\n"


@app.route("/metrics")
def metrics():
    """Read-only Prometheus/OpenMetrics exposition (text format 0.0.4).

    Values are read from the database (monitors + latest crl_snapshots); this
    endpoint never triggers a check and never emits secrets. Auth follows the
    global policy in `_require_login`: when auth is active a session is required
    unless CRL_METRICS_PUBLIC=true. In open mode it is anonymous like the rest
    of the app."""
    return Response(_render_metrics(get_db()),
                    content_type=_METRICS_CONTENT_TYPE)


# ---- Monitors CRUD ---- #
@app.route("/api/monitors", methods=["GET"])
def list_monitors():
    db = get_db()
    rows = db.execute("SELECT * FROM monitors ORDER BY cert_alias").fetchall()
    return jsonify([monitor_to_dict(r, include_pem=False) for r in rows])


@app.route("/api/monitors/<int:rid>", methods=["GET"])
def get_monitor(rid):
    db = get_db()
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    return jsonify(monitor_to_dict(row, include_pem=True))


def _tests_to_db(value):
    """Normalize an incoming `tests` value to what we store.

    None -> NULL (inherit the global default). A list -> a JSON array of clean
    known keys (an explicit empty list is preserved as "run no tests").
    """
    if value is None:
        return None
    cleaned = parse_tests(value)
    return None if cleaned is None else json.dumps(cleaned)


def _int_or_none(value):
    """Parse an optional integer; blank/None/garbage -> None (inherit)."""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _positive_int(value, default):
    """Parse a positive integer (minutes/count), clamped >= 1, falling back to
    `default` on blank or non-numeric input. Callers also validate up front;
    this guarantees a sane stored value and never raises (no 500s)."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        try:
            n = int(default)
        except (TypeError, ValueError):
            n = 1
    return max(1, n)


def _clamp_limit(value, default, cap):
    """Parse a ?limit= query parameter: blank/non-numeric -> `default`, then
    clamp to [1, cap]. The lower bound matters: SQLite treats a negative LIMIT
    as 'unlimited', so an unclamped ?limit=-1 would defeat the row cap."""
    try:
        n = int(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, cap))


def _schedule_mode_or_none(value):
    """Normalize an incoming schedule_mode; blank/None/unknown -> None (inherit)."""
    if value is None or value == "":
        return None
    return value if value in SCHEDULE_MODES else None


def _warning_mode_or_none(value):
    """Normalize an incoming warning_mode; blank/None/unknown -> None (inherit)."""
    if value is None or value == "":
        return None
    v = str(value).strip().lower()
    return v if v in WARNING_MODES else None


def _safety_window_or_none(value):
    """Parse an optional safety window (minutes, clamped >= 0); blank -> None."""
    n = _int_or_none(value)
    return None if n is None else max(0, n)


def _retry_min_or_none(value):
    """Parse an optional retry interval (minutes, clamped >= 0); blank -> None."""
    n = _int_or_none(value)
    return None if n is None else max(0, n)


def _validate_payload(data, partial=False):
    errors = []
    if not partial or "cert_alias" in data:
        if not (data.get("cert_alias") or "").strip():
            errors.append("cert_alias is required.")
    for field in ("cert_pem", "issuer_pem"):
        if partial and field not in data:
            continue
        value = data.get(field) or ""
        if "BEGIN CERTIFICATE" not in value:
            errors.append(f"{field} must be a PEM certificate.")
        elif len(value.encode("utf-8")) > MAX_PEM_BYTES:
            errors.append(f"{field} exceeds the maximum size of {MAX_PEM_BYTES} bytes.")
    if "frequency_min" in data and data.get("frequency_min") not in (None, ""):
        try:
            if int(data["frequency_min"]) < 1:
                errors.append("frequency_min must be an integer >= 1.")
        except (TypeError, ValueError):
            errors.append("frequency_min must be an integer.")
    return errors


def _insert_monitor(db, data):
    """Insert a monitor from a validated payload and seed its audit log.

    Shared by the create route and the bulk-import upsert so there is one
    source of truth for how a monitor is persisted. The caller commits (import
    commits per record so one bad record never rolls back the batch) and is
    responsible for any monitor-count limit check."""
    now = now_iso()
    cur = db.execute(
        """INSERT INTO monitors
           (cert_alias, cert_pem, issuer_pem, crl_uri, frequency_min,
            enabled, uptime_kuma_url, tests, response_time_ms,
            schedule_mode, warning_mode, safety_window_min, retry_min, next_run, status,
            last_message, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            data["cert_alias"].strip(),
            data["cert_pem"].strip(),
            data["issuer_pem"].strip(),
            (data.get("crl_uri") or "").strip(),
            _positive_int(data.get("frequency_min", 60), 60),
            1 if data.get("enabled", True) else 0,
            (data.get("uptime_kuma_url") or "").strip(),
            _tests_to_db(data.get("tests")),
            _int_or_none(data.get("response_time_ms")),
            _schedule_mode_or_none(data.get("schedule_mode")),
            _warning_mode_or_none(data.get("warning_mode")),
            _safety_window_or_none(data.get("safety_window_min")),
            _retry_min_or_none(data.get("retry_min")),
            now,  # schedule an immediate first run
            "Unknown",
            "Configuration created.",
            now,
            now,
        ),
    )
    # Seed the audit log so disabled-period math has a clean starting point.
    add_audit(db, cur.lastrowid, "created")
    add_audit(db, cur.lastrowid, "enabled" if data.get("enabled", True) else "disabled")
    return db.execute("SELECT * FROM monitors WHERE id=?", (cur.lastrowid,)).fetchone()


@app.route("/api/monitors", methods=["POST"])
def create_monitor():
    data = request.get_json(silent=True) or {}
    errors = _validate_payload(data)
    if errors:
        return jsonify({"message": "Validation failed", "errors": errors}), 400
    db = get_db()
    if MAX_MONITORS > 0:
        count = db.execute("SELECT COUNT(*) AS n FROM monitors").fetchone()["n"]
        if count >= MAX_MONITORS:
            return jsonify({"message": f"Monitor limit ({MAX_MONITORS}) reached."}), 409
    row = _insert_monitor(db, data)
    db.commit()
    return jsonify(monitor_to_dict(row)), 201


def _apply_monitor_update(db, row, data):
    """Apply a partial update to an existing monitor row and audit any
    enable/disable change; returns the refreshed row. The caller commits.

    Shared by the update route and the bulk-import upsert path."""
    rid = row["id"]
    fields = {
        "cert_alias": (data.get("cert_alias") or row["cert_alias"]).strip(),
        "cert_pem": (data.get("cert_pem") or row["cert_pem"]).strip(),
        "issuer_pem": (data.get("issuer_pem") or row["issuer_pem"]).strip(),
        "crl_uri": (data.get("crl_uri", row["crl_uri"]) or "").strip(),
        "frequency_min": _positive_int(data.get("frequency_min", row["frequency_min"]),
                                       row["frequency_min"]),
        "enabled": 1 if data.get("enabled", bool(row["enabled"])) else 0,
        # The detail view returns the real push URL, so the form field is
        # authoritative: save exactly what it holds (empty clears it). Only an
        # omitted key leaves the stored value untouched.
        "uptime_kuma_url": (
            (data.get("uptime_kuma_url") or "").strip()
            if "uptime_kuma_url" in data else row["uptime_kuma_url"]
        ),
        # Only touch the test selection if the client sent it.
        "tests": _tests_to_db(data["tests"]) if "tests" in data else row["tests"],
        "response_time_ms": (_int_or_none(data["response_time_ms"])
                             if "response_time_ms" in data else row["response_time_ms"]),
        "schedule_mode": (_schedule_mode_or_none(data["schedule_mode"])
                          if "schedule_mode" in data else row["schedule_mode"]),
        "warning_mode": (_warning_mode_or_none(data["warning_mode"])
                         if "warning_mode" in data
                         else (row["warning_mode"] if "warning_mode" in row.keys() else None)),
        "safety_window_min": (_safety_window_or_none(data["safety_window_min"])
                              if "safety_window_min" in data else row["safety_window_min"]),
        "retry_min": (_retry_min_or_none(data["retry_min"])
                      if "retry_min" in data else row["retry_min"]),
    }
    # Re-check immediately if cert material changed.
    next_run = row["next_run"]
    if fields["cert_pem"] != row["cert_pem"] or fields["issuer_pem"] != row["issuer_pem"]:
        next_run = now_iso()

    db.execute(
        """UPDATE monitors SET cert_alias=?, cert_pem=?, issuer_pem=?, crl_uri=?,
               frequency_min=?, enabled=?, uptime_kuma_url=?, tests=?,
               response_time_ms=?, schedule_mode=?, warning_mode=?, safety_window_min=?,
               retry_min=?, next_run=?, updated_at=?
           WHERE id=?""",
        (
            fields["cert_alias"], fields["cert_pem"], fields["issuer_pem"],
            fields["crl_uri"], fields["frequency_min"], fields["enabled"],
            fields["uptime_kuma_url"], fields["tests"], fields["response_time_ms"],
            fields["schedule_mode"], fields["warning_mode"], fields["safety_window_min"],
            fields["retry_min"], next_run, now_iso(), rid,
        ),
    )
    # Audit an enable/disable that happened via the edit form.
    if fields["enabled"] != int(bool(row["enabled"])):
        add_audit(db, rid, "enabled" if fields["enabled"] else "disabled")
    return db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()


@app.route("/api/monitors/<int:rid>", methods=["PUT"])
def update_monitor(rid):
    data = request.get_json(silent=True) or {}
    errors = _validate_payload(data, partial=True)
    if errors:
        return jsonify({"message": "Validation failed", "errors": errors}), 400
    db = get_db()
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    row = _apply_monitor_update(db, row, data)
    # Record which fields were edited (key names only — no values, since a
    # monitor carries the secret Uptime Kuma push URL).
    changed = sorted(k for k in data.keys() if k != "uptime_kuma_url")
    add_audit(db, rid, "updated", detail=("fields=" + ",".join(changed)) if changed else None)
    db.commit()
    return jsonify(monitor_to_dict(row))


def _set_enabled(rid, enabled):
    """Shared enable/disable: update the flag, audit it, reschedule if enabling."""
    db = get_db()
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    if bool(row["enabled"]) == enabled:
        return jsonify(monitor_to_dict(row, include_pem=False))  # no-op
    # Enabling schedules an immediate check; disabling leaves next_run as-is.
    next_run = now_iso() if enabled else row["next_run"]
    db.execute(
        "UPDATE monitors SET enabled=?, next_run=?, updated_at=? WHERE id=?",
        (1 if enabled else 0, next_run, now_iso(), rid),
    )
    add_audit(db, rid, "enabled" if enabled else "disabled")
    db.commit()
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    return jsonify(monitor_to_dict(row, include_pem=False))


@app.route("/api/monitors/<int:rid>/enable", methods=["POST"])
def enable_monitor(rid):
    return _set_enabled(rid, True)


@app.route("/api/monitors/<int:rid>/disable", methods=["POST"])
def disable_monitor(rid):
    return _set_enabled(rid, False)


@app.route("/api/monitors/<int:rid>/audit", methods=["GET"])
def monitor_audit(rid):
    db = get_db()
    rows = db.execute(
        "SELECT event, timestamp, detail FROM audit_events WHERE monitor_id=? "
        "ORDER BY timestamp DESC LIMIT 200",
        (rid,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


# Hard upper bound on the global audit page size (a bounded `limit` query
# parameter defaults to 200; callers can't exceed this).
AUDIT_LIMIT_MAX = int(os.environ.get("CRL_AUDIT_LIMIT_MAX", "1000"))


@app.route("/api/audit", methods=["GET"])
def global_audit():
    """Admin-only global audit feed across all monitors and system events,
    newest first. Supports a bounded `limit` (default 200, capped at
    AUDIT_LIMIT_MAX) and optional `from`/`to` ISO-8601 window params. The
    monitor alias is joined in when the event carries a monitor_id; system
    events (NULL monitor_id) report a null alias and rely on `detail`."""
    guard = _admin_guard()
    if guard:
        return guard
    limit = _clamp_limit(request.args.get("limit"), 200, AUDIT_LIMIT_MAX)
    clauses, params = [], []
    frm = _parse_ts(request.args.get("from"))
    to = _parse_ts(request.args.get("to"))
    if frm is not None:
        clauses.append("a.timestamp >= ?")
        params.append(frm.isoformat())
    if to is not None:
        clauses.append("a.timestamp <= ?")
        params.append(to.isoformat())
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    rows = get_db().execute(
        "SELECT a.event, a.timestamp, a.detail, a.monitor_id, m.cert_alias AS alias "  # nosec B608 - `where` is composed of fixed literal clauses; all values are bound via ?
        "FROM audit_events a LEFT JOIN monitors m ON m.id = a.monitor_id "
        f"{where} ORDER BY a.timestamp DESC, a.id DESC LIMIT ?",
        params,
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/monitors/<int:rid>", methods=["DELETE"])
def delete_monitor(rid):
    db = get_db()
    row = db.execute("SELECT cert_alias FROM monitors WHERE id=?", (rid,)).fetchone()
    if row is None:
        return jsonify({"message": "Not found"}), 404
    db.execute("DELETE FROM monitors WHERE id=?", (rid,))
    # Record with a NULL monitor_id so the event survives the ON DELETE CASCADE
    # that removes the monitor's own (monitor_id-keyed) audit rows; the monitor
    # identity is preserved in `detail`.
    add_audit(db, None, "deleted", detail=f"monitor_id={rid} alias={row['cert_alias']}")
    db.commit()
    return ("", 204)


# ---- Bulk import / export (admin-only) ---- #
# Bump when the export shape changes incompatibly; import accepts this version
# and tolerates a missing version (a hand-written monitors array).
CONFIG_EXPORT_VERSION = 1


def _monitor_export_dict(row):
    """A portable, config-only view of a monitor for backup/migration.

    Excludes internal ids and all runtime state (status, last_run, failure
    counters, ...), keeping only the fields an operator configures. The
    token-bearing Uptime Kuma push URL is a secret and is NEVER exported; a
    boolean `uptime_kuma_url_set` records only whether one was configured so the
    operator knows to re-enter it after an import."""
    keys = row.keys()
    return {
        "cert_alias": row["cert_alias"],
        "cert_pem": row["cert_pem"],
        "issuer_pem": row["issuer_pem"],
        "crl_uri": row["crl_uri"],
        "frequency_min": row["frequency_min"],
        "enabled": bool(row["enabled"]),
        "tests": parse_tests(row["tests"] if "tests" in keys else None),
        "response_time_ms": row["response_time_ms"] if "response_time_ms" in keys else None,
        "schedule_mode": row["schedule_mode"] if "schedule_mode" in keys else None,
        "warning_mode": row["warning_mode"] if "warning_mode" in keys else None,
        "safety_window_min": row["safety_window_min"] if "safety_window_min" in keys else None,
        "retry_min": row["retry_min"] if "retry_min" in keys else None,
        "uptime_kuma_url_set": bool((row["uptime_kuma_url"] or "").strip()),
    }


@app.route("/api/monitors/export", methods=["GET"])
def export_monitors():
    """Download a portable JSON snapshot of every monitor's configuration plus
    the non-secret global settings. Admin-only. Secrets (push-URL tokens, auth
    credentials, the session secret) are never included."""
    guard = _require_admin()
    if guard is not None:
        return guard
    db = get_db()
    rows = db.execute("SELECT * FROM monitors ORDER BY cert_alias").fetchall()
    payload = {
        "format": "crl-monitor-config",
        "version": CONFIG_EXPORT_VERSION,
        "app_version": __version__,
        "exported_at": now_iso(),
        "monitors": [_monitor_export_dict(r) for r in rows],
        # Non-secret operator settings, included for backup/migration only;
        # import ignores them (it only upserts monitors).
        "settings": _settings_dict(db),
    }
    body = json.dumps(payload, indent=2, sort_keys=True)
    resp = app.response_class(body, mimetype="application/json")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    resp.headers["Content-Disposition"] = (
        f'attachment; filename="crl-monitor-config-{stamp}.json"')
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/monitors/import", methods=["POST"])
def import_monitors():
    """Upsert monitors from an export document (or a bare monitors array).

    Admin-only. Each record is validated through the normal `_validate_payload`
    path and upserted idempotently keyed by `cert_alias` (update if the alias
    exists, else create). A single bad record is reported as `failed` with a
    reason and does NOT abort the batch; good records are committed one by one.
    Returns a per-record result list and created/updated/failed counts."""
    guard = _require_admin()
    if guard is not None:
        return guard
    data = request.get_json(silent=True)
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = data.get("monitors")
    else:
        records = None
    if not isinstance(records, list):
        return jsonify({"message": "Expected a JSON object with a 'monitors' "
                        "array (or a JSON array of monitor objects)."}), 400

    db = get_db()
    results = []
    created = updated = failed = 0
    for idx, rec in enumerate(records):
        alias = (rec.get("cert_alias") or "").strip() if isinstance(rec, dict) else ""
        if not isinstance(rec, dict):
            failed += 1
            results.append({"index": idx, "alias": alias, "status": "failed",
                            "reason": "Record must be a JSON object."})
            continue
        errors = _validate_payload(rec)  # full validation (same as create)
        if errors:
            failed += 1
            results.append({"index": idx, "alias": alias, "status": "failed",
                            "reason": "; ".join(errors)})
            continue
        try:
            existing = db.execute(
                "SELECT * FROM monitors WHERE cert_alias=?", (alias,)).fetchone()
            if existing is not None:
                _apply_monitor_update(db, existing, rec)
                db.commit()
                updated += 1
                results.append({"index": idx, "alias": alias, "status": "updated"})
            else:
                if MAX_MONITORS > 0:
                    count = db.execute(
                        "SELECT COUNT(*) AS n FROM monitors").fetchone()["n"]
                    if count >= MAX_MONITORS:
                        failed += 1
                        results.append({"index": idx, "alias": alias,
                                        "status": "failed",
                                        "reason": f"Monitor limit ({MAX_MONITORS}) reached."})
                        continue
                _insert_monitor(db, rec)
                db.commit()
                created += 1
                results.append({"index": idx, "alias": alias, "status": "created"})
        except Exception as exc:  # keep going; never let one record abort the batch
            db.rollback()
            failed += 1
            log.warning("[Import] record %d (%r) failed: %s", idx, alias, exc)
            results.append({"index": idx, "alias": alias, "status": "failed",
                            "reason": "Internal error importing this record."})
    return jsonify({"total": len(records), "created": created,
                    "updated": updated, "failed": failed, "results": results})


@app.route("/api/monitors/<int:rid>/check", methods=["POST"])
def check_now(rid):
    """Run a check immediately and return the result."""
    db = get_db()
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    check_monitor(db, row)
    row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
    return jsonify(monitor_to_dict(row, include_pem=False))


@app.route("/api/monitors/<int:rid>/history", methods=["GET"])
def monitor_history(rid):
    db = get_db()
    limit = _clamp_limit(request.args.get("limit"), 50, HISTORY_LIMIT)
    rows = db.execute(
        "SELECT id, status, message, timestamp, comment, checks, net FROM history "
        "WHERE monitor_id=? ORDER BY timestamp DESC LIMIT ?",
        (rid, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        # Expand the per-check breakdown; rows recorded before this column
        # existed simply have no `checks` array.
        d["checks"] = _load_checks(d.pop("checks", None))
        # Network diagnostics (auth-gated view only, like the rest of this API).
        raw_net = d.pop("net", None)
        try:
            d["net"] = json.loads(raw_net) if raw_net else None
        except (ValueError, TypeError):
            d["net"] = None
        out.append(d)
    return jsonify(out)


@app.route("/api/monitors/<int:rid>/crl-data", methods=["GET"])
def monitor_crl_data(rid):
    """Captured CRL-metadata snapshots over time (newest first), retained per
    the crl_data_retention_days setting."""
    db = get_db()
    limit = _clamp_limit(request.args.get("limit"), 200, 1000)
    rows = db.execute(
        "SELECT captured_at, status, this_update, next_update, crl_number, "
        "crl_issuer, revoked_count, response_ms FROM crl_snapshots "
        "WHERE monitor_id=? ORDER BY captured_at DESC LIMIT ?",
        (rid, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        # Time remaining the CRL had when this snapshot was captured, i.e.
        # nextUpdate minus the capture time, expressed in whole seconds.
        nu, cap = _parse_ts(d.get("next_update")), _parse_ts(d.get("captured_at"))
        d["time_remaining_sec"] = (
            int((nu - cap).total_seconds()) if nu and cap else None)
        out.append(d)
    return jsonify(out)


@app.route("/api/monitors/<int:rid>/response-times", methods=["GET"])
def monitor_response_times(rid):
    """Per-check response-time (latency) history for a monitor.

    Reuses the existing crl_snapshots time series (which already records a
    response_ms per check); no separate storage is kept. Each sample is
    {timestamp, response_ms, status}. Only checks that actually measured a
    download are included (response_ms IS NOT NULL), so the series is a clean
    latency trend. Samples are returned OLDEST-FIRST (chronological ascending)
    so a sparkline can plot them left-to-right without reversing; the most
    recent `limit` samples are selected before that chronological sort."""
    db = get_db()
    limit = _clamp_limit(request.args.get("limit"), 100, 1000)
    rows = db.execute(
        "SELECT timestamp, response_ms, status FROM ("
        "  SELECT captured_at AS timestamp, response_ms, status FROM crl_snapshots "
        "  WHERE monitor_id=? AND response_ms IS NOT NULL "
        "  ORDER BY captured_at DESC LIMIT ?"
        ") ORDER BY timestamp ASC",
        (rid, limit),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


# ---- Downtime comments ---- #
@app.route("/api/history/<int:hid>", methods=["PUT"])
def update_history_comment(hid):
    """Attach (or clear) an operator comment on a status-change row."""
    data = request.get_json(silent=True) or {}
    comment = (data.get("comment") or "").strip()
    db = get_db()
    cur = db.execute("UPDATE history SET comment=? WHERE id=?", (comment or None, hid))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    row = db.execute(
        "SELECT id, status, message, timestamp, comment FROM history WHERE id=?", (hid,)
    ).fetchone()
    return jsonify(dict(row))


@app.route("/api/history/<int:hid>/exclude", methods=["PUT"])
def update_history_exclude(hid):
    """Exclude (or re-include) a single outage from the uptime calculation.
    Persisted on the history row so the choice carries across future reports."""
    data = request.get_json(silent=True) or {}
    excluded = 1 if data.get("excluded") else 0
    db = get_db()
    cur = db.execute("UPDATE history SET uptime_excluded=? WHERE id=?", (excluded, hid))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    return jsonify({"id": hid, "uptime_excluded": bool(excluded)})


# ---- Maintenance windows ---- #
@app.route("/api/maintenance", methods=["GET"])
def list_maintenance():
    db = get_db()
    rid = request.args.get("monitor_id")
    if rid and rid.isdigit():
        rows = db.execute(
            "SELECT * FROM maintenance_windows WHERE monitor_id=? OR monitor_id IS NULL "
            "ORDER BY start_ts DESC", (int(rid),),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM maintenance_windows ORDER BY start_ts DESC"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/maintenance", methods=["POST"])
def create_maintenance():
    data = request.get_json(silent=True) or {}
    s, e = _parse_ts(data.get("start")), _parse_ts(data.get("end"))
    if not s or not e or e <= s:
        return jsonify({"message": "Valid 'start' and 'end' (end after start) are required."}), 400
    db = get_db()
    rid = data.get("monitor_id")
    rid = int(rid) if (rid not in (None, "") and str(rid).isdigit()) else None
    if rid is not None and not db.execute(
            "SELECT 1 FROM monitors WHERE id=?", (rid,)).fetchone():
        return jsonify({"message": "Unknown monitor_id."}), 400
    cur = db.execute(
        "INSERT INTO maintenance_windows (monitor_id, start_ts, end_ts, comment, created_at) "
        "VALUES (?,?,?,?,?)",
        (rid, s.isoformat(), e.isoformat(), (data.get("comment") or "").strip(), now_iso()),
    )
    db.commit()
    row = db.execute("SELECT * FROM maintenance_windows WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify(dict(row)), 201


@app.route("/api/maintenance/<int:mid>", methods=["DELETE"])
def delete_maintenance(mid):
    db = get_db()
    cur = db.execute("DELETE FROM maintenance_windows WHERE id=?", (mid,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    return ("", 204)


# ---- Reports ---- #
def _report_params():
    args = request.args
    win_end = _parse_ts(args.get("to")) or datetime.now(timezone.utc)
    win_start = _parse_ts(args.get("from")) or (win_end - timedelta(days=30))
    ids = (args.get("monitor_ids") or "").strip()
    rid_list = [int(x) for x in ids.split(",") if x.strip().isdigit()] if ids else None
    down_mode = args.get("down_mode", "not_valid")
    if down_mode not in ("not_valid", "error_only"):
        down_mode = "not_valid"
    exclude_maint = (args.get("exclude_maintenance", "true").lower() != "false")
    disabled_mode = args.get("disabled_mode", "exclude")
    if disabled_mode not in ("exclude", "down", "ignore"):
        disabled_mode = "exclude"
    return win_start, win_end, rid_list, down_mode, exclude_maint, disabled_mode


def _selected_monitors(db, rid_list):
    rows = db.execute("SELECT id, cert_alias FROM monitors ORDER BY cert_alias").fetchall()
    return [r for r in rows if rid_list is None or r["id"] in rid_list]


@app.route("/api/reports/uptime", methods=["GET"])
def report_uptime():
    db = get_db()
    ws, we, ids, dm, em, dim = _report_params()
    if we <= ws:
        return jsonify({"message": "'to' must be after 'from'."}), 400
    out = []
    for r in _selected_monitors(db, ids):
        rep = compute_uptime(db, r["id"], ws, we, dm, em, dim)
        rep["monitor_id"], rep["cert_alias"] = r["id"], r["cert_alias"]
        out.append(rep)
    return jsonify({
        "from": ws.isoformat(), "to": we.isoformat(), "down_mode": dm,
        "exclude_maintenance": em, "disabled_mode": dim, "monitors": out,
    })


@app.route("/api/reports/downtimes", methods=["GET"])
def report_downtimes():
    db = get_db()
    ws, we, ids, dm, em, dim = _report_params()
    if we <= ws:
        return jsonify({"message": "'to' must be after 'from'."}), 400
    items = []
    for r in _selected_monitors(db, ids):
        rep = compute_uptime(db, r["id"], ws, we, dm, em, dim)
        for d in rep["downtimes"]:
            items.append({**d, "monitor_id": r["id"], "cert_alias": r["cert_alias"]})
    items.sort(key=lambda d: d["start"])
    return jsonify({"from": ws.isoformat(), "to": we.isoformat(), "downtimes": items})


# ---- Tests registry ---- #
@app.route("/api/tests", methods=["GET"])
def list_tests():
    """The catalogue of selectable verification tests (key, label, group)."""
    return jsonify([{"key": k, "label": v, "group": test_group(k)}
                    for k, v in TESTS])


# ---- Settings ---- #
def _settings_dict(db):
    """Assemble the settings map (booleans decoded, default_tests as a list).

    These are all non-secret, operator-facing knobs; shared by the settings
    route and the config export."""
    out = {}
    for r in db.execute("SELECT key, value FROM settings").fetchall():
        v = r["value"]
        if r["key"] == "default_tests":
            out[r["key"]] = parse_tests(v) or []
        elif r["key"] == "notify_webhook_url":
            # Token-bearing: never return the full value here. The masked form is
            # display-only; the Settings UI pulls the full URL from the dedicated
            # CSRF-guarded reveal endpoint only when the operator edits it.
            out["notify_webhook_url"] = _mask_secret_url(v)
            out["notify_webhook_url_set"] = bool((v or "").strip())
        else:
            out[r["key"]] = (v == "true") if v in ("true", "false") else v
    return out


@app.route("/api/settings", methods=["GET"])
def get_settings():
    out = _settings_dict(get_db())
    # SMTP auth is an env-only secret; surface only whether it is configured so
    # the UI can show a hint, never the username/password themselves.
    out["notify_smtp_auth_set"] = bool(SMTP_USERNAME)
    return jsonify(out)


@app.route("/api/settings", methods=["PUT"])
def put_settings():
    data = request.get_json(silent=True) or {}
    db = get_db()
    written = []
    # Only known settings keys may be written (no arbitrary key injection).
    for k, v in data.items():
        if k not in DEFAULT_SETTINGS:
            continue
        if k == "default_tests":
            sv = ",".join(parse_tests(v) or [])
        elif k == "default_response_time_ms":
            sv = str(_int_or_none(v) or DEFAULT_RESPONSE_TIME_MS)
        elif k == "max_crl_bytes":
            n = _int_or_none(v)
            sv = str(n if (n and n > 0) else MAX_CRL_BYTES)
        elif k == "default_schedule_mode":
            sv = v if v in SCHEDULE_MODES else DEFAULT_SCHEDULE_MODE
        elif k == "warning_mode":
            sv = v if v in WARNING_MODES else DEFAULT_WARNING_MODE
        elif k == "default_safety_window_min":
            n = _int_or_none(v)
            sv = str(max(0, n) if n is not None else DEFAULT_SAFETY_WINDOW_MIN)
        elif k == "default_retry_min":
            n = _int_or_none(v)
            sv = str(max(0, n) if n is not None else DEFAULT_RETRY_MIN)
        elif k == "retry_max_min":
            n = _int_or_none(v)
            sv = str(max(1, n) if n is not None else DEFAULT_RETRY_MAX_MIN)
        elif k == "crl_data_retention_days":
            n = _int_or_none(v)
            sv = str(max(0, n) if n is not None else DEFAULT_CRL_DATA_RETENTION_DAYS)
        elif k == "alert_failure_threshold":
            n = _int_or_none(v)
            sv = str(max(1, n) if n is not None else ALERT_FAILURE_THRESHOLD)
        elif k == "notify_smtp_port":
            n = _int_or_none(v)
            sv = str(n if (n is not None and 0 < n < 65536) else SMTP_PORT)
        elif k == "notify_smtp_timeout":
            n = _int_or_none(v)
            sv = str(max(1, n) if n is not None else SMTP_TIMEOUT)
        elif k == "notify_smtp_security":
            sv = v if v in ("starttls", "smtps", "none") else "starttls"
        elif k in ("notify_smtp_host", "notify_smtp_from", "notify_smtp_to"):
            sv = str(v or "").strip()
        elif k == "notify_webhook_url":
            # Token-bearing: GET returns a masked placeholder. Ignore a value that
            # still carries the mask (the form was not edited) so we never clobber
            # the stored URL with "••••"; an explicit empty string clears it.
            if v is None or "•" in str(v):
                continue
            sv = str(v).strip()
        elif v is True:
            sv = "true"
        elif v is False:
            sv = "false"
        else:
            sv = str(v)
        db.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (k, sv),
        )
        written.append(k)
    if written:
        # Record the changed KEY NAMES only — never a value (notify_webhook_url
        # is secret-bearing, so its value must never land in the audit trail).
        add_audit(db, None, "settings_changed", detail=",".join(sorted(written)))
    db.commit()
    return get_settings()


@app.route("/api/settings/notify-webhook-url", methods=["POST"])
def reveal_webhook_url():
    """Return the full (token-bearing) webhook URL. CSRF-guarded (POST under
    /api/ requires the X-Requested-With header the global guard enforces) and
    gated by the login guard when auth is enabled, so the masked Settings form
    can fetch the real value only for an authenticated operator editing it. The
    URL is never logged."""
    db = get_db()
    url = get_setting(db, "notify_webhook_url", "") or ""
    return jsonify({"notify_webhook_url": url})


@app.route("/api/notifications/test", methods=["POST"])
def test_notifications():
    """Exercise every enabled native channel with a synthetic alert so an
    operator can confirm configuration. CSRF-guarded (POST + X-Requested-With)
    and login-gated. Returns the per-channel outcome tokens; a channel that is
    disabled / unconfigured reports null (fail-closed no-op)."""
    db = get_db()
    now = now_iso()
    # A throwaway row-like mapping + result; never touches the DB.
    fake_row = {
        "id": 0,
        "cert_alias": "Test notification",
        "crl_uri": "(send-test)",
    }
    fake_result = CRLResult(
        status="Error",
        message="This is a CRL Monitor test notification.",
        response_ms=0,
    )
    subject, body = _alert_subject_body(fake_row, fake_result, "down")
    payload = _alert_payload(fake_row, fake_result, "down")
    outcomes = {}
    try:
        outcomes["email"] = send_email_notification(db, subject, body)
    except Exception:
        log.exception("[Notify] test email dispatch raised")
        outcomes["email"] = "error"
    try:
        outcomes["webhook"] = send_webhook_notification(db, payload)
    except Exception:
        log.exception("[Notify] test webhook dispatch raised")
        outcomes["webhook"] = "error"
    return jsonify({"results": outcomes, "sent_at": now})


# Initialise DB, provision the break-glass admin, enforce the fail-closed auth
# policy, then start the scheduler — all at import time (works under gunicorn too).
init_db()
ensure_bootstrap_admin()
# Fail closed: with no auth configured every request has full access, so refuse
# to start unless the operator has explicitly opted into open mode (isolated /
# single-user use only).
if not auth_active() and not ALLOW_OPEN_MODE:
    raise RuntimeError(
        "Refusing to start: no authentication is configured, which would let "
        "anyone who can reach the port use the app with full access. Configure "
        "OIDC (CRL_OIDC_ISSUER / CRL_OIDC_CLIENT_ID / CRL_OIDC_CLIENT_SECRET) or a "
        "break-glass local admin (CRL_BOOTSTRAP_ADMIN_PASSWORD). To intentionally "
        "run with NO authentication on an isolated/single-user box, set "
        "CRL_ALLOW_OPEN_MODE=true."
    )
start_scheduler()

# Apply URL prefix for subpath deployments.
if URL_PREFIX:
    def _not_found(environ, start_response):
        res = Response(
            f"Not found. App is mounted at '{URL_PREFIX}'.",
            status=404, mimetype="text/plain",
        )
        return res(environ, start_response)

    app.wsgi_app = DispatcherMiddleware(_not_found, {URL_PREFIX: app.wsgi_app})


if __name__ == "__main__":
    # Dev server only; production serves via gunicorn (see Dockerfile/entrypoint).
    app.run(host="0.0.0.0", port=PORT)  # nosemgrep # nosec B104
