"""Tests for the outbound-resilience work:

  * #16 — CRL failure classification (permanent / temporary / stale), the
    retry-interval jitter, sparse-availability cap widening, the "don't
    fast-retry a permanent failure" policy, and the stale-CRL grace hold.
  * #15 — bounded, jittered retry of Uptime Kuma heartbeat pushes.

Pure functions are tested directly; the scheduling/stale-hold policy is tested
through ``_run_monitor_check`` with ``run_crl_check`` monkeypatched to return a
canned result (mirrors tests/test_maintenance_push.py).
"""
import os
import importlib.util
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest
import requests

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "resilience2_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_resilience2_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _res(m, status, check_fails=(), http=None, next_update=None, checks=None):
    """Build a CRLResult with the given failing-check keys."""
    if checks is None:
        checks = [{"key": k, "label": k, "status": "fail", "message": ""} for k in check_fails]
    return m.CRLResult(status, "msg", checks=checks, http_status=http,
                       next_update=next_update)


# --------------------------------------------------------------------------- #
# #16 — classifier (pure)
# --------------------------------------------------------------------------- #
def test_classify_ok_for_non_error(m):
    assert m.classify_crl_result(_res(m, "Valid", [])) == "ok"
    assert m.classify_crl_result(_res(m, "Revoked", [])) == "ok"


@pytest.mark.parametrize("key", ["cert_load", "crl_url", "crl_parse",
                                 "crl_signature", "issuer_match"])
def test_classify_permanent(m, key):
    assert m.classify_crl_result(_res(m, "Error", [key])) == "permanent"


def test_classify_permanent_wins_over_stale(m):
    # A malformed CRL that is also past nextUpdate is permanent, not stale.
    assert m.classify_crl_result(_res(m, "Error", ["crl_parse", "next_update"])) == "permanent"


def test_classify_temporary_reachable(m):
    assert m.classify_crl_result(_res(m, "Error", ["reachable"])) == "temporary"


def test_classify_http_status_nuance(m):
    assert m.classify_crl_result(_res(m, "Error", ["http_200"], http=503)) == "temporary"
    assert m.classify_crl_result(_res(m, "Error", ["http_200"], http=429)) == "temporary"
    assert m.classify_crl_result(_res(m, "Error", ["http_200"], http=404)) == "permanent"
    # Unknown status code defaults to temporary (retry safely).
    assert m.classify_crl_result(_res(m, "Error", ["http_200"], http=None)) == "temporary"


def test_classify_stale(m):
    assert m.classify_crl_result(_res(m, "Error", ["next_update"])) == "stale"
    assert m.classify_crl_result(_res(m, "Error", ["this_update", "next_update"])) == "stale"


def test_classify_unknown_error_is_temporary(m):
    assert m.classify_crl_result(_res(m, "Error", [])) == "temporary"


# --------------------------------------------------------------------------- #
# #16 — retry interval jitter + backoff (pure)
# --------------------------------------------------------------------------- #
def test_retry_jitter_stays_within_cap_and_floor(m):
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    # base 5, backoff, consecutive 3 -> nominal 20; jitter must not exceed cap
    # nor fall below 1 minute.
    mins = [(m._compute_retry_run(now, 3, 5, True, 120) - now).total_seconds() / 60
            for _ in range(500)]
    assert all(1.0 <= x <= 120.0 for x in mins)
    assert min(mins) < 20.0 < max(mins)  # actually jittered both ways


def test_retry_cap_respected_at_high_streak(m):
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    # consecutive 20 would be astronomically large without the cap.
    for _ in range(100):
        mins = (m._compute_retry_run(now, 20, 5, True, 120) - now).total_seconds() / 60
        assert mins <= 120.0


def test_retry_no_jitter_is_exact(m):
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    got = (m._compute_retry_run(now, 1, 10, False, 120, jitter=0) - now).total_seconds() / 60
    assert got == 10.0


def test_crl_overdue_minutes(m):
    now = datetime(2024, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert m._crl_overdue_minutes((now - timedelta(minutes=90)).isoformat(), now) == pytest.approx(90)
    # A not-yet-expired CRL is 0 overdue (clamped), and None is passed through.
    assert m._crl_overdue_minutes((now + timedelta(minutes=10)).isoformat(), now) == 0.0
    assert m._crl_overdue_minutes(None, now) is None


# --------------------------------------------------------------------------- #
# #15 — Uptime Kuma push retry
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, code, body):
        self.status_code = code
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


@pytest.fixture
def no_push_sleep(m, monkeypatch):
    """Make the push egress deterministic and skip real sleeps."""
    monkeypatch.setattr(m, "validate_outbound_url", lambda url: ("kuma.test", "203.0.113.9"))
    monkeypatch.setattr(m, "KUMA_PUSH_BACKOFF", 0.0)  # no real sleeping in tests
    return m


def _script(monkeypatch, m, responses):
    """Install a _pinned_request that yields each item in `responses` in turn.
    An item may be an Exception (raised) or a (code, body) tuple."""
    calls = {"n": 0}

    def fake(method, url, pin_host, pin_ip, **kw):
        i = calls["n"]
        calls["n"] += 1
        item = responses[min(i, len(responses) - 1)]
        if isinstance(item, Exception):
            raise item
        return _Resp(*item)

    monkeypatch.setattr(m, "_pinned_request", fake)
    return calls


URL = "https://kuma.test/api/push/TOKEN"


def test_push_retries_network_error_then_ok(no_push_sleep, monkeypatch):
    m = no_push_sleep
    calls = _script(monkeypatch, m, [requests.exceptions.ConnectionError(), (200, {"ok": True})])
    out = m.push_to_uptime_kuma(URL, "Valid", "msg", logging_enabled=False, max_retries=2)
    assert out == "ok"
    assert calls["n"] == 2  # retried once, then succeeded


def test_push_retries_503_then_ok(no_push_sleep, monkeypatch):
    m = no_push_sleep
    calls = _script(monkeypatch, m, [(503, None), (200, {"ok": True})])
    out = m.push_to_uptime_kuma(URL, "Valid", "msg", logging_enabled=False, max_retries=2)
    assert out == "ok" and calls["n"] == 2


def test_push_404_is_terminal_no_retry(no_push_sleep, monkeypatch):
    m = no_push_sleep
    calls = _script(monkeypatch, m, [(404, None), (200, {"ok": True})])
    out = m.push_to_uptime_kuma(URL, "Valid", "msg", logging_enabled=False, max_retries=3)
    assert out == "failed" and calls["n"] == 1  # 4xx not retried


def test_push_exhausts_retries(no_push_sleep, monkeypatch):
    m = no_push_sleep
    calls = _script(monkeypatch, m, [requests.exceptions.ConnectionError()])
    out = m.push_to_uptime_kuma(URL, "down", "msg", logging_enabled=False, max_retries=2)
    assert out == "error" and calls["n"] == 3  # 1 + 2 retries, all failed


def test_push_max_retries_zero_single_attempt(no_push_sleep, monkeypatch):
    m = no_push_sleep
    calls = _script(monkeypatch, m, [requests.exceptions.ConnectionError()])
    out = m.push_to_uptime_kuma(URL, "Valid", "msg", logging_enabled=False, max_retries=0)
    assert out == "error" and calls["n"] == 1


def test_push_blocked_url_never_calls_request(no_push_sleep, monkeypatch):
    m = no_push_sleep

    def blocked(url):
        raise m.UnsafeURLError("nope")

    monkeypatch.setattr(m, "validate_outbound_url", blocked)
    called = {"n": 0}
    monkeypatch.setattr(m, "_pinned_request",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    assert m.push_to_uptime_kuma(URL, "Valid", "msg", max_retries=2) == "blocked"
    assert called["n"] == 0


# --------------------------------------------------------------------------- #
# #16 — scheduling policy through _run_monitor_check
# --------------------------------------------------------------------------- #
def _insert_monitor(m, db, **over):
    ts = m.now_iso()
    if "alias" in over:
        over["cert_alias"] = over.pop("alias")
    cols = {
        "cert_alias": "mon", "cert_pem": "PEM", "issuer_pem": "PEM",
        "crl_uri": "http://crl.test/ca.crl", "uptime_kuma_url": "",
        "status": "Valid", "frequency_min": 60, "consecutive_failures": 0,
        "enabled": 1, "created_at": ts, "updated_at": ts,
    }
    cols.update(over)
    keys = ",".join(cols)
    ph = ",".join("?" * len(cols))
    cur = db.execute(f"INSERT INTO monitors ({keys}) VALUES ({ph})", tuple(cols.values()))
    db.commit()
    return cur.lastrowid


def _row(m, db, rid):
    return db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()


def _set(db, **kw):
    for k, v in kw.items():
        db.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v)))
    db.commit()


def _drive(m, db, rid, result, monkeypatch):
    monkeypatch.setattr(m, "run_crl_check", lambda *a, **k: result)
    monkeypatch.setattr(m, "push_to_uptime_kuma", lambda *a, **k: "ok")
    return m._run_monitor_check(db, _row(m, db, rid))


def test_permanent_failure_not_fast_retried(m, monkeypatch):
    """A malformed CRL schedules at the normal frequency, not the retry cadence."""
    with closing(m.raw_db()) as db:
        _set(db, default_retry_min="5", retry_backoff="false")
        rid = _insert_monitor(m, db, alias="perm", frequency_min=60)
        before = datetime.now(timezone.utc)
        _drive(m, db, rid, _res(m, "Error", ["crl_parse"]), monkeypatch)
        row = _row(m, db, rid)
        assert row["status"] == "Error"
        assert row["consecutive_failures"] == 1
        nr = m._parse_ts(row["next_run"])
        # Normal schedule ~60 min out, NOT the 5-min retry cadence.
        assert (nr - before).total_seconds() / 60 > 30


def test_temporary_failure_uses_retry_cadence(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, default_retry_min="5", retry_backoff="false")
        rid = _insert_monitor(m, db, alias="temp", frequency_min=600)
        before = datetime.now(timezone.utc)
        _drive(m, db, rid, _res(m, "Error", ["reachable"]), monkeypatch)
        row = _row(m, db, rid)
        assert row["status"] == "Error" and row["consecutive_failures"] == 1
        nr = m._parse_ts(row["next_run"])
        # Retry cadence (~5 min ± jitter), far below the 600-min frequency.
        assert (nr - before).total_seconds() / 60 < 60


def test_stale_within_grace_holds_last_known_good(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, default_retry_min="5", crl_stale_grace_min="120")
        rid = _insert_monitor(m, db, alias="stale_ok", status="Valid")
        nu = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
        _drive(m, db, rid, _res(m, "Error", ["next_update"], next_update=nu), monkeypatch)
        row = _row(m, db, rid)
        # Held: the monitor stays Valid (last-known-good) within the grace window.
        assert row["status"] == "Valid"
        assert row["alert_active"] == 0


def test_stale_beyond_grace_escalates(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, default_retry_min="5", crl_stale_grace_min="60")
        rid = _insert_monitor(m, db, alias="stale_bad", status="Valid")
        nu = (datetime.now(timezone.utc) - timedelta(minutes=180)).isoformat()
        _drive(m, db, rid, _res(m, "Error", ["next_update"], next_update=nu), monkeypatch)
        row = _row(m, db, rid)
        assert row["status"] == "Error"  # overdue beyond grace -> real failure


def test_stale_grace_disabled_by_default(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, default_retry_min="5", crl_stale_grace_min="0")
        rid = _insert_monitor(m, db, alias="stale_off", status="Valid")
        nu = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        _drive(m, db, rid, _res(m, "Error", ["next_update"], next_update=nu), monkeypatch)
        row = _row(m, db, rid)
        assert row["status"] == "Error"  # no hold when grace is 0
