"""Tests for the per-check response-time (latency trends) series — issue #75.

GET /api/monitors/<id>/response-times reuses the existing crl_snapshots time
series (which already records a response_ms per check). It returns the most
recent `limit` samples ordered OLDEST-FIRST (chronological ascending), each
{timestamp, response_ms, status}, with checks that measured no download
(response_ms IS NULL) excluded. `limit` is clamped via _clamp_limit.
"""
import os
import importlib.util
from datetime import datetime, timezone, timedelta

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
CSRF = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "latency_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_latency_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_monitor(m, alias="lat"):
    db = m.raw_db()
    now = m.now_iso()
    cur = db.execute(
        "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, created_at, updated_at) "
        "VALUES (?,?,?,?,?)",
        (alias, PEM, PEM, now, now),
    )
    db.commit()
    rid = cur.lastrowid
    db.close()
    return rid


def _add_snapshots(m, rid, samples):
    """samples: list of (offset_seconds, response_ms, status). captured_at is
    base + offset, so a larger offset is a newer sample."""
    db = m.raw_db()
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for off, resp, status in samples:
        ts = (base + timedelta(seconds=off)).isoformat()
        db.execute(
            "INSERT INTO crl_snapshots (monitor_id, captured_at, status, response_ms) "
            "VALUES (?,?,?,?)",
            (rid, ts, status, resp),
        )
    db.commit()
    db.close()


def test_response_times_shape_and_ordering(m):
    rid = _make_monitor(m, "shape")
    # Inserted out of chronological order on purpose.
    _add_snapshots(m, rid, [
        (30, 300, "Valid"),
        (10, 100, "Valid"),
        (20, 200, "Error"),
    ])
    client = m.app.test_client()
    r = client.get(f"/api/monitors/{rid}/response-times")
    assert r.status_code == 200
    data = r.get_json()
    assert isinstance(data, list) and len(data) == 3
    # Each sample has exactly the documented shape.
    for s in data:
        assert set(s.keys()) == {"timestamp", "response_ms", "status"}
    # Oldest-first (chronological ascending).
    assert [s["response_ms"] for s in data] == [100, 200, 300]
    assert [s["timestamp"] for s in data] == sorted(s["timestamp"] for s in data)
    assert data[1]["status"] == "Error"


def test_response_times_excludes_null_response_ms(m):
    rid = _make_monitor(m, "nulls")
    _add_snapshots(m, rid, [
        (10, None, "Error"),   # no download measured -> excluded
        (20, 150, "Valid"),
        (30, None, "Error"),   # excluded
    ])
    data = m.app.test_client().get(f"/api/monitors/{rid}/response-times").get_json()
    assert [s["response_ms"] for s in data] == [150]


def test_response_times_empty_history_is_empty_series(m):
    rid = _make_monitor(m, "empty")
    r = m.app.test_client().get(f"/api/monitors/{rid}/response-times")
    assert r.status_code == 200
    assert r.get_json() == []


def test_response_times_limit_selects_most_recent(m):
    rid = _make_monitor(m, "limit")
    _add_snapshots(m, rid, [(i * 10, i * 100, "Valid") for i in range(1, 6)])
    # Most recent 2 samples, still ascending: response_ms 400 then 500.
    data = m.app.test_client().get(
        f"/api/monitors/{rid}/response-times?limit=2").get_json()
    assert [s["response_ms"] for s in data] == [400, 500]


@pytest.mark.parametrize("q", ["?limit=-1", "?limit=abc", "?limit=999999", ""])
def test_response_times_limit_clamping_never_500(m, q):
    rid = _make_monitor(m, "clamp")
    _add_snapshots(m, rid, [(10, 100, "Valid"), (20, 200, "Valid")])
    r = m.app.test_client().get(f"/api/monitors/{rid}/response-times{q}")
    assert r.status_code == 200, f"{q} -> {r.status_code}"
    assert isinstance(r.get_json(), list)
