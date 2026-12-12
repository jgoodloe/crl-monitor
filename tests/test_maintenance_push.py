"""Tests for maintenance-aware Uptime Kuma push suppression (#68):

  * _in_maintenance_window(db, monitor_id, at) is a standalone, reusable
    predicate — True inside an active window for the monitor OR a global
    window (monitor_id IS NULL), honouring start/end boundaries.
  * _run_monitor_check is the single choke point: a check whose time falls in a
    maintenance window suppresses the outbound push (push_to_uptime_kuma is not
    called) and records last_kuma_push='maint', while still writing the normal
    history/status row. Out-of-window checks still push.
"""
import os
import importlib.util
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "maint_push_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("crl_maint_push_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _insert_monitor(m, db, alias="maint", status="Valid"):
    ts = m.now_iso()
    cur = db.execute(
        "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, crl_uri, "
        "uptime_kuma_url, status, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (alias, "PEM", "PEM", "http://crl.test/ca.crl",
         "https://status.test/api/push/TOKEN", status, ts, ts),
    )
    db.commit()
    return cur.lastrowid


def _add_window(m, db, monitor_id, start, end):
    db.execute(
        "INSERT INTO maintenance_windows (monitor_id, start_ts, end_ts, comment, "
        "created_at) VALUES (?,?,?,?,?)",
        (monitor_id, start.isoformat(), end.isoformat(), "", m.now_iso()),
    )
    db.commit()


# --------------------------------------------------------------------------- #
# _in_maintenance_window — unit
# --------------------------------------------------------------------------- #
def test_in_maintenance_window_inside_and_outside(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, alias="inside")
        base = datetime(2024, 6, 1, 12, 0, tzinfo=timezone.utc)
        _add_window(m, db, rid, base, base + timedelta(hours=2))

        assert m._in_maintenance_window(db, rid, base + timedelta(hours=1)) is True
        assert m._in_maintenance_window(db, rid, base - timedelta(minutes=1)) is False
        assert m._in_maintenance_window(db, rid, base + timedelta(hours=3)) is False


def test_in_maintenance_window_boundaries_inclusive(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, alias="bounds")
        start = datetime(2024, 6, 2, 9, 0, tzinfo=timezone.utc)
        end = start + timedelta(hours=1)
        _add_window(m, db, rid, start, end)

        assert m._in_maintenance_window(db, rid, start) is True
        assert m._in_maintenance_window(db, rid, end) is True
        assert m._in_maintenance_window(db, rid, start - timedelta(seconds=1)) is False
        assert m._in_maintenance_window(db, rid, end + timedelta(seconds=1)) is False


def test_in_maintenance_window_global_applies_to_all_monitors(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, alias="global")
        base = datetime(2024, 6, 3, 0, 0, tzinfo=timezone.utc)
        _add_window(m, db, None, base, base + timedelta(hours=1))  # global window

        # Applies to this monitor even though the window has no monitor_id.
        assert m._in_maintenance_window(db, rid, base + timedelta(minutes=30)) is True
        # And to a monitor with no window of its own.
        other = _insert_monitor(m, db, alias="global-other")
        assert m._in_maintenance_window(db, other, base + timedelta(minutes=30)) is True
        assert m._in_maintenance_window(db, rid, base + timedelta(hours=2)) is False


def test_in_maintenance_window_monitor_scoped_not_leaking(m):
    with closing(m.raw_db()) as db:
        a = _insert_monitor(m, db, alias="scope-a")
        b = _insert_monitor(m, db, alias="scope-b")
        base = datetime(2024, 6, 4, 0, 0, tzinfo=timezone.utc)
        _add_window(m, db, a, base, base + timedelta(hours=1))

        at = base + timedelta(minutes=30)
        assert m._in_maintenance_window(db, a, at) is True
        assert m._in_maintenance_window(db, b, at) is False


def test_in_maintenance_window_naive_at_treated_as_utc(m):
    with closing(m.raw_db()) as db:
        rid = _insert_monitor(m, db, alias="naive")
        base = datetime(2024, 6, 5, 12, 0, tzinfo=timezone.utc)
        _add_window(m, db, rid, base, base + timedelta(hours=1))
        naive = datetime(2024, 6, 5, 12, 30)  # no tzinfo
        assert m._in_maintenance_window(db, rid, naive) is True


# --------------------------------------------------------------------------- #
# _run_monitor_check — integration (choke point)
# --------------------------------------------------------------------------- #
def test_check_in_window_suppresses_push(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()  # clean slate
        # Start "Error" so the Valid check below is a transition (history row).
        rid = _insert_monitor(m, db, alias="suppress", status="Error")
        now = datetime.now(timezone.utc)
        _add_window(m, db, rid, now - timedelta(hours=1), now + timedelta(hours=1))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Valid", message="ok",
                                        response_ms=1, checks=[]))
        called = []
        monkeypatch.setattr(m, "push_to_uptime_kuma",
                            lambda *a, **k: called.append(a) or "ok")

        result = m._run_monitor_check(db, row)

        assert called == []            # push suppressed
        assert result.kuma_push == "maint"
        persisted = db.execute(
            "SELECT last_kuma_push FROM monitors WHERE id=?", (rid,)).fetchone()
        assert persisted["last_kuma_push"] == "maint"
        # The normal check still ran: status persisted, history transition row.
        mon = db.execute("SELECT status FROM monitors WHERE id=?", (rid,)).fetchone()
        assert mon["status"] == "Valid"
        n = db.execute(
            "SELECT COUNT(*) FROM history WHERE monitor_id=?", (rid,)).fetchone()[0]
        assert n == 1  # Error -> Valid transition still recorded


def test_check_out_of_window_still_pushes(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()  # clean slate
        rid = _insert_monitor(m, db, alias="still-pushes")
        now = datetime.now(timezone.utc)
        # Window entirely in the past — current check is outside it.
        _add_window(m, db, rid, now - timedelta(hours=3), now - timedelta(hours=2))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Valid", message="ok",
                                        response_ms=1, checks=[]))
        called = []
        monkeypatch.setattr(m, "push_to_uptime_kuma",
                            lambda *a, **k: called.append(a) or "ok")

        result = m._run_monitor_check(db, row)

        assert len(called) == 1        # push happened
        assert result.kuma_push == "ok"
        persisted = db.execute(
            "SELECT last_kuma_push FROM monitors WHERE id=?", (rid,)).fetchone()
        assert persisted["last_kuma_push"] == "ok"


def test_check_in_global_window_suppresses_push(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()  # clean slate
        rid = _insert_monitor(m, db, alias="global-suppress")
        now = datetime.now(timezone.utc)
        _add_window(m, db, None, now - timedelta(minutes=5), now + timedelta(minutes=5))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Valid", message="ok",
                                        response_ms=1, checks=[]))
        called = []
        monkeypatch.setattr(m, "push_to_uptime_kuma",
                            lambda *a, **k: called.append(a) or "ok")

        result = m._run_monitor_check(db, row)

        assert called == []
        assert result.kuma_push == "maint"
