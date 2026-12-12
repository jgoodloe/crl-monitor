"""Tests for native notification channels (#69):

  * compute_alert_transition(prev_failures, alert_active, is_failing, threshold)
    is a PURE flap-suppression state machine: below threshold -> no event,
    threshold reached -> one "down", staying down -> no repeat, recovery ->
    "recovered" once.
  * _run_monitor_check fires notifications only on a status TRANSITION, and a
    maintenance window HOLDS the state machine (no advance, no dispatch).
  * Email dispatch uses STARTTLS / SMTPS correctly, sends to all recipients, and
    never logs the SMTP password.
  * Webhook dispatch goes through validate_outbound_url (a blocked/internal URL
    is refused) and POSTs the expected JSON.
  * The webhook URL is stored masked in /api/settings; the full value is only
    available from the CSRF-guarded reveal endpoint. The send-test endpoint
    exercises each configured channel.
"""
import os
import importlib.util
import logging
from contextlib import closing
from datetime import datetime, timezone, timedelta

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "notifications_test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    # SMTP auth credentials are env-only secrets; set them so the login path is
    # exercised and we can assert they never reach the logs.
    os.environ["CRL_SMTP_USERNAME"] = "smtp-user"
    os.environ["CRL_SMTP_PASSWORD"] = "sup3r-s3cret-pw"
    spec = importlib.util.spec_from_file_location("crl_notifications_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _hdr():
    return {"X-Requested-With": "XMLHttpRequest"}


def _insert_monitor(m, db, alias="n", status="Valid"):
    ts = m.now_iso()
    cur = db.execute(
        "INSERT INTO monitors (cert_alias, cert_pem, issuer_pem, crl_uri, status, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
        (alias, "PEM", "PEM", "http://crl.test/ca.crl", status, ts, ts),
    )
    db.commit()
    return cur.lastrowid


def _set(db, **kw):
    for k, v in kw.items():
        db.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (k, v),
        )
    db.commit()


# --------------------------------------------------------------------------- #
# compute_alert_transition — pure state machine
# --------------------------------------------------------------------------- #
def test_transition_below_threshold_no_event(m):
    # threshold 3, first failure -> streak 1, no alert, no event.
    assert m.compute_alert_transition(0, False, True, 3) == (1, False, None)
    # second failure -> streak 2, still below threshold, no event.
    assert m.compute_alert_transition(1, False, True, 3) == (2, False, None)


def test_transition_threshold_reached_fires_down_once(m):
    # Reaching the threshold fires exactly one "down" and activates the alert.
    assert m.compute_alert_transition(1, False, True, 2) == (2, True, "down")


def test_transition_staying_down_no_repeat(m):
    # Already active + still failing -> streak advances but NO repeated event.
    new_failures, active, event = m.compute_alert_transition(2, True, True, 2)
    assert active is True
    assert event is None
    assert new_failures == 3


def test_transition_recovery_fires_once(m):
    # Active alert + a healthy check -> "recovered", streak cleared, alert off.
    assert m.compute_alert_transition(5, True, False, 2) == (0, False, "recovered")


def test_transition_healthy_without_active_no_event(m):
    # Healthy check with no outstanding alert -> nothing.
    assert m.compute_alert_transition(0, False, False, 2) == (0, False, None)


def test_transition_threshold_one_fires_immediately(m):
    assert m.compute_alert_transition(0, False, True, 1) == (1, True, "down")


# --------------------------------------------------------------------------- #
# _run_monitor_check — transition detection + dispatch
# --------------------------------------------------------------------------- #
def test_run_check_fires_down_after_threshold(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()
        _set(db, alert_failure_threshold="2")
        rid = _insert_monitor(m, db, alias="down-after-thresh", status="Valid")

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Error", message="boom",
                                        response_ms=1, checks=[]))
        monkeypatch.setattr(m, "push_to_uptime_kuma", lambda *a, **k: "ok")
        events = []
        monkeypatch.setattr(m, "dispatch_notifications",
                            lambda db, row, result, event: events.append(event))

        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        m._run_monitor_check(db, row)  # 1st failure: streak 1, no event
        assert events == []
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert row["alert_failures"] == 1 and row["alert_active"] == 0

        m._run_monitor_check(db, row)  # 2nd failure: threshold -> "down"
        assert events == ["down"]
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert row["alert_active"] == 1

        m._run_monitor_check(db, row)  # staying down: no repeat
        assert events == ["down"]


def test_run_check_recovered_after_down(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()
        _set(db, alert_failure_threshold="1")
        rid = _insert_monitor(m, db, alias="recovers", status="Valid")
        monkeypatch.setattr(m, "push_to_uptime_kuma", lambda *a, **k: "ok")
        events = []
        monkeypatch.setattr(m, "dispatch_notifications",
                            lambda db, row, result, event: events.append(event))

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Error", message="boom",
                                        response_ms=1, checks=[]))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        m._run_monitor_check(db, row)  # threshold 1 -> immediate "down"
        assert events == ["down"]

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Valid", message="ok",
                                        response_ms=1, checks=[]))
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        m._run_monitor_check(db, row)  # recovery
        assert events == ["down", "recovered"]
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert row["alert_active"] == 0 and row["alert_failures"] == 0


def test_maintenance_window_holds_alert_state(m, monkeypatch):
    with closing(m.raw_db()) as db:
        db.execute("DELETE FROM maintenance_windows"); db.commit()
        _set(db, alert_failure_threshold="1")
        rid = _insert_monitor(m, db, alias="held", status="Valid")
        now = datetime.now(timezone.utc)
        db.execute(
            "INSERT INTO maintenance_windows (monitor_id, start_ts, end_ts, comment, "
            "created_at) VALUES (?,?,?,?,?)",
            (rid, (now - timedelta(hours=1)).isoformat(),
             (now + timedelta(hours=1)).isoformat(), "", m.now_iso()),
        )
        db.commit()

        monkeypatch.setattr(
            m, "run_crl_check",
            lambda *a, **k: m.CRLResult(status="Error", message="boom",
                                        response_ms=1, checks=[]))
        monkeypatch.setattr(m, "push_to_uptime_kuma", lambda *a, **k: "ok")
        events = []
        monkeypatch.setattr(m, "dispatch_notifications",
                            lambda db, row, result, event: events.append(event))

        for _ in range(3):
            row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
            m._run_monitor_check(db, row)

        # Held: no alert ever advanced or fired, despite repeated failures.
        assert events == []
        row = db.execute("SELECT * FROM monitors WHERE id=?", (rid,)).fetchone()
        assert row["alert_failures"] == 0 and row["alert_active"] == 0
        assert row["last_kuma_push"] == "maint"  # push also suppressed


# --------------------------------------------------------------------------- #
# Email dispatch
# --------------------------------------------------------------------------- #
class _FakeSMTP:
    """Records the calls an smtplib client would receive."""
    instances = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.started_tls = False
        self.login_args = None
        self.sent = []
        _FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, *a, **k):
        self.started_tls = True

    def login(self, user, password):
        self.login_args = (user, password)

    def send_message(self, msg):
        self.sent.append(msg)


def _configure_email(db, security="starttls"):
    _set(db,
         notify_email_enabled="true",
         notify_smtp_host="smtp.test",
         notify_smtp_port="587",
         notify_smtp_from="crl@test",
         notify_smtp_to="a@test, b@test",
         notify_smtp_security=security,
         notify_smtp_timeout="7")


def test_email_starttls_dispatch(m, monkeypatch, caplog):
    with closing(m.raw_db()) as db:
        _configure_email(db, security="starttls")
        # Host validation needs no real DNS.
        monkeypatch.setattr(m, "validate_smtp_host", lambda host, port=None: host)
        _FakeSMTP.instances = []
        monkeypatch.setattr(m.smtplib, "SMTP", _FakeSMTP)

        with caplog.at_level(logging.INFO):
            out = m.send_email_notification(db, "subj", "body")

        assert out == "ok"
        assert len(_FakeSMTP.instances) == 1
        s = _FakeSMTP.instances[0]
        assert s.host == "smtp.test" and s.port == 587 and s.timeout == 7
        assert s.started_tls is True                       # STARTTLS path
        assert s.login_args == ("smtp-user", "sup3r-s3cret-pw")
        assert len(s.sent) == 1
        assert s.sent[0]["To"] == "a@test, b@test"         # all recipients
        # The password must never appear in any log output.
        assert "sup3r-s3cret-pw" not in caplog.text


def test_email_smtps_dispatch(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _configure_email(db, security="smtps")
        monkeypatch.setattr(m, "validate_smtp_host", lambda host, port=None: host)
        _FakeSMTP.instances = []
        monkeypatch.setattr(m.smtplib, "SMTP_SSL", _FakeSMTP)
        # Guard: plain SMTP must NOT be used on the SMTPS path.
        monkeypatch.setattr(m.smtplib, "SMTP",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("used plain SMTP")))

        out = m.send_email_notification(db, "subj", "body")
        assert out == "ok"
        s = _FakeSMTP.instances[0]
        assert s.started_tls is False          # implicit TLS, no STARTTLS
        assert s.login_args == ("smtp-user", "sup3r-s3cret-pw")


def test_email_disabled_is_noop(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, notify_email_enabled="false")
        monkeypatch.setattr(m.smtplib, "SMTP",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("connected")))
        assert m.send_email_notification(db, "s", "b") is None


def test_email_incomplete_config_is_noop(m):
    with closing(m.raw_db()) as db:
        _set(db, notify_email_enabled="true", notify_smtp_host="",
             notify_smtp_from="", notify_smtp_to="")
        assert m.send_email_notification(db, "s", "b") is None


def test_email_blocked_internal_host(m):
    with closing(m.raw_db()) as db:
        # A loopback literal is always blocked by the egress policy (no DNS).
        _set(db, notify_email_enabled="true", notify_smtp_host="127.0.0.1",
             notify_smtp_from="crl@test", notify_smtp_to="a@test",
             notify_smtp_security="starttls")
        assert m.send_email_notification(db, "s", "b") == "blocked"


# --------------------------------------------------------------------------- #
# Webhook dispatch
# --------------------------------------------------------------------------- #
def test_webhook_blocked_internal_url_refused(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, notify_webhook_enabled="true",
             notify_webhook_url="http://127.0.0.1/hook")
        # If validation were bypassed this would blow up; assert it's never hit.
        monkeypatch.setattr(m, "_pinned_request",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("sent")))
        assert m.send_webhook_notification(db, {"x": 1}) == "blocked"


def test_webhook_posts_expected_json(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, notify_webhook_enabled="true",
             notify_webhook_url="https://hook.test/endpoint?t=secret")
        monkeypatch.setattr(m, "validate_outbound_url",
                            lambda url: ("hook.test", "93.184.216.34"))
        captured = {}

        class _Resp:
            status_code = 204

        def fake_pinned(method, url, host, ip, **kw):
            captured["method"] = method
            captured["json"] = kw.get("json")
            captured["allow_redirects"] = kw.get("allow_redirects")
            return _Resp()

        monkeypatch.setattr(m, "_pinned_request", fake_pinned)

        payload = m._alert_payload(
            {"id": 7, "cert_alias": "alias-x", "crl_uri": "http://crl.test/c"},
            m.CRLResult(status="Error", message="down", response_ms=1),
            "down")
        out = m.send_webhook_notification(db, payload)

        assert out == "ok"
        assert captured["method"] == "POST"
        assert captured["allow_redirects"] is False
        assert captured["json"]["event"] == "down"
        assert captured["json"]["monitor_id"] == 7
        assert captured["json"]["alias"] == "alias-x"
        assert captured["json"]["status"] == "Error"


def test_webhook_disabled_is_noop(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, notify_webhook_enabled="false",
             notify_webhook_url="https://hook.test/x")
        monkeypatch.setattr(m, "_pinned_request",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("sent")))
        assert m.send_webhook_notification(db, {"x": 1}) is None


# --------------------------------------------------------------------------- #
# Settings masking + reveal + send-test endpoints
# --------------------------------------------------------------------------- #
def test_webhook_url_masked_in_settings_and_reveal_requires_csrf(m):
    with closing(m.raw_db()) as db:
        _set(db, notify_webhook_url="https://hook.test/secret-token-123")
    c = m.app.test_client()

    got = c.get("/api/settings").get_json()
    # Masked in the plain settings read, with a boolean "is set" flag; the token
    # must not leak here.
    assert "secret-token-123" not in str(got)
    assert got["notify_webhook_url_set"] is True
    assert "•" in got["notify_webhook_url"]

    # Reveal requires the CSRF header (POST without it is rejected).
    assert c.post("/api/settings/notify-webhook-url").status_code == 403
    revealed = c.post("/api/settings/notify-webhook-url", headers=_hdr()).get_json()
    assert revealed["notify_webhook_url"] == "https://hook.test/secret-token-123"


def test_put_settings_ignores_masked_webhook_url(m):
    with closing(m.raw_db()) as db:
        _set(db, notify_webhook_url="https://hook.test/keepme")
    c = m.app.test_client()
    # Echoing back the masked placeholder must not clobber the stored URL.
    masked = m._mask_secret_url("https://hook.test/keepme")
    c.put("/api/settings", json={"notify_webhook_url": masked}, headers=_hdr())
    with closing(m.raw_db()) as db:
        assert m.get_setting(db, "notify_webhook_url") == "https://hook.test/keepme"
    # A real new value replaces it.
    c.put("/api/settings", json={"notify_webhook_url": "https://hook.test/new"},
          headers=_hdr())
    with closing(m.raw_db()) as db:
        assert m.get_setting(db, "notify_webhook_url") == "https://hook.test/new"


def test_send_test_endpoint_exercises_channels(m, monkeypatch):
    with closing(m.raw_db()) as db:
        _set(db, notify_email_enabled="true", notify_smtp_host="smtp.test",
             notify_smtp_from="crl@test", notify_smtp_to="a@test",
             notify_smtp_security="starttls", notify_webhook_enabled="false")
    monkeypatch.setattr(m, "validate_smtp_host", lambda host, port=None: host)
    _FakeSMTP.instances = []
    monkeypatch.setattr(m.smtplib, "SMTP", _FakeSMTP)

    c = m.app.test_client()
    # CSRF required.
    assert c.post("/api/notifications/test").status_code == 403
    res = c.post("/api/notifications/test", headers=_hdr()).get_json()
    assert res["results"]["email"] == "ok"
    assert res["results"]["webhook"] is None      # disabled -> no-op
    assert len(_FakeSMTP.instances) == 1
