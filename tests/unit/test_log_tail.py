from __future__ import annotations

import os
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import psycopg
import psycopg_pool
import pytest

from src.security_engine.detectors.brute_force import BruteForceDetector
from src.security_engine.engine import SecurityEngine
from src.security_engine.service import LogMonitorService

FIXED_NOW = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
READY_KEYS = {
    "status",
    "reason",
    "db",
    "heartbeat_age_seconds",
    "last_line_age_seconds",
    "parse_failure_count",
}


def _nginx_line(
    ip: str = "203.0.113.10",
    endpoint: str = "/ok",
    ts: datetime | None = None,
    *,
    method: str = "GET",
    status: int = 200,
) -> str:
    when = ts or FIXED_NOW
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {endpoint} HTTP/1.1" {status} 42 "-" "pytest"\n'


def _make_engine(saved_state=None) -> MagicMock:
    engine = MagicMock()
    engine.process_event.return_value = []
    engine.repository.get_tail_state.return_value = saved_state
    return engine


# --- Rotation, recreate, offset resume, and shrink reset ---


def test_delete_and_recreate_processes_lines_across_inode_change(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/before-rotate"))
        elif step["n"] == 2:
            log.unlink()
            log.write_text(_nginx_line(endpoint="/after-rotate"), encoding="utf-8")
        elif step["n"] >= 4:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    endpoints = [call.args[0].endpoint for call in engine.process_event.call_args_list]
    assert endpoints == ["/before-rotate", "/after-rotate"]


def test_rename_and_recreate_drains_old_fd_before_reading_new_file_from_zero(tmp_path):
    log = tmp_path / "access.log"
    rotated = tmp_path / "access.log.1"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/old-1"))
        elif step["n"] == 2:
            # Rename active file, write one final line to the old inode, and create a new file.
            log.rename(rotated)
            with rotated.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/old-drained"))
            log.write_text(_nginx_line(endpoint="/new-from-zero"), encoding="utf-8")
        elif step["n"] >= 4:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    endpoints = [call.args[0].endpoint for call in engine.process_event.call_args_list]
    assert endpoints == ["/old-1", "/old-drained", "/new-from-zero"]

    # Verify old inode's drained offset was persisted before reopening the new inode at 0.
    old_ino = os.stat(rotated).st_ino
    new_ino = os.stat(log).st_ino
    saved_pairs = [
        (call.kwargs.get("inode"), call.kwargs.get("byte_offset"))
        for call in engine.repository.save_tail_state.call_args_list
    ]
    assert (old_ino, rotated.stat().st_size) in saved_pairs
    assert (new_ino, 0) in saved_pairs
    assert (new_ino, log.stat().st_size) in saved_pairs


def test_resume_from_saved_offset_same_inode_and_reset_on_different_inode(tmp_path):
    log = tmp_path / "access.log"
    line1 = _nginx_line(endpoint="/already-seen")
    line2 = _nginx_line(endpoint="/missed-while-down")
    log.write_text(line1 + line2, encoding="utf-8")
    st = log.stat()

    # Same (dev, ino) with offset == len(line1): resumes at line2 without replaying line1.
    engine = _make_engine(
        saved_state={"device": st.st_dev, "inode": st.st_ino, "byte_offset": len(line1.encode("utf-8"))}
    )
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))
    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/missed-while-down"]

    # Different inode recorded in DB (rotated offline): starts at 0 and reads both lines.
    engine2 = _make_engine(saved_state={"device": st.st_dev, "inode": st.st_ino + 999, "byte_offset": 999})
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc2.run_forever(str(log))
    assert [c.args[0].endpoint for c in engine2.process_event.call_args_list] == [
        "/already-seen",
        "/missed-while-down",
    ]


def test_first_boot_without_saved_state_seeks_to_eof(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(_nginx_line(endpoint="/historical"), encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    engine.process_event.assert_not_called()


def test_shrink_reset_offline_and_while_open(tmp_path):
    log = tmp_path / "access.log"
    short_line = _nginx_line(endpoint="/after-offline-shrink")
    log.write_text(short_line, encoding="utf-8")
    st = log.stat()

    # Offline shrink: saved offset > st_size -> resets to 0.
    engine = _make_engine(saved_state={"device": st.st_dev, "inode": st.st_ino, "byte_offset": st.st_size + 500})
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))
    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/after-offline-shrink"]

    # Shrink while open (copytruncate): file truncated to smaller size with new shorter content.
    log.write_text(_nginx_line(endpoint="/initial-very-long-endpoint-path-0123456789") * 3, encoding="utf-8")
    st2 = log.stat()
    engine2 = _make_engine(saved_state={"device": st2.st_dev, "inode": st2.st_ino, "byte_offset": st2.st_size})
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("r+b") as fh:
                fh.truncate(0)
                fh.write(_nginx_line(endpoint="/shrunk").encode("utf-8"))
        elif step["n"] >= 3:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc2.run_forever(str(log))
    assert [c.args[0].endpoint for c in engine2.process_event.call_args_list] == ["/shrunk"]


# --- Partial, oversized, binary lines, rate-limited parse failures, and DEBUG logging ---


def test_partial_line_waits_for_newline_before_processing(tmp_path):
    log = tmp_path / "access.log"
    full = _nginx_line(endpoint="/split-write")
    half = len(full) // 2
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(full[:half])
        elif step["n"] == 2:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(full[half:])
        elif step["n"] >= 4:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/split-write"]
    assert svc.parse_failure_count == 0


def test_oversized_and_binary_lines_discarded_safely_and_counted(tmp_path, monkeypatch):
    monkeypatch.setenv("MAX_LOG_LINE_BYTES", "128")
    log = tmp_path / "access.log"
    log.write_bytes(b"")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    oversized = b"X" * 350 + b"\n"
    binary_bad = b"\x00\x1b[31m\xff\xfe bad\r\tline\n"
    good = _nginx_line(endpoint="/survived").encode("utf-8")
    oversized_eof = b"Z" * 300  # hits cap and discards to EOF without newline

    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("ab") as fh:
                fh.write(oversized + binary_bad + good + oversized_eof)
        else:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/survived"]
    assert svc.parse_failure_count == 3
    assert svc.last_parse_failure_sample is not None
    assert len(svc.last_parse_failure_sample) <= 200


def test_default_line_cap_covers_nginx_escaped_padding_worst_case(monkeypatch):
    """NGINX logs each odd header byte as \\xNN (4x); padded headers must not push a line past the cap."""
    import io

    from src.security_engine.parser import parse_nginx_log_line

    monkeypatch.delenv("MAX_LOG_LINE_BYTES", raising=False)
    pad = "\\xFF" * 8000  # one 8k header of 0xFF bytes, as NGINX logs it
    line = (
        '203.0.113.9 - - [06/Dec/2026:10:00:00 +0000] "GET /?q=%27%20OR%201=1-- HTTP/1.1" 200 5 '
        f'"{pad}" "{pad}" "{pad}" "-" "203.0.113.9"\n'
    )
    assert len(line) > 65536
    kind, _, payload = LogMonitorService(engine=MagicMock())._read_bounded_line(io.BytesIO(line.encode()))
    assert kind == "line"
    assert parse_nginx_log_line(payload.decode()).ip == "203.0.113.9"


def test_parse_failure_logs_are_rate_limited_and_sample_is_sanitized(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PARSE_FAILURE_LOG_INTERVAL_SECONDS", "60")
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    log = tmp_path / "access.log"
    log.write_bytes(b"")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    now_mono = [100.0]
    bad_payload = b"\x00\x1b[31mattack\r\t" + b"A" * 260 + b"\n"
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("ab") as fh:
                fh.write(bad_payload * 5)
                fh.write(_nginx_line(endpoint="/clean").encode("utf-8"))
        elif step["n"] == 2:
            now_mono[0] = 165.0
            with log.open("ab") as fh:
                fh.write(bad_payload)
        else:
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: now_mono[0]),
        patch("src.security_engine.service.time.sleep", fake_sleep),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    assert svc.parse_failure_count == 6
    sample = svc.last_parse_failure_sample
    assert sample is not None
    assert len(sample) <= 200
    assert "\x00" not in sample
    assert "\x1b" not in sample
    assert "\r" not in sample
    assert "\n" not in sample
    assert "\\x00\\x1b[31mattack\\r\\t" in sample

    out = capsys.readouterr().out
    failure_lines = [line for line in out.splitlines() if "Rejected unparseable log line" in line]
    assert len(failure_lines) == 2
    assert "suppressed=4" in failure_lines[1]
    assert "Reading log line:" not in out


def test_reading_log_line_logged_only_at_debug_level(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/debug-visible"))
        else:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert "Reading log line:" in capsys.readouterr().out


# --- DB error seek-back + exponential backoff ---


def test_db_error_on_process_line_seeks_back_and_backs_off_exponentially(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    failures = [
        psycopg.OperationalError("connection refused secret-dsn"),
        psycopg_pool.PoolTimeout("pool exhausted"),
        psycopg.OperationalError("still down"),
    ]
    attempts = {"n": 0}

    def flaky_process(event):
        attempts["n"] += 1
        if attempts["n"] <= len(failures):
            raise failures[attempts["n"] - 1]
        return []

    engine.process_event.side_effect = flaky_process
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    sleeps: list[float] = []
    fed = {"done": False}

    def fake_sleep(delay):
        sleeps.append(delay)
        if not fed["done"]:
            fed["done"] = True
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/must-not-drop"))
        elif attempts["n"] > len(failures) or len(sleeps) >= 12:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    # 1 initial idle sleep (0.5), then 3 DB backoffs (0.5, 1.0, 2.0), then post-success idle sleep (0.5).
    assert sleeps[:4] == [0.5, 0.5, 1.0, 2.0]
    assert attempts["n"] == 4
    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/must-not-drop"] * 4
    assert svc.rejected_line_count == 0
    out = capsys.readouterr().out
    assert "secret-dsn" not in out


def test_db_error_backoff_caps_at_30s_and_never_exits_after_20_failures(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    # Fail 25 consecutive heartbeats with DB errors (past MAX_CONSECUTIVE_FAILURES=20), then succeed.
    calls = {"n": 0}

    def flaky_save(*_args, **_kwargs):
        calls["n"] += 1
        if calls["n"] <= 25:
            raise psycopg.OperationalError("db down")

    engine.repository.save_tail_state.side_effect = flaky_save
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    delays: list[float] = []

    def fake_sleep(delay):
        delays.append(delay)
        if calls["n"] > 25:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert calls["n"] == 26
    assert delays[:8] == [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]
    assert max(delays) == 30.0


# --- Stale replay skip & config validation ---


def test_stale_replay_skips_enforcement_and_zero_disables_guard(monkeypatch):
    engine = _make_engine()
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    stale_line = _nginx_line(endpoint="/old-attack", ts=FIXED_NOW - timedelta(seconds=901))
    fresh_line = _nginx_line(endpoint="/fresh-attack", ts=FIXED_NOW - timedelta(seconds=900))

    svc.process_line(stale_line)
    svc.process_line(fresh_line)

    stale_call, fresh_call = engine.process_event.call_args_list
    assert stale_call.kwargs == {"enforce": False}
    assert fresh_call.kwargs == {}

    # 0 disables the stale replay guard.
    monkeypatch.setenv("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", "0")
    engine2 = _make_engine()
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    svc2.process_line(_nginx_line(endpoint="/ancient", ts=FIXED_NOW - timedelta(days=30)))
    assert engine2.process_event.call_args.kwargs == {}


def test_security_engine_process_event_enforce_false_persists_only(make_http_event):
    repo = MagicMock()
    repo.insert_event.return_value = 99
    enforcement = MagicMock()
    detector = MagicMock()
    engine = SecurityEngine(repository=repo, enforcement_service=enforcement)
    engine.detectors = [detector]

    alerts = engine.process_event(make_http_event(), enforce=False)

    assert alerts == []
    repo.insert_event.assert_called_once()
    detector.evaluate.assert_not_called()
    repo.insert_alert.assert_not_called()
    enforcement.recalculate_ip_reputation.assert_not_called()
    enforcement.sync_blocklist.assert_not_called()


@pytest.mark.parametrize(
    ("var", "bad"),
    [
        ("MAX_LOG_LINE_BYTES", "0"),
        ("MAX_LOG_LINE_BYTES", "-10"),
        ("MAX_LOG_LINE_BYTES", "abc"),
        ("PARSE_FAILURE_LOG_INTERVAL_SECONDS", "0"),
        ("PARSE_FAILURE_LOG_INTERVAL_SECONDS", "nan"),
        ("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "-1"),
        ("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "inf"),
        ("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", "-0.1"),
        ("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", "nan"),
        ("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", "inf"),
        ("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", "bad"),
    ],
)
def test_tail_config_env_rejects_invalid_before_init(monkeypatch, var, bad):
    monkeypatch.setenv(var, bad)
    engine = MagicMock()
    with pytest.raises(ValueError, match=var):
        LogMonitorService(engine=engine)
    engine.enforcement_service.initialize.assert_not_called()


# --- GET /ready and GET /health ---


def test_health_endpoint_remains_intact(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "enforcement_mode": "observe"}


def test_ready_200_and_never_leaks_samples_or_paths(api_client, fake_repository, monkeypatch):
    now = datetime.now(timezone.utc)
    fake_repository.get_engine_readiness_state.return_value = {
        "log_path": "/var/log/nginx/secret-access.log",
        "last_heartbeat_at": now - timedelta(seconds=2),
        "last_line_at": now - timedelta(seconds=5),
        "parse_failure_count": 7,
        "last_parse_failure_sample": "SENSITIVE_ATTACKER_PAYLOAD_12345",
    }
    monkeypatch.setenv("ENGINE_STALE_AFTER_SECONDS", "30")

    resp = api_client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert set(body.keys()) == READY_KEYS
    assert body["status"] == "ready"
    assert body["reason"] == "ok"
    assert body["db"] == "ok"
    assert body["parse_failure_count"] == 7
    assert 0.0 <= body["heartbeat_age_seconds"] <= 30.0
    assert body["last_line_age_seconds"] is not None
    assert "SENSITIVE_ATTACKER_PAYLOAD_12345" not in resp.text
    assert "/var/log/nginx/secret-access.log" not in resp.text


def test_ready_503_when_stale_missing_heartbeat_or_db_error(api_client, fake_repository, monkeypatch):
    monkeypatch.setenv("ENGINE_STALE_AFTER_SECONDS", "30")
    now = datetime.now(timezone.utc)

    # Stale heartbeat
    fake_repository.get_engine_readiness_state.return_value = {
        "last_heartbeat_at": now - timedelta(seconds=45),
        "last_line_at": now - timedelta(seconds=60),
        "parse_failure_count": 3,
    }
    stale_resp = api_client.get("/ready")
    assert stale_resp.status_code == 503
    stale_body = stale_resp.json()
    assert set(stale_body.keys()) == READY_KEYS
    assert stale_body["status"] == "not_ready"
    assert stale_body["reason"] == "engine_stale"
    assert stale_body["db"] == "ok"
    assert stale_body["heartbeat_age_seconds"] >= 44.0

    # No heartbeat row
    fake_repository.get_engine_readiness_state.return_value = None
    no_hb_resp = api_client.get("/ready")
    assert no_hb_resp.status_code == 503
    no_hb_body = no_hb_resp.json()
    assert set(no_hb_body.keys()) == READY_KEYS
    assert no_hb_body["reason"] == "no_heartbeat"
    assert no_hb_body["db"] == "ok"
    assert no_hb_body["heartbeat_age_seconds"] is None

    # DB unreachable — must not leak connection string or raw exception text
    fake_repository.get_engine_readiness_state.side_effect = psycopg.OperationalError(
        "FATAL: password authentication failed for postgresql://cybersiem:supersecret@postgres/db"
    )
    db_resp = api_client.get("/ready")
    assert db_resp.status_code == 503
    db_body = db_resp.json()
    assert set(db_body.keys()) == READY_KEYS
    assert db_body == {
        "status": "not_ready",
        "reason": "db_unreachable",
        "db": "error",
        "heartbeat_age_seconds": None,
        "last_line_age_seconds": None,
        "parse_failure_count": None,
    }
    assert "supersecret" not in db_resp.text
    assert "FATAL" not in db_resp.text


# --- Regression tests for T-012 review findings (1-9) ---


def test_permanent_db_data_error_rejects_line_without_retrying(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    seen: list[str] = []

    def handle(event):
        seen.append(event.endpoint)
        if event.endpoint == "/bad-inet":
            raise psycopg.DataError("invalid input syntax for type inet")
        if event.endpoint == "/transient" and seen.count("/transient") == 1:
            raise psycopg.errors.SerializationFailure("could not serialize")
        if event.endpoint == "/deadlock" and seen.count("/deadlock") == 1:
            raise psycopg.errors.DeadlockDetected("deadlock detected")
        return []

    engine.process_event.side_effect = handle
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    sleeps: list[float] = []
    fed = {"done": False}

    def fake_sleep(delay):
        sleeps.append(delay)
        if not fed["done"]:
            fed["done"] = True
            with log.open("a", encoding="utf-8") as fh:
                fh.write(
                    _nginx_line(endpoint="/bad-inet")
                    + _nginx_line(endpoint="/transient")
                    + _nginx_line(endpoint="/deadlock")
                    + _nginx_line(endpoint="/after")
                )
        elif "/after" in seen or len(sleeps) >= 10:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    # DataError is rejected once (no retry); SerializationFailure & DeadlockDetected are retried.
    assert seen == ["/bad-inet", "/transient", "/transient", "/deadlock", "/deadlock", "/after"]
    assert svc.rejected_line_count == 1


def test_partial_commit_retry_preserves_stateful_alert_and_single_event(tmp_path):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    repo = MagicMock()
    repo.get_tail_state.return_value = None
    next_event_id = {"n": 0}

    def insert_event(_event):
        next_event_id["n"] += 1
        return next_event_id["n"]

    repo.insert_event.side_effect = insert_event
    repo.insert_alert.return_value = 501

    tx_calls = {"n": 0}

    @contextmanager
    def flaky_ip_tx(_ip):
        tx_calls["n"] += 1
        if tx_calls["n"] == 1:
            raise psycopg.OperationalError("connection dropped mid-transaction")
        yield MagicMock()

    repo.ip_transaction = flaky_ip_tx

    enforcement = MagicMock()
    sync_calls = {"n": 0}

    def flaky_sync():
        sync_calls["n"] += 1
        if sync_calls["n"] == 1:
            raise psycopg.OperationalError("db gone during sync_blocklist")

    enforcement.sync_blocklist.side_effect = flaky_sync

    engine = SecurityEngine(repository=repo, enforcement_service=enforcement)
    engine.detectors = [BruteForceDetector(login_paths="/login", threshold=2, window_seconds=300)]

    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    sleeps: list[float] = []
    fed = {"done": False}

    def fake_sleep(delay):
        sleeps.append(delay)
        if not fed["done"]:
            fed["done"] = True
            with log.open("a", encoding="utf-8") as fh:
                fh.write(
                    _nginx_line(ip="203.0.113.55", endpoint="/login", method="POST", status=401)
                    + _nginx_line(ip="203.0.113.55", endpoint="/login", method="POST", status=401)
                )
        elif sync_calls["n"] >= 2 or len(sleeps) >= 10:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    # Exactly 2 events inserted (not duplicated on retry), 1 brute_force alert preserved and inserted once.
    assert repo.insert_event.call_count == 2
    assert repo.insert_alert.call_count == 1
    inserted_alert = repo.insert_alert.call_args.args[0]
    assert inserted_alert.alert_type == "brute_force"
    assert inserted_alert.event_id == 2
    assert enforcement.recalculate_ip_reputation.call_count == 1
    assert sync_calls["n"] == 2
    assert svc.rejected_line_count == 0


def test_truncate_while_buffered_reader_has_read_ahead_does_not_loop_on_stale_bytes(tmp_path):
    log = tmp_path / "access.log"
    long_line = _nginx_line(endpoint="/first-line-very-long-endpoint-exceeding-truncated-size-0123456789")
    buffered_lines = long_line + _nginx_line(endpoint="/buffered-2") + _nginx_line(endpoint="/buffered-3")
    log.write_text(buffered_lines, encoding="utf-8")
    st = log.stat()

    engine = _make_engine(saved_state={"device": st.st_dev, "inode": st.st_ino, "byte_offset": 0})
    seen: list[str] = []
    truncated = {"done": False}

    def on_event(event):
        seen.append(event.endpoint)
        assert len(seen) <= 5, f"Looped on stale BufferedReader bytes: {seen}"
        if not truncated["done"]:
            truncated["done"] = True
            shorter = _nginx_line(endpoint="/new")
            assert len(shorter.encode("utf-8")) < len(long_line.encode("utf-8"))
            with log.open("r+b") as fh:
                fh.truncate(0)
                fh.write(shorter.encode("utf-8"))
        return []

    engine.process_event.side_effect = on_event
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    assert seen == ["/first-line-very-long-endpoint-exceeding-truncated-size-0123456789", "/new"]


def test_late_writes_to_renamed_fd_drained_until_new_file_created(tmp_path):
    log = tmp_path / "access.log"
    rotated = tmp_path / "access.log.1"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/before-rename"))
        elif step["n"] == 2:
            log.rename(rotated)
        elif step["n"] == 3:
            with rotated.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/late-on-renamed-fd"))
        elif step["n"] == 4:
            log.write_text(_nginx_line(endpoint="/new-file-line"), encoding="utf-8")
        elif step["n"] >= 6:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    endpoints = [call.args[0].endpoint for call in engine.process_event.call_args_list]
    assert endpoints == ["/before-rename", "/late-on-renamed-fd", "/new-file-line"]


def test_missing_log_file_never_persists_heartbeat(tmp_path, monkeypatch):
    monkeypatch.setenv("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "5")
    missing = tmp_path / "never-created.log"

    # Case 1: missing before first open -> no heartbeat persisted at all.
    engine1 = _make_engine(saved_state=None)
    svc1 = LogMonitorService(engine=engine1, now_fn=lambda: FIXED_NOW)
    mono = [100.0]
    ticks = {"n": 0}

    def sleep_missing(_):
        ticks["n"] += 1
        mono[0] += 20.0
        if ticks["n"] >= 3:
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono[0]),
        patch("src.security_engine.service.time.sleep", sleep_missing),
        pytest.raises(KeyboardInterrupt),
    ):
        svc1.run_forever(str(missing))

    engine1.repository.save_tail_state.assert_not_called()

    # Case 2: missing after rename/unlink -> no fresh last_heartbeat_at persisted while absent.
    log = tmp_path / "access.log"
    rotated = tmp_path / "access.log.1"
    log.write_text("", encoding="utf-8")

    engine2 = _make_engine(saved_state=None)
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    mono2 = [100.0]
    step = {"n": 0}
    heartbeats_after_rename: list[object] = []

    def sleep_after_rename(_):
        step["n"] += 1
        mono2[0] += 20.0
        if step["n"] == 1:
            log.rename(rotated)
            engine2.repository.save_tail_state.reset_mock()
        elif step["n"] == 2:
            with rotated.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/late-while-missing"))
        elif step["n"] >= 4:
            for call in engine2.repository.save_tail_state.call_args_list:
                if call.kwargs.get("last_heartbeat_at") is not None:
                    heartbeats_after_rename.append(call.kwargs["last_heartbeat_at"])
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono2[0]),
        patch("src.security_engine.service.time.sleep", sleep_after_rename),
        pytest.raises(KeyboardInterrupt),
    ):
        svc2.run_forever(str(log))

    assert heartbeats_after_rename == []
    assert [c.args[0].endpoint for c in engine2.process_event.call_args_list] == ["/late-while-missing"]


def test_split_oversized_line_discards_continuation_without_parsing_forged_line(tmp_path, monkeypatch):
    monkeypatch.setenv("MAX_LOG_LINE_BYTES", "128")
    log = tmp_path / "access.log"
    log.write_bytes(b"")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            # First write: oversized prefix without newline.
            with log.open("ab") as fh:
                fh.write(b"X" * 200)
        elif step["n"] == 2:
            # Second write: forged valid log line in the same oversized line's continuation, then a real line.
            with log.open("ab") as fh:
                fh.write(_nginx_line(endpoint="/forged-continuation").encode("utf-8"))
                fh.write(_nginx_line(endpoint="/real-after-oversized").encode("utf-8"))
        elif step["n"] == 3:
            # Start another unterminated oversized line, then rotate to ensure discard state resets on reopen.
            with log.open("ab") as fh:
                fh.write(b"Y" * 200)
        elif step["n"] == 4:
            log.unlink()
            log.write_bytes(_nginx_line(endpoint="/fresh-after-reopen").encode("utf-8"))
        elif step["n"] >= 6:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    endpoints = [call.args[0].endpoint for call in engine.process_event.call_args_list]
    assert endpoints == ["/real-after-oversized", "/fresh-after-reopen"]
    assert svc.parse_failure_count == 2


def test_pending_event_db_retry_skips_heartbeats_preserving_backoff_and_alarm_throttle(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "5")
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    attempts = {"n": 0}
    saves_during_retry: list[int] = []

    def flaky_process(_event):
        attempts["n"] += 1
        if attempts["n"] <= 3:
            raise psycopg.OperationalError("events table unavailable")
        return []

    engine.process_event.side_effect = flaky_process

    original_save = engine.repository.save_tail_state

    def track_save(*args, **kwargs):
        if 1 <= attempts["n"] <= 3:
            saves_during_retry.append(attempts["n"])
        return original_save(*args, **kwargs)

    engine.repository.save_tail_state = MagicMock(side_effect=track_save)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    mono = [100.0]
    sleeps: list[float] = []
    fed = {"done": False}

    def fake_sleep(delay):
        sleeps.append(delay)
        mono[0] += 10.0  # exceeds 5s heartbeat interval, stays under 60s DB alarm interval
        if not fed["done"]:
            fed["done"] = True
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/stuck-event"))
        elif attempts["n"] >= 4 or len(sleeps) >= 12:
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono[0]),
        patch("src.security_engine.service.time.sleep", fake_sleep),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    # Backoff must continue 0.5 -> 1.0 -> 2.0 (never reset by heartbeats) and no heartbeat saved while retrying.
    assert sleeps[1:4] == [0.5, 1.0, 2.0]
    assert saves_during_retry == []
    out = capsys.readouterr().out
    alarm_lines = [line for line in out.splitlines() if "Database error during process_line" in line]
    assert len(alarm_lines) == 1


def test_compose_files_wire_t012_env_vars():
    repo_root = Path(__file__).resolve().parents[2]
    cases = (
        ("stack/docker-compose.yml", "  cybersiem_api:\n", "  security_engine:\n"),
        ("docker/docker-compose.yml", "  api:\n", "  security_engine:\n"),
    )
    for rel_path, api_header, engine_header in cases:
        text = (repo_root / rel_path).read_text(encoding="utf-8")
        _, after_api = text.split(api_header, 1)
        api_block, engine_block = after_api.split(engine_header, 1)
        assert "ENGINE_STALE_AFTER_SECONDS: ${ENGINE_STALE_AFTER_SECONDS-30.0}" in api_block, rel_path
        for expected in (
            "MAX_LOG_LINE_BYTES: ${MAX_LOG_LINE_BYTES-262144}",
            "PARSE_FAILURE_LOG_INTERVAL_SECONDS: ${PARSE_FAILURE_LOG_INTERVAL_SECONDS-60.0}",
            "ENGINE_HEARTBEAT_INTERVAL_SECONDS: ${ENGINE_HEARTBEAT_INTERVAL_SECONDS-5.0}",
            "LOG_TAIL_REPLAY_MAX_AGE_SECONDS: ${LOG_TAIL_REPLAY_MAX_AGE_SECONDS-900.0}",
            "LOG_LEVEL: ${LOG_LEVEL-INFO}",
        ):
            assert expected in engine_block, f"{rel_path} security_engine missing {expected}"


def test_parse_failure_sample_and_logs_redact_query_strings_and_credentials(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PARSE_FAILURE_LOG_INTERVAL_SECONDS", "0.001")
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    bad_lines = [
        'bad "GET /login?user=alice&token=QS_TOK_999&password=QS_PW_999 HTTP/1.1"\n',
        "bad Authorization: Bearer JWT_SECRET_PAYLOAD_12345 extra\n",
        "bad Authorization: Basic BASIC_CREDS_67890 extra\n",
        "bad standalone Bearer STANDALONE_BEARER_888 extra\n",
        "bad Cookie: session_id=SESS_SECRET_111; auth=COOKIE_SECRET_222\n",
        'bad password=PW_VAL_1 passwd=PW_VAL_2 pwd=PW_VAL_3 api_key=AK_VAL_4 apikey=AK_VAL_5 secret="SEC VAL 6" token=TOK_VAL_7\n',
        'bad {"token": "JSON_TOK_333", "password": "JSON PW 444"}\n',
    ]
    secrets = [
        "QS_TOK_999",
        "QS_PW_999",
        "JWT_SECRET_PAYLOAD_12345",
        "BASIC_CREDS_67890",
        "STANDALONE_BEARER_888",
        "SESS_SECRET_111",
        "COOKIE_SECRET_222",
        "PW_VAL_1",
        "PW_VAL_2",
        "PW_VAL_3",
        "AK_VAL_4",
        "AK_VAL_5",
        "SEC VAL 6",
        "TOK_VAL_7",
        "JSON_TOK_333",
        "JSON PW 444",
    ]

    samples: list[str] = []
    mono = [100.0]
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        mono[0] += 1.0
        if step["n"] <= len(bad_lines):
            if step["n"] > 1 and svc.last_parse_failure_sample is not None:
                samples.append(svc.last_parse_failure_sample)
            with log.open("a", encoding="utf-8") as fh:
                fh.write(bad_lines[step["n"] - 1])
        else:
            if svc.last_parse_failure_sample is not None:
                samples.append(svc.last_parse_failure_sample)
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono[0]),
        patch("src.security_engine.service.time.sleep", fake_sleep),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    out = capsys.readouterr().out
    assert len(samples) == len(bad_lines)
    assert "?[redacted]" in samples[0]
    for sample in samples:
        assert len(sample) <= 200
        assert "[redacted]" in sample
        for secret in secrets:
            assert secret not in sample
    for secret in secrets:
        assert secret not in out


# --- Regression tests for T-012 re-review round 1 findings (#4-#9) ---


def test_non_transient_db_error_preserves_offset_skips_heartbeats_and_exits_while_data_error_advances(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "5")
    log = tmp_path / "access.log"
    good_line = _nginx_line(endpoint="/before-priv-err")
    blocked_line = _nginx_line(endpoint="/priv-denied")
    log.write_text("", encoding="utf-8")

    # Part A: InsufficientPrivilege must seek back, never advance offset past failed line,
    # skip heartbeats while failing, and exit at MAX_CONSECUTIVE_FAILURES.
    engine = _make_engine(saved_state=None)
    blocked_attempts = {"n": 0}
    mono = [100.0]

    def fail_on_blocked(event):
        if event.endpoint == "/priv-denied":
            blocked_attempts["n"] += 1
            mono[0] += 10.0  # exceeds 5s heartbeat interval on every retry
            raise psycopg.errors.InsufficientPrivilege("permission denied for table events")
        return []

    engine.process_event.side_effect = fail_on_blocked
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)

    heartbeats_after_priv_error: list[object] = []
    original_save = engine.repository.save_tail_state

    def track_save(*args, **kwargs):
        if blocked_attempts["n"] > 0 and kwargs.get("last_heartbeat_at") is not None:
            heartbeats_after_priv_error.append(kwargs["last_heartbeat_at"])
        return original_save(*args, **kwargs)

    engine.repository.save_tail_state = MagicMock(side_effect=track_save)
    sleeps = {"n": 0}

    def fake_sleep(_):
        sleeps["n"] += 1
        if sleeps["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(good_line + blocked_line)
        elif sleeps["n"] >= 3:
            pytest.fail("InsufficientPrivilege did not retry and exit at MAX_CONSECUTIVE_FAILURES")

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono[0]),
        patch("src.security_engine.service.time.sleep", fake_sleep),
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        svc.run_forever(str(log))

    good_end = len(good_line.encode("utf-8"))
    assert blocked_attempts["n"] == LogMonitorService.MAX_CONSECUTIVE_FAILURES
    assert svc.rejected_line_count == 0
    assert heartbeats_after_priv_error == []
    saved_offsets = [
        call.kwargs["byte_offset"]
        for call in engine.repository.save_tail_state.call_args_list
        if call.kwargs.get("byte_offset") is not None
    ]
    assert saved_offsets
    assert max(saved_offsets) <= good_end

    # Part B: psycopg.DataError rejects bad records and advances offset without exiting even past 20 lines.
    log2 = tmp_path / "access2.log"
    log2.write_text("", encoding="utf-8")
    bad_count = LogMonitorService.MAX_CONSECUTIVE_FAILURES + 5
    engine2 = _make_engine(saved_state=None)
    seen2: list[str] = []

    def fail_data_error(event):
        seen2.append(event.endpoint)
        if event.endpoint == "/bad-data":
            raise psycopg.DataError("invalid input syntax for type inet")
        return []

    engine2.process_event.side_effect = fail_data_error
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    step2 = {"n": 0}

    def fake_sleep2(_):
        step2["n"] += 1
        if step2["n"] == 1:
            with log2.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/bad-data") * bad_count + _nginx_line(endpoint="/after-data-errors"))
        else:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep2), pytest.raises(KeyboardInterrupt):
        svc2.run_forever(str(log2))

    assert svc2.rejected_line_count == bad_count
    assert seen2[-1] == "/after-data-errors"
    assert engine2.repository.save_tail_state.call_args_list[-1].kwargs["byte_offset"] == log2.stat().st_size


def test_stale_on_retry_after_detector_evaluation_skips_alerts_and_reputation(tmp_path, make_http_event):
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    repo = MagicMock()
    repo.get_tail_state.return_value = None
    repo.insert_event.return_value = 42

    now_box = [FIXED_NOW]
    tx_calls = {"n": 0}

    @contextmanager
    def fail_then_advance_clock(_ip):
        tx_calls["n"] += 1
        if tx_calls["n"] == 1:
            # Retry happens 2s later: event age crosses from 899s to 901s (> 900s default).
            now_box[0] = FIXED_NOW + timedelta(seconds=2)
            raise psycopg.OperationalError("transient db error after detector eval")
        yield MagicMock()

    repo.ip_transaction = fail_then_advance_clock
    enforcement = MagicMock()
    engine = SecurityEngine(repository=repo, enforcement_service=enforcement)

    alert = MagicMock(ip="203.0.113.10", alert_type="sqli", severity="high", endpoint="/login")
    detector = MagicMock()
    detector.evaluate.return_value = [alert]
    engine.detectors = [detector]

    svc = LogMonitorService(engine=engine, now_fn=lambda: now_box[0])
    event_ts = FIXED_NOW - timedelta(seconds=899)
    fed = {"done": False}
    sleeps = {"n": 0}

    def fake_sleep(_):
        sleeps["n"] += 1
        if not fed["done"]:
            fed["done"] = True
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/login", ts=event_ts))
        elif sleeps["n"] >= 3:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert repo.insert_event.call_count == 1
    assert detector.evaluate.call_count == 1
    repo.insert_alert.assert_not_called()
    enforcement.recalculate_ip_reputation.assert_not_called()
    enforcement.sync_blocklist.assert_not_called()
    assert svc.rejected_line_count == 0

    # If a prior IP already committed before retry turned stale, sync_blocklist() still runs
    # while remaining uncommitted alerts are cleared.
    repo2 = MagicMock()
    enforcement2 = MagicMock()
    engine2 = SecurityEngine(repository=repo2, enforcement_service=enforcement2)
    checkpoint = {
        "event_id": 7,
        "alerts": [alert],
        "remaining_alerts_by_ip": {"203.0.113.99": [alert]},
        "needs_blocklist_sync": True,
    }
    result = engine2.process_event(make_http_event(), enforce=False, checkpoint=checkpoint)
    assert result == []
    assert checkpoint["remaining_alerts_by_ip"] == {}
    assert checkpoint["needs_blocklist_sync"] is False
    repo2.insert_alert.assert_not_called()
    enforcement2.recalculate_ip_reputation.assert_not_called()
    enforcement2.sync_blocklist.assert_called_once()


def test_split_oversized_line_restart_resumes_at_line_start_and_discards_forged_continuation(tmp_path, monkeypatch):
    monkeypatch.setenv("MAX_LOG_LINE_BYTES", "128")
    monkeypatch.setenv("ENGINE_HEARTBEAT_INTERVAL_SECONDS", "5")
    log = tmp_path / "access.log"
    log.write_bytes(b"")

    good_before = _nginx_line(endpoint="/before-oversized").encode("utf-8")
    oversized_prefix = b"X" * 200  # no newline yet

    # Instance 1: reads good_before and unterminated oversized prefix, ticks heartbeat, then exits.
    engine1 = _make_engine(saved_state=None)
    svc1 = LogMonitorService(engine=engine1, now_fn=lambda: FIXED_NOW)
    mono = [100.0]
    step1 = {"n": 0}

    def fake_sleep1(_):
        step1["n"] += 1
        mono[0] += 10.0  # trigger heartbeat while discarding oversized line
        if step1["n"] == 1:
            with log.open("ab") as fh:
                fh.write(good_before + oversized_prefix)
        elif step1["n"] >= 3:
            raise KeyboardInterrupt

    with (
        patch("src.security_engine.service.time.monotonic", side_effect=lambda: mono[0]),
        patch("src.security_engine.service.time.sleep", fake_sleep1),
        pytest.raises(KeyboardInterrupt),
    ):
        svc1.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine1.process_event.call_args_list] == ["/before-oversized"]
    saved_offsets = [
        c.kwargs["byte_offset"]
        for c in engine1.repository.save_tail_state.call_args_list
        if c.kwargs.get("byte_offset") is not None
    ]
    assert saved_offsets
    assert max(saved_offsets) == len(good_before)
    last_saved = engine1.repository.save_tail_state.call_args_list[-1].kwargs
    assert last_saved["byte_offset"] == len(good_before)

    # Continuation arrives with a forged valid log line before '\n', followed by a real line.
    with log.open("ab") as fh:
        fh.write(_nginx_line(endpoint="/forged-continuation").encode("utf-8"))
        fh.write(_nginx_line(endpoint="/real-after-restart").encode("utf-8"))

    # Instance 2: restarts from persisted state -> must resume at line_start and discard forged continuation.
    saved_state = {
        "device": last_saved["device"],
        "inode": last_saved["inode"],
        "byte_offset": last_saved["byte_offset"],
    }
    engine2 = _make_engine(saved_state=saved_state)
    svc2 = LogMonitorService(engine=engine2, now_fn=lambda: FIXED_NOW)
    with (
        patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        svc2.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine2.process_event.call_args_list] == ["/real-after-restart"]
    assert engine2.repository.save_tail_state.call_args_list[-1].kwargs["byte_offset"] == log.stat().st_size


def test_rotation_drain_skips_heartbeat_when_replacement_disappears(tmp_path):
    log = tmp_path / "access.log"
    rotated = tmp_path / "access.log.1"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)

    def unlink_replacement_during_drain(event):
        if event.endpoint == "/late-during-drain" and log.exists():
            log.unlink()
        return []

    engine.process_event.side_effect = unlink_replacement_during_drain
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    orig_drain = svc._drain_stream

    def drain_with_late_line(stream, dev, ino):
        with rotated.open("a", encoding="utf-8") as fh:
            fh.write(_nginx_line(endpoint="/late-during-drain"))
        return orig_drain(stream, dev, ino)

    svc._drain_stream = drain_with_late_line
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            log.rename(rotated)
            # Create replacement so path_status == "rotated"; drain will unlink it mid-drain.
            log.write_text("", encoding="utf-8")
            engine.repository.save_tail_state.reset_mock()
        elif step["n"] >= 3:
            raise KeyboardInterrupt

    with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
        svc.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/late-during-drain"]
    assert engine.repository.save_tail_state.call_count >= 1
    for call in engine.repository.save_tail_state.call_args_list:
        assert call.kwargs.get("last_heartbeat_at") is None


def test_sanitize_sample_redacts_nginx_hex_escaped_quoted_secrets():
    cases = [
        (r"bad password=\x22my secret pass\x22 ok=1", "bad password=[redacted] ok=1"),
        (r"bad password=\x27single secret pass\x27 ok=2", "bad password=[redacted] ok=2"),
        (r"bad \"password\"\x22:\x22top secret\x22 ok=3", r"bad \"password\"\x22:[redacted] ok=3"),
        (r"bad \x22password\x22:\x22json escaped secret\x22 ok=4", r"bad \x22password\x22:[redacted] ok=4"),
        (r"bad \x22token\x22=\x22spaced tok value\x22 ok=5", r"bad \x22token\x22=[redacted] ok=5"),
        (r"bad password=\x22unterminated secret value", "bad password=[redacted]"),
    ]
    for raw, expected in cases:
        assert LogMonitorService._sanitize_sample(raw) == expected


def test_info_level_skips_preview_line(tmp_path, monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    engine = _make_engine(saved_state=None)
    svc = LogMonitorService(engine=engine, now_fn=lambda: FIXED_NOW)
    step = {"n": 0}

    def fake_sleep(_):
        step["n"] += 1
        if step["n"] == 1:
            with log.open("a", encoding="utf-8") as fh:
                fh.write(_nginx_line(endpoint="/info-no-preview"))
        else:
            raise KeyboardInterrupt

    with (
        patch.object(LogMonitorService, "_preview_line", side_effect=AssertionError("must not run at INFO")),
        patch("src.security_engine.service.time.sleep", fake_sleep),
        pytest.raises(KeyboardInterrupt),
    ):
        svc.run_forever(str(log))

    assert [c.args[0].endpoint for c in engine.process_event.call_args_list] == ["/info-no-preview"]


def test_sanitize_sample_linear_time_on_repeated_keywords():
    # Repeated keyword adversarial input must run in linear time (<50ms of CPU, so a busy machine can't fail it) both at default cap and uncapped.
    payload = "password" * 8000
    t0 = time.process_time()
    sample = LogMonitorService._sanitize_sample(payload)
    elapsed_default = time.process_time() - t0
    assert len(sample) <= LogMonitorService.MAX_LOG_LINE_PREVIEW_LENGTH
    assert elapsed_default < 0.05, f"_sanitize_sample took {elapsed_default:.3f}s"

    t1 = time.process_time()
    sample_large = LogMonitorService._sanitize_sample(payload, max_len=100000)
    elapsed_large = time.process_time() - t1
    assert len(sample_large) == len(payload)
    assert elapsed_large < 0.05, f"_sanitize_sample(max_len=100000) took {elapsed_large:.3f}s"
