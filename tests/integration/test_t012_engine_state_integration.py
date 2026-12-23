from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from src.security_engine.enforcement_service import EnforcementService
from src.security_engine.engine import SecurityEngine
from src.security_engine.service import LogMonitorService


def test_ensure_schema_creates_engine_state_and_ping_succeeds(pg_repo):
    # Re-running ensure_schema must be idempotent under the advisory lock.
    pg_repo.ensure_schema()
    assert pg_repo.ping() is True

    with pg_repo.connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = current_schema() AND table_name = 'engine_state'
                """
            )
            columns = {row["column_name"] for row in cur.fetchall()}

    assert {
        "log_path",
        "device",
        "inode",
        "byte_offset",
        "last_heartbeat_at",
        "last_line_at",
        "parse_failure_count",
        "last_parse_failure_at",
        "last_parse_failure_sample",
        "updated_at",
    }.issubset(columns)


def test_engine_state_round_trip_and_readiness_projection(pg_repo):
    t1 = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(seconds=10)
    log_path = "/var/log/nginx/access.log"

    assert pg_repo.get_tail_state(log_path) is None
    assert pg_repo.get_engine_readiness_state() is None

    # Initial save with full tail metadata.
    pg_repo.save_tail_state(
        log_path,
        device=100,
        inode=200,
        byte_offset=4096,
        last_heartbeat_at=t1,
        last_line_at=t1,
        parse_failure_count=3,
        last_parse_failure_at=t1,
        last_parse_failure_sample="bad\\x00line",
    )
    row = pg_repo.get_tail_state(log_path)
    assert row is not None
    assert row["device"] == 100
    assert row["inode"] == 200
    assert row["byte_offset"] == 4096
    assert row["last_heartbeat_at"] == t1
    assert row["last_line_at"] == t1
    assert row["parse_failure_count"] == 3
    assert row["last_parse_failure_sample"] == "bad\\x00line"

    # Heartbeat-only save (device/inode/byte_offset omitted) preserves existing file position and counter.
    pg_repo.save_tail_state(log_path, last_heartbeat_at=t2, parse_failure_count=0)
    row2 = pg_repo.get_tail_state(log_path)
    assert row2["device"] == 100
    assert row2["inode"] == 200
    assert row2["byte_offset"] == 4096
    assert row2["last_heartbeat_at"] == t2
    assert row2["parse_failure_count"] == 3
    assert row2["last_parse_failure_sample"] == "bad\\x00line"

    # Explicit reset to byte_offset=0 on new inode overwrites offset cleanly.
    pg_repo.save_tail_state(log_path, device=100, inode=201, byte_offset=0, parse_failure_count=4)
    row3 = pg_repo.get_tail_state(log_path)
    assert row3["inode"] == 201
    assert row3["byte_offset"] == 0
    assert row3["parse_failure_count"] == 4

    # Readiness projection must omit log_path and last_parse_failure_sample.
    readiness = pg_repo.get_engine_readiness_state()
    assert readiness is not None
    assert set(readiness.keys()) == {"last_heartbeat_at", "last_line_at", "parse_failure_count"}
    assert readiness["last_heartbeat_at"] == t2
    assert readiness["parse_failure_count"] == 4

    # When multiple paths exist, default readiness returns the most recent heartbeat.
    t3 = t2 + timedelta(seconds=5)
    pg_repo.save_tail_state("/var/log/nginx/other.log", last_heartbeat_at=t3, parse_failure_count=1)
    latest = pg_repo.get_engine_readiness_state()
    assert latest["last_heartbeat_at"] == t3
    assert latest["parse_failure_count"] == 1
    specific = pg_repo.get_engine_readiness_state(log_path)
    assert specific["last_heartbeat_at"] == t2
    assert specific["parse_failure_count"] == 4


def test_tail_service_resumes_offset_and_skips_stale_enforcement_on_real_postgres(pg_repo, blocklist_manager, tmp_path):
    now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
    stale_ts = (now - timedelta(seconds=1200)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    fresh_ts = (now - timedelta(seconds=5)).strftime("%d/%b/%Y:%H:%M:%S +0000")

    sqli_stale = f'198.51.100.20 - - [{stale_ts}] "GET /search?q=1+OR+1=1 HTTP/1.1" 200 42 "-" "pytest"\n'
    sqli_fresh = f'198.51.100.21 - - [{fresh_ts}] "GET /search?q=1+OR+1=1 HTTP/1.1" 200 42 "-" "pytest"\n'
    benign_after_restart = f'198.51.100.22 - - [{fresh_ts}] "GET /ok HTTP/1.1" 200 42 "-" "pytest"\n'

    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    # Prevent run_forever's finally from closing pg_repo's shared pool before assertions.
    original_close = pg_repo.close
    pg_repo.close = lambda: None
    try:
        enforcement = EnforcementService(repository=pg_repo, blocklist_manager=blocklist_manager)
        engine = SecurityEngine(repository=pg_repo, enforcement_service=enforcement)
        svc1 = LogMonitorService(engine=engine, now_fn=lambda: now)

        step = {"n": 0}

        def fake_sleep_1(_):
            step["n"] += 1
            if step["n"] == 1:
                with log.open("a", encoding="utf-8") as fh:
                    fh.write(sqli_stale + sqli_fresh)
            else:
                raise KeyboardInterrupt

        with patch("src.security_engine.service.time.sleep", fake_sleep_1), pytest.raises(KeyboardInterrupt):
            svc1.run_forever(str(log))

        # Both events persisted; stale SQLi produced NO alert/reputation, fresh SQLi DID.
        alerts = pg_repo.list_alerts(limit=50)
        assert {a["ip"] for a in alerts} == {"198.51.100.21"}
        assert pg_repo.get_ip_reputation("198.51.100.20") is None
        assert pg_repo.get_ip_reputation("198.51.100.21") is not None

        # Append a third line while offline; a restarted service resumes from persisted offset.
        with log.open("a", encoding="utf-8") as fh:
            fh.write(benign_after_restart)

        svc2 = LogMonitorService(engine=engine, now_fn=lambda: now)
        with (
            patch("src.security_engine.service.time.sleep", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            svc2.run_forever(str(log))

        with pg_repo.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT host(ip) AS ip, endpoint FROM events ORDER BY id ASC")
                events = cur.fetchall()
        assert [(e["ip"], e["endpoint"]) for e in events] == [
            ("198.51.100.20", "/search"),
            ("198.51.100.21", "/search"),
            ("198.51.100.22", "/ok"),
        ]
    finally:
        pg_repo.close = original_close


def test_partial_commit_retry_safety_on_real_postgres(pg_repo, blocklist_manager, tmp_path):
    from contextlib import contextmanager

    import psycopg

    from src.security_engine.detectors.brute_force import BruteForceDetector

    now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
    ts = (now - timedelta(seconds=2)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    fail_login = f'198.51.100.77 - - [{ts}] "POST /login HTTP/1.1" 401 42 "-" "pytest"\n'

    log = tmp_path / "access.log"
    log.write_text("", encoding="utf-8")

    original_close = pg_repo.close
    original_ip_tx = pg_repo.ip_transaction
    pg_repo.close = lambda: None
    tx_attempts = {"n": 0}

    @contextmanager
    def flaky_ip_tx(ip: str):
        tx_attempts["n"] += 1
        if tx_attempts["n"] == 1:
            raise psycopg.OperationalError("simulated transient failure inside ip_transaction")
        with original_ip_tx(ip) as conn:
            yield conn

    pg_repo.ip_transaction = flaky_ip_tx
    try:
        enforcement = EnforcementService(repository=pg_repo, blocklist_manager=blocklist_manager)
        engine = SecurityEngine(repository=pg_repo, enforcement_service=enforcement)
        engine.detectors = [BruteForceDetector(login_paths="/login", threshold=2, window_seconds=300)]
        svc = LogMonitorService(engine=engine, now_fn=lambda: now)

        sleeps: list[float] = []
        fed = {"done": False}

        def fake_sleep(delay):
            sleeps.append(delay)
            if not fed["done"]:
                fed["done"] = True
                with log.open("a", encoding="utf-8") as fh:
                    fh.write(fail_login + fail_login)
            elif tx_attempts["n"] >= 2 or len(sleeps) >= 10:
                raise KeyboardInterrupt

        with patch("src.security_engine.service.time.sleep", fake_sleep), pytest.raises(KeyboardInterrupt):
            svc.run_forever(str(log))

        with pg_repo.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS c FROM events WHERE host(ip) = '198.51.100.77'")
                event_count = cur.fetchone()["c"]
        alerts = pg_repo.list_alerts(limit=50)
        assert event_count == 2
        assert len(alerts) == 1
        assert alerts[0]["type"] == "brute_force"
        assert pg_repo.get_ip_reputation("198.51.100.77") is not None
    finally:
        pg_repo.ip_transaction = original_ip_tx
        pg_repo.close = original_close
