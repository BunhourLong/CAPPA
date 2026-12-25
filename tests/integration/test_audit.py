"""T-010: every analyst change is attributable, evidence is archived, audit tables are append-only."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

from src.core.http_models import DetectionAlert
from src.security_engine.enforcement import ReputationConfig
from src.security_engine.enforcement_service import EnforcementService
from src.security_engine.repository import SecurityRepository

NOW = datetime.now(timezone.utc)
ADMIN = "audit_admin"
INIT_SQL = Path(__file__).parents[2] / "docker" / "postgres" / "init.sql"


def _alert(pg_repo, ip: str, **overrides) -> int:
    fields = {"ip": ip, "endpoint": "/search", "alert_type": "payload_sqli", "severity": "high"}
    return pg_repo.insert_alert(DetectionAlert(timestamp=NOW, message="x", **{**fields, **overrides}))


def _rows(pg_repo, query: str, *params) -> list[dict]:
    with pg_repo.connection() as conn:
        return conn.execute(query, params).fetchall()


def _audit_rows(pg_repo) -> list[tuple]:
    # SELECT * so that a missing column fails the assertion, not the query.
    return [
        (r["actor"], r["action"], r["target"], r.get("outcome"), r.get("detail"))
        for r in _rows(pg_repo, "SELECT * FROM audit_logs ORDER BY id")
    ]


@pytest.fixture
def service(pg_repo, blocklist_manager, monkeypatch) -> EnforcementService:
    from src.api import main

    svc = EnforcementService(pg_repo, blocklist_manager, ReputationConfig(enforcement_mode="enforce"))
    monkeypatch.setattr(main, "repository", pg_repo)
    monkeypatch.setattr(main, "enforcement_service", svc)
    return svc


@pytest.fixture
def admin_api(api_client, service, pg_repo):
    from src.api import main
    from src.api.auth import create_session_cookie

    user = pg_repo.create_user(ADMIN, "unused", "admin") or pg_repo.get_user_by_username(ADMIN)
    api_client.cookies.set("siem_session", create_session_cookie(user["id"], main.SESSION_SECRET))
    return api_client


def test_status_change_writes_one_audit_row(admin_api, pg_repo):
    alert_id = _alert(pg_repo, "198.51.100.10")

    assert admin_api.post(f"/api/alerts/{alert_id}/status", json={"status": "safe"}).status_code == 200

    assert _audit_rows(pg_repo) == [(ADMIN, "alert_status", f"alert:{alert_id}", "success", "unresolved->safe")]


def _transition_actors(pg_repo, ip: str) -> list[str | None]:
    rows = _rows(pg_repo, "SELECT * FROM ip_reputation_transitions WHERE ip = %s ORDER BY id", ip)
    return [r.get("actor") for r in rows]


def _state(pg_repo, ip: str) -> tuple:
    return pg_repo.get_ip_reputation(ip), len(_transition_actors(pg_repo, ip))


def _held_ip(service, pg_repo, ip: str) -> int:
    """An IP blocked by an unresolved critical alert."""
    alert_id = _alert(pg_repo, ip)
    assert service.sync_ip_and_blocklist(ip)["alert_hold_active"]
    return alert_id


def _denied(service) -> str:
    return service.blocklist_manager.blocklist_path.read_text(encoding="utf-8")


CONTROLS = [
    "manual_block",
    "manual_unblock",
    "force_unblock",
    "trust",
    "whitelist",
    "clear_trust",
    "unwhitelist",
    "suppress_auto_block",
    "clear_override",
]


def _send(api, kind: str, ip: str):
    if kind == "block":
        return api.post("/api/blocked-ips", json={"ip": ip})
    if kind == "legacy_block":
        return api.post("/block-ip", json={"ip": ip})
    if kind == "unblock":
        return api.delete(f"/api/blocked-ips/{ip}")
    return api.post("/api/ip-controls", json={"ip": ip, "action": kind})


ACTIONS = {"block": "block_ip", "legacy_block": "block_ip", "unblock": "unblock_ip"}


@pytest.mark.parametrize("kind", ["block", "legacy_block", "unblock", *CONTROLS])
def test_each_control_writes_one_success_row_and_names_the_actor(admin_api, pg_repo, kind):
    ip = "198.51.100.11"

    assert _send(admin_api, kind, ip).status_code == 200

    action = ACTIONS.get(kind, f"ip_control:{kind}")
    assert _audit_rows(pg_repo) == [(ADMIN, action, ip, "success", None)]
    assert _transition_actors(pg_repo, ip) == [ADMIN]


def test_patch_status_route_is_audited_and_names_the_actor(admin_api, pg_repo):
    ip = "198.51.100.12"
    alert_id = _alert(pg_repo, ip)

    assert admin_api.patch(f"/alerts/{alert_id}", json={"status": "malicious"}).status_code == 200

    assert _audit_rows(pg_repo) == [(ADMIN, "alert_status", f"alert:{alert_id}", "success", "unresolved->malicious")]
    assert _transition_actors(pg_repo, ip) == [ADMIN]


def test_automated_transitions_have_no_actor(service, pg_repo):
    ip = "198.51.100.13"
    _held_ip(service, pg_repo, ip)

    service.refresh_known_ip_states(manual_or_auto="auto")

    assert _transition_actors(pg_repo, ip) == [None]
    assert not _audit_rows(pg_repo)


@pytest.mark.parametrize(
    ("kind", "status", "action"),
    [("unblock", 409, "unblock_ip"), ("manual_unblock", 422, "ip_control:manual_unblock")],
)
def test_held_unblock_is_one_failure_row_and_no_state_change(admin_api, service, pg_repo, kind, status, action):
    ip = "198.51.100.14"
    _held_ip(service, pg_repo, ip)
    before = _state(pg_repo, ip)

    response = _send(admin_api, kind, ip)

    assert response.status_code == status
    assert _audit_rows(pg_repo) == [(ADMIN, action, ip, "failure", response.json()["detail"])]
    assert _state(pg_repo, ip) == before


@pytest.mark.parametrize(
    ("kind", "action"),
    [("block", "block_ip"), ("legacy_block", "block_ip"), ("manual_block", "ip_control:manual_block")],
)
def test_protected_block_is_one_failure_row_and_no_state_change(admin_api, pg_repo, kind, action):
    ip = "127.0.0.8"

    assert _send(admin_api, kind, ip).status_code == 409

    assert _audit_rows(pg_repo) == [(ADMIN, action, ip, "failure", "protected_range")]
    assert _state(pg_repo, ip) == (None, 0)


def test_missing_alert_is_one_failure_row(admin_api, pg_repo):
    assert admin_api.post("/api/alerts/999/status", json={"status": "safe"}).status_code == 404

    assert _audit_rows(pg_repo) == [(ADMIN, "alert_status", "alert:999", "failure", "not_found")]


@pytest.mark.parametrize("error", [RuntimeError("secret-payload"), ValueError("secret-payload")])
def test_unexpected_error_records_only_the_exception_type(service, pg_repo, monkeypatch, error):
    def _fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(pg_repo, "upsert_ip_reputation", _fail)

    with pytest.raises(type(error)):
        service.trust_ip("198.51.100.15", audit={"actor": ADMIN, "action": "ip_control:trust", "source_ip": None})

    assert _audit_rows(pg_repo) == [(ADMIN, "ip_control:trust", "198.51.100.15", "failure", type(error).__name__)]


@pytest.mark.parametrize("kind", ["block", "unblock", "trust", "status"])
def test_action_rolls_back_when_the_success_row_cannot_be_written(admin_api, pg_repo, monkeypatch, kind):
    ip = "198.51.100.16"
    alert_id = _alert(pg_repo, ip)
    insert = pg_repo.insert_audit_event

    def _fail_success(conn, **fields):
        if fields.get("outcome") == "success":
            raise RuntimeError("disk full")
        insert(conn, **fields)

    monkeypatch.setattr(pg_repo, "insert_audit_event", _fail_success)

    with pytest.raises(RuntimeError):
        if kind == "status":
            admin_api.post(f"/api/alerts/{alert_id}/status", json={"status": "safe"})
        else:
            _send(admin_api, kind, ip)

    assert _state(pg_repo, ip) == (None, 0)
    assert pg_repo.get_alert(alert_id)["status"] == "unresolved"
    assert [row[3:] for row in _audit_rows(pg_repo)] == [("failure", "RuntimeError")]


def test_unwritable_failure_row_is_logged_and_keeps_the_original_error(
    admin_api, service, pg_repo, monkeypatch, capsys
):
    ip = "198.51.100.17"
    _held_ip(service, pg_repo, ip)

    def _fail(conn, **fields):
        raise OSError("secret-payload")

    monkeypatch.setattr(pg_repo, "insert_audit_event", _fail)

    assert _send(admin_api, "unblock", ip).status_code == 409

    err = capsys.readouterr().err
    assert "OSError" in err and "secret-payload" not in err


@pytest.mark.parametrize("kind", ["block", "unblock", "trust", "status", "archive"])
def test_blocklist_sync_failure_after_commit_keeps_one_success_row(admin_api, service, pg_repo, kind):
    ip = "198.51.100.18"
    alert_id = _alert(pg_repo, ip)
    service.blocklist_manager.blocklist_path.mkdir()

    with pytest.raises(IsADirectoryError):
        if kind == "status":
            admin_api.post(f"/api/alerts/{alert_id}/status", json={"status": "safe"})
        elif kind == "archive":
            admin_api.delete("/api/alerts")
        else:
            _send(admin_api, kind, ip)

    assert [row[3] for row in _audit_rows(pg_repo)] == ["success"]


@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("delete", "/api/blocked-ips/not-an-ip", None, 422),
        ("delete", "/api/blocked-ips/fe80::1%25eth0", None, 422),
        ("post", "/api/ip-controls", {"ip": "not-an-ip", "action": "trust"}, 422),
        ("post", "/api/ip-controls", {"ip": "fe80::1%eth0", "action": "manual_unblock"}, 422),
        ("post", "/api/ip-controls", {"ip": "198.51.100.19", "action": "nope"}, 422),
        ("post", "/api/alerts/1/status", {"status": "nope"}, 422),
    ],
)
def test_rejected_input_writes_no_row(admin_api, pg_repo, method, path, body, status):
    response = admin_api.request(method.upper(), path, json=body)

    assert response.status_code == status
    assert not _audit_rows(pg_repo)


def test_unauthenticated_and_forbidden_requests_write_no_row(api_client, service, pg_repo):
    from src.api import main
    from src.api.auth import create_session_cookie

    api_client.cookies.clear()
    assert api_client.delete("/api/alerts").status_code == 401
    reader = pg_repo.create_user("audit_reader", "unused") or pg_repo.get_user_by_username("audit_reader")
    api_client.cookies.set("siem_session", create_session_cookie(reader["id"], main.SESSION_SECRET))
    assert api_client.delete("/api/alerts").status_code == 403

    assert not _audit_rows(pg_repo)


def test_log_audit_event_does_not_raise_but_reports_the_type(pg_repo, monkeypatch, capsys):
    def _fail(conn, **fields):
        raise OSError("secret-payload")

    monkeypatch.setattr(pg_repo, "insert_audit_event", _fail)

    pg_repo.log_audit_event("alice", "login_success", None, None)

    err = capsys.readouterr().err
    assert "OSError" in err and "secret-payload" not in err


def test_old_status_is_read_under_the_ip_lock(admin_api, pg_repo, pg_url):
    ip = "198.51.100.20"
    alert_id = _alert(pg_repo, ip)

    # Pool first: the gate must release its lock before the pool waits for its threads.
    with ThreadPoolExecutor(1) as pool, psycopg.connect(pg_url) as gate:
        _lock_ip(gate, ip)
        change = pool.submit(admin_api.post, f"/api/alerts/{alert_id}/status", json={"status": "safe"})
        _wait_for_lock_waiters(pg_url, 1)
        gate.execute("UPDATE alerts SET status = 'malicious' WHERE id = %s", (alert_id,))
        gate.commit()
        assert change.result(timeout=10).status_code == 200

    assert _audit_rows(pg_repo)[0][4] == "malicious->safe"


def _lock_ip(conn, ip: str) -> None:
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(host(%s::inet), 0))", (ip,))


def _wait_for_lock_waiters(pg_url: str, n: int) -> None:
    with psycopg.connect(pg_url, autocommit=True) as observer:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waiting = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
            ).fetchone()[0]
            if waiting >= n:
                return
            time.sleep(0.02)
    pytest.fail(f"not all {n} requests arrived at the lock")


@pytest.mark.parametrize("first", ["status", "archive"])
def test_archive_racing_a_status_change_does_not_deadlock(admin_api, pg_repo, pg_url, first):
    for round_idx in range(5):
        ip = f"198.51.101.{round_idx + 1}"
        alert_id = _alert(pg_repo, ip)
        calls = {
            "status": partial(admin_api.post, f"/api/alerts/{alert_id}/status", json={"status": "safe"}),
            "archive": partial(admin_api.delete, "/api/alerts"),
        }
        order = [first, "archive" if first == "status" else "status"]

        # Queue both on the IP lock in a known order, then release.
        with ThreadPoolExecutor(2) as pool, psycopg.connect(pg_url) as gate:
            _lock_ip(gate, ip)
            futures = {}
            for position, name in enumerate(order, start=1):
                futures[name] = pool.submit(calls[name])
                _wait_for_lock_waiters(pg_url, position)
            gate.commit()
            results = {name: future.result(timeout=20) for name, future in futures.items()}

        assert results["archive"].json() == {"deleted": 1}
        assert results["status"].status_code == (200 if first == "status" else 404)
        [row] = _rows(pg_repo, "SELECT status, archived_at FROM alerts WHERE id = %s", alert_id)
        assert row["status"] == ("safe" if first == "status" else "unresolved")
        assert row["archived_at"] is not None
        outcomes = _rows(pg_repo, "SELECT action, outcome FROM audit_logs ORDER BY id DESC LIMIT 2")
        assert {(r["action"], r["outcome"]) for r in outcomes} == {
            ("archive_alerts", "success"),
            ("alert_status", "success" if first == "status" else "failure"),
        }


def test_second_archive_of_the_same_alerts_adds_no_transition(admin_api, pg_repo, pg_url):
    ip = "198.51.100.42"
    _alert(pg_repo, ip)

    # Both take their snapshot, then queue on the IP lock.
    with ThreadPoolExecutor(2) as pool, psycopg.connect(pg_url) as gate:
        _lock_ip(gate, ip)
        futures = []
        for position in (1, 2):
            futures.append(pool.submit(admin_api.delete, "/api/alerts"))
            _wait_for_lock_waiters(pg_url, position)
        gate.commit()
        deleted = [future.result(timeout=20).json()["deleted"] for future in futures]

    assert sorted(deleted) == [0, 1]
    triggers = _rows(pg_repo, "SELECT trigger_reason FROM ip_reputation_transitions")
    assert triggers == [{"trigger_reason": "alerts_archived"}]
    assert [row[1:4] for row in _audit_rows(pg_repo)] == [("archive_alerts", "alerts", "success")] * 2


def test_archiving_leaves_already_archived_alerts_alone(pg_repo):
    ip = "198.51.100.43"
    old = _alert(pg_repo, ip)
    with pg_repo.ip_transaction(ip) as conn:
        pg_repo.archive_alerts_for_ip(ip, old, conn=conn)
    archived_at = "SELECT archived_at FROM alerts WHERE id = %s"
    first = _rows(pg_repo, archived_at, old)
    live = _alert(pg_repo, ip)

    with pg_repo.ip_transaction(ip) as conn:
        assert pg_repo.archive_alerts_for_ip(ip, live, conn=conn) == 1

    assert _rows(pg_repo, archived_at, old) == first


def test_archive_releases_the_hold_keeps_the_rows_and_names_the_admin(admin_api, service, pg_repo):
    ip = "198.51.100.30"
    _held_ip(service, pg_repo, ip)
    _alert(pg_repo, ip)
    assert f"deny {ip};" in _denied(service)

    assert admin_api.delete("/api/alerts").json() == {"deleted": 2}

    assert f"deny {ip};" not in _denied(service)
    record = pg_repo.get_ip_reputation(ip)
    assert (record["current_state"] != "blocked", record["alert_hold_active"], record["total_alert_count"]) == (
        True,
        False,
        0,
    )
    last = _rows(pg_repo, "SELECT * FROM ip_reputation_transitions ORDER BY id DESC LIMIT 1")[0]
    assert (last["actor"], last["trigger_reason"], last["manual_or_auto"]) == (ADMIN, "alerts_archived", "manual")
    assert [r["archived_at"] is not None for r in _rows(pg_repo, "SELECT archived_at FROM alerts")] == [True, True]
    assert _audit_rows(pg_repo) == [(ADMIN, "archive_alerts", "alerts", "success", "2 archived")]
    assert admin_api.delete("/alerts").json() == {"deleted": 0}


def test_archived_alert_cannot_be_changed(admin_api, pg_repo):
    alert_id = _alert(pg_repo, "198.51.100.31")
    assert admin_api.delete("/api/alerts").status_code == 200

    assert admin_api.post(f"/api/alerts/{alert_id}/status", json={"status": "safe"}).status_code == 404

    assert _audit_rows(pg_repo)[-1] == (ADMIN, "alert_status", f"alert:{alert_id}", "failure", "not_found")
    assert pg_repo.update_alert_status(alert_id, "safe") is None
    assert _rows(pg_repo, "SELECT status FROM alerts") == [{"status": "unresolved"}]


def test_archived_alerts_are_gone_from_every_read(service, pg_repo):
    ip = "198.51.100.32"
    alert_id = _alert(pg_repo, ip)
    since = NOW - timedelta(hours=1)
    assert pg_repo.list_ips_needing_refresh(since) == [ip]

    service.archive_all_alerts({"actor": ADMIN, "action": "archive_alerts", "source_ip": None})
    with pg_repo.connection() as conn:
        conn.execute("DELETE FROM ip_reputations")  # leave the alerts branch as the only source
        conn.commit()

    assert pg_repo.list_alerts() == []
    assert pg_repo.list_alert_rows_for_ip(ip) == []
    assert pg_repo.list_alert_rows_for_ip(ip, since=since) == []
    assert pg_repo.list_ips_needing_refresh(since) == []
    assert pg_repo.list_alert_map_rows() == []
    assert pg_repo.get_alert(alert_id) is None
    assert pg_repo.summarize_alerts_for_ip(ip)["total_alert_count"] == 0
    assert pg_repo.get_ip_activity(ip)["last_alert_at"] is None
    assert pg_repo.get_alert_type_counts() == []
    assert pg_repo.get_severity_counts() == []
    assert pg_repo.get_top_ips_by_alert_count() == []
    assert pg_repo.get_alerts_per_hour() == []
    assert pg_repo.get_distinct_alert_types() == []
    assert pg_repo.list_live_alert_ips() == (0, [])
    assert pg_repo.list_known_ips() == [ip]  # archived evidence still makes the IP known


HOLD_QUERY = {
    "hold_types": ["payload_sqli"],
    "hold_severities": ["high"],
    "non_hold_types": ["payload_sqli"],
    "known_severities": ["high", "medium", "low"],
    "default_severity_holds": False,
}


def test_archived_alert_no_longer_holds_beside_a_live_one_of_the_same_kind(service, pg_repo):
    ip = "198.51.100.33"
    cutoff = NOW - timedelta(hours=1)
    pg_repo.insert_alert(
        DetectionAlert(
            ip=ip,
            endpoint="/",
            alert_type="payload_sqli",
            severity="high",
            timestamp=NOW - timedelta(days=2),
            message="old",
        )
    )
    assert pg_repo.list_older_hold_alert_ids(ip, before=cutoff, **HOLD_QUERY)
    service.archive_all_alerts({"actor": ADMIN, "action": "archive_alerts", "source_ip": None})
    _alert(pg_repo, ip)

    assert pg_repo.list_older_hold_alert_ids(ip, before=cutoff, **HOLD_QUERY) == []


def test_every_hold_scan_uses_the_live_alert_index(pg_repo):
    # The recursive scans only pick (severity, type) pairs, so leaving archived rows in them
    # changes no result: it shows only as a scan that cannot use the partial index.
    query, params = pg_repo._older_hold_query("198.51.102.1", before=NOW, **HOLD_QUERY)
    with pg_repo.connection() as conn:
        # Enough rows, older than `before`: otherwise an ANALYZE (autovacuum runs one) can tip
        # a scan to another index.
        conn.execute(
            "INSERT INTO alerts (ip, endpoint, type, severity, message, created_at) "
            "SELECT '198.51.102.0'::inet + n, '/search', 'payload_sqli', 'high', 'x', "
            "%s::timestamptz - n * interval '1 second' FROM generate_series(1, 2000) AS n",
            (NOW,),
        )
        conn.execute("ANALYZE alerts")
        conn.execute("SET LOCAL enable_seqscan = off")
        conn.execute("SET LOCAL enable_bitmapscan = off")
        plan = conn.execute(sql.SQL("EXPLAIN (FORMAT JSON) ") + query, params).fetchone()["QUERY PLAN"]

    def _indexes(node) -> list[str]:
        own = [node["Index Name"]] if "Index Name" in node else []
        return own + [name for child in node.get("Plans", []) for name in _indexes(child)]

    assert _indexes(plan[0]["Plan"]) == ["idx_alerts_hold_active"] * 3


def test_alert_that_lands_mid_archive_stays_live(admin_api, service, pg_repo, monkeypatch):
    first, second = "198.51.100.34", "198.51.100.35"
    _alert(pg_repo, first)
    _alert(pg_repo, second)
    recalculate = service.recalculate_ip_reputation
    late: list[int] = []

    def _land_an_alert(ip, **kwargs):
        if ip == first:
            late.append(_alert(pg_repo, second))
        return recalculate(ip, **kwargs)

    monkeypatch.setattr(service, "recalculate_ip_reputation", _land_an_alert)

    assert admin_api.delete("/api/alerts").json() == {"deleted": 2}

    assert [a["id"] for a in pg_repo.list_alerts()] == late
    assert pg_repo.get_ip_reputation(second)["alert_hold_active"]


@pytest.mark.parametrize("sync_fails_too", [False, True])
def test_archive_that_fails_part_way_says_how_far_it_got(admin_api, service, pg_repo, monkeypatch, sync_fails_too):
    first, second = "198.51.100.36", "198.51.100.37"
    _held_ip(service, pg_repo, first)
    _held_ip(service, pg_repo, second)
    recalculate = service.recalculate_ip_reputation

    def _fail_on_second(ip, **kwargs):
        if ip == second:
            raise RuntimeError("secret-payload")
        return recalculate(ip, **kwargs)

    monkeypatch.setattr(service, "recalculate_ip_reputation", _fail_on_second)
    if sync_fails_too:
        service.blocklist_manager.blocklist_path.unlink()
        service.blocklist_manager.blocklist_path.mkdir()

    with pytest.raises(RuntimeError, match="secret-payload"):
        admin_api.delete("/api/alerts")

    assert _audit_rows(pg_repo) == [(ADMIN, "archive_alerts", "alerts", "failure", "RuntimeError after 1 archived")]
    assert [a["ip"] for a in pg_repo.list_alerts()] == [second]
    if not sync_fails_too:
        assert f"deny {first};" not in _denied(service)
        assert f"deny {second};" in _denied(service)


AUDIT_TABLES = ["audit_logs", "ip_reputation_transitions"]


@pytest.mark.parametrize("table", AUDIT_TABLES)
@pytest.mark.parametrize("statement", ["UPDATE {} SET created_at = NOW()", "DELETE FROM {}", "TRUNCATE {}"])
def test_audit_tables_are_append_only(admin_api, pg_repo, table, statement):
    assert _send(admin_api, "trust", "198.51.100.40").status_code == 200
    everything = sql.SQL("SELECT * FROM {}").format(sql.Identifier(table))
    before = _rows(pg_repo, everything)
    assert before

    with pytest.raises(psycopg.errors.RaiseException, match="append-only"), pg_repo.connection() as conn:
        conn.execute(sql.SQL(statement).format(sql.Identifier(table)))

    assert _rows(pg_repo, everything) == before


@contextmanager
def _no_ddl(pg_url: str):
    with psycopg.connect(pg_url, autocommit=True) as conn:
        conn.execute(
            "CREATE OR REPLACE FUNCTION public.t_no_ddl() RETURNS event_trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RAISE EXCEPTION 'unexpected DDL: %', tg_tag; END $$"
        )
        conn.execute("CREATE EVENT TRIGGER t_no_ddl ON ddl_command_start EXECUTE FUNCTION public.t_no_ddl()")
        try:
            yield
        finally:
            conn.execute("DROP EVENT TRIGGER t_no_ddl")


def _assert_append_only(conn, table: str) -> None:
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"), conn.transaction():
        conn.execute(sql.SQL("DELETE FROM {}").format(sql.Identifier(table)))


def test_old_schema_with_rows_upgrades_once(pg_repo, pg_url):
    alert_id = _alert(pg_repo, "198.51.100.41")
    with pg_repo.connection() as conn:
        for table in AUDIT_TABLES:
            conn.execute(f"DROP TRIGGER {table}_append_only ON {table}")
        conn.execute("DROP FUNCTION reject_audit_mutation()")
        conn.execute("DROP INDEX idx_alerts_hold_active")
        conn.execute(
            "CREATE INDEX idx_alerts_hold_lookup ON alerts (ip, severity, type, created_at) "
            "WHERE status IN ('unresolved', 'malicious')"
        )
        conn.execute("ALTER TABLE alerts DROP COLUMN archived_at")
        conn.execute("ALTER TABLE audit_logs DROP COLUMN outcome, DROP COLUMN detail")
        conn.execute("ALTER TABLE ip_reputation_transitions DROP COLUMN actor")
        conn.execute("INSERT INTO audit_logs (actor, action) VALUES ('old', 'login_success')")
        conn.execute(
            "INSERT INTO ip_reputation_transitions (ip, old_state, new_state, trigger_reason) "
            "VALUES ('198.51.100.41', 'trusted', 'blocked', 'old')"
        )
        conn.commit()

    pg_repo.ensure_schema()

    assert [a["id"] for a in pg_repo.list_alerts()] == [alert_id]
    assert _audit_rows(pg_repo) == [("old", "login_success", None, None, None)]
    assert _transition_actors(pg_repo, "198.51.100.41") == [None]
    indexes = {r["indexname"] for r in _rows(pg_repo, "SELECT indexname FROM pg_indexes WHERE tablename = 'alerts'")}
    assert "idx_alerts_hold_active" in indexes and "idx_alerts_hold_lookup" not in indexes
    with pg_repo.connection() as conn:
        for table in AUDIT_TABLES:
            _assert_append_only(conn, table)

    with _no_ddl(pg_url):
        pg_repo.ensure_schema()


def test_init_sql_leaves_nothing_for_ensure_schema_to_change(pg_repo, pg_url):
    url = make_conninfo(pg_url, options="-c search_path=t_init")
    with pg_repo.connection() as conn:
        conn.execute("DROP SCHEMA IF EXISTS t_init CASCADE")
        conn.execute("CREATE SCHEMA t_init")
        conn.commit()
    repo = SecurityRepository(url)
    try:
        with psycopg.connect(url) as conn:
            conn.execute(INIT_SQL.read_text(encoding="utf-8"))
        with _no_ddl(pg_url):
            repo.ensure_schema()
        with psycopg.connect(url) as conn:
            for table in AUDIT_TABLES:
                _assert_append_only(conn, table)
    finally:
        repo.close()
        with pg_repo.connection() as conn:
            conn.execute("DROP SCHEMA t_init CASCADE")
            conn.commit()
