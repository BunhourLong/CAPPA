from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.core.http_models import DetectionAlert
from src.security_engine.enforcement import IPReputationEvaluation, ReputationConfig
from src.security_engine.enforcement_service import EnforcementService

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _deny_lines(blocklist_manager) -> set[str]:
    text = blocklist_manager.blocklist_path.read_text(encoding="utf-8")
    return {line for line in text.splitlines() if line.startswith("deny ")}


def _critical_alert(pg_repo, ip: str) -> None:
    pg_repo.insert_alert(
        DetectionAlert(
            ip=ip, endpoint="/search", alert_type="payload_sqli", severity="high", timestamp=NOW, message="x"
        )
    )


def _transition_count(pg_repo, ip: str) -> int:
    with pg_repo.connection() as conn:
        return conn.execute("SELECT count(*) AS n FROM ip_reputation_transitions WHERE ip = %s", (ip,)).fetchone()["n"]


def test_observe_writes_only_manual_denies_and_enforce_applies_on_next_sync(pg_repo, blocklist_manager):
    svc = EnforcementService(pg_repo, blocklist_manager, ReputationConfig(enforcement_mode="observe"))
    auto_ip, manual_ip = "198.51.100.70", "198.51.100.71"
    _critical_alert(pg_repo, auto_ip)

    record = svc.sync_ip_and_blocklist(auto_ip, now=NOW)
    svc.manual_block_ip(manual_ip, "analyst free-text reason")

    assert record["current_state"] == "blocked"
    assert _transition_count(pg_repo, auto_ip) >= 1
    assert _deny_lines(blocklist_manager) == {f"deny {manual_ip};"}

    svc.config.enforcement_mode = "enforce"
    svc.sync_blocklist()

    assert _deny_lines(blocklist_manager) == {f"deny {auto_ip};", f"deny {manual_ip};"}


def test_enforce_skips_stale_protected_block_but_keeps_manual_override(pg_repo, blocklist_manager):
    svc = EnforcementService(pg_repo, blocklist_manager, ReputationConfig(enforcement_mode="enforce"))
    # A row written before the protected range existed: blocked by the old rules, never re-scored.
    pg_repo.upsert_ip_reputation(
        IPReputationEvaluation(
            ip="::ffff:127.0.0.5",
            current_state="blocked",
            reputation_status="blocked",
            blocked_reason="direct_critical_alert",
            updated_at=NOW,
        )
    )
    svc.manual_block_ip("127.0.0.6", "operator override", override_protected=True)

    assert _deny_lines(blocklist_manager) == {"deny 127.0.0.6;"}


@pytest.fixture
def admin_api(api_client, pg_repo, blocklist_manager, monkeypatch):
    from src.api import main
    from src.api.auth import create_session_cookie

    user = pg_repo.create_user("observe_admin", "unused", "admin") or pg_repo.get_user_by_username("observe_admin")
    api_client.cookies.set("siem_session", create_session_cookie(user["id"], main.SESSION_SECRET))
    monkeypatch.setattr(main, "repository", pg_repo)
    monkeypatch.setattr(main, "enforcement_service", EnforcementService(pg_repo, blocklist_manager))
    return api_client


def test_override_audit_survives_a_failed_blocklist_sync(admin_api, pg_repo, blocklist_manager):
    blocklist_manager.blocklist_path.mkdir()
    ip = "127.0.0.8"
    with pytest.raises(IsADirectoryError):
        admin_api.post("/api/blocked-ips", json={"ip": ip, "override_protected": True})

    assert pg_repo.get_ip_reputation(ip)["manual_blocked"]
    [event] = pg_repo.list_audit_events()
    assert (event["actor"], event["action"], event["target"]) == ("observe_admin", "block_ip:override_protected", ip)


@pytest.mark.parametrize(
    ("path", "extra", "action"),
    [
        ("/api/blocked-ips", {}, "block_ip"),
        ("/api/ip-controls", {"action": "manual_block"}, "ip_control:manual_block"),
        ("/block-ip", {}, "block_ip"),
    ],
)
def test_protected_override_and_audit(admin_api, pg_repo, blocklist_manager, path, extra, action):
    body = {"ip": "127.0.0.8", **extra}
    assert admin_api.post(path, json=body).status_code == 409
    assert pg_repo.get_ip_reputation(body["ip"]) is None
    [refused] = pg_repo.list_audit_events()
    assert (refused["action"], refused["outcome"], refused["detail"]) == (action, "failure", "protected_range")
    assert not _transition_count(pg_repo, body["ip"])

    assert admin_api.post(path, json={**body, "override_protected": True}).status_code == 200
    [event, _refused] = pg_repo.list_audit_events()
    assert (event["action"], event["outcome"]) == (f"{action}:override_protected", "success")
    assert _deny_lines(blocklist_manager) == {"deny 127.0.0.8;"}


@pytest.mark.parametrize(
    ("path", "extra"), [("/api/blocked-ips", {}), ("/api/ip-controls", {"action": "manual_block"})]
)
@pytest.mark.parametrize(
    "body", [{"ip": "127.0.0.8", "override_protected": "on"}, {"ip": "not-an-ip"}, {"ip": "fe80::1%eth0"}]
)
def test_invalid_block_request_writes_nothing(admin_api, pg_repo, path, extra, body):
    assert admin_api.post(path, json={**body, **extra}).status_code == 422
    assert not pg_repo.list_blocked_ips()
    assert not pg_repo.list_audit_events()


@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_mode_matches_the_blocklist_across_views(admin_api, pg_repo, blocklist_manager, mode):
    from src.api import main

    ip = "198.51.100.72"
    main.enforcement_service.config.enforcement_mode = mode
    _critical_alert(pg_repo, ip)
    main.enforcement_service.sync_ip_and_blocklist(ip, now=NOW)

    for path in ("/health", "/api/ui/dashboard", "/api/ui/alerts"):
        response = admin_api.get(path)
        assert response.status_code == 200
        assert response.json()["enforcement_mode"] == mode
    assert _deny_lines(blocklist_manager) == ({f"deny {ip};"} if mode == "enforce" else set())
