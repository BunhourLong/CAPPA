"""T-008: manual block of a protected IP needs an explicit override, and the mode is visible."""

from __future__ import annotations

import os
from unittest.mock import create_autospec

import pytest

from src.api.auth import create_session_cookie
from src.security_engine.enforcement_service import EnforcementService

ADMIN = {"id": 1, "username": "alice", "role": "admin", "is_active": True}
BLOCK_ROUTES = [
    ("/api/blocked-ips", {}),
    ("/api/ip-controls", {"action": "manual_block"}),
    ("/block-ip", {}),
]


@pytest.fixture
def admin_client(api_client, fake_repository):
    fake_repository.get_user_by_id.return_value = ADMIN
    api_client.cookies.set("siem_session", create_session_cookie(1, os.environ["SESSION_SECRET"]))
    return api_client


@pytest.mark.parametrize(("path", "extra"), BLOCK_ROUTES)
@pytest.mark.parametrize("ip", ["127.0.0.1", "::ffff:127.0.0.1"])
def test_manual_block_of_protected_ip_without_override_is_409_and_only_audits_the_refusal(
    admin_client, fake_repository, path, extra, ip
):
    response = admin_client.post(path, json={"ip": ip, **extra})

    assert response.status_code == 409
    assert response.json() == {"detail": "protected_range"}
    called = {str(call[0]).split(".")[0] for call in fake_repository.mock_calls}
    assert called <= {"get_user_by_id", "log_audit_event"}, called
    fake_repository.log_audit_event.assert_called_once()
    row = fake_repository.log_audit_event.call_args.kwargs
    assert (row["outcome"], row["detail"]) == ("failure", "protected_range")


@pytest.mark.parametrize(("path", "extra"), BLOCK_ROUTES[:2])
def test_manual_block_of_protected_ip_with_override_blocks_and_audits_it(
    admin_client, fake_repository, monkeypatch, path, extra
):
    from src.api import main

    enforcement = create_autospec(EnforcementService, instance=True)
    record = {"ip": "127.0.0.1", "current_state": "blocked", "manual_blocked": True}
    enforcement.manual_block_ip.return_value = record
    monkeypatch.setattr(main, "enforcement_service", enforcement)

    response = admin_client.post(path, json={"ip": "127.0.0.1", "override_protected": True, **extra})

    assert response.status_code == 200
    enforcement.manual_block_ip.assert_called_once()
    call = enforcement.manual_block_ip.call_args.kwargs
    assert call["override_protected"] is True
    assert call["audit"]["actor"] == ADMIN["username"]
    assert call["audit"]["action"].endswith(":override_protected")
