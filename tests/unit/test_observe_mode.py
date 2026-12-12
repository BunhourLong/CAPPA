from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_network

import pytest

from src.security_engine.enforcement import (
    IPReputationRecord,
    ReputationConfig,
    evaluate_ip_reputation,
    is_protected_ip,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _config() -> ReputationConfig:
    return ReputationConfig(protected_networks=(ip_network("127.0.0.0/8"), ip_network("10.20.0.0/16")))


@pytest.mark.parametrize("ip", ["127.0.0.1", "::ffff:127.0.0.1", "10.20.3.4"])
def test_critical_alert_from_protected_ip_is_not_blocked(make_alert_row, ip):
    evaluation = evaluate_ip_reputation(ip, [make_alert_row()], now=NOW, config=_config())

    assert evaluation.current_state != "blocked"
    assert evaluation.blocked_until is None
    assert "protected_range" in evaluation.reputation_reasons


def test_manual_block_on_protected_ip_stays_blocked(make_alert_row):
    previous = IPReputationRecord(ip="127.0.0.1", analyst_override="manual_block", blocked_reason="manual_block")

    evaluation = evaluate_ip_reputation("127.0.0.1", [make_alert_row()], previous, now=NOW, config=_config())

    assert evaluation.current_state == "blocked"
    assert evaluation.blocked_reason == "manual_block"
    assert evaluation.manual_blocked is True


def test_unparsable_ip_is_scored_as_unprotected(make_alert_row):
    evaluation = evaluate_ip_reputation("not-an-ip", [make_alert_row()], now=NOW, config=_config())

    assert evaluation.current_state == "blocked"


def test_unset_mode_defaults_to_observe(monkeypatch):
    monkeypatch.delenv("ENFORCEMENT_MODE", raising=False)

    assert ReputationConfig().enforcement_mode == "observe"


def test_enforce_mode_is_read_from_env(monkeypatch):
    monkeypatch.setenv("ENFORCEMENT_MODE", "enforce")

    assert ReputationConfig().enforcement_mode == "enforce"


def test_unknown_mode_fails(monkeypatch):
    monkeypatch.setenv("ENFORCEMENT_MODE", "bogus")

    with pytest.raises(ValueError, match="ENFORCEMENT_MODE"):
        ReputationConfig()


def test_bad_protected_cidr_fails(monkeypatch):
    monkeypatch.setenv("PROTECTED_CIDRS", "10.0.0.0/8,not-a-cidr")

    with pytest.raises(ValueError, match="PROTECTED_CIDRS"):
        ReputationConfig()


def test_default_protected_set_has_loopback_proxies_and_configured_ranges(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "172.28.30.0/24")
    monkeypatch.setenv("PROTECTED_CIDRS", " 192.0.2.0/24 , 2001:db8::/32")

    networks = ReputationConfig().protected_networks

    for cidr in ("127.0.0.0/8", "::1/128", "172.28.30.0/24", "192.0.2.0/24", "2001:db8::/32"):
        assert ip_network(cidr) in networks


def test_host_bit_cidrs_load_like_nginx_accepts_them(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.1/24")
    monkeypatch.setenv("PROTECTED_CIDRS", "192.0.2.7/24")

    networks = ReputationConfig().protected_networks

    assert is_protected_ip("10.0.0.9", networks)
    assert is_protected_ip("192.0.2.200", networks)


def test_mapped_cidr_protects_both_address_forms(monkeypatch):
    monkeypatch.setenv("PROTECTED_CIDRS", "::ffff:192.0.2.0/120")
    networks = ReputationConfig().protected_networks

    assert is_protected_ip("::ffff:192.0.2.8", networks)
    assert is_protected_ip("192.0.2.8", networks)
    assert not is_protected_ip("192.0.3.8", networks)
