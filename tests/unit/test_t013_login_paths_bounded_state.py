from __future__ import annotations

import threading
from datetime import timedelta
from unittest.mock import MagicMock

import pytest

from src.security_engine.detectors import build_detectors
from src.security_engine.detectors.base import Detector
from src.security_engine.detectors.brute_force import BruteForceDetector
from src.security_engine.detectors.credential_stuffing import CredentialStuffingDetector
from src.security_engine.detectors.path_probe import PathProbeDetector
from src.security_engine.detectors.rate_abuse import RateAbuseDetector
from src.security_engine.detectors.scraping import ScrapingDetector
from src.security_engine.detectors.user_agent_rotation import UserAgentRotationDetector
from src.security_engine.engine import SecurityEngine
from tests.unit.test_detectors import NOW, _event

DEFAULT_PATHS = ["/login", "/siem/login", "/siem/api/auth/login", "/admin/login"]
CAP = 10_000


@pytest.fixture(autouse=True)
def _default_env(monkeypatch):
    for name in ("BRUTE_FORCE_LOGIN_PATHS", "RATE_ABUSE_THRESHOLD", "RATE_ABUSE_WINDOW_SECONDS"):
        monkeypatch.delenv(name, raising=False)


def _fail(detector, ip="203.0.113.7", path="/siem/api/auth/login", at=NOW, method="POST", status=401):
    return detector.evaluate(_event(path, method=method, status=status, ip=ip, at=at))


def _alerting_attempts(detector, count, **kwargs):
    return [n for n in range(1, count + 1) if _fail(detector, at=NOW + timedelta(seconds=n), **kwargs)]


# --- login paths -------------------------------------------------------------


@pytest.mark.parametrize("path", DEFAULT_PATHS)
def test_brute_force_watches_every_default_login_path(path):
    assert _alerting_attempts(BruteForceDetector(), 10, path=path) == [5, 10]


def test_login_paths_env_replaces_the_defaults(monkeypatch):
    monkeypatch.setenv("BRUTE_FORCE_LOGIN_PATHS", " /signin , /api/session ")
    detector = BruteForceDetector()

    assert _alerting_attempts(detector, 5, path="/signin") == [5]
    assert _alerting_attempts(detector, 5, path="/api/session", ip="203.0.113.8") == [5]
    assert _alerting_attempts(detector, 5, path="/login", ip="203.0.113.9") == []


def test_login_paths_match_exactly():
    assert _alerting_attempts(BruteForceDetector(), 10, path="/siem/api/auth/login/x") == []


@pytest.mark.parametrize("value", ["", "  ", "login", "/login,admin", "/login,", ",/login"])
def test_bad_login_paths_fail_startup(monkeypatch, value):
    monkeypatch.setenv("BRUTE_FORCE_LOGIN_PATHS", value)

    with pytest.raises(ValueError, match="BRUTE_FORCE_LOGIN_PATHS"):
        build_detectors()


# --- what counts -------------------------------------------------------------


def test_login_page_reloads_are_not_attempts():
    detector = BruteForceDetector()
    for n in range(10):
        assert _fail(detector, path="/siem/login", method="GET", status=200, at=NOW + timedelta(seconds=n)) == []

    alerts = [a for n in range(10, 15) for a in _fail(detector, path="/siem/login", at=NOW + timedelta(seconds=n))]

    assert [a.metadata["attempt_count"] for a in alerts] == [5]


@pytest.mark.parametrize("status", [401, 403])
def test_non_post_auth_failures_still_count(status):
    assert _alerting_attempts(BruteForceDetector(), 5, path="/login", method="GET", status=status) == [5]


def test_retrying_while_locked_out_does_not_add_alerts():
    detector = BruteForceDetector()
    alerts = [a for n in range(5) for a in _fail(detector, at=NOW + timedelta(seconds=n))]
    alerts += [a for n in range(5, 20) for a in _fail(detector, status=429, at=NOW + timedelta(seconds=n))]

    assert [a.alert_type for a in alerts] == ["brute_force"]


@pytest.mark.parametrize("method", ["GET", "HEAD", "get"])
def test_session_checks_are_not_credential_stuffing(method):
    detector = CredentialStuffingDetector()
    alerts = []
    for n in range(5):
        alerts += _fail(detector, at=NOW + timedelta(seconds=2 * n))
        alerts += _fail(detector, path="/siem/api/auth/me", method=method, at=NOW + timedelta(seconds=2 * n + 1))

    assert alerts == []


def test_one_path_and_one_agent_raise_brute_force_only():
    detectors = build_detectors()
    fired = {
        alert.alert_type
        for n in range(20)
        for detector in detectors
        for alert in _fail(detector, at=NOW + timedelta(seconds=n))
    }

    assert fired == {"brute_force"}


# --- bounded per-IP state ----------------------------------------------------

STATEFUL = [
    (BruteForceDetector, {"target": "/login", "method": "POST", "status": 401}),
    (RateAbuseDetector, {"target": "/p"}),
    (ScrapingDetector, {"target": "/p"}),
    (CredentialStuffingDetector, {"target": "/login", "method": "POST", "status": 401}),
    (UserAgentRotationDetector, {"target": "/p"}),
    (PathProbeDetector, {"target": "/p", "status": 404}),
]


def _retained(detector) -> int:
    """Largest per-IP container on the detector, whatever it is called."""
    return max(
        len(value)
        for value in vars(detector).values()
        if hasattr(value, "__len__") and not isinstance(value, (str, frozenset))
    )


def _ip(n: int) -> str:
    return f"10.{n // 65536}.{n // 256 % 256}.{n % 256}"


@pytest.mark.parametrize("detector_class,event", STATEFUL)
def test_state_is_capped_under_100k_ips(detector_class, event):
    detector = detector_class()
    for n in range(100_000):
        detector.evaluate(_event(**event, ip=_ip(n)))

    assert 0 < _retained(detector) <= CAP


@pytest.mark.parametrize("detector_class,event", STATEFUL)
def test_idle_ips_expire_after_window_plus_two_hours(detector_class, event):
    detector = detector_class()
    for n in range(50):
        detector.evaluate(_event(**event, ip=_ip(n)))
    ttl = detector.window + timedelta(hours=2)

    detector.evaluate(_event(**event, ip=_ip(50), at=NOW + ttl))
    assert _retained(detector) == 51

    detector.evaluate(_event(**event, ip=_ip(51), at=NOW + ttl + timedelta(seconds=1)))
    assert _retained(detector) == 2


def test_active_ip_keeps_its_window_while_others_are_evicted():
    detector = BruteForceDetector()
    for n in range(3):
        _fail(detector, at=NOW + timedelta(seconds=n))
    for n in range(CAP - 1):
        _fail(detector, ip=_ip(n))
    _fail(detector, at=NOW + timedelta(seconds=3))
    _fail(detector, ip=_ip(CAP))  # one over the cap: the oldest goes, not the busy one

    alerts = _fail(detector, at=NOW + timedelta(seconds=4))

    assert [a.metadata["failed_attempt_count"] for a in alerts] == [5]


def test_evicted_brute_forcer_returns_like_a_fresh_ip():
    detector = BruteForceDetector()
    for n in range(8):  # alerted once, three failures pending
        _fail(detector, at=NOW + timedelta(seconds=n))
    for n in range(CAP):
        _fail(detector, ip=_ip(n))

    assert _alerting_attempts(detector, 10) == _alerting_attempts(BruteForceDetector(), 10) == [5, 10]


def test_evicted_rate_abuser_loses_its_alert_cooldown_too():
    detector = RateAbuseDetector(threshold=3)
    assert _alerting_attempts(detector, 3) == [3]
    for n in range(CAP):
        _fail(detector, ip=_ip(n))

    assert _alerting_attempts(detector, 3) == [3]


@pytest.mark.parametrize(
    "seen_at,other_at",
    [
        (NOW, NOW + timedelta(hours=1)),
        # Both ingest skew limits at once: one source an hour behind, the next an hour ahead.
        (NOW - timedelta(hours=1), NOW + timedelta(hours=1, seconds=60)),
    ],
)
def test_a_fast_clock_does_not_wipe_other_ips(seen_at, other_at):
    detector = BruteForceDetector()
    for n in range(4):
        _fail(detector, at=seen_at + timedelta(seconds=n))
    _fail(detector, ip="198.51.100.9", at=other_at)

    assert len(_fail(detector, at=seen_at + timedelta(seconds=4))) == 1


# --- engine lock -------------------------------------------------------------


def test_evaluate_never_runs_on_two_threads_at_once():
    barrier = threading.Barrier(2, timeout=1)
    calls, overlapped = [], []

    class Probe(Detector):
        def evaluate(self, event):
            calls.append(event.ip)
            try:
                barrier.wait()
                overlapped.append(event.ip)
            except threading.BrokenBarrierError:
                pass
            return []

    engine = SecurityEngine(repository=MagicMock(), enforcement_service=MagicMock())
    engine.detectors = [Probe()]
    threads = [threading.Thread(target=engine.process_event, args=(_event("/", ip=_ip(n)),)) for n in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(calls) == 2
    assert overlapped == []


# --- login lockout -----------------------------------------------------------


@pytest.fixture
def lockout(api_client, monkeypatch):
    import src.api.main as main

    clock = {"now": 1_000.0}
    monkeypatch.setattr(main.time, "time", lambda: clock["now"])
    main._login_lockouts.clear()
    main._ip_login_attempts.clear()
    yield main, clock
    main._login_lockouts.clear()
    main._ip_login_attempts.clear()


def test_both_lockout_stores_are_capped_and_drop_the_oldest(lockout):
    main, _ = lockout
    for n in range(CAP + 1):
        main._record_login_failure(f"user{n}", _ip(n))

    for store, first, last in (
        (main._login_lockouts, "user0", f"user{CAP}"),
        (main._ip_login_attempts, _ip(0), _ip(CAP)),
    ):
        assert len(store) == CAP
        assert first not in store
        assert last in store


def test_a_new_failure_drops_expired_entries(lockout):
    main, clock = lockout
    main._record_login_failure("alice", None)
    clock["now"] += main._LOCKOUT_SECONDS
    main._record_login_failure("bob", None)

    assert list(main._login_lockouts) == ["bob"]


def test_an_expired_key_restarts_at_the_back(lockout):
    main, clock = lockout
    start = clock["now"]
    main._record_login_failure("alice", None)
    clock["now"] = start + 10
    main._record_login_failure("bob", None)
    clock["now"] = start + main._LOCKOUT_SECONDS
    main._record_login_failure("alice", None)

    assert list(main._login_lockouts) == ["bob", "alice"]
    assert main._login_lockouts["alice"] == (1, clock["now"])


def test_overlong_username_is_rejected_and_not_stored(api_client, fake_repository, lockout):
    main, _ = lockout

    response = api_client.post("/api/auth/login", json={"username": "a" * 65, "password": "nope"})

    assert response.status_code == 422
    assert main._login_lockouts == {}
    assert main._ip_login_attempts == {}
    fake_repository.get_user_by_username.assert_not_called()
    fake_repository.log_audit_event.assert_not_called()


def test_username_at_the_column_limit_is_accepted(api_client, fake_repository, lockout):
    fake_repository.get_user_by_username.return_value = None

    response = api_client.post("/api/auth/login", json={"username": "a" * 64, "password": "nope"})

    assert response.status_code == 401
