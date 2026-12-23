from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import timedelta

from src.core.http_models import DetectionAlert, HTTPLogEvent
from src.security_engine.detectors.base import Detector, IPState, PerIPState

# Public paths as NGINX logs them, before any rewrite.
_DEFAULT_LOGIN_PATHS = "/login,/siem/login,/siem/api/auth/login,/admin/login"
_AUTH_FAILURE_CODES = frozenset({401, 403})


def _login_paths(override: str | None) -> frozenset[str]:
    raw_value = os.getenv("BRUTE_FORCE_LOGIN_PATHS", _DEFAULT_LOGIN_PATHS) if override is None else override
    paths = frozenset(path.strip() for path in raw_value.split(","))
    if not all(path.startswith("/") for path in paths):
        raise ValueError("BRUTE_FORCE_LOGIN_PATHS must be a comma-separated list of paths starting with /")
    return paths


@dataclass(slots=True)
class _LoginState(IPState):
    failures_since_alert: int = 0


class BruteForceDetector(Detector):
    def __init__(
        self,
        login_paths: str | None = None,
        threshold: int = 5,
        window_seconds: int = 300,
    ) -> None:
        self.login_paths = _login_paths(login_paths)
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self._state_by_ip = PerIPState(self.window, _LoginState)

    def evaluate(self, event: HTTPLogEvent) -> list[DetectionAlert]:
        if event.endpoint not in self.login_paths:
            return []
        # A login path is also a page: only submissions and rejections are attempts.
        if event.method.upper() != "POST" and event.status_code not in _AUTH_FAILURE_CODES:
            return []

        state = self._state_by_ip.touch(event.ip, event.timestamp)
        attempts = state.events
        attempts.append((event.timestamp, event.status_code))

        while attempts and event.timestamp - attempts[0][0] > self.window:
            attempts.popleft()

        failed_attempts = [status for _, status in attempts if status in _AUTH_FAILURE_CODES]
        repeated_attempts = len(attempts)

        if event.status_code in _AUTH_FAILURE_CODES:
            state.failures_since_alert += 1

        if len(failed_attempts) < self.threshold:
            return []

        if state.failures_since_alert < self.threshold:
            return []

        state.failures_since_alert = 0

        return [
            DetectionAlert(
                ip=event.ip,
                endpoint=event.endpoint,
                alert_type="brute_force",
                severity="medium",
                timestamp=event.timestamp,
                message=f"{repeated_attempts} login attempts detected for {event.ip}",
                metadata={
                    "attempt_count": repeated_attempts,
                    "failed_attempt_count": len(failed_attempts),
                    "window_seconds": int(self.window.total_seconds()),
                },
            )
        ]
