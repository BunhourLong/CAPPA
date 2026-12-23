from __future__ import annotations

import threading

from src.core.http_models import DetectionAlert, HTTPLogEvent
from src.security_engine.detectors import build_detectors
from src.security_engine.enforcement_service import EnforcementService
from src.security_engine.repository import SecurityRepository


class SecurityEngine:
    def __init__(
        self,
        repository: SecurityRepository | None = None,
        enforcement_service: EnforcementService | None = None,
    ) -> None:
        self.repository = repository or SecurityRepository()
        self.enforcement_service = enforcement_service or EnforcementService(repository=self.repository)
        self.detectors = build_detectors()
        # Detector state is shared by concurrent /ingest-event threads. Never held around database work.
        self._detector_lock = threading.Lock()

    def process_event(
        self,
        event: HTTPLogEvent,
        enforce: bool = True,
        checkpoint: dict | None = None,
    ) -> list[DetectionAlert]:
        if checkpoint is not None and "event_id" in checkpoint:
            event_id = checkpoint["event_id"]
        else:
            event_id = self.repository.insert_event(event)
            if checkpoint is not None:
                checkpoint["event_id"] = event_id

        if not enforce:
            if checkpoint is not None:
                remaining = checkpoint.get("remaining_alerts_by_ip")
                if isinstance(remaining, dict):
                    remaining.clear()
                if checkpoint.get("needs_blocklist_sync"):
                    self.enforcement_service.sync_blocklist()
                    checkpoint["needs_blocklist_sync"] = False
            return []

        if checkpoint is not None and "remaining_alerts_by_ip" in checkpoint:
            alerts: list[DetectionAlert] = checkpoint["alerts"]
            alerts_by_ip: dict[str, list[DetectionAlert]] = checkpoint["remaining_alerts_by_ip"]
            needs_sync: bool = checkpoint.get("needs_blocklist_sync", False)
        else:
            alerts = []
            with self._detector_lock:
                for detector in self.detectors:
                    alerts.extend(detector.evaluate(event))

            alerts_by_ip = {}
            for alert in alerts:
                alert.event_id = event_id
                alerts_by_ip.setdefault(alert.ip, []).append(alert)
            needs_sync = False
            if checkpoint is not None:
                checkpoint["alerts"] = alerts
                checkpoint["remaining_alerts_by_ip"] = alerts_by_ip
                checkpoint["needs_blocklist_sync"] = False

        try:
            for ip in list(alerts_by_ip):
                ip_alerts = alerts_by_ip[ip]
                # Insert and re-score under one per-IP advisory lock: the stored record is
                # computed from exactly the alerts this transaction commits.
                with self.repository.ip_transaction(ip) as conn:
                    alert_ids: list[int] = []
                    for alert in ip_alerts:
                        alert.id = self.repository.insert_alert(alert, conn=conn)
                        alert_ids.append(alert.id)
                    self.enforcement_service.recalculate_ip_reputation(
                        ip,
                        trigger_reason="new_alerts_detected",
                        source_alert_ids=alert_ids,
                        manual_or_auto="auto",
                        conn=conn,
                    )
                alerts_by_ip.pop(ip, None)
                needs_sync = True
                if checkpoint is not None:
                    checkpoint["needs_blocklist_sync"] = True
        finally:
            if needs_sync:
                self.enforcement_service.sync_blocklist()
                if checkpoint is not None:
                    checkpoint["needs_blocklist_sync"] = False

        return alerts
