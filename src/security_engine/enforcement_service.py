from __future__ import annotations

import os
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Iterator

from psycopg import Connection

from src.security_engine.enforcement import (
    ALERT_HOLD_MIN_WEIGHT,
    IPReputationRecord,
    NginxBlocklistManager,
    ReputationConfig,
    ReputationTransition,
    build_record_from_row,
    ensure_utc,
    evaluate_ip_reputation,
    is_protected_ip,
    utc_now,
)
from src.security_engine.repository import SecurityRepository


def _log(message: str) -> None:
    print(f"[security_engine] {message}", flush=True)


class RefusedAction(ValueError):
    """An action we refused ourselves: its message holds no outside data, so the audit row may keep it."""


class ProtectedRangeError(RefusedAction):
    """Manual block of a protected IP without an explicit override."""


class _AlertNotFound(RefusedAction):
    pass


def _failure_detail(exc: Exception) -> str:
    # Library messages (psycopg above all) can quote data; keep only their type.
    return str(exc) if isinstance(exc, RefusedAction) else type(exc).__name__


def _actor(audit: dict[str, str | None] | None) -> str | None:
    return audit["actor"] if audit else None


class EnforcementService:
    def __init__(
        self,
        repository: SecurityRepository | None = None,
        blocklist_manager: NginxBlocklistManager | None = None,
        config: ReputationConfig | None = None,
    ) -> None:
        self.repository = repository or SecurityRepository()
        self.blocklist_manager = blocklist_manager or NginxBlocklistManager()
        self.config = config or ReputationConfig()

    def initialize(self) -> None:
        retry_count = int(os.getenv("ENFORCEMENT_INIT_RETRIES", "30"))
        retry_delay_seconds = float(os.getenv("ENFORCEMENT_INIT_RETRY_DELAY_SECONDS", "1"))

        last_error: Exception | None = None
        for attempt in range(1, retry_count + 1):
            try:
                self.repository.ensure_schema()
                self.refresh_known_ip_states(trigger_reason="startup_refresh")
                self.sync_blocklist()
                return
            except Exception as exc:  # pragma: no cover - defensive startup retry
                last_error = exc
                if attempt == retry_count:
                    break
                time.sleep(retry_delay_seconds)

        if last_error is not None:
            raise last_error

    def refresh_known_ip_states(
        self,
        *,
        trigger_reason: str = "scheduled_refresh",
        manual_or_auto: str = "auto",
        now: datetime | None = None,
    ) -> list[dict]:
        """Periodic tick: re-score only IPs that still have work to do.

        IPs inside the scoring window with new alerts, or with lingering state (score, block,
        cooldown), are recalculated. Everything else is left alone so decay/expiry are the only
        reasons a stored row changes.
        """
        effective_now = ensure_utc(now) or utc_now()
        since = effective_now - timedelta(seconds=self.config.scoring_window_seconds)
        candidates = self.repository.list_ips_needing_refresh(since)
        first_error: Exception | None = None
        records: list[dict] = []
        try:
            for ip in candidates:
                try:
                    records.append(
                        self.recalculate_ip_reputation(
                            ip,
                            trigger_reason=trigger_reason,
                            manual_or_auto=manual_or_auto,
                            now=now,
                        )
                    )
                except Exception as exc:
                    # One failing IP must not starve the rest; re-raise the first after the sync.
                    if first_error is None:
                        first_error = exc
                    _log(f"Failed to recalculate reputation for {ip}: {type(exc).__name__}")
        finally:
            # Unconditional: write_blocklist skips the disk when nothing changed, and syncing
            # even with no candidates heals a stale or raced blocklist.conf.
            self.sync_blocklist()
        if first_error is not None:
            raise first_error
        return records

    def recalculate_ip_reputation(
        self,
        ip: str,
        *,
        trigger_reason: str = "recalculated",
        source_alert_ids: list[int] | None = None,
        manual_or_auto: str = "auto",
        now: datetime | None = None,
        conn: Connection | None = None,
        actor: str | None = None,
    ) -> dict:
        if conn is not None:
            return self._recalculate_locked(
                ip,
                conn,
                trigger_reason=trigger_reason,
                source_alert_ids=source_alert_ids,
                manual_or_auto=manual_or_auto,
                now=now,
                actor=actor,
            )
        with self.repository.ip_transaction(ip) as locked_conn:
            return self._recalculate_locked(
                ip,
                locked_conn,
                trigger_reason=trigger_reason,
                source_alert_ids=source_alert_ids,
                manual_or_auto=manual_or_auto,
                now=now,
                actor=actor,
            )

    def _recalculate_locked(
        self,
        ip: str,
        conn: Connection,
        *,
        trigger_reason: str,
        source_alert_ids: list[int] | None,
        manual_or_auto: str,
        now: datetime | None,
        actor: str | None,
    ) -> dict:
        """Score one IP inside a transaction that already holds the per-IP advisory lock."""
        effective_now = ensure_utc(now) or utc_now()
        previous_record = self._get_existing_record(ip, conn=conn)
        cutoff = effective_now - timedelta(seconds=self.config.scoring_window_seconds)
        alert_rows = self.repository.list_alert_rows_for_ip(ip, since=cutoff, conn=conn)
        hold_types, hold_severities, non_hold_types, known_severities, default_severity_holds = (
            self._hold_query_params()
        )
        older_hold_ids = self.repository.list_older_hold_alert_ids(
            ip,
            before=cutoff,
            hold_types=hold_types,
            hold_severities=hold_severities,
            non_hold_types=non_hold_types,
            known_severities=known_severities,
            default_severity_holds=default_severity_holds,
            conn=conn,
        )
        ip_activity = self.repository.get_ip_activity(ip, conn=conn)

        evaluation = evaluate_ip_reputation(
            ip=ip,
            alert_rows=alert_rows,
            previous_record=previous_record,
            last_seen=ip_activity.get("last_seen"),
            now=effective_now,
            config=self.config,
            trigger_reason=trigger_reason,
            source_alert_ids=source_alert_ids,
            older_hold_alert_ids=older_hold_ids,
        )
        stored_record = self.repository.upsert_ip_reputation(evaluation, conn=conn)

        if self._should_record_transition(previous_record, evaluation, manual_or_auto):
            self.repository.insert_reputation_transition(
                ReputationTransition(
                    ip=evaluation.ip,
                    old_state=previous_record.current_state,
                    new_state=evaluation.current_state,
                    score_before=previous_record.current_score,
                    score_after=evaluation.current_score,
                    trigger_reason=trigger_reason,
                    source_alert_ids=evaluation.source_alert_ids,
                    manual_or_auto=manual_or_auto,
                    created_at=effective_now,
                    actor=actor,
                ),
                conn=conn,
            )

        return stored_record

    def _hold_query_params(self) -> tuple[list[str], list[str], list[str], list[str], bool]:
        """SQL decomposition of the alert-hold rule: severity='high' or base weight >= threshold."""
        hold_types = [
            alert_type for alert_type, weight in self.config.alert_weights.items() if weight >= ALERT_HOLD_MIN_WEIGHT
        ]
        # Types with an explicit weight take it regardless of severity; untyped ones fall back to
        # their severity weight, and unknown severities default to the medium weight — the SQL
        # mirrors weight_for_alert exactly so both sides agree on what keeps a hold alive.
        non_hold_types = list(self.config.alert_weights)
        hold_severities = [
            severity for severity, weight in self.config.severity_weights.items() if weight >= ALERT_HOLD_MIN_WEIGHT
        ]
        known_severities = list(self.config.severity_weights)
        default_severity_holds = self.config.severity_weights.get("medium", 10.0) >= ALERT_HOLD_MIN_WEIGHT
        return hold_types, hold_severities, non_hold_types, known_severities, default_severity_holds

    def sync_ip_and_blocklist(
        self,
        ip: str,
        *,
        trigger_reason: str = "recalculated",
        source_alert_ids: list[int] | None = None,
        manual_or_auto: str = "auto",
        now: datetime | None = None,
    ) -> dict:
        record = self.recalculate_ip_reputation(
            ip,
            trigger_reason=trigger_reason,
            source_alert_ids=source_alert_ids,
            manual_or_auto=manual_or_auto,
            now=now,
        )
        self.sync_blocklist()
        return record

    def sync_blocklist(self) -> None:
        with self.repository.blocklist_sync_transaction() as conn:
            # Manual blocks always reach NGINX. Automatic ones only in enforce mode and outside protected
            # ranges; the range check also covers rows written before the range was configured.
            blocked_ips = [
                record["ip"]
                for record in self.repository.list_blocked_ips(conn=conn)
                if record["manual_blocked"]
                or (
                    self.config.enforcement_mode == "enforce"
                    and not is_protected_ip(record["ip"], self.config.protected_networks)
                )
            ]
            self.blocklist_manager.write_blocklist(blocked_ips)

    def _audit_success(
        self, conn: Connection, audit: dict[str, str | None] | None, target: str, detail: str | None = None
    ) -> None:
        """The success row joins the action's transaction: both commit, or neither does."""
        if audit is not None:
            self.repository.insert_audit_event(conn, target=target, outcome="success", detail=detail, **audit)

    def _audit_failure(self, audit: dict[str, str | None] | None, target: str, detail: str) -> None:
        """Written after the rollback, in its own transaction. Never raises."""
        if audit is not None:
            self.repository.log_audit_event(target=target, outcome="failure", detail=detail, **audit)

    @contextmanager
    def _audit_on_error(self, audit: dict[str, str | None] | None, target: str) -> Iterator[None]:
        try:
            yield
        except Exception as exc:
            self._audit_failure(audit, target, _failure_detail(exc))
            raise

    @contextmanager
    def _audited(self, ip: str, audit: dict[str, str | None] | None) -> Iterator[Connection]:
        """One IP's change under its lock, with its audit row. Sync the blocklist after, never inside."""
        with self._audit_on_error(audit, ip), self.repository.ip_transaction(ip) as conn:
            yield conn
            self._audit_success(conn, audit, ip)

    def update_alert_status(
        self, alert_id: int, status: str, *, audit: dict[str, str | None] | None = None
    ) -> dict | None:
        target = f"alert:{alert_id}"
        try:
            with self._audit_on_error(audit, target):
                current = self.repository.get_alert(alert_id)
                if not current:
                    raise _AlertNotFound("not_found")
                with self.repository.ip_transaction(current["ip"]) as conn:
                    # Re-read under the lock: the status may have changed, or the alert been archived.
                    previous = self.repository.get_alert(alert_id, conn=conn)
                    if not previous:
                        raise _AlertNotFound("not_found")
                    self.repository.update_alert_status(alert_id, status, conn=conn)
                    self.recalculate_ip_reputation(
                        previous["ip"],
                        trigger_reason=f"alert_status_changed:{status}",
                        source_alert_ids=[alert_id],
                        manual_or_auto="manual",
                        conn=conn,
                        actor=_actor(audit),
                    )
                    self._audit_success(conn, audit, target, f"{previous['status']}->{status}")
                    updated = self.repository.get_alert(alert_id, conn=conn)
        except _AlertNotFound:
            return None
        self.sync_blocklist()
        return updated

    def archive_all_alerts(self, audit: dict[str, str | None]) -> int:
        """Hide every live alert and stop it counting, keeping the rows. Returns how many."""
        archived = 0
        try:
            max_id, ips = self.repository.list_live_alert_ips()
            # shortcut: one IP at a time inside the request; move to a job when a clear takes too long.
            for ip in ips:
                # Re-scored in the same transaction, so a released block carries this actor, not the engine's.
                with self.repository.ip_transaction(ip) as conn:
                    count = self.repository.archive_alerts_for_ip(ip, max_id, conn=conn)
                    if count:  # 0: a concurrent archive got here first and has already re-scored
                        self.recalculate_ip_reputation(
                            ip,
                            trigger_reason="alerts_archived",
                            manual_or_auto="manual",
                            conn=conn,
                            actor=_actor(audit),
                        )
                archived += count
            with self.repository.connection() as conn:
                self._audit_success(conn, audit, "alerts", f"{archived} archived")
                conn.commit()
        except Exception as exc:
            # IPs already committed stay archived: say how many, and apply their releases.
            self._audit_failure(audit, "alerts", f"{_failure_detail(exc)} after {archived} archived")
            try:
                self.sync_blocklist()
            except Exception as sync_exc:
                _log(f"Blocklist sync after a failed archive failed: {type(sync_exc).__name__}")
            raise
        self.sync_blocklist()
        return archived

    def _apply_override(
        self,
        ip: str,
        *,
        trigger_reason: str,
        now: datetime | None = None,
        audit: dict[str, str | None] | None = None,
        **override_fields,
    ) -> dict:
        """Apply an analyst override and re-score the IP under the per-IP advisory lock."""
        with self._audited(ip, audit) as conn:
            self.repository.set_ip_override_fields(ip, conn=conn, **override_fields)
            record = self.recalculate_ip_reputation(
                ip,
                trigger_reason=trigger_reason,
                manual_or_auto="manual",
                now=now,
                conn=conn,
                actor=_actor(audit),
            )
        self.sync_blocklist()
        return record

    def manual_block_ip(
        self,
        ip: str,
        reason: str | None = None,
        *,
        override_protected: bool = False,
        audit: dict[str, str | None] | None = None,
    ) -> dict:
        with self._audit_on_error(audit, ip):
            if not override_protected and is_protected_ip(ip, self.config.protected_networks):
                raise ProtectedRangeError("protected_range")
        return self._apply_override(
            ip,
            trigger_reason="manual_block_requested",
            audit=audit,
            whitelist=False,
            analyst_override="manual_block",
            blocked_until=None,
            cooldown_until=None,
            blocked_reason=reason or "manual_block",
            manual_blocked=True,
        )

    def manual_unblock_ip(self, ip: str, *, audit: dict[str, str | None] | None = None) -> dict:
        now = utc_now()
        with self._audited(ip, audit) as conn:
            existing = self._get_existing_record(ip, conn=conn)
            if existing.alert_hold_active:
                pending = existing.unresolved_alert_count + existing.malicious_alert_count
                detail = (
                    f"{pending} unresolved/malicious alert(s) still require analyst review"
                    if pending > 0
                    else "an older unresolved/malicious alert still requires analyst review"
                )
                raise RefusedAction(
                    f"Cannot unblock {ip}: alert hold is active ({detail}). "
                    "Mark all alerts safe first, or use force_unblock (admin only)."
                )
            self.repository.set_ip_override_fields(
                ip,
                conn=conn,
                whitelist=False,
                analyst_override="suppress_auto_block",
                blocked_until=None,
                cooldown_until=now + timedelta(seconds=self.config.cooldown_duration_seconds),
                blocked_reason=None,
                manual_blocked=False,
            )
            record = self.recalculate_ip_reputation(
                ip,
                trigger_reason="manual_unblock_requested",
                manual_or_auto="manual",
                now=now,
                conn=conn,
                actor=_actor(audit),
            )
        self.sync_blocklist()
        return record

    def force_unblock_ip(
        self, ip: str, duration_seconds: int | None = None, *, audit: dict[str, str | None] | None = None
    ) -> dict:
        """Admin-only: release an alert-hold block for a cooldown window, bypassing alert review."""
        now = utc_now()
        window = duration_seconds or self.config.suppress_duration_seconds
        return self._apply_override(
            ip,
            trigger_reason="force_unblock_requested",
            now=now,
            audit=audit,
            whitelist=False,
            analyst_override="force_unblock",
            blocked_until=None,
            cooldown_until=now + timedelta(seconds=max(1, window)),
            blocked_reason=None,
            manual_blocked=False,
        )

    def trust_ip(self, ip: str, *, whitelist: bool = True, audit: dict[str, str | None] | None = None) -> dict:
        return self._apply_override(
            ip,
            trigger_reason="analyst_trusted_ip",
            audit=audit,
            whitelist=whitelist,
            analyst_override="trusted",
            blocked_until=None,
            cooldown_until=None,
            blocked_reason=None,
            manual_blocked=False,
        )

    def remove_trust_ip(self, ip: str, *, audit: dict[str, str | None] | None = None) -> dict:
        return self._apply_override(
            ip,
            trigger_reason="analyst_removed_trust",
            audit=audit,
            whitelist=False,
            analyst_override=None,
            blocked_until=None,
            cooldown_until=None,
            blocked_reason=None,
            manual_blocked=False,
        )

    def suppress_auto_block(
        self,
        ip: str,
        *,
        duration_seconds: int | None = None,
        whitelist: bool | None = None,
        audit: dict[str, str | None] | None = None,
    ) -> dict:
        now = utc_now()
        suppression_window = duration_seconds or self.config.suppress_duration_seconds
        with self._audited(ip, audit) as conn:
            existing = self._get_existing_record(ip, conn=conn)
            self.repository.set_ip_override_fields(
                ip,
                conn=conn,
                whitelist=existing.whitelist if whitelist is None else whitelist,
                analyst_override="suppress_auto_block",
                blocked_until=None,
                cooldown_until=now + timedelta(seconds=max(1, suppression_window)),
                blocked_reason=None,
                manual_blocked=False,
            )
            record = self.recalculate_ip_reputation(
                ip,
                trigger_reason="temporary_auto_block_suppression",
                manual_or_auto="manual",
                now=now,
                conn=conn,
                actor=_actor(audit),
            )
        self.sync_blocklist()
        return record

    def clear_override(self, ip: str, *, audit: dict[str, str | None] | None = None) -> dict:
        with self._audited(ip, audit) as conn:
            existing = self._get_existing_record(ip, conn=conn)
            self.repository.set_ip_override_fields(
                ip,
                conn=conn,
                whitelist=existing.whitelist,
                analyst_override=None,
                blocked_until=None,
                cooldown_until=None,
                blocked_reason=None,
                manual_blocked=False,
            )
            record = self.recalculate_ip_reputation(
                ip,
                trigger_reason="analyst_cleared_override",
                manual_or_auto="manual",
                conn=conn,
                actor=_actor(audit),
            )
        self.sync_blocklist()
        return record

    def apply_ip_control(
        self,
        ip: str,
        action: str,
        *,
        reason: str | None = None,
        duration_seconds: int | None = None,
        audit: dict[str, str | None] | None = None,
    ) -> dict:
        if action == "manual_block":
            return self.manual_block_ip(ip, reason, audit=audit)
        if action == "manual_unblock":
            return self.manual_unblock_ip(ip, audit=audit)
        if action == "force_unblock":
            return self.force_unblock_ip(ip, duration_seconds=duration_seconds, audit=audit)
        if action in {"trust", "whitelist"}:
            return self.trust_ip(ip, whitelist=action == "whitelist", audit=audit)
        if action in {"clear_trust", "unwhitelist"}:
            return self.remove_trust_ip(ip, audit=audit)
        if action == "suppress_auto_block":
            return self.suppress_auto_block(ip, duration_seconds=duration_seconds, audit=audit)
        if action == "clear_override":
            return self.clear_override(ip, audit=audit)

        raise ValueError(f"Unsupported IP control action: {action}")

    def _get_existing_record(self, ip: str, conn: Connection | None = None) -> IPReputationRecord:
        existing_row = (
            self.repository.get_ip_reputation(ip, conn=conn)
            if conn is not None
            else self.repository.get_ip_reputation(ip)
        )
        return build_record_from_row(existing_row) or IPReputationRecord(ip=ip)

    @staticmethod
    def _should_record_transition(
        previous_record: IPReputationRecord,
        evaluation,
        manual_or_auto: str,
    ) -> bool:
        if previous_record.current_state != evaluation.current_state:
            return True
        if previous_record.analyst_override != evaluation.analyst_override:
            return True
        if previous_record.whitelist != evaluation.whitelist:
            return True
        if previous_record.blocked_until != evaluation.blocked_until:
            return True
        if previous_record.cooldown_until != evaluation.cooldown_until:
            return True
        if previous_record.blocked_reason != evaluation.blocked_reason:
            return True
        if manual_or_auto == "manual":
            return True
        return abs(previous_record.current_score - evaluation.current_score) >= 15
