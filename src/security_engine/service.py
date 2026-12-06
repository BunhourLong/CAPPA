from __future__ import annotations

import io
import math
import os
import re
import signal
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import psycopg
import psycopg_pool

from src.security_engine.enforcement import ensure_utc, positive_float_env, positive_int_env, utc_now
from src.security_engine.engine import SecurityEngine
from src.security_engine.parser import LogParseError, parse_nginx_log_line

DB_ERRORS = (
    psycopg.OperationalError,
    psycopg.InterfaceError,
    psycopg.errors.SerializationFailure,
    psycopg.errors.DeadlockDetected,
    psycopg_pool.PoolTimeout,
    psycopg_pool.PoolClosed,
    psycopg_pool.TooManyRequests,
)

_QUERY_STRING_RE = re.compile(r'\?[^ \t\r\n"]*')
_CREDENTIAL_KV_RE = re.compile(
    r"(?i)"
    r"((?:\b|(?<=\\x2[27]))(?:password|passwd|pwd|token|secret|api[-_]?key|session|cookie|authorization|bearer)"
    r"[A-Za-z0-9_-]*(?:\\x2[27]|\\[\"']|[\"']){0,2}\s*[:=]\s*)"
    r"(?:\"[^\"\r\n]*\"?|'[^'\r\n]*'?"
    r"|\\x22(?:(?!\\x22)[^\r\n])*(?:\\x22)?"
    r"|\\x27(?:(?!\\x27)[^\r\n])*(?:\\x27)?"
    r"|\\\"(?:(?!\\\")[^\r\n])*(?:\\\")?"
    r"|(?:(?:bearer|basic|digest|token)\s+)?[^\s\"',;)}\]&]+(?:;\s*[^\s\"',;)}\]&]+)*)"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[^\s\"',;)}\]&]+")


def _non_negative_float_env(name: str, default: float) -> float:
    """Env-backed float >= 0 (0 disables); invalid values fail fast instead of falling back."""
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        value = float(raw_value)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw_value!r}") from exc
    if value < 0 or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number >= 0, got {raw_value!r}")
    return value


class LogMonitorService:
    IDLE_LOG_INTERVAL_SECONDS = 10.0
    MAX_LOG_LINE_PREVIEW_LENGTH = 200
    MAX_CONSECUTIVE_FAILURES = 20
    DB_BACKOFF_INITIAL_SECONDS = 0.5
    DB_BACKOFF_MAX_SECONDS = 30.0
    DB_ERROR_LOG_INTERVAL_SECONDS = 60.0

    def __init__(
        self,
        engine: SecurityEngine | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        # Fail fast on bad config, before any DB work.
        self.refresh_interval_seconds = positive_float_env("REPUTATION_REFRESH_INTERVAL_SECONDS", 30.0)
        self.max_log_line_bytes = positive_int_env("MAX_LOG_LINE_BYTES", 262144)
        self.parse_failure_log_interval_seconds = positive_float_env("PARSE_FAILURE_LOG_INTERVAL_SECONDS", 60.0)
        self.heartbeat_interval_seconds = positive_float_env("ENGINE_HEARTBEAT_INTERVAL_SECONDS", 5.0)
        self.replay_max_age_seconds = _non_negative_float_env("LOG_TAIL_REPLAY_MAX_AGE_SECONDS", 900.0)
        self._debug_enabled = (os.getenv("LOG_LEVEL") or "INFO").strip().upper() == "DEBUG"

        self._now_fn = now_fn or utc_now
        self.engine = engine or SecurityEngine()
        self.engine.enforcement_service.initialize()
        self._last_idle_log_at = 0.0
        self._last_reputation_refresh_at: float | None = None
        self._last_heartbeat_mono: float | None = None
        self._last_line_at: datetime | None = None
        self.rejected_line_count = 0
        self.parse_failure_count = 0
        self.last_parse_failure_at: datetime | None = None
        self.last_parse_failure_sample: str | None = None
        self._last_parse_failure_log_at: float | None = None
        self._suppressed_parse_failure_logs = 0
        self._consecutive_failures = 0
        self._consecutive_tick_failures = 0
        self._db_backoff_seconds = 0.0
        self._last_db_error_log_at: float | None = None
        self._discarding_oversized = False
        self._oversized_line_start: int | None = None
        self._pending_retry_key: tuple[int, int, int] | None = None
        self._pending_checkpoint: dict | None = None

    def _clear_pending_line_state(self) -> None:
        self._pending_retry_key = None
        self._pending_checkpoint = None

    def _persisted_offset(self, stream) -> int:
        if self._discarding_oversized and self._oversized_line_start is not None:
            return self._oversized_line_start
        return stream.tell()

    def process_line(self, line: str):
        event = parse_nginx_log_line(line)
        stale = self._is_stale_event(event)
        if isinstance(self.engine, SecurityEngine) and self._pending_checkpoint is not None:
            if stale:
                alerts = self.engine.process_event(event, enforce=False, checkpoint=self._pending_checkpoint)
            else:
                alerts = self.engine.process_event(event, checkpoint=self._pending_checkpoint)
        elif stale:
            alerts = self.engine.process_event(event, enforce=False)
        else:
            alerts = self.engine.process_event(event)
        return event, alerts

    def _is_stale_event(self, event) -> bool:
        if self.replay_max_age_seconds <= 0:
            return False
        now = ensure_utc(self._now_fn())
        event_ts = ensure_utc(getattr(event, "timestamp", None))
        if now is None or event_ts is None:
            return False
        return (now - event_ts).total_seconds() > self.replay_max_age_seconds

    def maybe_refresh_reputations(self, monotonic_now: float | None = None, now: datetime | None = None) -> bool:
        """Periodic engine tick: refresh reputation for IPs with decay/expiry or new alerts due."""
        if monotonic_now is None:
            monotonic_now = time.monotonic()
        if (
            self._last_reputation_refresh_at is not None
            and monotonic_now - self._last_reputation_refresh_at < self.refresh_interval_seconds
        ):
            return False
        self._last_reputation_refresh_at = monotonic_now
        self.engine.enforcement_service.refresh_known_ip_states(trigger_reason="engine_tick", now=now)
        return True

    def _refresh_reputations_guarded(self) -> None:
        """Tail-loop wrapper: one tick failure must not kill the log tail."""
        try:
            ran = self.maybe_refresh_reputations()
        except DB_ERRORS as exc:
            self._log_db_error("refresh_reputations", exc)
            return
        except Exception as exc:
            self._consecutive_tick_failures += 1
            self._log(
                f"Failed to refresh reputations: {type(exc).__name__} "
                f"(consecutive_tick_failures={self._consecutive_tick_failures})"
            )
            if self._consecutive_tick_failures >= self.MAX_CONSECUTIVE_FAILURES:
                self._log("Too many consecutive refresh failures, exiting")
                raise
            return
        if ran:
            self._consecutive_tick_failures = 0

    def run_forever(self, log_path: str) -> None:
        log_file = Path(log_path)
        log_path_str = str(log_file)
        self._log(f"Security engine started. Watching {log_file}")

        has_opened = False
        active_state: tuple[int | None, int | None, int | None] = (None, None, None)
        dirty = False

        try:
            while True:
                if not log_file.exists():
                    self._refresh_reputations_guarded()
                    self._log_idle(log_file)
                    time.sleep(1.0)
                    continue

                saved_state = None
                if not has_opened:
                    try:
                        saved_state = self.engine.repository.get_tail_state(log_path_str)
                    except DB_ERRORS as exc:
                        self._backoff_after_db_error("get_tail_state", exc)
                        continue
                    self._reset_db_backoff()
                    if isinstance(saved_state, dict):
                        self._restore_saved_counters(saved_state)

                try:
                    with log_file.open("rb") as stream:
                        open_stat = os.fstat(stream.fileno())
                        cur_dev, cur_ino = open_stat.st_dev, open_stat.st_ino
                        self._discarding_oversized = False
                        self._oversized_line_start = None
                        self._clear_pending_line_state()
                        self._log(f"Opened log file: {log_file}")
                        if has_opened:
                            stream.seek(0)
                        else:
                            self._seek_initial_offset(stream, open_stat, saved_state)
                        has_opened = True
                        self._reset_idle_log_timer()
                        active_state = (cur_dev, cur_ino, stream.tell())
                        dirty = (
                            self._maybe_persist_heartbeat(log_path_str, cur_dev, cur_ino, stream.tell(), force=True)
                            is False
                        )

                        while True:
                            self._refresh_reputations_guarded()
                            if self._pending_retry_key is None and log_file.exists():
                                hb = self._maybe_persist_heartbeat(
                                    log_path_str, cur_dev, cur_ino, self._persisted_offset(stream)
                                )
                                if hb is False:
                                    continue
                                if hb is True:
                                    dirty = False

                            cur_size = os.fstat(stream.fileno()).st_size
                            if cur_size < stream.tell():
                                self._log(f"Log file shrunk ({cur_size} < {stream.tell()}), reopening at offset 0")
                                self._discarding_oversized = False
                                self._oversized_line_start = None
                                self._clear_pending_line_state()
                                active_state = (cur_dev, cur_ino, 0)
                                dirty = True
                                break

                            kind, line_start, payload = self._read_bounded_line(stream)
                            if kind == "oversized":
                                self._reset_idle_log_timer()
                                self._record_parse_failure(payload.decode("utf-8", errors="replace"))
                                active_state = (cur_dev, cur_ino, self._persisted_offset(stream))
                                dirty = True
                                continue

                            if kind == "line":
                                self._reset_idle_log_timer()
                                line = payload.decode("utf-8", errors="replace")
                                if self._handle_decoded_line(stream, cur_dev, cur_ino, line_start, line):
                                    active_state = (cur_dev, cur_ino, self._persisted_offset(stream))
                                    dirty = True
                                continue

                            pos = self._persisted_offset(stream)
                            if active_state != (cur_dev, cur_ino, pos):
                                active_state = (cur_dev, cur_ino, pos)
                                dirty = True

                            path_status = self._path_status(log_file, cur_dev, cur_ino)
                            if dirty:
                                if not self._persist_state(
                                    log_path_str,
                                    cur_dev,
                                    cur_ino,
                                    pos,
                                    include_heartbeat=(path_status != "missing"),
                                ):
                                    continue
                                dirty = False

                            if path_status == "rotated":
                                if self._drain_stream(stream, cur_dev, cur_ino):
                                    active_state = (cur_dev, cur_ino, self._persisted_offset(stream))
                                self._persist_state(
                                    log_path_str,
                                    cur_dev,
                                    cur_ino,
                                    self._persisted_offset(stream),
                                    include_heartbeat=log_file.exists(),
                                )
                                dirty = False
                                self._log(f"NGINX access log rotated, reopening {log_file} from offset 0")
                                self._reset_idle_log_timer()
                                break

                            self._log_idle(log_file)
                            time.sleep(0.5)
                except FileNotFoundError:
                    self._log_idle(log_file)
                    time.sleep(1.0)
        finally:
            if dirty:
                dev, ino, pos = active_state
                heartbeat_at = (
                    ensure_utc(self._now_fn()) if self._pending_retry_key is None and log_file.exists() else None
                )
                try:
                    self.engine.repository.save_tail_state(
                        log_path_str,
                        device=dev,
                        inode=ino,
                        byte_offset=pos,
                        last_heartbeat_at=heartbeat_at,
                        last_line_at=self._last_line_at,
                        parse_failure_count=self.parse_failure_count,
                        last_parse_failure_at=self.last_parse_failure_at,
                        last_parse_failure_sample=self.last_parse_failure_sample,
                    )
                except DB_ERRORS as exc:
                    self._log_db_error("shutdown_save_tail_state", exc)
            self.engine.repository.close()

    def _restore_saved_counters(self, saved_state: dict) -> None:
        saved_failures = saved_state.get("parse_failure_count")
        if isinstance(saved_failures, int) and saved_failures > self.parse_failure_count:
            self.parse_failure_count = saved_failures
        saved_last_line = saved_state.get("last_line_at")
        if isinstance(saved_last_line, datetime):
            self._last_line_at = ensure_utc(saved_last_line)
        saved_fail_at = saved_state.get("last_parse_failure_at")
        if isinstance(saved_fail_at, datetime):
            self.last_parse_failure_at = ensure_utc(saved_fail_at)
        saved_sample = saved_state.get("last_parse_failure_sample")
        if isinstance(saved_sample, str):
            self.last_parse_failure_sample = saved_sample

    def _seek_initial_offset(self, stream, open_stat: os.stat_result, saved_state: object) -> None:
        if not isinstance(saved_state, dict):
            self._seek_to_end(stream)
            return
        saved_dev = saved_state.get("device")
        saved_ino = saved_state.get("inode")
        saved_offset = saved_state.get("byte_offset")
        if saved_dev is None or saved_ino is None:
            self._seek_to_end(stream)
            return
        if saved_dev == open_stat.st_dev and saved_ino == open_stat.st_ino:
            if isinstance(saved_offset, int) and 0 <= saved_offset <= open_stat.st_size:
                stream.seek(saved_offset)
            else:
                self._log(
                    f"Saved offset ({saved_offset}) exceeds file size ({open_stat.st_size}), resetting offset to 0"
                )
                stream.seek(0)
            return
        self._log("Log inode changed while offline, starting from offset 0")
        stream.seek(0)

    def _read_bounded_line(self, stream) -> tuple[str, int, bytes]:
        """Read one bounded line from a binary stream without unbounded memory growth."""
        if self._discarding_oversized:
            while True:
                chunk = stream.readline(self.max_log_line_bytes)
                if not chunk:
                    return "eof", self._persisted_offset(stream), b""
                if chunk.endswith(b"\n"):
                    self._discarding_oversized = False
                    self._oversized_line_start = None
                    break

        line_start = stream.tell()
        raw = stream.readline(self.max_log_line_bytes)
        if not raw:
            return "eof", line_start, b""
        if raw.endswith(b"\n"):
            return "line", line_start, raw
        if len(raw) >= self.max_log_line_bytes:
            self._discarding_oversized = True
            self._oversized_line_start = line_start
            while True:
                chunk = stream.readline(self.max_log_line_bytes)
                if not chunk:
                    break
                if chunk.endswith(b"\n"):
                    self._discarding_oversized = False
                    self._oversized_line_start = None
                    break
            return "oversized", line_start, raw[: self.MAX_LOG_LINE_PREVIEW_LENGTH * 4]
        stream.seek(line_start)
        return "partial", line_start, b""

    def _handle_decoded_line(self, stream, dev: int, ino: int, line_start: int, line: str) -> bool:
        if self._debug_enabled:
            self._log_debug(f"Reading log line: {self._preview_line(line)}")
        line_key = (dev, ino, line_start)
        if self._pending_retry_key != line_key:
            self._pending_retry_key = line_key
            self._pending_checkpoint = {}
        try:
            event, alerts = self.process_line(line)
        except LogParseError:
            self._clear_pending_line_state()
            self._record_parse_failure(line)
            return True
        except DB_ERRORS as exc:
            stream.seek(line_start)
            self._backoff_after_db_error("process_line", exc)
            return False
        except psycopg.DataError as exc:
            self._clear_pending_line_state()
            self.rejected_line_count += 1
            self._log(f"Rejected log line on DB data error: {type(exc).__name__} (total={self.rejected_line_count})")
            return True
        except psycopg.Error as exc:
            stream.seek(line_start)
            self._consecutive_failures += 1
            self._log(
                f"Non-transient database error during process_line: {type(exc).__name__} "
                f"(consecutive_failures={self._consecutive_failures})"
            )
            if self._consecutive_failures >= self.MAX_CONSECUTIVE_FAILURES:
                self._log("Too many consecutive processing failures, exiting")
                raise
            return False
        except Exception as exc:  # one bad line must not stop the tail
            self._clear_pending_line_state()
            self.rejected_line_count += 1
            self._log(f"Failed to process log line: {type(exc).__name__} (total={self.rejected_line_count})")
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.MAX_CONSECUTIVE_FAILURES:
                self._log("Too many consecutive processing failures, exiting")
                raise
            return True

        self._clear_pending_line_state()
        self._consecutive_failures = 0
        self._reset_db_backoff()
        self._last_line_at = ensure_utc(self._now_fn())
        self._log(
            "Parsed event: "
            f"ip={event.ip} source={event.ip_source} "
            f"peer_ip={event.peer_ip} "
            f"x_forwarded_for={event.x_forwarded_for} "
            f"x_real_ip={event.x_real_ip} "
            f"endpoint={event.endpoint}"
        )
        for alert in alerts:
            self._log(
                "Alert triggered: "
                f"type={alert.alert_type} severity={alert.severity} "
                f"ip={alert.ip} endpoint={alert.endpoint}"
            )
        return True

    def _drain_stream(self, stream, dev: int, ino: int) -> bool:
        """Drain remaining complete lines on an old FD before switching to a rotated path."""
        consumed = False
        while True:
            kind, line_start, payload = self._read_bounded_line(stream)
            if kind in ("eof", "partial"):
                return consumed
            if kind == "oversized":
                self._record_parse_failure(payload.decode("utf-8", errors="replace"))
                consumed = True
                continue
            if self._handle_decoded_line(stream, dev, ino, line_start, payload.decode("utf-8", errors="replace")):
                consumed = True

    @staticmethod
    def _path_status(log_file: Path, cur_dev: int, cur_ino: int) -> str:
        try:
            path_stat = os.stat(log_file)
        except FileNotFoundError:
            return "missing"
        if (path_stat.st_dev, path_stat.st_ino) != (cur_dev, cur_ino):
            return "rotated"
        return "same"

    def _record_parse_failure(self, raw_sample: str) -> None:
        self.parse_failure_count += 1
        self.rejected_line_count += 1
        self.last_parse_failure_at = ensure_utc(self._now_fn())
        self.last_parse_failure_sample = self._sanitize_sample(raw_sample)

        mono = time.monotonic()
        if (
            self._last_parse_failure_log_at is None
            or mono - self._last_parse_failure_log_at >= self.parse_failure_log_interval_seconds
        ):
            suppressed = self._suppressed_parse_failure_logs
            self._suppressed_parse_failure_logs = 0
            self._last_parse_failure_log_at = mono
            extra = f" suppressed={suppressed}" if suppressed else ""
            self._log(
                f"Rejected unparseable log line (total={self.parse_failure_count}{extra} "
                f"sample={self.last_parse_failure_sample!r})"
            )
        else:
            self._suppressed_parse_failure_logs += 1

    def _persist_state(
        self,
        log_path: str,
        device: int | None,
        inode: int | None,
        byte_offset: int | None,
        *,
        include_heartbeat: bool = False,
    ) -> bool:
        heartbeat_at = ensure_utc(self._now_fn()) if include_heartbeat else None
        try:
            self.engine.repository.save_tail_state(
                log_path,
                device=device,
                inode=inode,
                byte_offset=byte_offset,
                last_heartbeat_at=heartbeat_at,
                last_line_at=self._last_line_at,
                parse_failure_count=self.parse_failure_count,
                last_parse_failure_at=self.last_parse_failure_at,
                last_parse_failure_sample=self.last_parse_failure_sample,
            )
        except DB_ERRORS as exc:
            self._backoff_after_db_error("save_tail_state", exc)
            return False
        self._reset_db_backoff()
        if include_heartbeat:
            self._last_heartbeat_mono = time.monotonic()
        return True

    def _maybe_persist_heartbeat(
        self,
        log_path: str,
        device: int | None,
        inode: int | None,
        byte_offset: int | None,
        *,
        force: bool = False,
    ) -> bool | None:
        mono = time.monotonic()
        if (
            force
            or self._last_heartbeat_mono is None
            or mono - self._last_heartbeat_mono >= self.heartbeat_interval_seconds
        ):
            return self._persist_state(log_path, device, inode, byte_offset, include_heartbeat=True)
        return None

    def _next_db_backoff(self) -> float:
        if self._db_backoff_seconds <= 0.0:
            self._db_backoff_seconds = self.DB_BACKOFF_INITIAL_SECONDS
        else:
            self._db_backoff_seconds = min(self._db_backoff_seconds * 2.0, self.DB_BACKOFF_MAX_SECONDS)
        return self._db_backoff_seconds

    def _reset_db_backoff(self) -> None:
        self._db_backoff_seconds = 0.0
        self._last_db_error_log_at = None

    def _log_db_error(self, context: str, exc: Exception, delay: float | None = None) -> None:
        mono = time.monotonic()
        if (
            self._last_db_error_log_at is not None
            and mono - self._last_db_error_log_at < self.DB_ERROR_LOG_INTERVAL_SECONDS
        ):
            return
        self._last_db_error_log_at = mono
        backoff_note = f", backing off {delay:.1f}s" if delay is not None else ""
        self._log(f"Database error during {context}: {type(exc).__name__}{backoff_note}")

    def _backoff_after_db_error(self, context: str, exc: Exception) -> None:
        delay = self._next_db_backoff()
        self._log_db_error(context, exc, delay)
        time.sleep(delay)

    @staticmethod
    def _seek_to_end(stream) -> None:
        try:
            if stream.seekable():
                stream.seek(0, os.SEEK_END)
        except (io.UnsupportedOperation, OSError):
            return

    @staticmethod
    def _log(message: str) -> None:
        print(f"[security_engine] {message}", flush=True)

    def _log_debug(self, message: str) -> None:
        if self._debug_enabled:
            self._log(message)

    @classmethod
    def _sanitize_sample(cls, text: str, max_len: int | None = None) -> str:
        limit = cls.MAX_LOG_LINE_PREVIEW_LENGTH if max_len is None else max_len
        bounded = text[: max(limit * 4, 1024)]
        redacted = _QUERY_STRING_RE.sub("?[redacted]", bounded)
        redacted = _CREDENTIAL_KV_RE.sub(r"\1[redacted]", redacted)
        redacted = _BEARER_RE.sub(r"\1 [redacted]", redacted)
        out: list[str] = []
        length = 0
        for ch in redacted:
            code = ord(ch)
            if ch == "\n":
                piece = "\\n"
            elif ch == "\r":
                piece = "\\r"
            elif ch == "\t":
                piece = "\\t"
            elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or ch in ("\u2028", "\u2029"):
                piece = f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"
            else:
                piece = ch
            if length + len(piece) > limit:
                break
            out.append(piece)
            length += len(piece)
        return "".join(out)

    @classmethod
    def _preview_line(cls, line: str) -> str:
        preview = cls._sanitize_sample(line.strip(), max_len=cls.MAX_LOG_LINE_PREVIEW_LENGTH)
        return preview

    def _log_idle(self, log_file: Path) -> None:
        now = time.monotonic()
        if now - self._last_idle_log_at < self.IDLE_LOG_INTERVAL_SECONDS:
            return

        self._last_idle_log_at = now
        self._log(f"Waiting for logs... path={log_file}")

    def _reset_idle_log_timer(self) -> None:
        self._last_idle_log_at = time.monotonic()


def main() -> None:
    log_path = os.getenv("NGINX_ACCESS_LOG", "/var/log/nginx/access.log")

    def _on_sigterm(signum, frame) -> None:  # noqa: ARG001 - signal handler signature
        # Raise instead of exit so run_forever's finally closes the repository cleanly.
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _on_sigterm)
    LogMonitorService().run_forever(log_path)


if __name__ == "__main__":
    main()
