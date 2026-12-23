from __future__ import annotations

import hmac
import json
import os
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from math import ceil, isfinite
from pathlib import Path
from typing import Annotated, TypeVar
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError
from starlette.concurrency import run_in_threadpool

from src.api.auth import (
    SESSION_COOKIE,
    SESSION_TTL,
    UserSession,
    create_session_cookie,
    get_current_user,
    hash_password,
    load_session_secret,
    validate_password,
    verify_password,
)
from src.api.schemas import (
    AlertResponse,
    AlertsPerHour,
    AlertStatusSummary,
    AlertsViewResponse,
    AlertTypeCount,
    BlockedIPResponse,
    BlockIPRequest,
    CurrentUserResponse,
    DashboardStats,
    DashboardViewResponse,
    DeleteAlertsResponse,
    IngestedAlertResponse,
    IngestEventRequest,
    IngestEventResponse,
    IPControlRequest,
    LoginRequest,
    MapPointResponse,
    SeverityCount,
    TopIPEntry,
    UpdateAlertStatusRequest,
)
from src.core.geo import describe_ip_scope, lookup_ip_location
from src.core.http_models import DetectionAlert, HTTPLogEvent
from src.security_engine.enforcement import ensure_utc, positive_float_env, utc_now
from src.security_engine.enforcement_service import EnforcementService, ProtectedRangeError
from src.security_engine.engine import SecurityEngine
from src.security_engine.intelligence import ASNResolver
from src.security_engine.repository import SecurityRepository

# Validate before the repository (or anything else) is constructed: fail closed at import.
SESSION_SECRET = load_session_secret()
ENGINE_STALE_AFTER_SECONDS = positive_float_env("ENGINE_STALE_AFTER_SECONDS", 30.0)

# Interactive docs expose the full API surface: off unless explicitly enabled for local dev.
_DOCS_ON = os.getenv("API_DOCS_ENABLED", "").lower() == "true"
app = FastAPI(
    title="CyberSIEM Alert API",
    version="0.1.0",
    docs_url="/docs" if _DOCS_ON else None,
    redoc_url="/redoc" if _DOCS_ON else None,
    openapi_url="/openapi.json" if _DOCS_ON else None,
)
repository = SecurityRepository()
enforcement_service = EnforcementService(repository=repository)
security_engine = SecurityEngine(
    repository=repository,
    enforcement_service=enforcement_service,
)
asn_resolver = ASNResolver()

# Compiled React UI (frontend/, built by Vite). The api Docker image builds it; for local
# runs, `npm run build` inside frontend/ or point FRONTEND_DIST_DIR elsewhere.
FRONTEND_DIST_DIR = Path(os.getenv("FRONTEND_DIST_DIR") or Path(__file__).resolve().parents[2] / "frontend" / "dist")

DEFAULT_ALERT_LIMIT = 100
DEFAULT_MAP_LIMIT = 200
Limit = Annotated[int, Query(ge=1, le=1000)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]
Hours = Annotated[int, Query(ge=1, le=720)]
MAX_MAP_SCAN_LIMIT = 2000
INGEST_MAX_CLOCK_SKEW = timedelta(hours=1)  # caller-supplied timestamps must be this close to now

_NO_CACHE_PATHS = frozenset({"/login", "/ready"})
_NO_CACHE_PREFIX = "/api/"

_PayloadModel = TypeVar("_PayloadModel", bound=BaseModel)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if os.getenv("SESSION_SECURE", "").lower() in ("1", "true", "yes"):
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.url.path in _NO_CACHE_PATHS or request.url.path.startswith(_NO_CACHE_PREFIX):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    return response


# Pre-computed dummy hash — verify_password is always called so invalid usernames
# take the same time as valid ones (prevents username enumeration via timing).
_DUMMY_PASSWORD_HASH: str = hash_password("__timing_safety_dummy__")


def _serialize_alert(alert: dict) -> AlertResponse:
    payload = dict(alert)
    payload["ip_scope"] = describe_ip_scope(payload["ip"])

    location = lookup_ip_location(payload["ip"])
    if location:
        payload["country"] = location.get("country")
        payload["country_code"] = location.get("country_code")
        payload["city"] = location.get("city")
        payload["subdivision"] = location.get("subdivision")
        payload["accuracy_radius_km"] = location.get("accuracy_radius_km")
    else:
        payload["country"] = None
        payload["country_code"] = None
        payload["city"] = None
        payload["subdivision"] = None
        payload["accuracy_radius_km"] = None

    payload["reputation_status"] = payload.get("reputation_status") or payload.get("current_state")
    payload["current_state"] = payload.get("current_state") or payload.get("reputation_status")
    payload["current_score"] = float(payload.get("current_score") or 0)
    payload["lifetime_score"] = float(payload.get("lifetime_score") or 0)
    payload["alert_count"] = int(payload.get("alert_count") or payload.get("total_alert_count") or 0)
    payload["malicious_count"] = int(payload.get("malicious_count") or payload.get("malicious_alert_count") or 0)
    payload["block_count"] = int(payload.get("block_count") or 0)
    payload["offense_streak"] = int(payload.get("offense_streak") or 0)
    payload["manual_blocked"] = bool(payload.get("manual_blocked", False))
    payload["blocked_reason"] = payload.get("blocked_reason")
    payload["whitelist"] = bool(payload.get("whitelist", False))
    payload["threshold_reached"] = bool(payload.get("threshold_reached", False))
    for count_field in (
        "total_alert_count",
        "safe_alert_count",
        "unresolved_alert_count",
        "malicious_alert_count",
    ):
        payload[count_field] = int(payload.get(count_field) or 0)
    payload["alert_hold_active"] = bool(payload.get("alert_hold_active", False))
    payload["reputation_reasons"] = list(payload.get("reputation_reasons") or [])
    payload["block_countdown_seconds"] = _seconds_until(payload.get("blocked_until"))
    payload["cooldown_countdown_seconds"] = _seconds_until(payload.get("cooldown_until"))
    payload["confidence"] = int(payload.get("confidence") or 50)
    return AlertResponse.model_validate(payload)


def _list_serialized_alerts(
    limit: Limit = DEFAULT_ALERT_LIMIT,
    offset: Offset = 0,
    filter_type: str | None = None,
    filter_severity: str | None = None,
    filter_status: str | None = None,
    filter_ip: str | None = None,
    blocked_only: bool = False,
) -> list[AlertResponse]:
    alerts = repository.list_alerts(
        limit=limit,
        offset=offset,
        filter_type=filter_type or None,
        filter_severity=filter_severity or None,
        filter_status=filter_status or None,
        filter_ip=filter_ip or None,
        blocked_only=blocked_only,
    )
    return [_serialize_alert(alert) for alert in alerts]


def _serialize_blocked_ip(record: dict) -> BlockedIPResponse:
    payload = dict(record)
    payload["reputation_status"] = payload.get("reputation_status") or payload.get("current_state") or "trusted"
    payload["current_state"] = payload.get("current_state") or payload.get("reputation_status")
    payload["current_score"] = float(payload.get("current_score") or 0)
    payload["lifetime_score"] = float(payload.get("lifetime_score") or 0)
    payload["manual_blocked"] = bool(payload.get("manual_blocked", False))
    payload["whitelist"] = bool(payload.get("whitelist", False))
    payload["block_count"] = int(payload.get("block_count") or 0)
    payload["offense_streak"] = int(payload.get("offense_streak") or 0)
    payload["alert_hold_active"] = bool(payload.get("alert_hold_active", False))
    unresolved = int(payload.get("unresolved_alert_count") or 0)
    malicious = int(payload.get("malicious_alert_count") or 0)
    payload["unblock_eligible"] = not payload["alert_hold_active"] and unresolved == 0 and malicious == 0
    payload["reputation_reasons"] = list(payload.get("reputation_reasons") or [])
    payload["block_countdown_seconds"] = _seconds_until(payload.get("blocked_until"))
    payload["cooldown_countdown_seconds"] = _seconds_until(payload.get("cooldown_until"))
    return BlockedIPResponse.model_validate(payload)


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


def _spa_index() -> Response:
    """Serve the React shell; the client router and auth guard take it from there."""
    index_file = FRONTEND_DIST_DIR / "index.html"
    if not index_file.is_file():
        return PlainTextResponse(
            "Cappa UI is not built. Run `npm ci && npm run build` in frontend/.",
            status_code=503,
        )
    return HTMLResponse(
        index_file.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-cache"},
    )


def _require_user(request: Request) -> tuple[UserSession | None, object]:
    """Any authenticated user, else 401. The React UI redirects to /login on 401."""
    session = get_current_user(request, repository, SESSION_SECRET)
    if session is None:
        return None, JSONResponse({"detail": "Authentication required"}, status_code=401)
    return session, None


def _require_analyst(request: Request) -> tuple[UserSession | None, object]:
    """Analyst or admin, else 403. The React UI shows its access-denied screen on 403."""
    session, err = _require_user(request)
    if err:
        return None, err
    if not session.is_analyst():
        return None, JSONResponse({"detail": "Analyst role required"}, status_code=403)
    return session, None


def _require_admin(request: Request) -> tuple[UserSession | None, object]:
    """Admin only, else 403."""
    session, err = _require_user(request)
    if err:
        return None, err
    if not session.is_admin():
        return None, JSONResponse({"detail": "Admin role required"}, status_code=403)
    return session, None


# ---------------------------------------------------------------------------
# Login lockout (in-memory, per-username and per-IP, fixed window)
# ---------------------------------------------------------------------------
_MAX_LOGIN_FAILURES = 5  # per account
_IP_MAX_FAILURES = 20  # per source IP (covers credential-spray across accounts)
_LOCKOUT_SECONDS = 300  # 5 minutes for both windows
_MAX_LOCKOUT_ENTRIES = 10_000  # per store; usernames and IPs are attacker-chosen


# username -> (fail_count, first_failure_timestamp)
_login_lockouts: dict[str, tuple[int, float]] = {}
# ip -> (fail_count, first_failure_timestamp)
_ip_login_attempts: dict[str, tuple[int, float]] = {}


def _remaining(store: dict[str, tuple[int, float]], key: str, max_fails: int) -> int:
    """Seconds remaining in lockout for *key* in *store*. 0 = not locked."""
    entry = store.get(key)
    if not entry or entry[0] < max_fails:
        return 0
    elapsed = time.time() - entry[1]
    if elapsed >= _LOCKOUT_SECONDS:
        store.pop(key, None)
        return 0
    return int(ceil(_LOCKOUT_SECONDS - elapsed))


def _record_failure(store: dict[str, tuple[int, float]], key: str) -> None:
    # The dict stays in first-failure order, so the oldest entries are at the front.
    now = time.time()
    entry = store.get(key)
    if entry and (now - entry[1]) >= _LOCKOUT_SECONDS:
        del store[key]  # window expired: re-insert at the back
        entry = None
    count, first = entry or (0, now)
    store[key] = (count + 1, first)
    # shortcut: flushing a lockout costs 10,000 password checks, which raises the bar without
    # preventing it. Revisit in the T-015 auth audit.
    while True:
        oldest = next(iter(store))
        if len(store) <= _MAX_LOCKOUT_ENTRIES and now - store[oldest][1] < _LOCKOUT_SECONDS:
            break
        del store[oldest]


def _lockout_remaining(username: str) -> int:
    return _remaining(_login_lockouts, username, _MAX_LOGIN_FAILURES)


def _ip_lockout_remaining(ip: str) -> int:
    return _remaining(_ip_login_attempts, ip, _IP_MAX_FAILURES)


def _record_login_failure(username: str, ip: str | None) -> None:
    _record_failure(_login_lockouts, username)
    if ip:
        _record_failure(_ip_login_attempts, ip)


def _clear_lockout(username: str) -> None:
    _login_lockouts.pop(username, None)
    # Intentionally do NOT clear the per-IP counter — one success doesn't mean
    # that IP has stopped spraying other accounts.


# ---------------------------------------------------------------------------
# Audit logging
# ---------------------------------------------------------------------------


def _client_ip(request: Request) -> str | None:
    # uvicorn's ProxyHeadersMiddleware (FORWARDED_ALLOW_IPS) resolves the trusted
    # proxy chain into request.client; the raw X-Forwarded-For header is untrusted.
    return request.client.host if request.client else None


def _audit(actor: str | None, action: str, target: str | None, request: Request) -> None:
    repository.log_audit_event(
        actor=actor or "anonymous",
        action=action,
        target=target,
        source_ip=_client_ip(request),
    )


@app.post("/login", response_model=CurrentUserResponse)
@app.post("/api/auth/login", response_model=CurrentUserResponse)
async def login(request: Request):
    payload = await _parse_payload(request, LoginRequest)
    username = payload.username
    password = payload.password
    source_ip = _client_ip(request)

    # Per-IP check first — catches spray attacks targeting many accounts from one IP.
    if source_ip:
        ip_remaining = _ip_lockout_remaining(source_ip)
        if ip_remaining > 0:
            _audit(username or "unknown", "ip_login_blocked", source_ip, request)
            mins = ceil(ip_remaining / 60)
            return JSONResponse(
                {"detail": f"Too many requests from your IP. Try again in {mins} minute{'s' if mins != 1 else ''}."},
                status_code=429,
            )

    # Per-username check.
    lockout_secs = _lockout_remaining(username)
    if lockout_secs > 0:
        _audit(username, "login_blocked", None, request)
        mins = ceil(lockout_secs / 60)
        return JSONResponse(
            {"detail": f"Too many failed attempts. Try again in {mins} minute{'s' if mins != 1 else ''}."},
            status_code=429,
        )

    user = repository.get_user_by_username(username)

    # Always call verify_password to prevent username enumeration via timing side-channel.
    phash = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
    password_ok = verify_password(password, phash)

    if not user or not user["is_active"] or not password_ok:
        _record_login_failure(username, source_ip)
        _audit(username, "login_failure", None, request)
        remaining = _lockout_remaining(username)
        if remaining > 0:
            mins = ceil(remaining / 60)
            msg = f"Invalid credentials. Account locked for {mins} minute{'s' if mins != 1 else ''}."
        else:
            entry = _login_lockouts.get(username)
            attempts_left = _MAX_LOGIN_FAILURES - (entry[0] if entry else 0)
            msg = f"Invalid username or password. {attempts_left} attempt{'s' if attempts_left != 1 else ''} remaining before lockout."
        return JSONResponse({"detail": msg}, status_code=401)

    _clear_lockout(username)
    _audit(username, "login_success", None, request)
    response = JSONResponse(CurrentUserResponse(username=user["username"], role=user["role"]).model_dump())
    cookie = create_session_cookie(user["id"], SESSION_SECRET)
    secure_flag = os.getenv("SESSION_SECURE", "").lower() in ("1", "true", "yes")
    response.set_cookie(
        SESSION_COOKIE,
        cookie,
        httponly=True,
        samesite="strict",
        secure=secure_flag,
        max_age=SESSION_TTL,
    )
    return response


@app.post("/logout", status_code=204)
@app.post("/api/auth/logout", status_code=204)
def logout(request: Request):
    session = get_current_user(request, repository, SESSION_SECRET)
    if session:
        _audit(session.username, "logout", None, request)
    secure_flag = os.getenv("SESSION_SECURE", "").lower() in ("1", "true", "yes")
    response = Response(status_code=204)
    response.delete_cookie(
        SESSION_COOKIE,
        httponly=True,
        samesite="strict",
        secure=secure_flag,
    )
    return response


def _seconds_until(timestamp: datetime | None) -> int | None:
    if timestamp is None:
        return None

    normalized = _normalize_timestamp(timestamp)
    remaining = (normalized - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        return 0
    return int(ceil(remaining))


def _build_dashboard_stats(hours: int) -> DashboardStats:
    return DashboardStats(
        alert_type_counts=[
            AlertTypeCount(type=row["type"], count=row["count"])
            for row in repository.get_alert_type_counts(hours=hours)
        ],
        severity_counts=[
            SeverityCount(severity=row["severity"], count=row["count"])
            for row in repository.get_severity_counts(hours=hours)
        ],
        top_ips=[
            TopIPEntry(
                ip=row["ip"],
                alert_count=row["alert_count"],
                current_state=row["current_state"],
                current_score=float(row["current_score"]),
            )
            for row in repository.get_top_ips_by_alert_count(limit=10, hours=hours)
        ],
        alerts_per_hour=[
            AlertsPerHour(hour=row["hour"], count=row["count"]) for row in repository.get_alerts_per_hour(hours=hours)
        ],
        hours_window=hours,
    )


def _build_map_points(limit: int) -> list[MapPointResponse]:
    requested_limit = max(1, limit)
    scan_limit = min(max(requested_limit * 10, requested_limit), MAX_MAP_SCAN_LIMIT)
    points: list[MapPointResponse] = []
    seen_points: set[tuple[str, float, float, str, str]] = set()

    for alert in repository.list_alert_map_rows(limit=scan_limit):
        location = lookup_ip_location(alert["ip"])
        if not location:
            continue

        latitude = location.get("lat")
        longitude = location.get("lon")
        if latitude is None or longitude is None:
            continue

        latitude = float(latitude)
        longitude = float(longitude)
        if not isfinite(latitude) or not isfinite(longitude):
            continue

        point_key = (
            alert["ip"],
            latitude,
            longitude,
            alert["severity"],
            alert["type"],
        )
        if point_key in seen_points:
            continue

        asn_result = asn_resolver.lookup(alert["ip"])
        points.append(
            MapPointResponse(
                ip=alert["ip"],
                lat=latitude,
                lon=longitude,
                severity=alert["severity"],
                type=alert["type"],
                country=location.get("country"),
                country_code=location.get("country_code"),
                city=location.get("city"),
                subdivision=location.get("subdivision"),
                accuracy_radius_km=location.get("accuracy_radius_km"),
                organization=asn_result.organization,
                is_hosting_provider=asn_result.is_datacenter,
            )
        )
        seen_points.add(point_key)

        if len(points) >= requested_limit:
            break

    return points


def _is_valid_ip(candidate: str | None) -> bool:
    if not candidate or candidate == "-":
        return False

    try:
        ip_address(candidate)
    except ValueError:
        return False
    return True


def _resolve_ingest_ip(payload: IngestEventRequest) -> tuple[str, str]:
    if _is_valid_ip(payload.ip):
        return payload.ip, payload.ip_source or "payload_ip"

    raise HTTPException(status_code=422, detail="No valid client IP was provided for ingestion")


def _normalize_timestamp(timestamp: datetime | None) -> datetime:
    if timestamp is None:
        return datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp


def _build_request_target(payload: IngestEventRequest) -> str:
    if payload.request_target:
        return payload.request_target
    if payload.query:
        return f"{payload.endpoint}?{payload.query}"
    return payload.endpoint


def _build_raw_ingest_record(
    payload: IngestEventRequest,
    resolved_ip: str,
    resolved_source: str,
) -> str:
    if payload.raw_line:
        return payload.raw_line

    return json.dumps(
        {
            "source": "api_ingest",
            "resolved_ip": resolved_ip,
            "resolved_ip_source": resolved_source,
            "peer_ip": payload.peer_ip,
            "x_forwarded_for": payload.x_forwarded_for,
            "x_real_ip": payload.x_real_ip,
            "cf_connecting_ip": payload.cf_connecting_ip,
            "metadata": payload.metadata,
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def _build_ingest_event(payload: IngestEventRequest) -> HTTPLogEvent:
    resolved_ip, resolved_source = _resolve_ingest_ip(payload)
    return HTTPLogEvent(
        timestamp=_normalize_timestamp(payload.timestamp),
        ip=resolved_ip,
        method=payload.method,
        endpoint=payload.endpoint,
        status_code=payload.status_code,
        user_agent=payload.user_agent,
        request_target=_build_request_target(payload),
        raw_line=_build_raw_ingest_record(payload, resolved_ip, resolved_source),
        query=payload.query,
        referer=payload.referer,
        ip_source=resolved_source,
        peer_ip=payload.peer_ip or "-",
        x_forwarded_for=payload.x_forwarded_for or "-",
        x_real_ip=payload.x_real_ip or "-",
        cf_connecting_ip=payload.cf_connecting_ip or "-",
    )


async def _parse_payload(request: Request, model: type[_PayloadModel]) -> _PayloadModel:
    """Validate a JSON or form-encoded request body against *model*."""
    content_type = request.headers.get("content-type", "")

    if "application/json" in content_type:
        try:
            raw_payload = await request.json()
        except (ValueError, RecursionError) as exc:
            raise HTTPException(status_code=422, detail="Invalid JSON payload") from exc
    else:
        try:
            body = (await request.body()).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=422, detail="Invalid form payload") from exc
        parsed = parse_qs(body, keep_blank_values=True)
        raw_payload = {key: values[-1] for key, values in parsed.items()}

    try:
        return model.model_validate(raw_payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422, detail=exc.errors(include_url=False, include_input=False, include_context=False)
        ) from exc


@app.on_event("startup")
def startup() -> None:
    enforcement_service.initialize()
    _seed_default_admin()


@app.on_event("shutdown")
def shutdown() -> None:
    repository.close()


def _seed_default_admin() -> None:
    import sys as _sys

    admin_user = os.getenv("ADMIN_USERNAME", "")
    admin_pass = os.getenv("ADMIN_PASSWORD", "")
    if not admin_user or not admin_pass:
        return
    policy_err = validate_password(admin_pass)
    if policy_err:
        print(
            f"WARNING: ADMIN_PASSWORD does not meet policy ({policy_err}) — skipping seed.",
            file=_sys.stderr,
        )
        return
    if not repository.get_user_by_username(admin_user):
        repository.create_user(admin_user, hash_password(admin_pass), role="admin")
        repository.log_audit_event(
            actor="system",
            action="user_created",
            target=admin_user,
            source_ip=None,
        )


@app.get("/")
def root(request: Request):
    if _wants_html(request):
        return _spa_index()
    return {
        "status": "CyberSIEM running",
        "services": ["nginx", "security_engine", "api"],
    }


@app.get("/health")
def health():
    return {"status": "ok", "enforcement_mode": enforcement_service.config.enforcement_mode}


@app.get("/ready")
def ready():
    stale_after = positive_float_env("ENGINE_STALE_AFTER_SECONDS", 30.0)
    try:
        state = repository.get_engine_readiness_state()
    except Exception:  # noqa: BLE001 — public probe must never leak raw errors or paths
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reason": "db_unreachable",
                "db": "error",
                "heartbeat_age_seconds": None,
                "last_line_age_seconds": None,
                "parse_failure_count": None,
            },
        )

    now = utc_now()
    row = state if isinstance(state, dict) else None
    last_heartbeat_at = ensure_utc(row.get("last_heartbeat_at")) if row is not None else None
    last_line_at = ensure_utc(row.get("last_line_at")) if row is not None else None
    raw_failures = row.get("parse_failure_count") if row is not None else None
    parse_failure_count = int(raw_failures) if isinstance(raw_failures, int) else (0 if row is not None else None)
    last_line_age = round(max(0.0, (now - last_line_at).total_seconds()), 3) if last_line_at is not None else None

    if last_heartbeat_at is None:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reason": "no_heartbeat",
                "db": "ok",
                "heartbeat_age_seconds": None,
                "last_line_age_seconds": last_line_age,
                "parse_failure_count": parse_failure_count,
            },
        )

    raw_heartbeat_age = (now - last_heartbeat_at).total_seconds()
    heartbeat_age = round(max(0.0, raw_heartbeat_age), 3)
    if raw_heartbeat_age > stale_after:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "reason": "engine_stale",
                "db": "ok",
                "heartbeat_age_seconds": heartbeat_age,
                "last_line_age_seconds": last_line_age,
                "parse_failure_count": parse_failure_count,
            },
        )

    return {
        "status": "ready",
        "reason": "ok",
        "db": "ok",
        "heartbeat_age_seconds": heartbeat_age,
        "last_line_age_seconds": last_line_age,
        "parse_failure_count": parse_failure_count,
    }


# ---------------------------------------------------------------------------
# React UI: client-side routes all load the same shell
# ---------------------------------------------------------------------------


@app.get("/login", response_class=HTMLResponse)
@app.get("/dashboard", response_class=HTMLResponse)
@app.get("/denied", response_class=HTMLResponse)
def ui_page():
    return _spa_index()


@app.get("/alerts")
def alerts_page(
    request: Request,
    limit: Limit = DEFAULT_ALERT_LIMIT,
    offset: Offset = 0,
    type: str = "",
    severity: str = "",
    status: str = "",
    ip: str = "",
    blocked_only: bool = False,
):
    if _wants_html(request):
        return _spa_index()
    _, err = _require_analyst(request)
    if err:
        return err
    return _list_serialized_alerts(
        limit=limit,
        offset=offset,
        filter_type=type or None,
        filter_severity=severity or None,
        filter_status=status or None,
        filter_ip=ip or None,
        blocked_only=blocked_only,
    )


# ---------------------------------------------------------------------------
# React UI: JSON endpoints
# ---------------------------------------------------------------------------


@app.get("/api/auth/me", response_model=CurrentUserResponse)
def current_user(request: Request):
    session, err = _require_user(request)
    if err:
        return err
    return CurrentUserResponse(username=session.username, role=session.role)


@app.get("/api/ui/dashboard", response_model=DashboardViewResponse)
def dashboard_view(request: Request, limit: Limit = DEFAULT_ALERT_LIMIT):
    _, err = _require_user(request)
    if err:
        return err
    statuses = Counter(alert["status"] for alert in repository.list_alerts(limit=limit))
    return DashboardViewResponse(
        analytics=_build_dashboard_stats(hours=24),
        alert_summary=AlertStatusSummary(
            loaded=sum(statuses.values()),
            unresolved=statuses["unresolved"],
            safe=statuses["safe"],
            malicious=statuses["malicious"],
        ),
        state_counts=repository.count_ip_states(),
        blocked_ips=[_serialize_blocked_ip(record) for record in repository.list_blocked_ips()],
        top_offenders=[_serialize_blocked_ip(record) for record in repository.list_top_ip_reputations(limit=10)],
        recent_transitions=repository.list_recent_reputation_transitions(limit=20),
        enforcement_mode=enforcement_service.config.enforcement_mode,
    )


@app.get("/api/ui/map-points", response_model=list[MapPointResponse])
def map_points_view(request: Request, limit: Limit = DEFAULT_MAP_LIMIT):
    _, err = _require_user(request)
    if err:
        return err
    return _build_map_points(limit)


@app.get("/api/ui/alerts", response_model=AlertsViewResponse)
def alerts_view(
    request: Request,
    limit: Limit = DEFAULT_ALERT_LIMIT,
    offset: Offset = 0,
    type: str = "",
    severity: str = "",
    status: str = "",
    ip: str = "",
    blocked_only: bool = False,
):
    _, err = _require_analyst(request)
    if err:
        return err
    return AlertsViewResponse(
        alerts=_list_serialized_alerts(
            limit=limit,
            offset=offset,
            filter_type=type or None,
            filter_severity=severity or None,
            filter_status=status or None,
            filter_ip=ip or None,
            blocked_only=blocked_only,
        ),
        alert_types=repository.get_distinct_alert_types(),
        blocked_ip_count=len(repository.list_blocked_ips()),
        enforcement_mode=enforcement_service.config.enforcement_mode,
    )


@app.get("/api/alerts", response_model=list[AlertResponse])
def list_alerts(
    request: Request,
    limit: Limit = DEFAULT_ALERT_LIMIT,
    offset: Offset = 0,
    type: str = "",
    severity: str = "",
    status: str = "",
    ip: str = "",
    blocked_only: bool = False,
):
    _, err = _require_analyst(request)
    if err:
        return err
    return _list_serialized_alerts(
        limit=limit,
        offset=offset,
        filter_type=type or None,
        filter_severity=severity or None,
        filter_status=status or None,
        filter_ip=ip or None,
        blocked_only=blocked_only,
    )


@app.get("/api/dashboard-stats", response_model=DashboardStats)
def dashboard_stats(request: Request, hours: Hours = 24):
    _, err = _require_user(request)
    if err:
        return err
    return _build_dashboard_stats(hours=hours)


@app.get("/blocked-ips", response_model=list[BlockedIPResponse])
def list_blocked_ips(request: Request):
    _, err = _require_analyst(request)
    if err:
        return err
    return [_serialize_blocked_ip(record) for record in repository.list_blocked_ips()]


@app.post("/ingest-event", response_model=IngestEventResponse, status_code=202)
async def ingest_event(request: Request):
    # Shared-secret auth, read per request; empty counts as unset. Checked before the body is parsed.
    expected = os.getenv("INGEST_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Ingestion disabled")
    scheme, _, supplied = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Unauthorized")
    payload = await _parse_payload(request, IngestEventRequest)
    if payload.timestamp is not None:
        try:
            skew = abs(_normalize_timestamp(payload.timestamp) - datetime.now(timezone.utc))
        except OverflowError:
            skew = None
        if skew is None or skew > INGEST_MAX_CLOCK_SKEW:
            raise HTTPException(status_code=422, detail="timestamp out of range")
    # Blocking IO (database, files): keep it off the event loop.
    event = await run_in_threadpool(_build_ingest_event, payload)
    alerts = await run_in_threadpool(security_engine.process_event, event)
    return IngestEventResponse(
        ip=event.ip,
        ip_source=event.ip_source,
        alert_count=len(alerts),
        alerts=[
            IngestedAlertResponse(
                id=alert.id,
                type=alert.alert_type,
                severity=alert.severity,
                message=alert.message,
            )
            for alert in alerts
        ],
    )


@app.post("/blocked-ips", response_model=BlockedIPResponse)
@app.post("/api/blocked-ips", response_model=BlockedIPResponse)
async def block_ip_entry(request: Request):
    session, err = _require_analyst(request)
    if err:
        return err
    payload = await _parse_payload(request, BlockIPRequest)
    return _serialize_blocked_ip(_manual_block(session.username, payload, request))


def _require_single_ip(ip: str) -> None:
    # Before any change or audit row, so unvalidated text never reaches the append-only table.
    if not _is_valid_ip(ip) or "%" in ip:
        raise HTTPException(status_code=422, detail="Expected a single IPv4 or IPv6 address")


def _audit_entry(actor: str, action: str, request: Request) -> dict[str, str | None]:
    """Who is doing what, for the service to record with its outcome."""
    return {"actor": actor, "action": action, "source_ip": _client_ip(request)}


def _manual_block(username: str, payload: BlockIPRequest | IPControlRequest, request: Request) -> dict:
    _require_single_ip(payload.ip)
    action = "ip_control:manual_block" if isinstance(payload, IPControlRequest) else "block_ip"
    if payload.override_protected:
        action += ":override_protected"
    try:
        return enforcement_service.manual_block_ip(
            payload.ip,
            payload.reason,
            override_protected=payload.override_protected,
            audit=_audit_entry(username, action, request),
        )
    except ProtectedRangeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.delete("/blocked-ips/{ip}", response_model=BlockedIPResponse)
@app.delete("/api/blocked-ips/{ip}", response_model=BlockedIPResponse)
def unblock_ip_entry(ip: str, request: Request):
    session, err = _require_analyst(request)
    if err:
        return err
    _require_single_ip(ip)
    try:
        record = enforcement_service.manual_unblock_ip(ip, audit=_audit_entry(session.username, "unblock_ip", request))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _serialize_blocked_ip(record)


@app.post("/ip-controls", response_model=BlockedIPResponse)
@app.post("/api/ip-controls", response_model=BlockedIPResponse)
async def ip_controls(request: Request):
    session, err = _require_admin(request)
    if err:
        return err
    payload = await _parse_payload(request, IPControlRequest)
    if payload.action == "manual_block":
        return _serialize_blocked_ip(_manual_block(session.username, payload, request))
    _require_single_ip(payload.ip)
    try:
        record = enforcement_service.apply_ip_control(
            payload.ip,
            payload.action,
            reason=payload.reason,
            duration_seconds=payload.duration_seconds,
            audit=_audit_entry(session.username, f"ip_control:{payload.action}", request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return _serialize_blocked_ip(record)


@app.get("/map-data", response_model=list[MapPointResponse])
def map_data(request: Request, limit: Limit = DEFAULT_MAP_LIMIT):
    _, err = _require_user(request)
    if err:
        return err
    return _build_map_points(limit)


@app.get("/alerts/{alert_id}", response_model=AlertResponse)
def get_alert(alert_id: int, request: Request):
    _, err = _require_analyst(request)
    if err:
        return err
    alert = repository.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _serialize_alert(alert)


async def _update_alert_status(alert_id: int, request: Request):
    session, err = _require_analyst(request)
    if err:
        return err
    payload = await _parse_payload(request, UpdateAlertStatusRequest)
    alert = enforcement_service.update_alert_status(
        alert_id, payload.status, audit=_audit_entry(session.username, "alert_status", request)
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _serialize_alert(alert)


@app.post("/alerts/{alert_id}/status", response_model=AlertResponse)
@app.post("/api/alerts/{alert_id}/status", response_model=AlertResponse)
async def update_alert_status(alert_id: int, request: Request):
    return await _update_alert_status(alert_id, request)


@app.patch("/alerts/{alert_id}", response_model=AlertResponse)
async def patch_alert_status(alert_id: int, request: Request):
    return await _update_alert_status(alert_id, request)


@app.delete("/alerts", response_model=DeleteAlertsResponse)
@app.delete("/api/alerts", response_model=DeleteAlertsResponse)
def delete_all_alerts(request: Request):
    session, err = _require_admin(request)
    if err:
        return err
    deleted = enforcement_service.archive_all_alerts(_audit_entry(session.username, "archive_alerts", request))
    return DeleteAlertsResponse(deleted=deleted)


@app.post("/block-ip", response_model=AlertResponse)
async def block_ip(request: Request):
    session, err = _require_analyst(request)
    if err:
        return err
    payload = await _parse_payload(request, BlockIPRequest)
    _manual_block(session.username, payload, request)
    alert = DetectionAlert(
        ip=payload.ip,
        endpoint=payload.endpoint,
        alert_type="manual_block",
        severity="high",
        timestamp=datetime.now(timezone.utc),
        message=payload.reason,
        status="safe",
        metadata={"action": "block_ip", "legacy_route": True},
    )
    alert_id = repository.insert_alert(alert)
    created = repository.get_alert(alert_id)
    if not created:
        raise HTTPException(status_code=500, detail="Unable to persist block request")
    return _serialize_alert(created)


# Compiled UI assets (JS/CSS/icons). Mounted last so every API route wins.
if FRONTEND_DIST_DIR.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST_DIR), name="frontend")
