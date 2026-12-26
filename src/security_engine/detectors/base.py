from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from src.core.http_models import DetectionAlert, HTTPLogEvent

_STATIC_METHODS = frozenset({"GET", "HEAD"})
_STATIC_DIRECTORIES = frozenset(
    {"assets", "static", "media", "uploads", "images", "img", "css", "js", "fonts", "vendor"}
)
_STATIC_EXTENSIONS = frozenset(
    {
        ".css",
        ".js",
        ".mjs",
        ".cjs",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".avif",
        ".ico",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp4",
        ".webm",
        ".ogg",
        ".mp3",
        ".wav",
        ".pdf",
    }
)
_STATIC_ROOT_FILES = frozenset(
    {
        "/favicon.ico",
        "/favicon.svg",
        "/robots.txt",
        "/sitemap.xml",
        "/manifest.webmanifest",
        "/site.webmanifest",
        "/browserconfig.xml",
        "/apple-touch-icon.png",
    }
)
# Server-side or backup extensions are never assets, even after a static one:
# `/x.php.js` can still execute on a misconfigured origin.
_SERVER_SIDE_EXTENSIONS = frozenset(
    {
        ".php",
        ".phtml",
        ".phar",
        ".asp",
        ".aspx",
        ".ashx",
        ".asmx",
        ".jsp",
        ".jspx",
        ".cgi",
        ".pl",
        ".py",
        ".rb",
        ".sh",
        ".bash",
        ".env",
        ".sql",
        ".bak",
        ".old",
        ".orig",
        ".swp",
        ".conf",
        ".ini",
        ".yml",
        ".yaml",
    }
)
# Angular's production build puts these at the app root, hashed by `outputHashing: all`.
_ANGULAR_BUNDLE = re.compile(r"(?:main|polyfills|runtime|styles|vendor|chunk)-[a-z0-9_-]{6,}\.(?:js|css)")
_DYNAMIC_PREFIXES = frozenset({"api", "auth", "login", "logout", "ingest-event"})
_MOUNT_PREFIXES = frozenset({"siem"})


def _has_server_side_extension(segment: str) -> bool:
    return any(f".{part}" in _SERVER_SIDE_EXTENSIONS for part in segment.split(".")[1:])


def is_static_asset(event: HTTPLogEvent) -> bool:
    """True only for successful browser asset requests. Anything ambiguous counts as dynamic."""
    if event.method.upper() not in _STATIC_METHODS:
        return False
    if not (200 <= event.status_code < 300 or event.status_code == 304):
        return False

    segments = [segment.lower() for segment in event.endpoint.split("/") if segment]
    if not segments:
        return False
    if any(segment in {".", ".."} or "%" in segment or ";" in segment for segment in segments):
        return False
    if any(_has_server_side_extension(segment) for segment in segments):
        return False
    if segments[0] in _MOUNT_PREFIXES and len(segments) > 1:
        segments = segments[1:]
    if segments[0] in _DYNAMIC_PREFIXES:
        return False
    if len(segments) == 1:
        return f"/{segments[0]}" in _STATIC_ROOT_FILES or bool(_ANGULAR_BUNDLE.fullmatch(segments[0]))
    if segments[0] not in _STATIC_DIRECTORIES:
        return False

    filename = segments[-1]
    extension_at = filename.rfind(".")
    return extension_at > 0 and filename[extension_at:] in _STATIC_EXTENSIONS


MAX_TRACKED_IPS = 10_000
# Ingest accepts timestamps +/-1 h, so one fast clock must not expire everyone else.
_CLOCK_SKEW_SLACK = timedelta(hours=2)


@dataclass(slots=True)
class IPState:
    events: deque = field(default_factory=deque)
    last_alert_at: datetime | None = None


class PerIPState[S: IPState]:
    """One detector's per-IP state, bounded by idle time and count: IPs are attacker-chosen."""

    def __init__(self, window: timedelta, factory: Callable[[], S] = IPState) -> None:
        self._ttl = window + _CLOCK_SKEW_SLACK
        self._factory = factory
        self._entries: OrderedDict[str, tuple[datetime, S]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    def touch(self, ip: str, now: datetime) -> S:
        """Return the IP's state, creating it if needed. `now` is the event's timestamp."""
        entry = self._entries.get(ip)
        state = entry[1] if entry else self._factory()
        self._entries[ip] = (now, state)
        self._entries.move_to_end(ip)
        # Terminates: the entry just touched is last and idle for zero seconds.
        while len(self._entries) > MAX_TRACKED_IPS or now - next(iter(self._entries.values()))[0] > self._ttl:
            self._entries.popitem(last=False)
        return state


class Detector(ABC):
    @abstractmethod
    def evaluate(self, event: HTTPLogEvent) -> list[DetectionAlert]:
        raise NotImplementedError
