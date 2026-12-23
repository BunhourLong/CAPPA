from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest

from src.security_engine.enforcement import NginxBlocklistManager
from src.security_engine.enforcement_service import EnforcementService
from src.security_engine.repository import SecurityRepository

ROOT = Path(__file__).resolve().parents[2]
DOCKER = shutil.which("docker") or "docker"
HOST = "edge.test"
FORWARDED_CLIENT = "203.0.113.7"
UNTRUSTED_HEADER = "198.51.100.9"
PYTHON_IMAGE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
RECEIPTS = "upstream-receipts.jsonl"

UPSTREAM = """
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

receipts = Path(sys.argv[1])
receipts.touch()

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        receipt = {
            "port": self.server.server_port,
            "path": self.path,
            "host": self.headers["Host"],
            "real_ip": self.headers["X-Real-IP"],
            "forwarded_for": self.headers["X-Forwarded-For"],
            "scheme": self.headers["X-Forwarded-Proto"],
        }
        body = json.dumps(receipt)
        with receipts.open("a", encoding="utf-8") as journal:
            journal.write(body + "\\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass

api = HTTPServer(("0.0.0.0", 8000), Handler)
Thread(target=api.serve_forever, daemon=True).start()
HTTPServer(("0.0.0.0", 3000), Handler).serve_forever()
"""

PROBE = """
import json
import sys
from http.client import HTTPConnection, RemoteDisconnected

results = {}
for path, headers in json.load(sys.stdin):
    connection = HTTPConnection("nginx", timeout=5)
    try:
        connection.request("GET", path, headers={**headers, "Connection": "close"})
        try:
            response = connection.getresponse()
        except RemoteDisconnected:
            results[path] = [None, None, ""]
        else:
            results[path] = [response.status, response.getheader("Location"), response.read().decode()]
    finally:
        connection.close()
print(json.dumps(results))
"""

LOCAL_BODIES = {"/": "CyberSIEM nginx", "/health": "ok", "/health/more?probe=1": "CyberSIEM nginx"}
STACK_PROXY = {
    "/": (3000, "/", "localhost"),
    "/siem/probe?mode=test": (8000, "/probe?mode=test", HOST),
    "/admin/probe?mode=test": (3000, "/probe?mode=test", "admin.localhost"),
}
STACK_REDIRECTS = {"/siem": f"http://{HOST}/siem/login", "/admin": f"http://{HOST}/admin/"}
STACK_REJECTIONS = ("/siem/ingest-event", "/siem/ingest-event/child", "/unknown-host-probe")


def _docker(*args: str, stdin: str | None = None, timeout: float = 60) -> str:
    proc = subprocess.run(  # noqa: S603
        [DOCKER, *args], input=stdin, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode:
        raise RuntimeError(f"Docker {args[0]} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _compose_file(tmp_path: Path, variant: str) -> tuple[Path, Path, dict]:
    source = ROOT / variant / "docker-compose.yml"
    production = json.loads(
        _docker(
            "compose",
            "--env-file",
            "/dev/null",
            "-f",
            str(source),
            "config",
            "--format",
            "json",
            "--no-interpolate",
            "--no-env-resolution",
            "--no-path-resolution",
        )
    )["services"]
    blocklist_dir = tmp_path / "blocklist"
    blocklist_dir.mkdir()
    # Run the shipped watcher and config with project-scoped storage and network names.
    nginx = {
        "image": production["nginx"]["image"],
        "command": production["nginx"]["command"],
        "networks": ["edge"],
        "volumes": [
            f"{source.parent / mount['source']}:{mount['target']}:ro"
            for mount in production["nginx"]["volumes"]
            if mount["type"] == "bind"
        ]
        + [f"{blocklist_dir}:/etc/nginx/dynamic", "nginx_logs:/var/log/nginx"],
        "environment": {},
    }
    python = {"image": PYTHON_IMAGE, "user": "65534:65534", "init": True}
    config = {
        "services": {
            "nginx": nginx,
            "postgres": {
                "image": production["postgres"]["image"],
                "networks": ["database"],
                "ports": [{"target": 5432, "host_ip": "127.0.0.1"}],
                "environment": {
                    "POSTGRES_DB": "nginx_test",
                    "POSTGRES_USER": "nginx_test",
                    "POSTGRES_PASSWORD": "nginx_test",
                },
                "volumes": ["postgres_data:/var/lib/postgresql/data"],
                "healthcheck": {
                    "test": ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "nginx_test", "-d", "nginx_test"],
                    "interval": "500ms",
                    "timeout": "2s",
                    "retries": 60,
                },
            },
            "client": {**python, "networks": ["edge"], "command": ["sleep", "infinity"]},
            "upstream": {
                **python,
                "networks": {"edge": {"aliases": ["cybersiem_api", "express_app"]}},
                "working_dir": "/receipts",
                "tmpfs": ["/receipts:uid=65534,gid=65534,mode=0700,size=1m"],
                "command": ["python", "-c", UPSTREAM, RECEIPTS],
                "healthcheck": {
                    "test": [
                        "CMD",
                        "python",
                        "-c",
                        'import socket; [socket.create_connection(("localhost", port), 1).close() '
                        "for port in (8000, 3000)]",
                    ],
                    "interval": "500ms",
                    "timeout": "2s",
                    "retries": 60,
                },
            },
        },
        "networks": {"edge": {"internal": True}, "database": {}},
        "volumes": {"postgres_data": {}, "nginx_logs": {}},
    }
    fixture = tmp_path / "compose.json"
    return fixture, blocklist_dir / "blocklist.conf", config


def _service_ip(compose: tuple[str, ...], service: str) -> str:
    container = _docker(*compose, "ps", "-q", service)
    networks = json.loads(_docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container))
    (network,) = networks.values()
    return network["IPAddress"]


def _wait_for_workers(container: str, previous: set[str]) -> set[str]:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        processes = _docker("top", container, "-eo", "pid,args", timeout=5)
        workers = dict(line.split(maxsplit=1) for line in processes.splitlines()[1:] if "nginx: worker process" in line)
        if "nginx: worker process" in workers.values() and previous.isdisjoint(workers):
            return set(workers)
        time.sleep(0.25)
    pytest.fail(f"NGINX workers did not turn over within 15s (previous: {sorted(previous)})")


def _probe(compose: tuple[str, ...], peer: str, paths: list[str], forwarded_ip: str) -> dict:
    requests = [
        (path, {"Host": "unknown.test" if path == "/unknown-host-probe" else HOST, "X-Forwarded-For": forwarded_ip})
        for path in paths
    ]
    return json.loads(_docker(*compose, "exec", "-T", peer, "python", "-c", PROBE, stdin=json.dumps(requests)))


def _allowed(responses: dict, variant: str, ip: str) -> list[dict]:
    if variant == "docker":
        assert responses == {path: [200, None, body] for path, body in LOCAL_BODIES.items()}
        return []

    assert responses["/health"] == [200, None, "ok"]
    for path, target in STACK_REDIRECTS.items():
        status, location, body = responses[path]
        assert (status, location) == (301, target)
        assert "301 Moved Permanently" in body

    receipts = []
    for path, (port, upstream_path, host) in STACK_PROXY.items():
        receipt = {
            "port": port,
            "path": upstream_path,
            "host": host,
            "real_ip": ip,
            "forwarded_for": ip,
            "scheme": "http",
        }
        status, location, body = responses[path]
        assert (status, location, json.loads(body)) == (200, None, receipt)
        receipts.append(receipt)
    return receipts


@pytest.mark.parametrize("variant", ["docker", "stack"])
def test_nginx_blocklist_enforces_after_watcher_reload(tmp_path: Path, variant: str):
    try:
        _docker("info", timeout=10)
    except (FileNotFoundError, RuntimeError):
        if os.environ.get("CI") == "true":
            raise
        pytest.skip("Docker is required for the NGINX blocklist regression")

    fixture, blocklist_path, config = _compose_file(tmp_path, variant)
    compose = ("compose", "--env-file", "/dev/null", "-p", f"nginx-test-{uuid4().hex}", "-f", str(fixture))
    fixture.write_text(json.dumps(config), encoding="utf-8")
    try:
        _docker(*compose, "up", "-d", "--wait", "--wait-timeout", "40", "postgres", "client", "upstream", timeout=180)
        peer_ip = {service: _service_ip(compose, service) for service in ("client", "upstream")}
        port = _docker(*compose, "port", "postgres", "5432").rsplit(":", 1)[1]
        repo = SecurityRepository(f"postgresql://nginx_test:nginx_test@127.0.0.1:{port}/nginx_test")
        try:
            repo.ensure_schema()
            enforcement = EnforcementService(repo, NginxBlocklistManager(str(blocklist_path)))
            enforcement.sync_blocklist()
            if variant == "stack":
                config["services"]["nginx"]["environment"] = {
                    "NGINX_HOST": HOST,
                    "TRUSTED_PROXY_CIDRS": f"{peer_ip['upstream']}/32",
                }
                fixture.write_text(json.dumps(config), encoding="utf-8")

            _docker(*compose, "up", "-d", "nginx", timeout=120)
            nginx = _docker(*compose, "ps", "-q", "nginx")
            workers = _wait_for_workers(nginx, set())
            _docker(*compose, "exec", "-T", "nginx", "nginx", "-t")

            if variant == "docker":
                listed_peer, control_peer = "client", "upstream"
                listed_ip = peer_ip[listed_peer]
                protected = list(LOCAL_BODIES)
                listed_header = FORWARDED_CLIENT
            else:
                listed_peer, control_peer = "upstream", "client"
                listed_ip = FORWARDED_CLIENT
                listed_header = f"{UNTRUSTED_HEADER}, {listed_ip}, {peer_ip[listed_peer]}"
                protected = [*STACK_PROXY, "/health", *STACK_REDIRECTS]

            routes = [*protected, *STACK_REJECTIONS] if variant == "stack" else protected
            receipts = []
            baseline = {}
            for action, blocked in (
                (None, False),
                (enforcement.manual_block_ip, True),
                (enforcement.manual_unblock_ip, False),
            ):
                if action:
                    action(listed_ip)
                    workers = _wait_for_workers(nginx, workers)

                for peer, ip in ((control_peer, peer_ip[control_peer]), (listed_peer, listed_ip)):
                    forwarded_ip = listed_header if peer == listed_peer else UNTRUSTED_HEADER
                    responses = _probe(compose, peer, routes, forwarded_ip)
                    if variant == "stack":
                        assert responses.pop("/siem/ingest-event")[0] == 404
                        assert responses.pop("/siem/ingest-event/child")[0] == 404
                        assert responses.pop("/unknown-host-probe") == [None, None, ""]

                    if blocked and peer == listed_peer:
                        assert {path: response[0] for path, response in responses.items()} == dict.fromkeys(
                            protected, 403
                        )
                    else:
                        receipts.extend(_allowed(responses, variant, ip))
                        assert responses == baseline.setdefault(peer, responses)

                upstream_log = _docker(*compose, "exec", "-T", "upstream", "cat", RECEIPTS)
                assert [json.loads(line) for line in upstream_log.splitlines()] == receipts
        finally:
            repo.close()
    finally:
        _docker(*compose, "down", "--volumes", timeout=40)
