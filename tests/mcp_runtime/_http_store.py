"""In-process loopback HTTP immutable content-addressed object server for tests."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import http.server
import re
import threading
from typing import Any

_PATH_RE = re.compile(r"\A/objects/sha256/([0-9a-f]{2})/([0-9a-f]{64})\Z")


@dataclass
class LoopbackObjectStoreState:
    blobs: dict[str, bytes] = field(default_factory=dict)
    requests: list[tuple[str, str, str | None]] = field(default_factory=list)
    tamper_get_hex: set[str] = field(default_factory=set)
    force_status: dict[tuple[str, str], int] = field(default_factory=dict)
    oversize_hex: str | None = None
    redirect_all: bool = False
    required_token: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state: LoopbackObjectStoreState

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def _reply(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _parse_hex(self) -> str | None:
        m = _PATH_RE.fullmatch(self.path)
        if m is None or m.group(1) != m.group(2)[:2]:
            return None
        return m.group(2)

    def _handle_req(self, method: str) -> None:
        with self.state.lock:
            self.state.requests.append((method, self.path, self.headers.get("Authorization")))
            forced = self.state.force_status.get((method, self.path))
            redir = self.state.redirect_all
            req_tok = self.state.required_token
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        if req_tok is not None and self.headers.get("Authorization") != f"Bearer {req_tok}":
            self._reply(401)
            return
        if redir:
            self._reply(302, b"", {"Location": "http://127.0.0.1:9/evil"})
            return
        if forced is not None:
            self._reply(forced)
            return
        digest_hex = self._parse_hex()
        if digest_hex is None:
            self._reply(400)
            return
        if method == "PUT":
            actual_hex = hashlib.sha256(body).hexdigest()
            if actual_hex != digest_hex or self.headers.get("X-Content-SHA256") != digest_hex:
                self._reply(400)
                return
            with self.state.lock:
                existing = self.state.blobs.get(digest_hex)
                if existing is not None:
                    self._reply(409)
                    return
                self.state.blobs[digest_hex] = body
            self._reply(201)
            return
        if method in ("GET", "HEAD"):
            with self.state.lock:
                if self.state.oversize_hex == digest_hex and method == "GET":
                    blob = b"x" * 200_000
                    self._reply(200, blob)
                    return
                blob = self.state.blobs.get(digest_hex)
                tamper = digest_hex in self.state.tamper_get_hex
            if blob is None:
                self._reply(404)
                return
            if tamper and method == "GET" and blob:
                blob = bytes([blob[0] ^ 0xFF]) + blob[1:]
            self._reply(200, blob if method == "GET" else b"")
            return
        self._reply(405)

    def do_PUT(self) -> None:
        self._handle_req("PUT")

    def do_GET(self) -> None:
        self._handle_req("GET")

    def do_HEAD(self) -> None:
        self._handle_req("HEAD")

    def do_DELETE(self) -> None:
        self._reply(405)


class _ReusableServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LoopbackObjectStoreServer:
    """Managed background loopback HTTP object-store server."""

    def __init__(self) -> None:
        self.state = LoopbackObjectStoreState()
        state_ref = self.state

        class _BoundHandler(_LoopbackHandler):
            state = state_ref

        self._httpd = _ReusableServer(("127.0.0.1", 0), _BoundHandler)
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> LoopbackObjectStoreServer:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
