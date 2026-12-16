"""Threaded HTTP JSON-RPC server process binding ``handle_mcp_request_bytes`` and ``AtomicMcpReadService`` (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
import http.server
import math
import re
import threading
import time
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.transports.mcp.delegation import McpRuntimeContext
from smart_ads.transports.mcp.gateway import handle_mcp_request_bytes
from smart_ads.transports.mcp.protocol import MAX_MCP_BODY_BYTES
from tools.mcp_runtime.atomic_swap import AtomicMcpReadService

_ASCII_DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9]+\Z")
_BODY_CHUNK_BYTES: Final[int] = 16_384


@runtime_checkable
class McpContextResolverPort(Protocol):
    """Port resolving request headers into an authenticated ``McpRuntimeContext``."""

    def resolve(self, headers: Mapping[str, str]) -> McpRuntimeContext: ...


@dataclass(frozen=True, slots=True)
class McpHttpServerConfig:
    """Bind to loopback by default. Container hosts can explicitly bind to 0.0.0.0."""

    host: str = "127.0.0.1"
    port: int = 0
    max_request_bytes: int = MAX_MCP_BODY_BYTES
    read_timeout_seconds: float = 10.0
    max_concurrent_requests: int = 64

    def __post_init__(self) -> None:
        if type(self.host) is not str or not self.host:
            raise ClosedValidationError("McpHttpServerConfig.host must be non-empty str")
        if type(self.port) is not int or not (0 <= self.port <= 65_535):
            raise ClosedValidationError("McpHttpServerConfig.port must be 0..65535")
        if type(self.max_request_bytes) is not int or not (1024 <= self.max_request_bytes <= MAX_MCP_BODY_BYTES):
            raise ClosedValidationError("McpHttpServerConfig.max_request_bytes out of bounds")
        if (
            not isinstance(self.read_timeout_seconds, (int, float))
            or type(self.read_timeout_seconds) is bool
            or not math.isfinite(float(self.read_timeout_seconds))
            or self.read_timeout_seconds <= 0
        ):
            raise ClosedValidationError("McpHttpServerConfig.read_timeout_seconds must be positive finite")
        if type(self.max_concurrent_requests) is not int or not (1 <= self.max_concurrent_requests <= 4096):
            raise ClosedValidationError("McpHttpServerConfig.max_concurrent_requests out of bounds")


def _json_error_bytes(code: str, status: int) -> bytes:
    return canonicalize_jcs({"error": code, "status": status, "effect_authorized": False})


class _McpRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def __init__(
        self,
        *args: Any,
        service: AtomicMcpReadService,
        resolver: McpContextResolverPort,
        max_request_bytes: int,
        read_timeout_seconds: float,
        request_slots: threading.Semaphore,
        **kwargs: Any,
    ) -> None:
        self._service = service
        self._resolver = resolver
        self._max_request_bytes = max_request_bytes
        self._read_timeout = float(read_timeout_seconds)
        self._request_slots = request_slots
        self.timeout = self._read_timeout
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send_json(int(code), _json_error_bytes("http_error", int(code)))

    def handle_expect_100(self) -> bool:
        self._send_json(417, _json_error_bytes("expectation_failed", 417))
        return False

    def _send_json(self, status: int, body: bytes) -> None:
        if getattr(self, "request_version", None) in (None, "HTTP/0.9"):
            self.request_version = "HTTP/1.1"
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self._send_json(404, _json_error_bytes("not_found", 404))
            return
        status_snap = self._service.status_snapshot()
        code = 200 if status_snap.ready else 503
        self._send_json(code, canonicalize_jcs({
            "ready": status_snap.ready,
            "active_served_epoch": status_snap.active_served_epoch,
            "effect_authorized": False,
            "runtime_mode": status_snap.runtime_mode,
        }))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send_json(404, _json_error_bytes("not_found", 404))
            return
        length, err = self._validate_body_framing()
        if err is not None or length is None:
            status_code, reason = err if err is not None else (400, "bad_request")
            self._send_json(status_code, _json_error_bytes(reason, status_code))
            return
        ctx = self._authenticate()
        if ctx is None:
            return
        if not self._request_slots.acquire(blocking=False):
            self._send_json(503, _json_error_bytes("server_busy", 503))
            return
        try:
            body, err = self._read_bounded_body(length)
            if err is not None or body is None:
                status_code, reason = err if err is not None else (400, "bad_request")
                self._send_json(status_code, _json_error_bytes(reason, status_code))
                return
            self._dispatch_mcp(body, ctx)
        finally:
            self._request_slots.release()

    def _validate_body_framing(self) -> tuple[int | None, tuple[int, str] | None]:
        ctypes = self.headers.get_all("Content-Type") or []
        if len(ctypes) != 1 or ctypes[0].split(";", 1)[0].strip().lower() != "application/json":
            return None, (415, "unsupported_media_type")
        if self.headers.get_all("Transfer-Encoding"):
            return None, (400, "chunked_encoding_forbidden")
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            return None, (411, "content_length_required")
        if len(lengths) > 1 or not _ASCII_DIGITS_RE.fullmatch(lengths[0]):
            return None, (400, "invalid_content_length")
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(self._max_request_bytes)):
            return None, (413, "payload_too_large")
        length = int(digits)
        if length > self._max_request_bytes:
            return None, (413, "payload_too_large")
        return length, None

    def _authenticate(self) -> McpRuntimeContext | None:
        headers_map = _collect_unique_headers(self.headers)
        if headers_map is None:
            self._send_json(403, _json_error_bytes("duplicate_header_forbidden", 403))
            return None
        try:
            ctx = self._resolver.resolve(headers_map)
            if type(ctx) is not McpRuntimeContext:
                raise ClosedValidationError("invalid context type")
        except Exception:  # noqa: BLE001 - closed auth rejection without leaking header/token reasons
            self._send_json(403, _json_error_bytes("forbidden", 403))
            return None
        return ctx

    def _dispatch_mcp(self, body: bytes, ctx: McpRuntimeContext) -> None:
        try:
            outcome = handle_mcp_request_bytes(body, ctx, handler=self._service)
        except Exception:  # noqa: BLE001 - closed redacted error
            self._send_json(500, _json_error_bytes("internal_error", 500))
            return
        self._send_json(200, outcome.wire_bytes)

    def _method_not_allowed(self) -> None:
        self._send_json(405, _json_error_bytes("method_not_allowed", 405))

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed

    def _read_bounded_body(self, length: int) -> tuple[bytes | None, tuple[int, str] | None]:
        deadline = time.monotonic() + self._read_timeout
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            left = deadline - time.monotonic()
            if left <= 0:
                return None, (408, "request_timeout")
            try:
                self.connection.settimeout(left)
                piece = self.rfile.read1(min(_BODY_CHUNK_BYTES, remaining))
            except Exception:  # noqa: BLE001 - socket timeout or aborted stream
                return None, (408, "request_timeout")
            if not piece:
                return None, (400, "truncated_body")
            chunks.append(piece)
            remaining -= len(piece)
        return b"".join(chunks), None


def _collect_unique_headers(raw_headers: Any) -> dict[str, str] | None:
    out: dict[str, str] = {}
    for key, val in raw_headers.items():
        low = str(key).lower()
        if low in out:
            return None
        out[low] = str(val)
    return out


class _BoundedHttpServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Let the server close failed connections without logging request details."""


class McpHttpServer:
    """Lifecycle wrapper managing the live threaded MCP HTTP server."""

    def __init__(
        self,
        service: AtomicMcpReadService,
        resolver: McpContextResolverPort,
        *,
        config: McpHttpServerConfig | None = None,
    ) -> None:
        if not isinstance(service, AtomicMcpReadService):
            raise ClosedValidationError("service: expected AtomicMcpReadService")
        if not isinstance(resolver, McpContextResolverPort):
            raise ClosedValidationError("resolver: expected McpContextResolverPort")
        cfg = config or McpHttpServerConfig()
        handler_cls = partial(
            _McpRequestHandler,
            service=service,
            resolver=resolver,
            max_request_bytes=cfg.max_request_bytes,
            read_timeout_seconds=cfg.read_timeout_seconds,
            request_slots=threading.Semaphore(cfg.max_concurrent_requests),
        )
        self._httpd = _BoundedHttpServer((cfg.host, cfg.port), handler_cls)
        self._lifecycle_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._closed = False

    @property
    def server_address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"

    def start_in_background(self) -> McpHttpServer:
        with self._lifecycle_lock:
            if self._closed:
                raise ClosedValidationError("McpHttpServer: already shutdown")
            if self._thread is not None:
                return self
            thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            thread.start()
            self._thread = thread
            return self

    def shutdown(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
            thread = self._thread
            self._thread = None
        if thread is not None:
            self._httpd.shutdown()
            thread.join(timeout=5.0)
        self._httpd.server_close()

    def __enter__(self) -> McpHttpServer:
        return self.start_in_background()

    def __exit__(self, *_exc: object) -> None:
        self.shutdown()
