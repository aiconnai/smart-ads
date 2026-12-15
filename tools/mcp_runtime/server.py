"""Threaded HTTP JSON-RPC server process binding ``handle_mcp_request_bytes`` and ``AtomicMcpReadService`` (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
import http.server
import threading
from typing import Any, Protocol, runtime_checkable

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.transports.mcp.delegation import McpRuntimeContext
from smart_ads.transports.mcp.gateway import handle_mcp_request_bytes
from smart_ads.transports.mcp.protocol import MAX_MCP_BODY_BYTES
from tools.mcp_runtime.atomic_swap import AtomicMcpReadService


@runtime_checkable
class McpContextResolverPort(Protocol):
    """Port resolving request headers into an authenticated ``McpRuntimeContext``."""

    def resolve(self, headers: Mapping[str, str]) -> McpRuntimeContext: ...


@dataclass(frozen=True, slots=True)
class McpHttpServerConfig:
    """Configuration for the live local/container MCP HTTP server."""

    host: str = "127.0.0.1"
    port: int = 0
    max_request_bytes: int = MAX_MCP_BODY_BYTES
    read_timeout_seconds: float = 10.0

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
            or self.read_timeout_seconds <= 0
        ):
            raise ClosedValidationError("McpHttpServerConfig.read_timeout_seconds must be positive")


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
        **kwargs: Any,
    ) -> None:
        self._service = service
        self._resolver = resolver
        self._max_request_bytes = max_request_bytes
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - suppress raw header/path stderr logs
        return None

    def _send_json(self, status: int, body: bytes) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self._send_json(404, _json_error_bytes("not_found", 404))
            return
        status_snap = self._service.status_snapshot()
        code = 200 if status_snap.ready else 503
        self._send_json(code, canonicalize_jcs(status_snap.to_dict()))

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self._send_json(404, _json_error_bytes("not_found", 404))
            return
        body, err = self._read_bounded_body()
        if err is not None or body is None:
            status_code, reason = err if err is not None else (400, "bad_request")
            self._send_json(status_code, _json_error_bytes(reason, status_code))
            return
        self._dispatch_mcp(body)

    def _read_bounded_body(self) -> tuple[bytes | None, tuple[int, str] | None]:
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return None, (415, "unsupported_media_type")
        if self.headers.get("Transfer-Encoding"):
            return None, (400, "chunked_encoding_forbidden")
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, (411, "content_length_required")
        try:
            length = int(raw_len)
        except ValueError:
            return None, (400, "invalid_content_length")
        if length < 0:
            return None, (400, "invalid_content_length")
        if length > self._max_request_bytes:
            return None, (413, "payload_too_large")
        body = self.rfile.read(length)
        if len(body) != length:
            return None, (400, "truncated_body")
        return body, None

    def _dispatch_mcp(self, body: bytes) -> None:
        headers_map = {k.lower(): v for k, v in self.headers.items()}
        try:
            ctx = self._resolver.resolve(headers_map)
            if type(ctx) is not McpRuntimeContext:
                raise ClosedValidationError("invalid context type")
        except Exception:  # noqa: BLE001 - closed auth rejection without leaking header/token reasons
            self._send_json(403, _json_error_bytes("forbidden", 403))
            return
        try:
            outcome = handle_mcp_request_bytes(body, ctx, handler=self._service)
        except Exception:  # noqa: BLE001 - closed redacted error
            self._send_json(500, _json_error_bytes("internal_error", 500))
            return
        self._send_json(200, outcome.wire_bytes)

    def do_PUT(self) -> None:
        self._send_json(405, _json_error_bytes("method_not_allowed", 405))

    def do_DELETE(self) -> None:
        self._send_json(405, _json_error_bytes("method_not_allowed", 405))


class _BoundedHttpServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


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
        )
        self._httpd = _BoundedHttpServer((cfg.host, cfg.port), handler_cls)
        self._httpd.timeout = cfg.read_timeout_seconds
        self._thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"

    def start_in_background(self) -> McpHttpServer:
        if self._thread is not None:
            return self
        thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        thread.start()
        self._thread = thread
        return self

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> McpHttpServer:
        return self.start_in_background()

    def __exit__(self, *_exc: object) -> None:
        self.shutdown()
