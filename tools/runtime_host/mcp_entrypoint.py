"""NON-PRODUCTION MCP HTTP reader process entrypoint, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import os
import re
import signal
import sys
import threading
from typing import Any

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import validate_opaque_ref, validate_sha256_prefixed
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort
from tools.mcp_runtime.atomic_swap import AtomicMcpReadService
from tools.mcp_runtime.remote_object_store import HttpClientRemoteTransport, RemoteHttpCellObjectStore
from tools.mcp_runtime.served_pointer import POSTGRESQL_POINTER_DIALECT, ServedSnapshotPointerStore
from tools.mcp_runtime.server import McpContextResolverPort, McpHttpServer, McpHttpServerConfig
from tools.runtime_host._host_config import integer, load_factory, required
from tools.runtime_host.pg_direct import Profile, build_connection_factory
from tools.runtime_host.tigris_store import S3Credentials, TigrisConfig, TigrisS3CellObjectStore


class McpHostError(ValueError):
    """Redacted configuration or bootstrap failure."""


@dataclass(frozen=True, slots=True)
class McpDependencies:
    context_resolver: McpContextResolverPort
    signature_verifier: P1SignatureVerifierPort
    parquet_codec: ParquetLandingCodecPort


@dataclass(frozen=True, slots=True, repr=False)
class McpPins:
    cell_ref: str
    snapshot_digest: str
    registry_digest: str
    inventories_digest: str


def bootstrap_mcp_server(
    *, dsn: str, pins: McpPins, dependencies: McpDependencies, store: CellObjectStorePort,
    server_config: McpHttpServerConfig, connect: Callable[..., Any],
    allow_insecure_loopback_for_tests: bool = False,
) -> McpHttpServer:
    """Read and verify the PostgreSQL pointer and immutable snapshot before binding."""
    try:
        validate_opaque_ref(pins.cell_ref, field_name="cell_ref", expected_prefix="cell")
        validate_sha256_prefixed(pins.snapshot_digest, field_name="snapshot_digest")
        validate_sha256_prefixed(pins.registry_digest, field_name="registry_digest")
        validate_sha256_prefixed(pins.inventories_digest, field_name="inventories_digest")
        if (
            not isinstance(dependencies, McpDependencies)
            or not isinstance(dependencies.context_resolver, McpContextResolverPort)
            or not callable(dependencies.context_resolver.resolve)
            or not isinstance(dependencies.signature_verifier, P1SignatureVerifierPort)
            or not callable(dependencies.signature_verifier.verify_p1_envelope_signature)
        ):
            raise ValueError
        factory = build_connection_factory(
            dsn, profile=Profile.LEDGER, connect=connect, verify_primary=True,
            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        )
        pointer_store = ServedSnapshotPointerStore(factory, POSTGRESQL_POINTER_DIALECT)
        service = AtomicMcpReadService(
            pins.cell_ref, pointer_store, store, parquet_codec=dependencies.parquet_codec,
            signature_verifier=dependencies.signature_verifier, require_signed=True,
        )
        pointer = service.sync_from_pointer()
        if pointer is None or (
            pointer.snapshot_locator.content_digest != pins.snapshot_digest
            or pointer.registry_locator.content_digest != pins.registry_digest
            or pointer.inventories_digest != pins.inventories_digest
        ):
            raise ValueError
        return McpHttpServer(service, dependencies.context_resolver, config=server_config)
    except Exception:
        pass
    raise McpHostError("mcp: startup verification failed")


def _object_store(env: Mapping[str, str], secret: Callable[[str], str]) -> CellObjectStorePort:
    mode = required(env, "SMART_ADS_MCP_OBJECT_STORE")
    if mode == "tigris":
        return TigrisS3CellObjectStore(TigrisConfig(
            bucket=required(env, "SMART_ADS_MCP_TIGRIS_BUCKET"),
            credentials=S3Credentials(
                secret("SMART_ADS_MCP_TIGRIS_ACCESS_KEY_ID"), secret("SMART_ADS_MCP_TIGRIS_SECRET_ACCESS_KEY"),
                session_token=secret("SMART_ADS_MCP_TIGRIS_SESSION_TOKEN") if "SMART_ADS_MCP_TIGRIS_SESSION_TOKEN" in env else None,
            ),
            endpoint=env.get("SMART_ADS_MCP_TIGRIS_ENDPOINT", "https://t3.storage.dev"),
            region=env.get("SMART_ADS_MCP_TIGRIS_REGION", "auto"), read_only=True,
            addressing_style=env.get("SMART_ADS_MCP_TIGRIS_ADDRESSING_STYLE", "virtual"),
        ))
    if mode == "remote-http":
        endpoint = required(env, "SMART_ADS_MCP_OBJECT_BASE_URL")
        token = secret("SMART_ADS_MCP_OBJECT_BEARER_TOKEN")
        if type(token) is not str or not re.fullmatch(r"[!-~]{1,8192}", token):
            raise ValueError
        transport = HttpClientRemoteTransport(endpoint, token_supplier=lambda: token)
        return RemoteHttpCellObjectStore(transport, read_only=True)
    raise McpHostError("mcp: unsupported object store configuration")


def _wait(server: McpHttpServer, stop: threading.Event | None) -> None:
    stopped = stop if stop is not None else threading.Event()
    signal_handler = None
    if stop is None:
        signal_handler = signal.signal(signal.SIGTERM, lambda *_args: stopped.set())
    try:
        with server:
            stopped.wait()
    finally:
        if signal_handler is not None:
            signal.signal(signal.SIGTERM, signal_handler)


def main(
    environ: Mapping[str, str] | None = None, *,
    secret_supplier: Callable[[str], str] | None = None,
    dependency_factory: Callable[[], McpDependencies] | None = None,
    connect: Callable[..., Any] | None = None, stop: threading.Event | None = None,
) -> int:
    try:
        env = os.environ if environ is None else environ
        secret = secret_supplier or (lambda name: required(env, name))
        host = env.get("SMART_ADS_MCP_HOST", "0.0.0.0")
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            raise ValueError
        server_config = McpHttpServerConfig(
            host=host, port=integer(env.get("SMART_ADS_MCP_PORT", env.get("PORT", "8080")), minimum=1, maximum=65535),
        )
        pins = McpPins(
            required(env, "SMART_ADS_MCP_CELL_REF"), required(env, "SMART_ADS_MCP_SNAPSHOT_DIGEST"),
            required(env, "SMART_ADS_MCP_REGISTRY_DIGEST"),
            required(env, "SMART_ADS_MCP_INVENTORIES_DIGEST"),
        )
        dsn = secret("SMART_ADS_MCP_POSTGRES_DSN")
        store = _object_store(env, secret)
        factory = dependency_factory or load_factory(required(env, "SMART_ADS_MCP_DEPENDENCY_FACTORY"))
        if connect is None:
            from psycopg import connect
        server = bootstrap_mcp_server(
            dsn=dsn, pins=pins, dependencies=factory(), store=store,
            server_config=server_config, connect=connect,
        )
        try:
            _wait(server, stop)
        finally:
            server.shutdown()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception:
        sys.stderr.buffer.write(canonicalize_jcs({"error": "mcp_startup_failed", "effect_authorized": False}) + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
