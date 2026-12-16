"""Serving-plane runtime helpers outside the ``smart_ads`` wheel (NON-PRODUCTION, ``effect_authorized: false``)."""
from __future__ import annotations

from tools.mcp_runtime.atomic_swap import AtomicMcpReadService, ServedIndexBundle, ServedStatusSnapshot
from tools.mcp_runtime.hermes_auth import HermesContextResolver
from tools.mcp_runtime.oci_layout import (
    OciAppBundleSpec,
    build_mcp_app_oci_layout,
    verify_mcp_app_oci_layout,
)
from tools.mcp_runtime.pointer_verify import (
    PointerSchemaVerificationError,
    read_pointer_sql,
    verify_pointer_pg_schema_in_cursor,
)
from tools.mcp_runtime.remote_object_store import (
    HttpClientRemoteTransport,
    RemoteHttpCellObjectStore,
    RemoteHttpResponse,
    RemoteHttpTransportPort,
)
from tools.mcp_runtime.served_pointer import (
    POSTGRESQL_POINTER_DIALECT,
    SQLITE_POINTER_DIALECT,
    ServedPointerError,
    ServedPointerHistoryRow,
    ServedPointerNotInstalledError,
    ServedPointerRegressionError,
    ServedPointerTamperError,
    ServedSnapshotPointer,
    ServedSnapshotPointerStore,
    canonicalize_scope_inventories,
    compute_pointer_digest,
    sqlite_pointer_connection_factory,
)
from tools.mcp_runtime.server import McpContextResolverPort, McpHttpServer, McpHttpServerConfig

__all__ = [
    "AtomicMcpReadService",
    "HermesContextResolver",
    "HttpClientRemoteTransport",
    "McpContextResolverPort",
    "McpHttpServer",
    "McpHttpServerConfig",
    "OciAppBundleSpec",
    "POSTGRESQL_POINTER_DIALECT",
    "PointerSchemaVerificationError",
    "RemoteHttpCellObjectStore",
    "RemoteHttpResponse",
    "RemoteHttpTransportPort",
    "SQLITE_POINTER_DIALECT",
    "ServedIndexBundle",
    "ServedPointerError",
    "ServedPointerHistoryRow",
    "ServedPointerNotInstalledError",
    "ServedPointerRegressionError",
    "ServedPointerTamperError",
    "ServedSnapshotPointer",
    "ServedSnapshotPointerStore",
    "ServedStatusSnapshot",
    "build_mcp_app_oci_layout",
    "canonicalize_scope_inventories",
    "compute_pointer_digest",
    "read_pointer_sql",
    "sqlite_pointer_connection_factory",
    "verify_mcp_app_oci_layout",
    "verify_pointer_pg_schema_in_cursor",
]
