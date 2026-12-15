# MCP Serving Runtime (`NON-PRODUCTION`, `effect_authorized: false`)

Serving-plane components outside the `smart_ads` wheel (ADR-0002 serving readiness):

- `served_pointer.py` + `sql/001_served_snapshot_pointer.sql` + `pointer_verify.py`:
  Dual-backend (PostgreSQL 18 + SQLite) durable active served-snapshot pointer and append-only promotion history with trigger-enforced monotonic `served_epoch` and same-epoch fork protection.
- `remote_object_store.py`:
  Stdlib-only immutable content-addressed `CellObjectStorePort` HTTP/S adapter with SHA-256 + size verification, zero delete/overwrite methods, bounded streaming reads, no redirects, and redacted transport errors.
- `atomic_swap.py`:
  `AtomicMcpReadService` builds and verifies candidate `McpVerifiedReadIndex` off the read path, advances the durable pointer monotonically, and swaps the active immutable handler reference atomically while in-flight queries finish lock-free on the previous snapshot.
- `server.py`:
  Threaded HTTP JSON-RPC server (`GET /healthz`, `POST /mcp`) wrapping `handle_mcp_request_bytes` and `AtomicMcpReadService` with closed validation and redacted error responses.
- `Containerfile` + `oci_layout.py`:
  Non-root (`65532:65532`) vendor-neutral container definition and deterministic OCI Image Layout v1.1 builder/verifier.
