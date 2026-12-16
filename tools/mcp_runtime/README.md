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
- `hermes_auth.py`:
  `HermesContextResolver` authenticates `Authorization: Bearer …` and requires
  a configured token of at least 32 characters. For each authenticated
  request, the resolver passes the tenant ref, cell ref, and delegation digest
  from the Hermes headers to the host's `delegation_lookup`. The lookup
  returns a delegation the host has already verified and authorized for
  this bearer principal and request, or `None`. The host also supplies the
  current authenticated clock interval from memory.
- `Containerfile`:
  Builds non-root (`65532:65532`) MCP and clock images using the installed
  wheel, the host integration, and the hash-pinned external PostgreSQL driver
  with system `libpq5` and its TLS trust rooted in the system CA bundle.
  Build from the repository root once the host package exists and `dist/`
  contains the wheel. Each target imports its host entrypoint in isolated
  Python during the build.
- `oci_layout.py`:
  Builds and verifies deterministic OCI Image Layout v1.1 fixtures from supplied
  bytes. The layout tests cover structural integrity. The Containerfile's build
  runs a separate non-root isolated Python import and libpq check.

## Clock persistence

Run exactly one clock Machine as the sole writer of the monotonic floor at
`/data/clock_floor.sqlite`. Mount the persistent `smart_ads_clock_floor`
volume at `/data` and preserve it across Machine replacements. The service's
`min_machines_running = 1` is a lower bound. Keep the deployment at one
Machine so every clock attestation uses the same durable floor.
