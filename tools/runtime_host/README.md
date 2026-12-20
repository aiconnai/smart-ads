# External runtime host

**NON-PRODUCTION** · **`effect_authorized: false`**

This package is the external composition layer described by [ADR-0002, D7](../../docs/adr/ADR-0002-runtime-infrastructure.md). It runs from a host checkout or an operator-built container outside the `smart_ads` wheel. It supplies network, PostgreSQL, clock, and process operations to the existing ports. The core wheel has zero dependencies. Install psycopg 3 into the host environment for PostgreSQL services and provide the application’s verifier, signer, and codec through the injected interfaces.

## Direct PostgreSQL

Use `pg_direct.build_connection_factory(dsn, profile=..., connect=psycopg.connect)` in the host. Each call to the factory opens a fresh connection. `Profile.D4` leaves the connection in manual transaction mode. `Profile.LEDGER` uses autocommit for catalog, provider, MCP pointer, and runtime operations. Configure custom schema selection in the database role or database defaults.

The DSN must select one explicit direct address in URI or libpq keyword form. The host rejects duplicate settings, pooler names, service indirection, alternate destinations in `hostaddr`, and non-primary target selectors supplied in the DSN. TLS defaults to `verify-full`. Direct Neon URIs may use `sslmode=require&channel_binding=require`. Primary verification is on by default. Use `verify_primary=False` explicitly when a caller permits replicas. Configure the trusted CA material through libpq. The explicit test flag permits plaintext on loopback addresses and local Unix sockets. Connection, lock, and statement timeout defaults are 5 s, 5 s, and 30 s. Primary verification rejects any result other than PostgreSQL boolean false from `pg_is_in_recovery()`, and the D4 connection returns idle after the probe.

## Tigris and exports

`TigrisS3CellObjectStore` defaults to virtual-hosted HTTPS at `https://<bucket>.t3.storage.dev` and uses `auto` for SigV4. Set `addressing_style="path"` for endpoints that place the bucket in the path. Select and verify the bucket's data placement separately from the signing region. Use private buckets with consistent reads and listings. [Tigris configuration](https://www.tigrisdata.com/features/) · [Tigris bucket locations](https://www.tigrisdata.com/docs/buckets/locations/)

Conditional puts use `If-None-Match: *` and verify the stored bytes. On an Object Lock-enabled bucket, configure e.g. `ObjectLock("COMPLIANCE", retention_days=365)`. Each put uses a fresh UTC deadline. Readback verifies the mode and deadline. Retrying an identical put requires the original lock to remain active.

The cell store enumerates `objects/sha256/` using `ListObjectsV2`. `ReadOnlyArtifactStore` bridges verified JSON reads to the governance `Store.get` interface. `TigrisExternalAnchorStore` requires Object Lock, a dedicated namespace and a trusted signature verifier. Keep the last independently recorded sequence outside the bucket and pass it as `minimum_anchor_seq` on startup. The reader checks for gaps in the paginated key index, verifies the locked signed tip and its predecessor, and checks monotonicity against the known baseline. An optional `anchors/<namespace>/latest.json` supplied by the operator holds `anchor_seq` and `anchor_digest`. Its digest must match a verified anchor and the ordered index still determines the returned tip. Keep lock metadata readable by the anchor reader.

`LedgerExporter.export_once()` reads the PostgreSQL 18 event chain from the last external checkpoint in a read-only transaction. It verifies the checkpoint row and links, appends one immutable object per event, and publishes a signed external anchor only after append readback. Retrying reuses matching stored events. Provide a verified catalog and D4 head reader with ancestry evidence, an anchor signer that returns the matching claims, and a verifier that checks its signature. `LedgerExporter.run(stop, on_failure=...)` runs immediately and on a 60-second cadence.

`LogicalBackup.export_once()` runs an absolute PostgreSQL 18 `pg_dump` binary with `--format=custom` and publishes a verified content-addressed archive. Retain the full returned `BackupReceipt` for restore. When a dump exceeds the object size limit, the host uploads content-addressed parts and writes the manifest after their readbacks succeed. Consume `receipt.read_chunks(destination)` in order into a temporary file and complete verification before invoking `pg_restore`. Supply a separate-account Tigris destination as required by ADR-0002 §7.6. The host checks bucket and credential separation. Account ownership is part of deployment configuration. Run `LogicalBackup.run(stop, interval_seconds=..., on_failure=..., on_success=...)` on its own worker so a dump can run while the incremental exporter continues. Use `on_success(receipt)` to record each receipt when it becomes available. The worker returns its last successful receipt when it stops, or `None` if no backup succeeded.

## Clock service

Start with `python -m tools.runtime_host.clock_entrypoint`. The supplied operational Ed25519 signer receives a P1 signing message as bytes and returns a raw 64-byte signature. Provide the signer through a trusted factory or invoke `main(signer_supplier=...)` at the process boundary. The required synchronization provider returns a current `ClockSyncSample` with measured uncertainty and sync status from the host's trusted time source. Return `None` when that source has no current sample. The service returns HTTP 503 for unavailable synchronization, unhealthy samples or uncertainty above the configured maximum.

| Environment variable | Value |
| --- | --- |
| `SMART_ADS_CLOCK_SIGNER_FACTORY` | Trusted `module:factory` returning the signing callable |
| `SMART_ADS_CLOCK_SYNC_SAMPLE_FACTORY` | Trusted `module:factory` returning the synchronization sample callable |
| `SMART_ADS_CLOCK_KEY_ID` | Authorized operational Ed25519 key ID |
| `SMART_ADS_CLOCK_KEY_REGISTRY` | Serialized key-registry artifact locator |
| `SMART_ADS_CLOCK_FLOOR_PATH` | Absolute SQLite path on a persistent local volume |
| `SMART_ADS_CLOCK_INITIALIZE_FLOOR` | Set to `1` for initial provisioning, then remove it for restarts |
| `SMART_ADS_CLOCK_HOST`, `SMART_ADS_CLOCK_PORT` | Optional bind host and port. Set the host to `0.0.0.0` for access from outside a container. Defaults to `127.0.0.1` and uses `PORT` or `8080` when the service port is unset. |
| `SMART_ADS_CLOCK_TLS_CERT`, `SMART_ADS_CLOCK_TLS_KEY` | Optional pair of TLS certificate and TLS private-key paths for direct HTTPS |
| `SMART_ADS_CLOCK_UNCERTAINTY_MS`, `SMART_ADS_CLOCK_MAX_AGE_SECONDS` | Maximum accepted uncertainty and attestation age. Defaults to 1000 ms and 10 s. |
| `SMART_ADS_CLOCK_REQUIRE_NONCE` | Defaults to `1`. Set to `0` for legacy compatibility |

`GET /healthz` reports service liveness. With `tools.runtime_host.clock_client.SignedHttpClockAdapter`, send a fresh `X-Smart-Ads-Clock-Challenge` with `GET /clock/attestation`. The server accepts 1–128 printable ASCII characters, echoes the challenge in the response header and binds its domain-separated hash to the signed `attestation_id`. The body is the standard P1 attestation. The adapter verifies the challenge and P1 signature.

The service also accepts a fresh URL-safe challenge in `GET /clock/attestation?nonce=...` or JSON `{"challenge_nonce":"..."}` in `POST /clock/attestation`. In those modes the response contains the attestation and the challenge. Use `parse_challenged_attestation` with the original challenge, then verify the nested P1 signature against the pinned registry. Successful samples strictly advance the persisted lower bound. When nonce enforcement is explicitly disabled, a nonce-free GET serves the bare P1 envelope for the adapter in `tools.readiness_ops.authenticated_clock`.

## MCP HTTP service

Use `python -m tools.runtime_host.mcp_entrypoint` as the container command. Startup validates the direct primary connection and syncs the PostgreSQL served pointer into a signed, verified in-memory index before binding. The process serves the pinned snapshot. Deploy updated pins and restart to select a new snapshot.

| Environment variable | Value |
| --- | --- |
| `SMART_ADS_MCP_POSTGRES_DSN` | Direct PostgreSQL DSN, supplied as a secret |
| `SMART_ADS_MCP_CELL_REF`, `SMART_ADS_MCP_SNAPSHOT_DIGEST`, `SMART_ADS_MCP_REGISTRY_DIGEST`, `SMART_ADS_MCP_INVENTORIES_DIGEST` | Required cell, artifact and served inventory mapping pins |
| `SMART_ADS_MCP_DEPENDENCY_FACTORY` | Trusted `module:factory` returning `McpDependencies` with an authenticated request-context resolver, a trusted P1 signature verifier, and a Parquet codec |
| `SMART_ADS_MCP_HOST`, `SMART_ADS_MCP_PORT` | Optional bind address and port. Defaults to `0.0.0.0` and uses `PORT` or `8080` when the service port is unset. |
| `SMART_ADS_MCP_OBJECT_STORE` | `tigris` or `remote-http` |
| `SMART_ADS_MCP_TIGRIS_BUCKET`, `SMART_ADS_MCP_TIGRIS_ACCESS_KEY_ID`, `SMART_ADS_MCP_TIGRIS_SECRET_ACCESS_KEY` | Tigris bucket and scoped read credentials |
| `SMART_ADS_MCP_TIGRIS_ENDPOINT`, `SMART_ADS_MCP_TIGRIS_REGION`, `SMART_ADS_MCP_TIGRIS_ADDRESSING_STYLE`, `SMART_ADS_MCP_TIGRIS_SESSION_TOKEN` | Optional Tigris configuration |
| `SMART_ADS_MCP_OBJECT_BASE_URL`, `SMART_ADS_MCP_OBJECT_BEARER_TOKEN` | HTTPS origin and read token for the remote HTTP mode |

The trusted resolver can be a Hermes adapter implementing `McpContextResolverPort`. The dependency factory is responsible for the trust policy of that resolver and verifier. Supply credentials through the process configuration or the injected secret supplier. A bootstrap failure emits a single redacted JSON error and exits with status 2.

## Restore and fault drills

Run `python -m tools.runtime_host.drill_runner R-03 --factory deploy_drills:build_plan`. The factory receives the drill ID and returns a plan built for a disposable environment. It can also be supplied through `SMART_ADS_DRILL_FACTORY`.

| Drill | Plan and evidence |
| --- | --- |
| R-01, R-06, R-07 | `RestorePlan` captures PostgreSQL cluster and database identity and schema inventories and supplies restored runtime checks. The runner verifies table counts and digests, the catalog publication, and the D4 and provider invariants required by the existing report contract. All three require distinct source and target database identities. R-07 also requires distinct PostgreSQL system identifiers. Use `capture_database_snapshot` to bind observed identity to each inventory connection. |
| R-02 | `ScenarioPlan` exercises migrations and checks zero `non_migration_writes` and zero `schema_differences`. |
| R-03 | `NeonPitrPlan` captures a quiesced inventory at a committed marker, commits a visible later change, and invokes the configured restore callback for an isolated Neon branch at the marker. It verifies the restored inventories against the marker and measures RPO as simulated interruption time minus the recovered marker time. The callback waits for the branch to become readable. [Neon branch API](https://neon.com/docs/reference/api/branches/create-project-branch) |
| R-04 | `ScenarioPlan` exercises restore quarantine and verifies the observed `lost_nonce_dispatch`, `reconciliation_signatures`, and `incomplete_export_activation` outcomes. |
| R-05 | `AnchorRegressionPlan` verifies the current state against the signed external anchor, then checks that the restored earlier catalog head is rejected by the runtime verifier. |
| F-01 | `ScenarioPlan` interrupts a provider dispatch session and verifies the observed `session`, `reservation`, `dispatch_count`, and `retry` outcomes. |
| F-02 | `ScenarioPlan` injects an ambiguous catalog acknowledgement and verifies the observed `commit_ack`, `publication`, and `partial_writes`. |
| F-03 | `ScenarioPlan` tampers with a disposable ledger and verifies the observed `changed_objects` and `readback` outcomes. |

The runner emits canonical JSON with redacted schema aliases. It requires RTO at most 30 minutes and R-03 RPO at most 5 minutes. Scenario probes must observe the result of the configured operation and return specific outcome labels or counts, which the runner validates before including them in the evidence. Configure data access, fault injection, and managed lifecycle operations in the trusted drill factory.

## Continuity workers and monitor (NON-PRODUCTION)

Use one POSIX host per isolated rehearsal. Install the same trusted runtime and
wheel for both workers. Provide an existing absolute, private (0700) persistent
directory owned by this user in `SMART_ADS_CONTINUITY_DIR`. Use a different
directory per rehearsal environment. Never reuse another environment's health
history. The workers share the directory, with a separate lock and SQLite
journal per role. Locks do not coordinate machines.

Set `SMART_ADS_CONTINUITY_FACTORY` to a trusted `module:factory`. The factory
receives the string `ledger` or `backup` and returns a configured
`LedgerExporter` or `LogicalBackup`, respectively. It must not log secrets or
launch exports during construction. Use separate account credentials and the
verified external anchor floor described above. No live factory ships here.
For an offline rehearsal use the isolated factory and clock in
`tests/runtime_host/test_continuity.py`. To exercise the schedule, faults and
recovery locally, run from the checkout

```sh
PYTHONPATH=.:src python -m pytest -q tests/runtime_host/test_continuity.py
```

Run each of the following as an independent supervised process in the configured
environment. The third command is a one-shot probe without factory access.
Poll it every 15 seconds from a monitor independent of the worker loops.

```sh
python -m tools.runtime_host.continuity ledger
python -m tools.runtime_host.continuity backup
python -m tools.runtime_host.continuity status
```

Each worker starts immediately. Ledger checks recur every 60 seconds. Set
`SMART_ADS_BACKUP_INTERVAL_SECONDS` consistently for backup and monitor
(default 3600, inclusive range 60–3600). A long dump does not block the ledger.
The scheduler skips missed slots and never queues a burst. SIGINT/SIGTERM stop
the loop after the current attempt. Configure bounded operation timeouts and
process supervision outside this module. A hung attempt needs an independent
probe and operator intervention.

The probe returns 0 for clear, 1 for alerts and 2 for unavailable state or bad
configuration. Capture redacted JSON output, alert on nonzero status and on
missing probe heartbeats, and monitor supervisor exits separately. No alert
delivery service is included. Success age uses the start of the last completed
successful attempt, including checks of unchanged ledger heads. It is a local
freshness indicator, not evidence of actual recovery point or restore time.

| Signal | Operator response |
| --- | --- |
| `missing`, `no_success` | Confirm the correct directory, workers and initial successful exports before relying on the probe. |
| `attempt_failed`, `failed`, `interrupted` | Inspect archive and external checkpoint continuity. Keep the prior receipt. The next scheduled attempt or supervised restart rechecks the source. |
| `delayed`, `rpo` | Investigate age beyond cadence and escalate ledger age at 300 seconds. Verify the remote archive before resuming dependent operations. |
| `schedule_mismatch`, `continuity_unavailable` | Check configuration, host clock, process locks, journal integrity, permissions and disk space. Preserve evidence before recovery. |

On restart an unfinished record becomes failed. A new export uses the external
checkpoint. A backup starts a fresh dump. Successful backup receipts remain in
the protected local journal across failures. Use `continuity.latest_backup(path)`
to retrieve the last receipt and perform the independent readback and restore
above. Preserve receipts outside the host with the operator's backup inventory.
Plan journal retention and capacity before sustained use. The journal is local
monitoring metadata and cannot replace a signed anchor or restore drill.
