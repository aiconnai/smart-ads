# Durable catalog transaction runtime — setup and recovery (NON-PRODUCTION)

Scope: P0.1. Not a production-readiness claim. `effect_authorized` behaviour elsewhere is unchanged; this
runtime linearizes catalog heads and supports restartable snapshot publication. It never dispatches a
provider call or activates an MCP reader. See [process 03](../../docs/bpmn/smart-ads.pdf#page=3) in the
[editable process map](../../docs/bpmn/smart-ads.bpmn).

## What it is

`DurableCatalogTransactionService.commit_partition_cut(...)` has the same signature and return value as
`GlobalDatasetCatalogService.commit_partition_cut`. Every cut is executed by a fresh real
`GlobalDatasetCatalogService` seeded from the durable head, so envelopes, preconditions, genesis rules and
receipt bytes are the in-memory service's own (the tests assert byte equality).

Write sequence (each step is restart-safe):

1. **plan** – run the real service against a staging store; no durable side effect; pins the receipt digest.
2. **tx1** – lock the cell row, re-check the head, claim `cut_id` / `linearization_id` / receipt digest /
   genesis digest, insert the cut as `intent`. A partial unique index allows one open intent per cell.
3. **write** – replay the staged immutable objects on the shared durable object store (idempotent).
4. **tx2** – lock again, re-check head and intent, compare-and-swap the head on
   `(head_digest, head_version)`, insert the genesis consumption row, mark the cut `committed`, extend the
   hash chain. Head swap, genesis consumption and state change are one transaction.

Linearization point: the `catalog_cell` row lock (`BEGIN IMMEDIATE` on SQLite, `SELECT … FOR UPDATE` on
PostgreSQL). Object-store readback (digest and canonical-form check of the new catalog, genesis consumption
record and receipt) runs just before tx2; the objects are content-addressed and immutable, so doing it
outside the lock is equivalent and keeps the lock short.

Tables: `catalog_cell`, `catalog_cut` (`intent` → `committed` | `abandoned`), `catalog_genesis_consumption`,
`catalog_schema_meta` and `catalog_snapshot_publication`. Rows are never deleted by the runtime.

## Setup

Inputs are injected; the runtime reads no environment variable and opens no network connection by itself.

* **Connection factory** (`ConnectionFactory`): zero-argument callable returning a NEW **autocommit** DB-API
  connection per call. The ledger sends `BEGIN` / `COMMIT` / `ROLLBACK` itself.
  * SQLite: `sqlite_connection_factory(path)` (WAL, `synchronous=FULL`, local disk only, never a network share).
  * PostgreSQL 16+ (tested target: 18): inject your own factory, e.g. a `psycopg` connect callable with
    `autocommit=True`, and pass `POSTGRESQL_DIALECT`. No driver is added to the dependency lock. The cursor must
    expose `statusmessage`: the ledger only reports success when the server answers `COMMIT`. PostgreSQL answers
    `ROLLBACK`, without an error, to the `COMMIT` of an aborted transaction; that raises `LedgerError`.
* **Object store**: a durable shared `CellObjectStorePort`, e.g. `FilesystemCellObjectStore(root)` on a local
  or POSIX-coherent volume visible to every process.
* **Schema** – once, from ONE installer process (concurrent PostgreSQL DDL is unsafe):
  `CatalogLedger(connect, dialect).install_schema()` (applies versioned migrations from
  `tools/catalog_runtime/sql/{000_schema_meta,001_initial,002_snapshot_publication,003_snapshot_confirmation}.sql`,
  verified for R-02 fresh-vs-upgraded parity). For a v1 or v2 installation, stop writers, back up the
  ledger and object store together, and run the installer once. It adds the missing publication table and
  `object_confirmed` column and moves the schema marker to v3 in one transaction. Upgraded publications start
  with `object_confirmed = 0`; resuming one verifies its object and sets it to 1. Verify `schema_installed()` and reconcile before allowing
  writes. Existing cuts and receipts are unchanged. No requests are inferred from historical snapshots.
  For a previously published cut, obtain the original parameters and verify the expected locator before
  adoption. Never mint a new timestamp to reconstruct history.
  A v2 or v3 database missing its publication table requires recovery. Reinstalling cannot rebuild its records.
  If catalog tables survive but the version marker is missing, the installer refuses to treat the
  database as new. Stop writers and verify the schema and ledger against a trusted backup.
  A rollback to older code requires a coordinated restore or compatible reader because each version checks its marker.
* **Genesis** – once per cell, after the epoch-0 catalog is in the store:
  `DurableCatalogTransactionService(ledger, store, epoch0_locator, parquet_codec=...).install_genesis()`.
  Same bytes again is a no-op; different bytes are rejected (`LedgerError`).
* **Runtime wiring**: `build_durable_catalog_service(...)` returns `NOT_INSTALLED` (falsy) when a port is
  `None`, the schema is absent/unreachable, or the genesis is not installed. There is no fallback to an
  in-memory or local adapter; callers must treat `NOT_INSTALLED` as "no catalog writes".

### Optional transaction hooks

Both hooks are injected by the trusted host and default to `None`, which keeps the previous behaviour. This
package does not import `tools.runtime_ops`.

* `tx_event_recorder(cursor, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc)` – pass it to
  `build_durable_catalog_service(...)`, `DurableCatalogTransactionService(...)` or `CatalogLedger(...)`. It runs as
  the last statement before `COMMIT`. If it raises, the whole transaction rolls back. Idempotent retries record
  nothing.

  | Event | Transaction | After a recorder failure |
  |---|---|---|
  | `catalog_cut_committed` | tx2 | The cut stays `intent` (`AmbiguousCutPending`). Retry identically. |
  | `catalog_publication_pinned` | publication pin | Nothing is pinned. Publish again with the same request. |
  | `catalog_snapshot_published` | confirmation, after the stored object was read back and verified | The object stays stored and `object_confirmed` stays 0. `resume_dataset_snapshot` records it once. |

  `entity_ref` is the `cut_id`. With a recorder bound, a new `cut_id` with whitespace, control characters, lone
  surrogates or a sensitive marker is rejected before the intent. A cut pinned earlier with such an id can still
  finish and publish: its events carry `cut_ref:sha256:<SHA-256 of the cut_id>` instead.
* `retryable_failure_observer(runtime_kind, sqlstate)` – pass it to `CatalogLedger(...)`. It is called once per
  `40001`/`40P01` abort, after `ROLLBACK`. The caller receives a redacted `TransactionAborted` (or
  `AmbiguousCutPending` during a cut). The runtime never retries by itself, and an observer failure never
  replaces the original error.

## Running the tests (integrator)

```
python -m pytest tests/catalog_runtime -q                       # SQLite backend; PostgreSQL cases skip
SMART_ADS_TEST_POSTGRES_DSN='<dsn of the disposable PostgreSQL 18>' \
SMART_ADS_REQUIRE_POSTGRES=1 python -m pytest tests/catalog_runtime -q   # both backends; a missing server fails
```

The DSN variable is read only by `tests/catalog_runtime/_support.py`; each test creates and drops its own
schema (`catalog_test_<uuid>`) and fails unless the server major version is 18. `psycopg` (v3) must be
importable on the test host. Never point the DSN at a production database. Competing processes use the
`spawn` start method; crashes are `os._exit(17)` at injected fault points.

## Publish and resume a snapshot

Use the durable service for both calls. The standalone curation helper and governance fixtures have
no ledger and do not provide this recovery guarantee. For a committed cut, choose the publication
parameters once. Keep them until the request has been recorded.

```python
try:
    snapshot, locator = service.publish_dataset_snapshot(
        cut_id=receipt.cut_id, snapshot_id=snapshot_id, created_at=created_at, integrity=integrity,
    )
except PublicationPending as pending:  # stage is "pin" or "object"
    # After an interruption, using a newly opened service for the same cell
    seen = service.observe_publication(cut_id=pending.cut_id)
    if seen.state is not PublicationState.NOT_PINNED:
        snapshot, locator = service.resume_dataset_snapshot(cut_id=pending.cut_id)
```

An unconfirmed pin or object write raises `PublicationPending`, a `LedgerError` subclass. It carries
the immutable `cut_id` and `stage` (`"pin"` or `"object"`). Branch on the type, never on the message.
`resume_dataset_snapshot` raises it with `stage="object"` too. Then call `observe_publication(cut_id=...)`.
It is read-only: it pins nothing, writes no object, swaps no head and abandons no intent. It verifies the
cut and the pinned request exactly as `resume_dataset_snapshot` does. `reconcile()` does not see publications.
Both `observe_cut(...)` (cuts) and `observe_publication(...)` (publications) share the single read-only
`observe_once` / `ReadbackOutcome` contract from `tools/runtime_readback.py`.

| `observe_publication` result | Meaning | Action |
|---|---|---|
| `NOT_PINNED` | No request is recorded for this committed cut. | Verify the ledger is intact. Resubmit only the original publish request. |
| `PINNED_OBJECT_ABSENT` | The request is pinned; the snapshot object is not in the store. | `resume_dataset_snapshot(cut_id=...)`. |
| `PUBLISHED_VERIFIED` | The request is pinned; the stored bytes passed the read check. | If the last call failed, run `resume_dataset_snapshot` once to record the confirmation. It never rewrites the object. |
| `LedgerTamperError`, or `ClosedValidationError` without an `OSError` cause (for example “SHA-256 mismatch”) | The pin diverges from the cut, or the stored object was altered. | Stop and preserve the ledger and object. Follow the damaged-ledger row below. |
| `LedgerError` “requires a committed cut” | The cut is pending, abandoned or unknown. | Follow the cut runbook below. |
| Any other error, including a `ClosedValidationError` caused by `OSError` | The ledger or store could not be read. | Observe again later. Never publish or resume on a guess. |

The service verifies the committed cut against the ledger chain, receipt and generation objects.
It pins one canonical snapshot envelope and its full object digest per cut in a separate transaction.
This includes the original timestamp, complete set of partition heads and optional integrity fields.
After that transaction commits, the service checks the exact object, writes only if absent, then
verifies the stored bytes before returning. Concurrent identical puts are safe under the immutable
object-store contract. A last short transaction then sets `object_confirmed`. A newer head does not replace the requested cut. Publication never moves the head.

| Observation | Recovery |
|---|---|
| Pending, abandoned or unknown cut | Stop publication. Follow the cut runbook below. The mere presence of a receipt object proves no commit. |
| `PublicationPending`, `stage="pin"` (acknowledgement lost) | Observe by cut ID. Resume when pinned; when `NOT_PINNED`, verify the ledger and resubmit only the original request. |
| `PublicationPending`, `stage="object"` (write failed or acknowledgement lost) | Observe by cut ID. Resume in either pinned state: a missing object is written from the pin, and the confirmation is recorded once. |
| Different ID, timestamp or integrity for a pinned cut | Reject the conflict. Recover the original publication by cut ID. |
| Damaged ledger, changed object or unexpected locator | Stop writers and investigate. Restore verified data before resuming. Never overwrite a divergent object. |

A restored or manually altered ledger can lose a publication pin. Keep the publication rows in the same
backup as the cut ledger and reconcile them against previously issued locators after a restore. No local
check can recover a deleted request from a cut alone.

## Recovery runbook

Always start with `service.reconcile()` (read-only). It replays the hash chain and checks each committed
transition against its catalogs, generation, and any genesis and consumption records. It verifies the
receipt lineage and active generations at the head. Replaying a committed request also verifies the
requested cut before returning its receipt. Without a Parquet codec, checks cover physical hashes and
sizes. With a codec they also replay the decoded rows.

| Observed | Meaning | Action |
|---|---|---|
| `clean` | no open cut intent | Check publication separately. This status says nothing about a snapshot write. |
| `intent_pending`, `objects_present=False/True` | a cut was pinned but not committed (crash, store outage, lost ack) | retry `commit_partition_cut` with the **identical** arguments; it resumes and completes (idempotent writes). A different cut is rejected while the intent is open |
| `AmbiguousCutPending` from a commit | outcome unknown or incomplete; intent stays pinned | run `reconcile()`, then retry identically |
| commit raised after COMMIT was applied but acknowledgement lost | the service rereads the ledger on a fresh connection | returns success if committed; otherwise `AmbiguousCutPending` |
| retry of a committed cut | idempotent | returns the stored result |
| `LedgerTamperError` | rows are inconsistent (hash chain, head, genesis consumption, open intent vs head) | stop writers, do **not** edit rows; restore from a verified backup and re-run `reconcile()`; investigate |
| `ClosedValidationError` “missing object” / “SHA-256 mismatch” | required object absent or altered in the store | Stop writers. Restore the object from a verified copy and run `reconcile()` again before resuming. |

**Abandoning an intent** (`abandon_open_intent(cut_id=..., acknowledge_burn=True)`) is for a cut that must
never complete. It permanently burns the cut id, linearization id, receipt digest and genesis record. A
burned genesis cannot be reused: recover by issuing a NEW `DatasetCatalogGenesisRecord` (new `genesis_id`)
for the same epoch-0 catalog, rebuilding the genesis generation against it, and committing with new ids
(exercised by `test_abandon_burns_ids_and_genesis_and_recovery_needs_a_new_genesis_record`). Orphaned objects
from the abandoned attempt stay in the store, unreferenced and harmless. A committed cut cannot be abandoned.

**Ledger restore / point-in-time recovery.** A ledger restored to an earlier point forgets cuts committed
afterwards, so consumed genesis records and cut ids could be reused and the head would point behind receipts
that exist in the store. The runtime cannot detect this alone. After any restore: keep writers stopped, walk
the receipts in the object store from the restored head, and re-establish the head by hand under review before
re-enabling writers. Treat the ledger and the object store as one backup/restore unit.

## Known limits

* The hash chain detects accidental or partial tampering, not an actor who can rewrite the whole database
  and recompute it (it is not a MAC); content integrity relies on the object store digests.
* Ledger replay visits each committed cut once. Object verification also reads generation history and
  Parquet data. Allow time for this during recovery. New commits retain the ledger tail check.
* `schema_installed()` returns `False` for both an absent schema and an unreachable server.
* Driver and OS error text is redacted to the exception type in `AmbiguousCutPending`/`LedgerError`
  messages raised by the service; the raw connection is available only through `raw_connection()` (operators).
* Single-cell, single-partition cuts only; multi-region/replicated PostgreSQL and failover behaviour are untested.
* PostgreSQL support is exercised only when the integrator provides a server; SQLite results do not prove it.
