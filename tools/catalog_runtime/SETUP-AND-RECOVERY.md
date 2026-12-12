# Durable catalog transaction runtime — setup and recovery (NON-PRODUCTION)

Scope: P0.1. Not a production-readiness claim. `effect_authorized` behaviour elsewhere is unchanged; this
runtime only linearizes catalog heads. Nothing here touches `src/smart_ads`, `pyproject.toml`, `uv.lock`,
governance artifacts or existing tests.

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
`catalog_schema_meta`. Rows are never deleted by the runtime.

## Setup

Inputs are injected; the runtime reads no environment variable and opens no network connection by itself.

* **Connection factory** (`ConnectionFactory`): zero-argument callable returning a NEW **autocommit** DB-API
  connection per call. The ledger sends `BEGIN` / `COMMIT` / `ROLLBACK` itself.
  * SQLite: `sqlite_connection_factory(path)` (WAL, `synchronous=FULL`, local disk only, never a network share).
  * PostgreSQL 16+ (tested target: 18): inject your own factory, e.g. a `psycopg` connect callable with
    `autocommit=True`, and pass `POSTGRESQL_DIALECT`. No driver is added to the dependency lock.
* **Object store**: a durable shared `CellObjectStorePort`, e.g. `FilesystemCellObjectStore(root)` on a local
  or POSIX-coherent volume visible to every process.
* **Schema** – once, from ONE installer process (concurrent PostgreSQL DDL is unsafe):
  `CatalogLedger(connect, dialect).install_schema()`. Re-running is a no-op.
* **Genesis** – once per cell, after the epoch-0 catalog is in the store:
  `DurableCatalogTransactionService(ledger, store, epoch0_locator, parquet_codec=...).install_genesis()`.
  Same bytes again is a no-op; different bytes are rejected (`LedgerError`).
* **Runtime wiring**: `build_durable_catalog_service(...)` returns `NOT_INSTALLED` (falsy) when a port is
  `None`, the schema is absent/unreachable, or the genesis is not installed. There is no fallback to an
  in-memory or local adapter; callers must treat `NOT_INSTALLED` as "no catalog writes".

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

## Recovery runbook

Always start with `service.reconcile()` (read-only). It replays the hash chain and checks each committed
transition against its catalogs, generation, and any genesis and consumption records. It verifies the
receipt lineage and active generations at the head. Replaying a committed request also verifies the
requested cut before returning its receipt. Without a Parquet codec, checks cover physical hashes and
sizes. With a codec they also replay the decoded rows.

| Observed | Meaning | Action |
|---|---|---|
| `clean` | no open intent; ledger and store agree | nothing |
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
