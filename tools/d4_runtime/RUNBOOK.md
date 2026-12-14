# D4 ProtectedRuntime on PostgreSQL — install and operations runbook

**Status: NON-PRODUCTION.** This adapter and its SQL have not been accepted, reviewed by
the governance process, or run against a production-grade deployment. Nothing here changes
ADR-0001, the wheel, `pyproject.toml`, `uv.lock` or any governed artifact, and a successful
verification still authorizes **no effect** (`effect_authorized` stays `false`).

## 1. What this is

`tools/d4_runtime/` implements the `ProtectedRuntime` protocol of
`tools/governance/decomposition_runtime.py` (plus `observe_coherent_state_and_clock`) on top of
one PostgreSQL table. It lives **outside the wheel** and has **no package dependencies**: the
database driver is injected by the caller as a connection factory.

| File | Role |
| --- | --- |
| `sql/000_roles.sql` | Cluster roles: `smart_ads_d4_owner`, `smart_ads_d4_runtime`, `smart_ads_d4_admin` (all `NOLOGIN`) |
| `sql/001_schema.sql` | Schema `smart_ads_d4`, table `installation`, guard triggers, the four functions, grants |
| `runtime.py` | `PostgresProtectedRuntime`, `open_protected_runtime` (returns `NOT_INSTALLED`) |
| `registers.py` | Transactions, statement strings, row validation (no driver import) |
| `admin.py` | `apply_schema`, `install_installation`, `publish_key_state` (provisioning only) |
| `errors.py` | Redacted errors, `NOT_INSTALLED`, SQLSTATE mapping |

### Guarantees (and where each is enforced)

* **Restricted role.** `smart_ads_d4_runtime` has **no table privilege at all**. It can only
  `EXECUTE` `observe_state()` and `cas_floor()`. It cannot `SELECT`, `UPDATE`, `INSERT`,
  `DELETE`, `TRUNCATE`, alter triggers, create objects, or call the admin functions.
* **Atomic CAS.** `cas_floor()` locks the installation row (`FOR UPDATE`) and returns `false`,
  writing nothing, unless **all** of these still hold: the full old floor (`epoch`, head digest,
  version `v:<seq>`) **and** the live head locator equal what the caller verified. Rollback and
  same-epoch forks raise (`SAD01`, `SAD02`) before the comparison; a new floor that does not
  match the authoritative head digest/epoch raises (`SAD03`, `SAD04`).
* **Authenticated clock under a shared lock.** `observe_state()` takes `FOR SHARE` on the row;
  the lock lives until the adapter's transaction commits. The injected clock callback runs
  *inside* that transaction, so no `cas_floor()` / `publish_key_state()` can commit between
  the state read and the clock sample.
* **Monotonic clock.** The lower bound may not go backwards in-process or below the persisted
  watermark (`last_clock_lower_utc`, raised only by `cas_floor()` and install).
* **Pins on every read.** Each read re-checks identity columns against the injected
  `B2InstallationPins` and re-hashes `config_bytes` against `pins.configuration_digest`.
  A mismatch is `NotInstalledError`; the factory returns `NOT_INSTALLED`. The factory never
  falls back to `LocalFileProtectedRuntime`.
* **Defense in depth.** `ENABLE ALWAYS` triggers reject deletes, truncates, identity/config
  edits and any floor/head/watermark regression, while the guard triggers remain enabled. The owner can disable them.
* **Redaction.** Driver text, DSNs and credentials never appear in raised messages
  (only the exception class name and SQLSTATE); the original exception is not chained.

## 2. Requirements

* PostgreSQL **16 or newer** (validated target: **18**). Plain SQL; no extensions.
* Connections must be **non-autocommit** (the default for psycopg) and use a `%s` paramstyle
  (psycopg 3 or psycopg 2). The adapter refuses autocommit connections.
* The connection used by the runtime must authenticate as a login role that is a member of
  `smart_ads_d4_runtime` **and of nothing else privileged**.

## 3. Install

Run as a superuser (or a role that can create roles and `SET ROLE smart_ads_d4_owner`).

```sh
psql -X -1 -v ON_ERROR_STOP=1 -d "$DB" -f tools/d4_runtime/sql/000_roles.sql
psql -X -1 -v ON_ERROR_STOP=1 -d "$DB" -f tools/d4_runtime/sql/001_schema.sql
psql -X -d "$DB" -c "CREATE ROLE d4_runtime_login LOGIN PASSWORD '…' ; GRANT smart_ads_d4_runtime TO d4_runtime_login;"
psql -X -d "$DB" -c "CREATE ROLE d4_admin_login   LOGIN PASSWORD '…' ; GRANT smart_ads_d4_admin   TO d4_admin_login;"
```

* `001_schema.sql` is deliberately **not idempotent** (it fails if the schema exists).
* Never grant `smart_ads_d4_owner` to a login role. Keep passwords out of this repository.
* Provision logins with your own secret manager; this package never reads credentials.

### Provision the installation (one time, admin role)

```python
import psycopg
from tools.d4_runtime import admin

conn = psycopg.connect(ADMIN_DSN_FROM_YOUR_SECRET_STORE)
admin.install_installation(
    conn, pins=pins, config_bytes=canonical_config_bytes,
    head_locator=head_locator, key_head_epoch=head["epoch"],
    checkpoint_locator=checkpoint_locator,
    floor_epoch=0, floor_head_digest=None,        # or the verified bootstrap floor
    last_clock_lower_utc="2026-01-01T00:00:00Z",  # optional initial watermark
)
conn.close()
```

`install_installation` checks `digest(config_bytes) == pins.configuration_digest`. **Chain and
signature verification of what you install or publish is your responsibility** (use the
existing D4 verifiers, e.g. `verify_d4_key_state_chain`, before calling). The SQL only enforces
shape and monotonicity.

### Advance the key-state head (admin role)

`admin.publish_key_state(conn, pins=…, expected_head_locator=…, new_head_locator=…,
new_head_epoch=…, new_checkpoint_locator=…)` is a CAS on the current head. It rejects epoch
rollback (`SAD06`) and same-epoch forks (`SAD07`), and moves the floor to the new head
(mirrors the local `advance_d4_key_state`). It returns `False` if the live head differs.

## 4. Wire it into the application

```python
import psycopg
from tools.d4_runtime import NOT_INSTALLED, open_protected_runtime

def runtime_connection():                       # injected; one short transaction each
    return psycopg.connect(RUNTIME_DSN_FROM_YOUR_SECRET_STORE)   # autocommit stays off

runtime = open_protected_runtime(
    connection_factory=runtime_connection,
    pins=pins,                                  # out-of-band B2InstallationPins
    clock_provider=authenticated_clock,         # returns ClockInterval from a trusted source
    lock_timeout_ms=5_000, statement_timeout_ms=15_000,
)
if runtime is NOT_INSTALLED:
    raise SystemExit("D4 runtime not installed or pins do not match; refusing to continue")
```

Requirements for `authenticated_clock`:

* It must return a `ClockInterval` built from an **authenticated** time source. This package
  cannot authenticate it for you and never reads the wall clock itself.
* It is called **while the row SHARE lock is held**: keep it fast and bounded, never call the
  runtime's CAS from inside it, and never block on anything that waits for a floor/head change
  (that would wait until `lock_timeout`). A slow callback delays every CAS and head publish.
* If it raises or returns a non-`ClockInterval`, the transaction rolls back and
  `ProtectedRuntimeError("runtime: authenticated clock unavailable")` is raised.

Connection pooling is the factory's business (a pool checkout whose `close()` returns the
connection is fine). Each adapter operation uses one fresh connection and one transaction and
always ends with exactly one `COMMIT` or `ROLLBACK`.

### Admit a signed GOV1 release in the test installation

The private installer calls [admit_gov1_release](../governance/gov1_postgres.py)
with a provisioned PostgreSQL runtime and an authenticated clock. Supply the
immutable store, ADR bytes, current D4 inventory locator, exact checkout, wheel,
7A corpus, seccomp profile, isolated wheel probe runner and the pinned Pipeboard
d26 blobs (via `legacy_repo` or `legacy_blobs_dir`).

* Load `installation_pins` as `Gov1InstallationPins` from the trusted installation
  record. The admission check compares the configuration digest, authority, cell,
  registers, owner principal and tenant, run context and pre-head registry lineage
  with the runtime pins. Synthetic dispositions and the ephemeral OCI installation
  are rejected.
* Obtain `Gov1Release` from an independent release record. Pin the full commit SHA,
  build run ID, SHA-256 digest of the wheel and exact locators of the signed 7A and
  GOV1 envelopes. Never derive expectations from a candidate, a received envelope
  or the runtime being checked. The installer controls the origin of these inputs.
* Record the checkpoint and floor, including its version, before admission.
  The verifier authenticates the pair and replays the evidence before CAS. A
  successful receipt remains `postgres_protected_runtime_non_production` with
  `effect_authorized: false`. The tests use synthetic signing keys and a probe
  double, including when PostgreSQL is real.

#### Recover after an ambiguous or post-CAS error

A missing receipt can coexist with a committed floor. Do not reissue, retry
automatically or roll the floor back. Reconnect to the same installation with
the independent pins. Use `runtime.read_checkpoint(pins.checkpoint_register)`
to check the checkpoint and full floor. Use `runtime.observe_coherent_state_and_clock()`
to compare the live head and floor together with authenticated time. If the clock
has regressed, the checkpoint remains readable while admission is suspended.
Restore the trusted clock before continuing.

A lost `COMMIT` acknowledgement of the CAS raises `CommitOutcomeUnknownError`, a
subclass of `RuntimeUnavailableError` with the same fixed message. Every runtime
transaction raises it on a lost acknowledgement, reads included, so the type alone
does not prove that a CAS was in flight. Any other
`RuntimeUnavailableError` does not say whether the CAS ran. In both cases classify
the floor with the read-only helper instead of comparing fields by hand. Pass the
floor recorded before admission and the floor that was proposed:

```python
from tools.d4_runtime.readback import CasOutcome, classify_cas_outcome, observe_cas_readback

result = classify_cas_outcome(runtime, pins.checkpoint_register, expected_old, proposed)
```

`observe_cas_readback(...)` uses the shared single read-only contract in
`tools/runtime_readback.py` (`observe_once` / `ReadbackOutcome`) and returns the
same classification as `ReadbackObservation[Floor]`.

| `result.outcome` | Observed floor (`result.observed`) | Action |
| --- | --- | --- |
| `CasOutcome.NOT_APPLIED` | Equal to `expected_old` in epoch, head digest and version | The CAS did not commit. Do not resend it. A new attempt repeats full verification. |
| `CasOutcome.APPLIED` | Epoch and head digest of `proposed`, version exactly one step after `expected_old` | The floor advanced. No receipt exists and none is derived from this result. |
| `CasOutcome.DIVERGENT` | Anything else | Unexpected writer or state. Keep admission suspended and reconcile with the operator. |

The helper only informs. It performs one `read_checkpoint`, never calls
`compare_and_swap`, writes nothing, issues no receipt and authorizes no effect.
A failed read raises the same redacted error as any other read and yields no
outcome; a lost acknowledgement of the read itself also surfaces as
`CommitOutcomeUnknownError`. Keep admission suspended and read again later. The result is a
point-in-time observation. Never repeat the CAS automatically on any outcome.

Also compare the live head with the signed head. The floor alone cannot prove
which release was verified or that the final checks passed, and `APPLIED` cannot
tell the CAS from any other one-step advance to the same epoch and digest: an
administrative `publish_key_state`, or, in the local runtime, a head CAS or a
key-state advance. If observations
fail, disagree or indicate an unexpected writer, keep admission suspended and
reconcile with the operator. After reconciliation, any new attempt must repeat
full verification of the independently pinned pair.

## 5. Failure modes

| Symptom | Meaning | Action |
| --- | --- | --- |
| `NOT_INSTALLED` / `NotInstalledError` | Missing port, pins mismatch, config bytes changed, installation row absent | Fix provisioning or pins; **never** point at the local adapter |
| `RuntimeUnavailableError … sqlstate=55P03` | `lock_timeout` while a clock callback or another writer held the row | Check for a slow clock callback. If the timeout occurred after CAS or the phase is uncertain, read back and reconcile the floor and head as in §4 before any new verification. For a confirmed pre-CAS failure, restart full verification. |
| `CommitOutcomeUnknownError … commit outcome unknown` (a `RuntimeUnavailableError`) | Connection lost around `COMMIT` of a CAS | Classify with `classify_cas_outcome` and reconcile the floor and head before any new verification (see §4). Never repeat the CAS automatically. |
| `… floor rollback rejected` (`SAD01`) / `… same-epoch fork` (`SAD02`) | Caller tried to lower or fork the floor | Treat as an incident; do not retry |
| `CAS returned False` | Live head or floor changed since verification | Re-run full verification from the start |
| `clock precedes persisted floor` / `moved backwards` | Clock source regressed | Restore the trusted clock and preserve the watermark. If the floor may have advanced, reconcile as in §4. |

## 6. Backup, restore and rollback risk

The floor exists to stop rollback. **Restoring an old backup or PITR target can roll the
floor and head back.** Treat any restore of this schema as an incident: before serving
traffic, compare the restored floor/head with the latest signed checkpoint and the last
committed floor you have recorded elsewhere, and re-publish forward only through
`publish_key_state`. The guard triggers do not protect against a restore.

Use `pg_dump --schema=smart_ads_d4` for logical backups; the SQL is portable plain PostgreSQL 16+.

## 7. Running the tests

Normal suite (no database; includes the SQL/Python drift checks and the in-memory model):

```sh
python -m pytest tests/d4_runtime -q
```

Real PostgreSQL (opt-in; a **disposable** database only — the fixture drops and recreates
`smart_ads_d4` if, and only if, this suite created it; a schema installed by the real
`001_schema.sql` carries a different comment and is never dropped):

```sh
pip install "psycopg[binary]>=3.2"           # test-only; NOT a project dependency
SMART_ADS_REQUIRE_POSTGRES=1 SMART_ADS_TEST_PG_CONFIRM_DB=smart_ads_test_d4 SMART_ADS_TEST_POSTGRES_DSN='dbname=smart_ads_test_d4' python -m pytest tests/d4_runtime -q
```

Use an isolated disposable cluster. Create a dedicated database prefixed with `smart_ads_test_` and confirm its exact name before running the suite. The test creates cluster-wide roles.

The DSN role must be a superuser (or equivalent: can create roles and `SET ROLE` to the three
`smart_ads_d4_*` roles). Without the variable or without psycopg, every `pg-real` test is skipped.
The DSN is never printed.

With these same disposable database variables exported, run
`python -m pytest -q -W error -rs tests/d4_runtime/test_gov1_postgres.py`
for the signed-pair admission and lost-COMMIT cases. The Runtime PostgreSQL
workflow includes this file through the full D4 suite.

## 8. Known limits (acceptance gaps)

* Stage-5 decomposition-head **CAS is not implemented** (the adapter exposes no such method). The head and floor epoch are stored and readable.
* The clock watermark is persisted only by CAS/install, not by read-only observation (a shared
  lock cannot write). A clock source that is behind the last *observed but not persisted*
  value is only caught in-process.
* `publish_key_state` and `install_installation` do not verify signatures or chains.
* Single-row design: one hot row per installation; writers serialize by design.
* No replication/HA story is provided; synchronous replication and restore drills are the
  operator's responsibility (see §6).
* Not hardened against a malicious superuser or a compromised owner role.
