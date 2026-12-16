"""Durable catalog ledger: head CAS, genesis single-use and cut intents (NON-PRODUCTION, ADR-0001 §§5.3, 12.4).

One ``catalog_cell`` row per cell is the linearization point: every head swap is a compare-and-swap on
``(head_digest, head_version)`` executed while that row is locked (``BEGIN IMMEDIATE`` on SQLite,
``SELECT ... FOR UPDATE`` on PostgreSQL).  ``catalog_cut`` pins every attempt (intent -> committed |
abandoned); a partial unique index admits at most one open intent per cell.  ``catalog_genesis_consumption``
is the durable, never-deleted single-use set for genesis records.  A SHA-256 hash chain over the committed
cuts makes accidental or partial tampering detectable; it is NOT a MAC, so an actor who can rewrite the
whole database and recompute the chain is out of scope (the object store re-verification covers content).
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
import copy
from dataclasses import astuple, dataclass
import hashlib
from pathlib import Path
from typing import Any, Final, Literal

from smart_ads.contracts.jcs import loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError
from tools.catalog_runtime.backends import ConnectionFactory, LedgerDialect, retryable_sqlstate

TxEventRecorder = Callable[[Any, str, str, str, str | None, str], Any]
"""Injected ``(conn_or_cur, runtime_kind, event_type, entity_ref, nonce, recorded_at_utc)`` recorder.

It receives a cursor of the OPEN transaction and runs before ``COMMIT``; it must never commit, roll back,
open another connection or perform external I/O.  Any failure rolls the whole transaction back.
"""
RetryableFailureObserver = Callable[[str, str], Any]
"""Receives ``(runtime_kind, sqlstate)`` for a ``40001``/``40P01`` abort; driver text never reaches it."""
RUNTIME_KIND: Final[str] = "catalog"

SCHEMA_VERSION: Final[str] = "3"
SQL_DIR: Final[Path] = Path(__file__).resolve().parent / "sql"
META_SQL_FILE: Final[str] = "000_schema_meta.sql"
MIGRATION_SQL_FILES: Final[tuple[tuple[str, str], ...]] = (
    ("1", "001_initial.sql"),
    ("2", "002_snapshot_publication.sql"),
    ("3", "003_snapshot_confirmation.sql"),
)
_ALLOWED_SQL_FILES: Final[frozenset[str]] = frozenset({META_SQL_FILE, *(fname for _, fname in MIGRATION_SQL_FILES)})
_CHAIN_DOMAIN: Final[str] = "smart_ads/catalog_ledger_chain/v1"
_SENSITIVE_REF_MARKERS: Final[tuple[str, ...]] = ("postgres://", "postgresql://", "password=", "secret=", "token=")
PublicationStage = Literal["pin", "object"]
_PUBLICATION_STAGES: Final[frozenset[str]] = frozenset({"pin", "object"})
_CELL_COLS: Final[str] = "cell_ref, genesis_digest, head_digest, head_epoch, head_version, chain_digest"
_CUT_COLS: Final[str] = (
    "cut_id, cell_ref, linearization_id, receipt_digest, genesis_digest, old_digest, old_epoch, "
    "new_digest, new_epoch, generation_digest, request_digest, state, chain_digest"
)


class LedgerError(ClosedValidationError):
    """A ledger rejection or an explicitly unconfirmed publication. Check before retrying."""


class CasConflict(LedgerError):
    """Another writer moved the head or owns the cut or publication reservation."""


class AmbiguousCutPending(LedgerError):
    """The outcome of a cut is unknown or incomplete; an intent stays pinned until retried or abandoned."""


class PublicationPending(LedgerError):
    """A snapshot publication is unconfirmed at ``stage``; call ``observe_publication(cut_id=...)`` first."""

    def __init__(self, message: str, *, cut_id: str, stage: PublicationStage) -> None:
        if type(cut_id) is not str or not cut_id:
            raise ClosedValidationError("publication_pending.cut_id: expected a non-empty string")
        if stage not in _PUBLICATION_STAGES:
            raise ClosedValidationError("publication_pending.stage: expected 'pin' or 'object'")
        super().__init__(message)
        self._cut_id, self._stage = cut_id, stage

    @property
    def cut_id(self) -> str:
        return self._cut_id

    @property
    def stage(self) -> PublicationStage:
        return self._stage

    def __reduce__(self) -> tuple[Any, ...]:
        return _publication_pending, (str(self), self._cut_id, self._stage)


def _publication_pending(message: str, cut_id: str, stage: PublicationStage) -> PublicationPending:
    return PublicationPending(message, cut_id=cut_id, stage=stage)


class LedgerTamperError(LedgerError):
    """Ledger rows are internally inconsistent; the ledger fails closed."""


class LedgerNotInstalled(LedgerError):
    """Schema or genesis is missing; nothing may be committed."""


class TransactionAborted(LedgerError):
    """PostgreSQL aborted the transaction (``40001``/``40P01``): nothing was applied and nothing was retried."""

    def __init__(self, sqlstate: str) -> None:
        self.sqlstate = sqlstate
        super().__init__(f"catalog_ledger: transaction aborted by the database (SQLSTATE {sqlstate}); not retried")

    def __reduce__(self) -> tuple[Any, ...]:
        return TransactionAborted, (self.sqlstate,)


class EventRecorderFailed(LedgerError):
    """The injected event recorder failed, so the transition it belongs to was rolled back."""


@dataclass(frozen=True, slots=True)
class CellRow:
    """Linearization row of one cell."""

    cell_ref: str
    genesis_digest: str
    head_digest: str
    head_epoch: int
    head_version: int
    chain_digest: str


@dataclass(frozen=True, slots=True)
class CutRow:
    """One pinned cut attempt."""

    cut_id: str
    cell_ref: str
    linearization_id: str
    receipt_digest: str
    genesis_digest: str | None
    old_digest: str
    old_epoch: int
    new_digest: str
    new_epoch: int
    generation_digest: str
    request_digest: str
    state: str
    chain_digest: str | None


@dataclass(frozen=True, slots=True)
class PublicationRow:
    """Canonical request and digest of the entire stored object, including integrity."""

    snapshot_json: str
    object_digest: str


def is_recordable_ref(ref: str) -> bool:
    """Mirror of the event log's reference grammar. This package never imports it; a test pins the parity."""
    if not ref or any(
        ch.isspace() or ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF for ch in ref
    ):
        return False
    lower = ref.lower()
    return not any(marker in lower for marker in _SENSITIVE_REF_MARKERS)


def cut_event_ref(cut_id: str) -> str:
    """Return ``cut_id``, or a deterministic digest reference for an already pinned id the log would refuse."""
    if is_recordable_ref(cut_id):
        return cut_id
    try:
        raw = cut_id.encode("utf-8")
    except UnicodeEncodeError:
        raise LedgerError("catalog_ledger: cut_id with a lone surrogate has no event reference") from None
    return f"cut_ref:sha256:{hashlib.sha256(raw).hexdigest()}"


def _hash(*parts: str) -> str:
    return "sha256:" + hashlib.sha256("\x1f".join((_CHAIN_DOMAIN, *parts)).encode("utf-8")).hexdigest()


def genesis_chain(cell_ref: str, genesis_digest: str) -> str:
    """Chain anchor of a cell."""
    return _hash("genesis", cell_ref, genesis_digest)


def next_chain(prev_chain: str, cut: CutRow) -> str:
    """Chain value after committing ``cut`` on top of ``prev_chain`` (state and own chain excluded)."""
    return _hash(
        "cut", prev_chain, cut.cut_id, cut.cell_ref, cut.linearization_id, cut.receipt_digest,
        cut.genesis_digest or "-", cut.old_digest, str(cut.old_epoch), cut.new_digest, str(cut.new_epoch),
        cut.generation_digest, cut.request_digest,
    )


def _cell(row: Sequence[Any]) -> CellRow:
    return CellRow(row[0], row[1], row[2], int(row[3]), int(row[4]), row[5])


def _cut(row: Sequence[Any]) -> CutRow:
    return CutRow(
        row[0], row[1], row[2], row[3], row[4], row[5], int(row[6]), row[7], int(row[8]),
        row[9], row[10], row[11], row[12],
    )


class LedgerTx:
    """One open ledger transaction on a dedicated connection."""

    def __init__(self, conn: Any, dialect: LedgerDialect, recorder: TxEventRecorder | None = None) -> None:
        self._conn, self._dialect, self._recorder = conn, dialect, recorder

    def commit(self) -> None:
        """Commit, requiring PostgreSQL to answer ``COMMIT``.

        The server answers ``ROLLBACK``, without an error, when the transaction was already aborted, for example
        by an SQL error that an injected recorder swallowed. An unknown answer is never reported as success.
        """
        cur = self._conn.cursor()
        try:
            cur.execute("COMMIT")
            tag = getattr(cur, "statusmessage", None)
        finally:
            cur.close()
        if self._dialect.name == "postgresql" and not (isinstance(tag, str) and tag.strip().upper() == "COMMIT"):
            raise LedgerError("catalog_ledger: COMMIT was not confirmed by the database; read back before retrying")

    def record_event(self, event_type: str, cut_id: str, recorded_at_utc: str) -> None:
        """Append the cut's transition event inside this transaction; a no-op when no recorder is injected."""
        if self._recorder is None:
            return
        entity_ref = cut_event_ref(cut_id)
        cur = self._conn.cursor()
        try:
            self._recorder(cur, RUNTIME_KIND, event_type, entity_ref, None, recorded_at_utc)
        except ClosedValidationError:
            raise
        except Exception as exc:  # noqa: BLE001 - redact recorder/driver text; aborts are classified by the ledger
            if retryable_sqlstate(exc) is not None:
                raise
            raise EventRecorderFailed(f"catalog_ledger: event recorder failed ({type(exc).__name__})") from None
        finally:
            try:
                cur.close()
            except Exception:  # noqa: BLE001 - never mask the recorder outcome
                pass

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Execute one statement and return its affected-row count."""
        cur = self._conn.cursor()
        try:
            cur.execute(self._dialect.sql(sql), tuple(params))
            return int(cur.rowcount)
        finally:
            cur.close()

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        """Execute one query and return all rows."""
        cur = self._conn.cursor()
        try:
            cur.execute(self._dialect.sql(sql), tuple(params))
            return [tuple(r) for r in cur.fetchall()]
        finally:
            cur.close()

    def get_cell(self, cell_ref: str, *, lock: bool = False) -> CellRow | None:
        suffix = self._dialect.row_lock_suffix if lock else ""
        rows = self.query(f"SELECT {_CELL_COLS} FROM catalog_cell WHERE cell_ref = ?{suffix}", (cell_ref,))
        return _cell(rows[0]) if rows else None

    def insert_cell(self, cell_ref: str, genesis_digest: str) -> bool:
        params = (cell_ref, genesis_digest, genesis_digest, 0, 0, genesis_chain(cell_ref, genesis_digest))
        return self.execute(
            f"INSERT INTO catalog_cell ({_CELL_COLS}) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", params
        ) == 1

    def get_cut(self, cut_id: str) -> CutRow | None:
        rows = self.query(f"SELECT {_CUT_COLS} FROM catalog_cut WHERE cut_id = ?", (cut_id,))
        return _cut(rows[0]) if rows else None

    def schema_version(self) -> str | None:
        rows = self.query("SELECT meta_value FROM catalog_schema_meta WHERE meta_key = 'schema_version'")
        return rows[0][0] if rows else None

    def require_publication_table(self) -> None:
        """Probe all columns without reading or creating any publication."""
        try:
            self.query(
                "SELECT cut_id, snapshot_json, object_digest, object_confirmed FROM catalog_snapshot_publication WHERE 1 = 0"
            )
        except Exception as exc:  # noqa: BLE001 - both database drivers can reject the probe
            if retryable_sqlstate(exc) is not None:
                raise  # an aborted transaction says nothing about the schema; the ledger classifies it
            raise LedgerNotInstalled(
                f"catalog_ledger: catalog_snapshot_publication is unavailable ({type(exc).__name__})"
            ) from None

    def publication(self, cut_id: str) -> PublicationRow | None:
        rows = self.query(
            "SELECT snapshot_json, object_digest FROM catalog_snapshot_publication WHERE cut_id = ?", (cut_id,),
        )
        return PublicationRow(*rows[0]) if rows else None

    def conflicting_cuts(self, cut: CutRow) -> list[CutRow]:
        """Return OTHER cut rows sharing the linearization id, receipt digest or genesis digest."""
        rows = self.query(
            f"SELECT {_CUT_COLS} FROM catalog_cut WHERE cut_id <> ? AND "
            "(linearization_id = ? OR receipt_digest = ? OR (genesis_digest IS NOT NULL AND genesis_digest = ?))",
            (cut.cut_id, cut.linearization_id, cut.receipt_digest, cut.genesis_digest),
        )
        return [_cut(r) for r in rows]

    def open_intent(self, cell_ref: str) -> CutRow | None:
        rows = self.query(f"SELECT {_CUT_COLS} FROM catalog_cut WHERE cell_ref = ? AND state = 'intent'", (cell_ref,))
        return _cut(rows[0]) if rows else None

    def insert_cut(self, cut: CutRow) -> bool:
        marks = ", ".join("?" for _ in astuple(cut))
        return self.execute(
            f"INSERT INTO catalog_cut ({_CUT_COLS}) VALUES ({marks}) ON CONFLICT DO NOTHING", astuple(cut)
        ) == 1

    def committed_cuts(self, cell_ref: str) -> list[CutRow]:
        rows = self.query(
            f"SELECT {_CUT_COLS} FROM catalog_cut WHERE cell_ref = ? AND state = 'committed' ORDER BY new_epoch",
            (cell_ref,),
        )
        return [_cut(r) for r in rows]

    def recent_committed(self, cell_ref: str, count: int) -> list[CutRow]:
        rows = self.query(
            f"SELECT {_CUT_COLS} FROM catalog_cut WHERE cell_ref = ? AND state = 'committed' "
            f"ORDER BY new_epoch DESC LIMIT {int(count)}",
            (cell_ref,),
        )
        return [_cut(r) for r in rows]

    def consumption(self, cell_ref: str) -> dict[str, str]:
        rows = self.query("SELECT genesis_digest, cut_id FROM catalog_genesis_consumption WHERE cell_ref = ?", (cell_ref,))
        return {r[0]: r[1] for r in rows}

    def burned_genesis(self, exclude_cut_id: str) -> frozenset[str]:
        """Genesis digests reserved by any cut row other than ``exclude_cut_id``, or ever consumed."""
        held = self.query(
            "SELECT genesis_digest FROM catalog_cut WHERE genesis_digest IS NOT NULL AND cut_id <> ?", (exclude_cut_id,)
        )
        used = self.query("SELECT genesis_digest FROM catalog_genesis_consumption")
        return frozenset(r[0] for r in (*held, *used))

    def cas_head(self, cell: CellRow, new_digest: str, new_epoch: int, chain_digest: str) -> bool:
        """Compare-and-swap the head on ``(head_digest, head_version)``; exactly one row must change."""
        return self.execute(
            "UPDATE catalog_cell SET head_digest = ?, head_epoch = ?, head_version = head_version + 1, "
            "chain_digest = ? WHERE cell_ref = ? AND head_digest = ? AND head_version = ?",
            (new_digest, new_epoch, chain_digest, cell.cell_ref, cell.head_digest, cell.head_version),
        ) == 1

    def mark_committed(self, cut_id: str, chain_digest: str) -> bool:
        return self.execute(
            "UPDATE catalog_cut SET state = 'committed', chain_digest = ? WHERE cut_id = ? AND state = 'intent'",
            (chain_digest, cut_id),
        ) == 1

    def mark_abandoned(self, cut_id: str) -> bool:
        return self.execute(
            "UPDATE catalog_cut SET state = 'abandoned' WHERE cut_id = ? AND state = 'intent'", (cut_id,)
        ) == 1

    def insert_consumption(self, genesis_digest: str, cell_ref: str, cut_id: str) -> bool:
        return self.execute(
            "INSERT INTO catalog_genesis_consumption (genesis_digest, cell_ref, cut_id) VALUES (?, ?, ?) "
            "ON CONFLICT DO NOTHING",
            (genesis_digest, cell_ref, cut_id),
        ) == 1


def verify_tail(tx: LedgerTx, cell: CellRow) -> None:
    """Cheap per-operation consistency check of the cell row against its last committed cuts."""
    anchor = genesis_chain(cell.cell_ref, cell.genesis_digest)
    recent = tx.recent_committed(cell.cell_ref, 2)
    got = (cell.head_digest, cell.head_epoch, cell.head_version, cell.chain_digest)
    if not recent:
        if got != (cell.genesis_digest, 0, 0, anchor):
            raise LedgerTamperError("catalog_ledger: cell row diverges from genesis anchor")
        return
    last = recent[0]
    prev_chain = recent[1].chain_digest if len(recent) > 1 else anchor
    prev_epoch = recent[1].new_epoch if len(recent) > 1 else 0
    if (
        got != (last.new_digest, last.new_epoch, last.new_epoch, last.chain_digest)
        or last.new_epoch != prev_epoch + 1 or prev_chain is None or last.chain_digest != next_chain(prev_chain, last)
    ):
        raise LedgerTamperError("catalog_ledger: cell row diverges from its last committed cut")


def _check_cut_link(cut: CutRow, digest: str, epoch: int, prev_chain: str, consumption: Mapping[str, str]) -> None:
    if (
        cut.old_digest != digest or cut.old_epoch != epoch or cut.new_epoch != epoch + 1
        or cut.chain_digest != next_chain(prev_chain, cut)
    ):
        raise LedgerTamperError(f"catalog_ledger: committed cut {cut.cut_id!r} breaks the hash chain")
    if (cut.genesis_digest is None) != (epoch != 0):
        raise LedgerTamperError(f"catalog_ledger: committed cut {cut.cut_id!r} has an inconsistent genesis binding")
    if cut.genesis_digest is not None and consumption.get(cut.genesis_digest) != cut.cut_id:
        raise LedgerTamperError(f"catalog_ledger: genesis consumption row missing for cut {cut.cut_id!r}")


def verify_cell_chain(cell: CellRow, cuts: Sequence[CutRow], consumption: Mapping[str, str]) -> None:
    """Full replay of a cell's committed cuts; raises ``LedgerTamperError`` on any divergence."""
    prev_chain = genesis_chain(cell.cell_ref, cell.genesis_digest)
    digest, epoch = cell.genesis_digest, 0
    for cut in cuts:
        _check_cut_link(cut, digest, epoch, prev_chain, consumption)
        prev_chain, digest, epoch = str(cut.chain_digest), cut.new_digest, cut.new_epoch
    if (cell.head_digest, cell.head_epoch, cell.head_version, cell.chain_digest) != (digest, epoch, epoch, prev_chain):
        raise LedgerTamperError("catalog_ledger: cell row diverges from the replayed chain")
    if set(consumption) != {c.genesis_digest for c in cuts if c.genesis_digest is not None}:
        raise LedgerTamperError("catalog_ledger: genesis consumption rows diverge from committed cuts")


class CatalogLedger:
    """Transactional access to the durable ledger through an injected connection factory."""

    def __init__(
        self, connect: ConnectionFactory, dialect: LedgerDialect, *,
        tx_event_recorder: TxEventRecorder | None = None,
        retryable_failure_observer: RetryableFailureObserver | None = None,
    ) -> None:
        if not callable(connect):
            raise ClosedValidationError("catalog_ledger.connect: expected a connection factory")
        if not isinstance(dialect, LedgerDialect):
            raise ClosedValidationError("catalog_ledger.dialect: expected LedgerDialect")
        if retryable_failure_observer is not None and not callable(retryable_failure_observer):
            raise ClosedValidationError("catalog_ledger.retryable_failure_observer: expected callable or None")
        self._connect, self._dialect = connect, dialect
        self._recorder = _checked_recorder(tx_event_recorder)
        self._observer = retryable_failure_observer

    def with_event_recorder(self, recorder: TxEventRecorder) -> CatalogLedger:
        """Return the same ledger bound to ``recorder``; refuse to replace a different one."""
        if self._recorder is not None and self._recorder is not recorder:
            raise ClosedValidationError("catalog_ledger.tx_event_recorder: a different recorder is already bound")
        bound = copy.copy(self)
        bound._recorder = _checked_recorder(recorder)
        return bound

    def require_recordable_ref(self, entity_ref: str) -> None:
        """Reject, before any intent is pinned, an id that the event log could never record."""
        if self._recorder is not None and not is_recordable_ref(entity_ref):
            raise LedgerError(
                "catalog_ledger: cut_id with whitespace, control characters, lone surrogates or a sensitive marker "
                "cannot be recorded as an event reference"
            )

    def _redacted_abort(self, exc: BaseException) -> TransactionAborted | None:
        """Classify a retryable abort for telemetry. The caller raises; nothing here ever retries."""
        state = retryable_sqlstate(exc)
        if state is None:
            return None
        if self._observer is not None:
            try:
                self._observer(RUNTIME_KIND, state)
            except Exception:  # noqa: BLE001 - telemetry must not replace the root failure
                pass
        return TransactionAborted(state)

    @property
    def dialect(self) -> LedgerDialect:
        return self._dialect

    def raw_connection(self) -> Any:
        """Open a NEW autocommit connection (operators and tests only; bypasses every ledger invariant)."""
        return self._connect()

    @contextmanager
    def transaction(self, *, write: bool) -> Iterator[LedgerTx]:
        """Run one transaction on a fresh connection; any exception rolls back, a failing COMMIT propagates.

        A ``40001``/``40P01`` abort is reported to the observer and raised as a redacted ``TransactionAborted``.
        """
        conn = self._connect()
        try:
            tx = LedgerTx(conn, self._dialect, self._recorder)
            tx.execute(self._dialect.begin_write if write else self._dialect.begin_read)
            try:
                if self._dialect.name == "postgresql":
                    tx.execute("SET LOCAL lock_timeout = '5s'")
                    tx.execute("SET LOCAL statement_timeout = '15s'")
                yield tx
                tx.commit()
            except BaseException as exc:
                try:
                    tx.execute("ROLLBACK")
                except Exception:  # noqa: BLE001 - the original failure is the one worth reporting
                    pass
                aborted = self._redacted_abort(exc)
                if aborted is not None:
                    raise aborted from None
                raise
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    def install_schema(self) -> None:
        """Create or migrate the schema (idempotent).  Run from ONE installer process."""
        with self.transaction(write=True) as tx:
            _exec_sql_file(tx, META_SQL_FILE)
            version = tx.schema_version()
            known = [v for v, _ in MIGRATION_SQL_FILES]
            if version is not None and version not in known:
                raise LedgerError("catalog_ledger: unsupported schema_version already installed")
            label = "unversioned" if version is None else f"v{version}"
            # Only the files after the installed version run: a lost v2 publication table is never recreated.
            for _, filename in MIGRATION_SQL_FILES[0 if version is None else known.index(version) + 1:]:
                try:
                    _exec_sql_file(tx, filename)
                except Exception as exc:  # noqa: BLE001 - abort all DDL on a damaged or unversioned schema
                    if retryable_sqlstate(exc) is not None:
                        raise
                    raise LedgerNotInstalled(
                        f"catalog_ledger: cannot apply {filename} to {label} catalog ({type(exc).__name__}); inspect backup"
                    ) from None
            tx.require_publication_table()

    def schema_installed(self) -> bool:
        """True iff the expected schema version and publication table are available."""
        try:
            with self.transaction(write=False) as tx:
                if tx.schema_version() != SCHEMA_VERSION:
                    return False
                tx.require_publication_table()
            return True
        except Exception:  # noqa: BLE001 - fail closed
            return False

    def pin_publication(self, cut: CutRow, request: PublicationRow) -> None:
        """Commit the exact request before any snapshot write, including its original integrity envelope.

        The first pin records ``catalog_publication_pinned`` in the same transaction; converging retries do not.
        It proves the request only: ``confirm_publication`` records the publication of the object.
        """
        with self.transaction(write=True) as tx:
            cell = tx.get_cell(cut.cell_ref, lock=True)
            if cell is None or cut.state != "committed" or tx.get_cut(cut.cut_id) != cut:
                raise LedgerTamperError("catalog_ledger: committed cut changed before publication")
            verify_tail(tx, cell)
            inserted = tx.execute(
                "INSERT INTO catalog_snapshot_publication (cut_id, snapshot_json, object_digest) "
                "VALUES (?, ?, ?) ON CONFLICT (cut_id) DO NOTHING", (cut.cut_id, request.snapshot_json, request.object_digest),
            )
            if tx.publication(cut.cut_id) != request:
                raise CasConflict("catalog_ledger: different snapshot already pinned for this cut")
            if inserted == 1 and self._recorder is not None:
                tx.record_event("catalog_publication_pinned", cut.cut_id, _created_at(request))

    def confirm_publication(self, cut_id: str, request: PublicationRow) -> None:
        """Mark the pinned object as stored and verified; call only after reading it back from the store.

        Idempotent: only the transaction that moves ``object_confirmed`` to 1 records ``catalog_snapshot_published``.
        """
        with self.transaction(write=True) as tx:
            confirmed = tx.execute(
                "UPDATE catalog_snapshot_publication SET object_confirmed = 1 WHERE cut_id = ? AND object_confirmed = 0",
                (cut_id,),
            )
            if tx.publication(cut_id) != request:
                raise LedgerTamperError("catalog_ledger: pinned publication changed before its confirmation")
            if confirmed == 1 and self._recorder is not None:
                tx.record_event("catalog_snapshot_published", cut_id, _created_at(request))

    def find_publication(self, cut_id: str) -> PublicationRow | None:
        """Read-only lookup of the pinned request; ``None`` when nothing is pinned for ``cut_id``."""
        with self.transaction(write=False) as tx:
            return tx.publication(cut_id)

    def read_publication(self, cut_id: str) -> PublicationRow:
        """Return the original canonical snapshot and expected object digest, never inferred defaults."""
        request = self.find_publication(cut_id)
        if request is None:
            raise LedgerError("catalog_ledger: no pinned publication for this cut")
        return request

    def read_cell(self, cell_ref: str) -> CellRow | None:
        """Read one cell row after the tail consistency check."""
        with self.transaction(write=False) as tx:
            cell = tx.get_cell(cell_ref)
            if cell is not None:
                verify_tail(tx, cell)
            return cell

    def read_cut(self, cut_id: str) -> CutRow | None:
        with self.transaction(write=False) as tx:
            return tx.get_cut(cut_id)

    def burned_genesis(self, *, exclude_cut_id: str) -> frozenset[str]:
        with self.transaction(write=False) as tx:
            return tx.burned_genesis(exclude_cut_id)

    def snapshot(self, cell_ref: str) -> tuple[CellRow | None, list[CutRow], dict[str, str], CutRow | None]:
        """Consistent read of cell row, committed cuts, genesis consumption and the open intent."""
        with self.transaction(write=False) as tx:
            cell = tx.get_cell(cell_ref)
            return cell, tx.committed_cuts(cell_ref), tx.consumption(cell_ref), tx.open_intent(cell_ref)


def _created_at(request: PublicationRow) -> str:
    return loads_strict_json(request.snapshot_json)["created_at"]


def _checked_recorder(recorder: TxEventRecorder | None) -> TxEventRecorder | None:
    if recorder is not None and not callable(recorder):
        raise ClosedValidationError("catalog_ledger.tx_event_recorder: expected callable or None")
    return recorder


def read_migration_sql(name: str) -> str:
    """Return one packaged catalog migration SQL script (UTF-8)."""
    if name not in _ALLOWED_SQL_FILES:
        raise LedgerError("catalog_ledger: unknown migration SQL file")
    return (SQL_DIR / name).read_text(encoding="utf-8")


def _split_sql_statements(script: str) -> tuple[str, ...]:
    statements: list[str] = []
    buf: list[str] = []
    in_quote = False
    i, n = 0, len(script)
    while i < n:
        ch = script[i]
        if in_quote:
            buf.append(ch)
            if ch == "'" and i + 1 < n and script[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_quote = False
        elif ch == "-" and i + 1 < n and script[i + 1] == "-":
            nl = script.find("\n", i)
            i = n if nl == -1 else nl
            continue
        elif ch == '"' or script[i : i + 2] in ("/*", "*/"):
            raise LedgerError("catalog_ledger: unsupported SQL comment or quoted identifier")
        elif ch == "'":
            in_quote = True
            buf.append(ch)
        elif ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf.clear()
        else:
            buf.append(ch)
        i += 1
    if in_quote or "".join(buf).strip() or not statements:
        raise LedgerError("catalog_ledger: malformed migration SQL script")
    return tuple(statements)


def _exec_sql_file(tx: LedgerTx, filename: str) -> None:
    for statement in _split_sql_statements(read_migration_sql(filename)):
        tx.execute(statement)


__all__ = [
    "AmbiguousCutPending", "CasConflict", "CatalogLedger", "CellRow", "CutRow", "EventRecorderFailed",
    "LedgerError", "LedgerNotInstalled", "LedgerTamperError", "LedgerTx", "META_SQL_FILE", "MIGRATION_SQL_FILES",
    "PublicationPending", "PublicationRow", "PublicationStage", "RetryableFailureObserver", "SCHEMA_VERSION",
    "SQL_DIR", "TransactionAborted", "TxEventRecorder",
    "cut_event_ref", "genesis_chain", "is_recordable_ref", "next_chain", "read_migration_sql", "verify_cell_chain", "verify_tail",
]
