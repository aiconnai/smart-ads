"""Durable one-way reservation ledger (ADR-0001 §12.4, ADR-0002 §3.5). NON-PRODUCTION.

Supports local-disk SQLite (WAL, ``synchronous=FULL``, ``BEGIN IMMEDIATE``, host ``flock``) and
PostgreSQL 18 via an injected autocommit connection factory, versioned SQL migrations,
``SELECT ... FOR UPDATE`` locking, and session advisory locks on direct connections.
Wall-clock time is never read here; callers pass already-authenticated values.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Final, TypeVar

from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, verify_four_record_effect_proof,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from tools.provider_runtime.backends import (
    ConnectionFactory, LedgerDialect, POSTGRESQL_DIALECT, SQLITE_DIALECT,
    advisory_lock_key, is_driver_error, is_integrity_or_guard_error, is_unique_violation,
    pg_exec, pg_unlock_and_close, validate_pg_connection, verify_pg_schema,
)
from tools.provider_runtime.ports import (
    LedgerIntegrityError, LedgerTransitionError, RecoveryBlockedError, ReservationConflictError,
    RestorationQuarantineError,
)
from tools.provider_runtime.quarantine import (
    QuarantineRecord, ReconciliationVerifierPort, RestorationQuarantineStatus,
    SignedReconciliation, check_quarantine_before_reserve, check_quarantine_for_existing_key,
    enter_quarantine_in_tx, lift_quarantine_in_tx, prepare_verified_lift, read_quarantine_status_in_tx,
)
from tools.provider_runtime.sqlite_ddl import (
    SQLITE_CLOCK_DDL, SQLITE_CORE_STMTS, SQLITE_QUARANTINE_DDL, SQLITE_SCHEMA,
)

_T = TypeVar("_T")
FaultHook = Callable[[str], None]
PHASE_RESERVED: Final[int] = 0
PHASE_CLAIMED: Final[int] = 1
PHASE_DISPATCH_STARTED: Final[int] = 2
PHASE_RESPONSE_RECEIVED: Final[int] = 3
_BUSY_TIMEOUT_S: Final[float] = 30.0
_LEGACY_VERSION: Final[int] = 20260101
_LEGACY_V2_VERSION: Final[int] = 20261212
_USER_VERSION: Final[int] = 20261214
_SCHEMA: Final[str] = SQLITE_SCHEMA

_RESERVATION_COLS: Final[str] = (
    "authorization_digest, nonce, reservation_digest, reservation_json, authorization_json, "
    "state, phase, in_doubt_reason, failure_code, response_digest, authority_epoch, authority_digest, "
    "selection_digest, fingerprint_digest, clock_lower_us, clock_now_us, dispatch_now_us, dispatch_lower_us"
)
_CONSUMPTION_COLS: Final[str] = (
    "authorization_digest, nonce, execution_digest, execution_json, consumption_digest, consumption_json"
)


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _schema_fingerprint(cx: sqlite3.Connection) -> frozenset[tuple[str, str]]:
    rows = cx.execute(
        "SELECT name, sql FROM sqlite_master WHERE type IN ('table','trigger','index') AND sql IS NOT NULL",
    )
    return frozenset((r[0], r[1]) for r in rows)


def _expected_fingerprint(*, version: int = _USER_VERSION) -> frozenset[tuple[str, str]]:
    """Schema as SQLite itself normalizes it, built once in a throwaway in-memory database."""
    cx = sqlite3.connect(":memory:", isolation_level=None)
    cx.row_factory = sqlite3.Row
    try:
        for statement in SQLITE_CORE_STMTS:
            cx.execute(statement)
        if version >= _LEGACY_V2_VERSION:
            for statement in SQLITE_CLOCK_DDL:
                cx.execute(statement)
        if version >= _USER_VERSION:
            for statement in SQLITE_QUARANTINE_DDL:
                cx.execute(statement)
        return _schema_fingerprint(cx)
    finally:
        cx.close()


@dataclass(frozen=True, slots=True)
class ReservationKey:
    """Primary key ``(authorization_receipt_digest, single_use_nonce)``."""

    authorization_digest: str
    nonce: str


@dataclass(frozen=True, slots=True)
class ReservationFacts:
    """Facts pinned at reservation time and compared again at the second check."""

    authority_epoch: int
    authority_digest: str
    selection_digest: str
    fingerprint_digest: str
    clock_lower_us: int
    clock_now_us: int


@dataclass(frozen=True, slots=True)
class ReservationRow:
    """Hydrated, digest-verified ledger row."""

    key: ReservationKey
    reservation_locator: ArtifactLocator
    record: AuthorizationReservationRecord
    authorization: AuthorizationReceipt
    state: str
    phase: int
    in_doubt_reason: str | None
    failure_code: str | None
    facts: ReservationFacts
    dispatch_now_us: int | None
    dispatch_lower_us: int | None


@dataclass(frozen=True, slots=True)
class StoredConsumption:
    """Append-only execution + consumption envelopes (canonical bytes) for one reservation."""

    execution_json: bytes
    consumption_json: bytes
    execution_digest: str
    consumption_digest: str


class _CursorResult:
    def __init__(self, rows: list[tuple[Any, ...]], rowcount: int) -> None:
        self._rows = rows
        self.rowcount = rowcount

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _TxAdapter:
    def __init__(self, conn: Any, dialect: LedgerDialect) -> None:
        self._conn = conn
        self._dialect = dialect

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> _CursorResult:
        bound = self._dialect.sql(query)
        cur = self._conn.execute(bound, params) if self._dialect.name == "sqlite" else self._conn.cursor()
        try:
            if self._dialect.name != "sqlite":
                cur.execute(bound, params) if params else cur.execute(bound)
            rows = [tuple(r) for r in cur.fetchall()] if cur.description is not None else []
            return _CursorResult(rows, cur.rowcount)
        finally:
            cur.close()


class ReservationLedger:
    """SQLite or PostgreSQL 18 one-way reservation ledger; use one instance per thread."""

    def __init__(
        self, path: Path | str | None = None, *, connect: ConnectionFactory | None = None,
        dialect: LedgerDialect | None = None, fault_hook: FaultHook | None = None,
    ) -> None:
        if (path is None) == (connect is None):
            raise ClosedValidationError("reservation_ledger: supply either path or connect")
        if path is not None:
            if dialect is not None and (not isinstance(dialect, LedgerDialect) or dialect != SQLITE_DIALECT):
                raise ClosedValidationError("reservation_ledger: local path requires SQLITE_DIALECT")
            text = os.fspath(path)
            if text == ":memory:" or text.startswith("file:") or not text:
                raise ClosedValidationError("reservation_ledger.path: a real local file path is required")
            self._path, self._lock_path, self._init_lock_path = text, text + ".lock", text + ".init.lock"
            self._connect_fn: ConnectionFactory | None = None
            self._dialect = SQLITE_DIALECT
        else:
            if not callable(connect):
                raise ClosedValidationError("reservation_ledger.connect: callable required")
            selected = POSTGRESQL_DIALECT if dialect is None else dialect
            if not isinstance(selected, LedgerDialect) or selected != POSTGRESQL_DIALECT:
                raise ClosedValidationError("reservation_ledger: connect requires POSTGRESQL_DIALECT")
            self._path = self._lock_path = self._init_lock_path = ""
            self._connect_fn, self._dialect = connect, POSTGRESQL_DIALECT
        self._fault_hook = fault_hook
        self._lease_conn: Any = None
        self._lease_depth = 0
        self._advisory_lock_key: int | None = None
        self._initialize()

    @classmethod
    def from_connection_factory(
        cls, connect: ConnectionFactory, dialect: LedgerDialect = POSTGRESQL_DIALECT, *,
        fault_hook: FaultHook | None = None,
    ) -> ReservationLedger:
        """Open a ledger over an injected PostgreSQL 18 autocommit connection factory."""
        return cls(None, connect=connect, dialect=dialect, fault_hook=fault_hook)

    @property
    def dialect(self) -> LedgerDialect:
        return self._dialect

    def raw_connection(self) -> Any:
        """Open a fresh underlying connection (for diagnostics and test-only tamper checks)."""
        if self._dialect.name == "sqlite":
            return self._connect_sqlite()
        try:
            assert_fn = self._connect_fn
            if assert_fn is None:
                raise ClosedValidationError("reservation_ledger: missing connection factory")
            return validate_pg_connection(assert_fn())
        except ClosedValidationError:
            raise
        except Exception:  # noqa: BLE001 - redact driver/DSN details
            raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None

    def _fault(self, point: str) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point)

    def _open_sqlite_raw(self) -> sqlite3.Connection:
        cx = sqlite3.connect(self._path, timeout=_BUSY_TIMEOUT_S, isolation_level=None)
        cx.row_factory = sqlite3.Row
        return cx

    def _connect_sqlite(self) -> sqlite3.Connection:
        cx = self._open_sqlite_raw()
        cx.execute("PRAGMA synchronous=FULL")
        cx.execute("PRAGMA foreign_keys=ON")
        return cx

    def _initialize(self) -> None:
        if self._dialect.name != "sqlite":
            assert_fn = self._connect_fn
            if assert_fn is None:
                raise ClosedValidationError("reservation_ledger: missing connection factory")
            schema_name = verify_pg_schema(assert_fn)
            self._advisory_lock_key = advisory_lock_key(schema_name)
            return
        self._initialize_sqlite()

    def _initialize_sqlite(self) -> None:
        init_fd = os.open(self._init_lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(init_fd, fcntl.LOCK_EX)
            cx = self._connect_sqlite()
            try:
                mode = cx.execute("PRAGMA journal_mode").fetchone()
                if mode is None or str(mode[0]).lower() != "wal":
                    cx.execute("PRAGMA journal_mode=WAL").fetchone()
                cx.execute("BEGIN IMMEDIATE")
                if not _schema_fingerprint(cx) and cx.execute("PRAGMA user_version").fetchone()[0] == 0:
                    for statement in SQLITE_CORE_STMTS:
                        cx.execute(statement)
                version = cx.execute("PRAGMA user_version").fetchone()[0]
                if version in (0, _LEGACY_VERSION) and _schema_fingerprint(cx) == _expected_fingerprint(version=_LEGACY_VERSION):
                    for statement in SQLITE_CLOCK_DDL:
                        cx.execute(statement)
                    cx.execute(f"PRAGMA user_version={_LEGACY_V2_VERSION}")
                    version = _LEGACY_V2_VERSION
                if version == _LEGACY_V2_VERSION and _schema_fingerprint(cx) == _expected_fingerprint(version=_LEGACY_V2_VERSION):
                    for statement in SQLITE_QUARANTINE_DDL:
                        cx.execute(statement)
                    cx.execute(f"PRAGMA user_version={_USER_VERSION}")
                    version = _USER_VERSION
                if version != _USER_VERSION or _schema_fingerprint(cx) != _expected_fingerprint(version=_USER_VERSION):
                    raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
                cx.execute("COMMIT")
            except BaseException:
                if cx.in_transaction:
                    cx.execute("ROLLBACK")
                raise
            finally:
                cx.close()
        finally:
            os.close(init_fd)

    @contextmanager
    def _txn(self, name: str) -> Iterator[_TxAdapter]:
        if self._dialect.name == "sqlite":
            cx = self._connect_sqlite()
            try:
                cx.execute(self._dialect.begin_write)
                try:
                    yield _TxAdapter(cx, self._dialect)
                    self._fault(f"ledger.{name}.before_commit")
                    cx.execute("COMMIT")
                except BaseException:
                    if cx.in_transaction:
                        cx.execute("ROLLBACK")
                    raise
                self._fault(f"ledger.{name}.after_commit")
            finally:
                cx.close()
            return
        yield from self._pg_write_txn(name, self._lease_conn)

    def _pg_write_txn(self, name: str, conn_override: Any) -> Iterator[_TxAdapter]:
        conn = conn_override if conn_override is not None else self.raw_connection()
        owns = conn_override is None
        try:
            try:
                pg_exec(conn, self._dialect.begin_write)
                pg_exec(conn, "SET LOCAL lock_timeout = '5s'")
                pg_exec(conn, "SET LOCAL statement_timeout = '15s'")
                yield _TxAdapter(conn, self._dialect)
                self._fault(f"ledger.{name}.before_commit")
                pg_exec(conn, "COMMIT")
            except BaseException as exc:
                try:
                    pg_exec(conn, "ROLLBACK")
                except Exception:  # noqa: BLE001 - preserve root failure
                    pass
                if not is_integrity_or_guard_error(exc) and is_driver_error(exc):
                    raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
                raise
            self._fault(f"ledger.{name}.after_commit")
        finally:
            if owns:
                conn.close()

    @contextmanager
    def _read_tx(self) -> Iterator[_TxAdapter]:
        conn = self.raw_connection()
        try:
            try:
                if self._dialect.name == "sqlite":
                    conn.execute(self._dialect.begin_read)
                else:
                    pg_exec(conn, self._dialect.begin_read)
                    pg_exec(conn, "SET LOCAL lock_timeout = '5s'")
                    pg_exec(conn, "SET LOCAL statement_timeout = '15s'")
                yield _TxAdapter(conn, self._dialect)
                if self._dialect.name == "sqlite":
                    conn.execute("COMMIT")
                else:
                    pg_exec(conn, "COMMIT")
            except BaseException as exc:
                try:
                    if self._dialect.name == "sqlite":
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                    else:
                        pg_exec(conn, "ROLLBACK")
                except Exception:  # noqa: BLE001
                    pass
                if is_driver_error(exc):
                    raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
                raise
        finally:
            conn.close()

    @contextmanager
    def shared_lease(self) -> Iterator[None]:
        """Hold shared lock from claim to terminal state; ``recover`` needs exclusive."""
        if self._dialect.name == "sqlite":
            fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH)
                yield
            finally:
                os.close(fd)
            return
        if self._lease_depth > 0:
            self._lease_depth += 1
            try:
                yield
            finally:
                self._lease_depth -= 1
            return
        conn = self.raw_connection()
        try:
            pg_exec(conn, "SET lock_timeout = '5s'")
            pg_exec(conn, "SELECT pg_catalog.pg_advisory_lock_shared(%s)", (self._advisory_lock_key,))
            pg_exec(conn, "RESET lock_timeout")
        except BaseException as exc:
            conn.close()
            if is_driver_error(exc):
                raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
            raise
        self._lease_conn = conn
        self._lease_depth = 1
        try:
            yield
        finally:
            self._lease_depth -= 1
            if self._lease_depth == 0:
                held = self._lease_conn
                self._lease_conn = None
                pg_unlock_and_close(held, self._advisory_lock_key, shared=True)

    def reserve(
        self, *, record: AuthorizationReservationRecord, authorization: AuthorizationReceipt,
        facts: ReservationFacts,
    ) -> ReservationKey:
        """Atomically insert ``reserved``; raises ``ReservationConflictError`` on any reuse."""
        auth_loc = authorization.locator()
        if (
            record.reservation_status != "reserved"
            or record.in_doubt_reason is not None
            or record.authorization_locator != auth_loc
            or record.authorization_receipt_digest != auth_loc.content_digest
            or record.single_use_nonce != authorization.single_use_nonce
            or record.action != authorization.action or record.dag_slot != authorization.dag_slot
            or record.migration_run_context_locator != authorization.migration_run_context_locator
            or record.subject.to_dict() != authorization.subject.to_dict()
        ):
            raise ClosedValidationError("reservation_ledger.reserve: record does not bind authorization")
        key = ReservationKey(auth_loc.content_digest, authorization.single_use_nonce)
        rec_bytes = canonicalize_jcs(record.to_dict())
        auth_bytes = canonicalize_jcs(authorization.to_dict())
        try:
            with self._txn("reserve") as cx:
                check_quarantine_before_reserve(
                    cx,
                    self._dialect.name,
                    authorization=authorization,
                    authorization_digest=key.authorization_digest,
                    advisory_lock_key=self._advisory_lock_key,
                )
                cx.execute(
                    "INSERT INTO reservation (authorization_digest, nonce, reservation_digest,"
                    " reservation_json, authorization_json, state, phase, authority_epoch,"
                    " authority_digest, selection_digest, fingerprint_digest, clock_lower_us,"
                    " clock_now_us) VALUES (?,?,?,?,?, 'reserved', 0, ?,?,?,?,?,?)",
                    (key.authorization_digest, key.nonce, _sha(rec_bytes), rec_bytes, auth_bytes,
                     facts.authority_epoch, facts.authority_digest, facts.selection_digest,
                     facts.fingerprint_digest, facts.clock_lower_us, facts.clock_now_us),
                )
        except (RestorationQuarantineError, ClosedValidationError):
            raise
        except Exception as exc:
            if is_unique_violation(exc):
                raise ReservationConflictError("reservation_ledger.reserve: pair or nonce already reserved") from None
            if is_integrity_or_guard_error(exc):
                raise ClosedValidationError("reservation_ledger.reserve: rejected by schema constraints") from None
            raise
        return key

    def get(self, locator: ArtifactLocator) -> ReservationRow | None:
        """Return the verified row addressed by its reservation locator, or None."""
        return self._select("reservation_digest = ?", (locator.content_digest,))

    def get_by_key(self, key: ReservationKey) -> ReservationRow | None:
        """Return the verified row for ``key``, or None."""
        return self._select("authorization_digest = ? AND nonce = ?", (key.authorization_digest, key.nonce))

    def _select(self, where: str, params: tuple[str, ...]) -> ReservationRow | None:
        with self._read_tx() as cx:
            row = cx.execute(f"SELECT {_RESERVATION_COLS} FROM reservation WHERE {where}", params).fetchone()  # noqa: S608
        return None if row is None else _hydrate(row)

    def _cas(self, name: str, sql: str, params: tuple[object, ...], *, key: ReservationKey | None = None) -> None:
        try:
            with self._txn(name) as cx:
                if key is not None:
                    check_quarantine_for_existing_key(
                        cx,
                        self._dialect.name,
                        self._dialect.row_lock_suffix,
                        authorization_digest=key.authorization_digest,
                        nonce=key.nonce,
                        advisory_lock_key=self._advisory_lock_key,
                    )
                if cx.execute(sql, params).rowcount != 1:
                    raise LedgerTransitionError(f"reservation_ledger.{name}: row not in expected state")
        except (RestorationQuarantineError, LedgerIntegrityError):
            raise
        except Exception as exc:
            if is_integrity_or_guard_error(exc):
                raise LedgerTransitionError(f"reservation_ledger.{name}: transition rejected by schema") from None
            raise

    def claim(self, key: ReservationKey) -> None:
        """Phase 0 -> 1 (exactly one executor wins; the loser gets ``LedgerTransitionError``)."""
        self._advance("claim", key, PHASE_RESERVED, PHASE_CLAIMED)

    def mark_dispatch_started(self, key: ReservationKey) -> None:
        """Phase 1 -> 2, durably, BEFORE any transport is constructed."""
        self._advance("dispatch_started", key, PHASE_CLAIMED, PHASE_DISPATCH_STARTED)

    def mark_response_received(
        self, key: ReservationKey, *, response_digest: str, dispatch_now_us: int, dispatch_lower_us: int,
    ) -> None:
        """Persist the dispatch sample with phase 3, never between the second check and I/O."""
        self._cas(
            "response_received",
            "UPDATE reservation SET phase = 3, response_digest = ?, dispatch_now_us = ?, dispatch_lower_us = ?"
            " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved' AND phase = 2",
            (response_digest, dispatch_now_us, dispatch_lower_us, key.authorization_digest, key.nonce),
            key=key,
        )

    def _advance(self, name: str, key: ReservationKey, source: int, target: int) -> None:
        self._cas(
            name,
            "UPDATE reservation SET phase = ? WHERE authorization_digest = ? AND nonce = ?"
            " AND state = 'reserved' AND phase = ?",
            (target, key.authorization_digest, key.nonce, source),
            key=key,
        )

    def mark_in_doubt(
        self, key: ReservationKey, *, reason: str, failure_code: str, phases: tuple[int, ...]
    ) -> None:
        """``reserved -> in_doubt`` (terminal); only from one of ``phases``."""
        if not phases:
            raise LedgerTransitionError("reservation_ledger.in_doubt: empty phases")
        marks = ",".join("?" for _ in phases)
        self._cas(
            "in_doubt",
            "UPDATE reservation SET state = 'in_doubt', in_doubt_reason = ?, failure_code = ?"
            " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved'"
            f" AND phase IN ({marks})",  # noqa: S608 - placeholders only
            (reason, failure_code, key.authorization_digest, key.nonce, *phases),
        )

    @staticmethod
    def _verify_records(row: ReservationRow, ex: bytes, co: bytes) -> None:
        try:
            execution = ExecutionReceipt.from_dict(json.loads(ex))
            consumption = AuthorizationConsumptionRecord.from_dict(json.loads(co))
            if canonicalize_jcs(execution.to_dict()) != ex or canonicalize_jcs(consumption.to_dict()) != co:
                raise ValueError("noncanonical")
            executed_us = parse_timestamp_utc_micros(execution.executed_at_utc, allow_whole_seconds=True)
            if row.dispatch_now_us is not None and executed_us < row.dispatch_now_us:
                raise ValueError("execution precedes dispatch")
            auth = row.authorization
            projection = EffectProof(
                effect_proof_id="ledger-chain-check", migration_run_context_locator=auth.migration_run_context_locator,
                action=auth.action, dag_slot=auth.dag_slot, authorization_locator=auth.locator(),
                reservation_locator=row.reservation_locator, execution_locator=execution.locator(),
                consumption_locator=consumption.locator(), action_result_locator=execution.action_result_locator,
                verified_at_utc=consumption.consumed_at_utc,
            )
            verify_four_record_effect_proof(
                effect_proof=projection, authorization=auth, reservation=row.record, execution=execution,
                consumption=consumption, expected_action=auth.action, expected_dag_slot=auth.dag_slot,
                expected_result_type="smart_ads/collection_result/v1",
            )
        except (ValueError, TypeError, KeyError, ClosedValidationError):
            raise LedgerTransitionError("invalid_consumption_chain") from None

    def finalize_consumed(
        self, key: ReservationKey, *, execution_json: bytes, consumption_json: bytes
    ) -> None:
        """One transaction: append consumption row, then ``reserved(phase 3) -> consumed``."""
        try:
            with self._txn("finalize") as cx:
                check_quarantine_for_existing_key(
                    cx,
                    self._dialect.name,
                    self._dialect.row_lock_suffix,
                    authorization_digest=key.authorization_digest,
                    nonce=key.nonce,
                    advisory_lock_key=self._advisory_lock_key,
                )
                stored = cx.execute(
                    f"SELECT {_RESERVATION_COLS} FROM reservation "
                    f"WHERE authorization_digest = ? AND nonce = ?{self._dialect.row_lock_suffix}",
                    (key.authorization_digest, key.nonce),
                ).fetchone()
                if stored is None:
                    raise LedgerTransitionError("missing_reservation")
                row = _hydrate(stored)
                if row.state != "reserved" or row.phase != PHASE_RESPONSE_RECEIVED:
                    raise LedgerTransitionError("reservation_ledger.finalize: row not in expected state")
                if row.dispatch_now_us is None or row.dispatch_lower_us is None:
                    raise LedgerTransitionError("dispatch_clock_missing")
                self._verify_records(row, execution_json, consumption_json)
                cx.execute(
                    "INSERT INTO consumption (authorization_digest, nonce, execution_digest,"
                    " execution_json, consumption_digest, consumption_json) VALUES (?,?,?,?,?,?)",
                    (key.authorization_digest, key.nonce, _sha(execution_json), execution_json,
                     _sha(consumption_json), consumption_json),
                )
                moved = cx.execute(
                    "UPDATE reservation SET state = 'consumed' WHERE authorization_digest = ?"
                    " AND nonce = ? AND state = 'reserved' AND phase = 3",
                    (key.authorization_digest, key.nonce),
                ).rowcount
                if moved != 1:
                    raise LedgerTransitionError("reservation_ledger.finalize: row not in expected state")
        except (RestorationQuarantineError, LedgerIntegrityError):
            raise
        except Exception as exc:
            if is_integrity_or_guard_error(exc):
                raise LedgerTransitionError("reservation_ledger.finalize: transition rejected by schema") from None
            raise

    def get_consumption(self, key: ReservationKey) -> StoredConsumption | None:
        """Return the verified append-only execution/consumption bytes for ``key``."""
        with self._read_tx() as cx:
            row = cx.execute(
                f"SELECT {_CONSUMPTION_COLS} FROM consumption WHERE authorization_digest = ? AND nonce = ?",
                (key.authorization_digest, key.nonce),
            ).fetchone()
            if row is None:
                return None
            res_row = cx.execute(
                f"SELECT {_RESERVATION_COLS} FROM reservation WHERE authorization_digest = ? AND nonce = ?",
                (key.authorization_digest, key.nonce),
            ).fetchone()
        ex, co = bytes(row[3]), bytes(row[5])
        if _sha(ex) != row[2] or _sha(co) != row[4]:
            raise LedgerIntegrityError("reservation_ledger: consumption bytes do not verify")
        reservation = None if res_row is None else _hydrate(res_row)
        if reservation is None or reservation.state != "consumed" or reservation.phase != PHASE_RESPONSE_RECEIVED:
            raise LedgerIntegrityError("reservation_ledger: consumption without a finalized reservation")
        self._verify_records(reservation, ex, co)
        return StoredConsumption(ex, co, row[2], row[4])

    def recover(self, *, include_unclaimed: bool = False) -> tuple[ReservationKey, ...]:
        """Turn orphaned ``reserved`` rows into terminal ``in_doubt`` (worker loss)."""
        min_phase = PHASE_RESERVED if include_unclaimed else PHASE_CLAIMED
        return self._run_exclusive_tx("recover", lambda cx: self._recover_in_tx(cx, min_phase))

    def enter_restoration_quarantine(
        self,
        *,
        quarantine_id: str,
        restored_point_us: int,
        lost_window_end_us: int,
        reason_code: str = "restore_quarantine",
        export_diff_nonces: Sequence[tuple[str, str | None]] = (),
    ) -> QuarantineRecord:
        """Open a blocking restoration quarantine under exclusive lease (ADR-0002 §3.7)."""
        return self._run_exclusive_tx(
            "enter_quarantine",
            lambda cx: enter_quarantine_in_tx(
                cx,
                quarantine_id=quarantine_id,
                restored_point_us=restored_point_us,
                lost_window_end_us=lost_window_end_us,
                reason_code=reason_code,
                export_diff_nonces=export_diff_nonces,
            ),
        )

    def lift_restoration_quarantine(
        self,
        *,
        quarantine_id: str,
        reconciliation: SignedReconciliation,
        verifier: ReconciliationVerifierPort,
        authenticated_clock_us: int,
    ) -> QuarantineRecord:
        """Verify signed reconciliation and lift an active quarantine under exclusive lease."""
        qid, checked_recon, _, rec_bytes, rec_digest = prepare_verified_lift(
            quarantine_id=quarantine_id,
            reconciliation=reconciliation,
            verifier=verifier,
            authenticated_clock_us=authenticated_clock_us,
        )
        return self._run_exclusive_tx(
            "lift_quarantine",
            lambda cx: lift_quarantine_in_tx(
                cx, qid=qid, reconciliation=checked_recon, rec_bytes=rec_bytes, rec_digest=rec_digest,
            ),
        )

    def quarantine_status(self) -> RestorationQuarantineStatus:
        """Return verified active and lifted restoration quarantines."""
        with self._read_tx() as cx:
            return read_quarantine_status_in_tx(cx)

    def _run_exclusive_tx(self, name: str, action: Callable[[_TxAdapter], _T]) -> _T:
        if self._dialect.name == "sqlite":
            fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise RecoveryBlockedError(f"reservation_ledger.{name}: executors are active") from None
                with self._txn(name) as cx:
                    return action(cx)
            except (RestorationQuarantineError, ClosedValidationError):
                raise
            except Exception as exc:
                if is_integrity_or_guard_error(exc):
                    raise LedgerTransitionError(f"reservation_ledger.{name}: transition rejected by schema") from None
                raise
            finally:
                os.close(fd)
        return self._run_exclusive_pg(name, action)

    def _run_exclusive_pg(self, name: str, action: Callable[[_TxAdapter], _T]) -> _T:
        rec_conn = self.raw_connection()
        locked = False
        try:
            try:
                got = pg_exec(rec_conn, "SELECT pg_catalog.pg_try_advisory_lock(%s)", (self._advisory_lock_key,))
            except Exception as exc:
                if is_driver_error(exc):
                    raise LedgerIntegrityError("reservation_ledger: storage_unavailable") from None
                raise
            if not got or got[0] is not True:
                raise RecoveryBlockedError(f"reservation_ledger.{name}: executors are active")
            locked = True
            try:
                with self._pg_exclusive_txn(name, rec_conn) as cx:
                    return action(cx)
            except (RestorationQuarantineError, ClosedValidationError):
                raise
            except Exception as exc:
                if is_integrity_or_guard_error(exc):
                    raise LedgerTransitionError(f"reservation_ledger.{name}: transition rejected by schema") from None
                raise
        finally:
            if locked:
                pg_unlock_and_close(rec_conn, self._advisory_lock_key, shared=False)
            else:
                rec_conn.close()

    @contextmanager
    def _pg_exclusive_txn(self, name: str, conn: Any) -> Iterator[_TxAdapter]:
        yield from self._pg_write_txn(name, conn)

    def _recover_in_tx(self, cx: _TxAdapter, min_phase: int) -> tuple[ReservationKey, ...]:
        rows = cx.execute(
            f"SELECT authorization_digest, nonce FROM reservation WHERE state = 'reserved' "
            f"AND phase >= ? ORDER BY authorization_digest, nonce{self._dialect.row_lock_suffix}",
            (min_phase,),
        ).fetchall()
        keys = tuple(ReservationKey(r[0], r[1]) for r in rows)
        for key in keys:
            cx.execute(
                "UPDATE reservation SET state = 'in_doubt',"
                " in_doubt_reason = 'ambiguous_external_effect', failure_code = 'worker_loss_recovered'"
                " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved'",
                (key.authorization_digest, key.nonce),
            )
        return keys


def _hydrate(row: tuple[Any, ...]) -> ReservationRow:
    rec_bytes, auth_bytes = bytes(row[3]), bytes(row[4])
    if _sha(rec_bytes) != row[2]:
        raise LedgerIntegrityError("reservation_ledger: reservation bytes do not verify")
    try:
        record = AuthorizationReservationRecord.from_dict(json.loads(rec_bytes))
        authorization = AuthorizationReceipt.from_dict(json.loads(auth_bytes))
    except (ValueError, TypeError, KeyError):
        raise LedgerIntegrityError("reservation_ledger: stored envelope does not parse") from None
    auth_loc = authorization.locator()
    if (
        _sha(auth_bytes) != row[0]
        or auth_loc.content_digest != row[0]
        or record.authorization_locator != auth_loc
        or record.single_use_nonce != row[1]
        or authorization.single_use_nonce != row[1]
        or record.locator().content_digest != row[2]
    ):
        raise LedgerIntegrityError("reservation_ledger: stored row is inconsistent")
    facts = ReservationFacts(row[10], row[11], row[12], row[13], row[14], row[15])
    return ReservationRow(
        key=ReservationKey(row[0], row[1]),
        reservation_locator=record.locator(),
        record=record,
        authorization=authorization,
        state=row[5],
        phase=row[6],
        in_doubt_reason=row[7],
        failure_code=row[8],
        facts=facts,
        dispatch_now_us=row[16],
        dispatch_lower_us=row[17],
    )


__all__ = [
    "PHASE_CLAIMED",
    "PHASE_DISPATCH_STARTED",
    "PHASE_RESERVED",
    "PHASE_RESPONSE_RECEIVED",
    "FaultHook",
    "ReservationFacts",
    "ReservationKey",
    "ReservationLedger",
    "ReservationRow",
    "StoredConsumption",
]
