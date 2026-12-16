"""Durable one-way reservation ledger (ADR-0001 §12.4, ADR-0002 §3.5). NON-PRODUCTION.

Supports local-disk SQLite (WAL, ``synchronous=FULL``, ``BEGIN IMMEDIATE``, host ``flock``) and
PostgreSQL 18 via an injected autocommit connection factory, versioned SQL migrations,
``SELECT ... FOR UPDATE`` locking, and session advisory locks on direct connections.
Wall-clock time is never read here; callers pass already-authenticated values.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import sqlite3
from typing import Any, Final, TypeVar

from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from tools.provider_runtime.backends import (
    ConnectionFactory, LedgerDialect, POSTGRESQL_DIALECT, SQLITE_DIALECT, TxAdapter,
    advisory_lock_key, is_driver_error, is_integrity_or_guard_error, is_unique_violation,
    pg_commit, pg_exec, pg_unlock_and_close, validate_pg_connection, verify_pg_schema,
)
from tools.provider_runtime.ports import (
    LedgerIntegrityError, LedgerTransitionError, RecoveryBlockedError, ReservationConflictError,
    RestorationQuarantineError,
)
from tools.provider_runtime.quarantine import (
    QuarantineRecord, ReconciliationVerifierPort, RestorationQuarantineStatus,
    SignedReconciliation, check_quarantine_before_reserve, check_quarantine_for_existing_key,
    enter_quarantine_in_tx, lift_quarantine_in_tx, prepare_verified_lift, read_quarantine_status_in_tx,
    validate_new_quarantine_id,
)
from tools.provider_runtime.reservation_rows import (
    ReservationFacts, ReservationKey, ReservationRow, StoredConsumption,
    hydrate_row, sha256_prefixed, verify_records,
)
from tools.provider_runtime.sqlite_ddl import (
    SQLITE_CLOCK_DDL, SQLITE_CORE_STMTS, SQLITE_QUARANTINE_DDL, SQLITE_SCHEMA,
)
from tools.provider_runtime.tx_events import (
    KIND_PROVIDER, RetryableFailureObserver, TxEventRecorder, notify_retryable_failure,
    record_reservation_event, record_tx_event, require_optional_callable,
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


class ReservationLedger:
    """SQLite or PostgreSQL 18 one-way reservation ledger; use one instance per thread."""

    def __init__(
        self, path: Path | str | None = None, *, connect: ConnectionFactory | None = None,
        dialect: LedgerDialect | None = None, fault_hook: FaultHook | None = None,
        tx_event_recorder: TxEventRecorder | None = None,
        retryable_failure_observer: RetryableFailureObserver | None = None,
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
        self._recorder: TxEventRecorder | None = require_optional_callable(
            tx_event_recorder, label="tx_event_recorder")
        self._observer: RetryableFailureObserver | None = require_optional_callable(
            retryable_failure_observer, label="retryable_failure_observer")
        self._lease_conn: Any = None
        self._lease_depth = 0
        self._advisory_lock_key: int | None = None
        self._initialize()

    @classmethod
    def from_connection_factory(
        cls, connect: ConnectionFactory, dialect: LedgerDialect = POSTGRESQL_DIALECT, *,
        fault_hook: FaultHook | None = None, tx_event_recorder: TxEventRecorder | None = None,
        retryable_failure_observer: RetryableFailureObserver | None = None,
    ) -> ReservationLedger:
        """Open a ledger over an injected PostgreSQL 18 autocommit connection factory."""
        return cls(
            None, connect=connect, dialect=dialect, fault_hook=fault_hook,
            tx_event_recorder=tx_event_recorder, retryable_failure_observer=retryable_failure_observer,
        )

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

    def _storage_failure(self, exc: BaseException) -> LedgerIntegrityError:
        """Classify a retryable abort, then redact. The caller raises; nothing here ever retries."""
        notify_retryable_failure(self._observer, KIND_PROVIDER, exc)
        return LedgerIntegrityError("reservation_ledger: storage_unavailable")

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
    def _txn(self, name: str) -> Iterator[TxAdapter]:
        if self._dialect.name == "sqlite":
            cx = self._connect_sqlite()
            try:
                cx.execute(self._dialect.begin_write)
                try:
                    yield TxAdapter(cx, self._dialect)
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

    def _pg_write_txn(self, name: str, conn_override: Any) -> Iterator[TxAdapter]:
        conn = conn_override if conn_override is not None else self.raw_connection()
        owns = conn_override is None
        try:
            try:
                pg_exec(conn, self._dialect.begin_write)
                pg_exec(conn, "SET LOCAL lock_timeout = '5s'")
                pg_exec(conn, "SET LOCAL statement_timeout = '15s'")
                yield TxAdapter(conn, self._dialect)
                self._fault(f"ledger.{name}.before_commit")
                pg_commit(conn)
            except BaseException as exc:
                try:
                    pg_exec(conn, "ROLLBACK")
                except Exception:  # noqa: BLE001 - preserve root failure
                    pass
                if not is_integrity_or_guard_error(exc) and is_driver_error(exc):
                    raise self._storage_failure(exc) from None
                notify_retryable_failure(self._observer, KIND_PROVIDER, exc)
                raise
            self._fault(f"ledger.{name}.after_commit")
        finally:
            if owns:
                conn.close()

    @contextmanager
    def _read_tx(self) -> Iterator[TxAdapter]:
        conn = self.raw_connection()
        try:
            try:
                if self._dialect.name == "sqlite":
                    conn.execute(self._dialect.begin_read)
                else:
                    pg_exec(conn, self._dialect.begin_read)
                    pg_exec(conn, "SET LOCAL lock_timeout = '5s'")
                    pg_exec(conn, "SET LOCAL statement_timeout = '15s'")
                yield TxAdapter(conn, self._dialect)
                if self._dialect.name == "sqlite":
                    conn.execute("COMMIT")
                else:
                    pg_commit(conn)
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
                    raise self._storage_failure(exc) from None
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
                raise self._storage_failure(exc) from None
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
        key = _bound_key(record, authorization)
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
                    (key.authorization_digest, key.nonce, sha256_prefixed(rec_bytes), rec_bytes, auth_bytes,
                     facts.authority_epoch, facts.authority_digest, facts.selection_digest,
                     facts.fingerprint_digest, facts.clock_lower_us, facts.clock_now_us),
                )
                record_tx_event(
                    cx, self._recorder, runtime_kind=KIND_PROVIDER, event_type="reservation_created",
                    entity_ref=sha256_prefixed(rec_bytes), nonce=key.nonce, recorded_at_utc=record.reserved_at_utc,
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
        return None if row is None else hydrate_row(row)

    def _cas(
        self, name: str, sql: str, params: tuple[object, ...], *, key: ReservationKey | None = None,
        on_applied: Callable[[TxAdapter], None] | None = None,
    ) -> None:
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
                if on_applied is not None:
                    on_applied(cx)
        except (RestorationQuarantineError, LedgerIntegrityError):
            raise
        except Exception as exc:
            if is_integrity_or_guard_error(exc):
                raise LedgerTransitionError(f"reservation_ledger.{name}: transition rejected by schema") from None
            raise

    def claim(self, key: ReservationKey) -> None:
        """Phase 0 -> 1 (exactly one executor wins; the loser gets ``LedgerTransitionError``)."""
        self._advance(
            "claim", key, PHASE_RESERVED, PHASE_CLAIMED, on_applied=self._event("reservation_claimed", key),
        )

    def _event(
        self, event_type: str, key: ReservationKey, recorded_at_us: int | None = None,
    ) -> Callable[[TxAdapter], None]:
        return lambda cx: record_reservation_event(
            cx, self._recorder, event_type=event_type, authorization_digest=key.authorization_digest,
            nonce=key.nonce, recorded_at_us=recorded_at_us,
        )

    def mark_dispatch_started(self, key: ReservationKey) -> None:
        """Phase 1 -> 2, durably, BEFORE any transport is constructed."""
        self._advance(
            "dispatch_started", key, PHASE_CLAIMED, PHASE_DISPATCH_STARTED,
            on_applied=self._event("reservation_dispatch_started", key),
        )

    def mark_response_received(
        self, key: ReservationKey, *, response_digest: str, dispatch_now_us: int, dispatch_lower_us: int,
    ) -> None:
        """Persist the dispatch sample with phase 3, never between the second check and I/O."""
        self._cas(
            "response_received",
            "UPDATE reservation SET phase = 3, response_digest = ?, dispatch_now_us = ?, dispatch_lower_us = ?"
            " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved' AND phase = 2",
            (response_digest, dispatch_now_us, dispatch_lower_us, key.authorization_digest, key.nonce),
            key=key, on_applied=self._event("reservation_response_received", key, dispatch_now_us),
        )

    def _advance(
        self, name: str, key: ReservationKey, source: int, target: int, *,
        on_applied: Callable[[TxAdapter], None] | None = None,
    ) -> None:
        self._cas(
            name,
            "UPDATE reservation SET phase = ? WHERE authorization_digest = ? AND nonce = ?"
            " AND state = 'reserved' AND phase = ?",
            (target, key.authorization_digest, key.nonce, source),
            key=key, on_applied=on_applied,
        )

    def mark_in_doubt(
        self, key: ReservationKey, *, reason: str, failure_code: str, phases: tuple[int, ...],
        recorded_at_us: int | None = None,
    ) -> None:
        """``reserved -> in_doubt`` (terminal); only from one of ``phases``.

        ``recorded_at_us`` is an optional later authenticated instant for the event; otherwise the latest
        authenticated clock already stored on the row is used.
        """
        if not phases:
            raise LedgerTransitionError("reservation_ledger.in_doubt: empty phases")
        marks = ",".join("?" for _ in phases)
        self._cas(
            "in_doubt",
            "UPDATE reservation SET state = 'in_doubt', in_doubt_reason = ?, failure_code = ?"
            " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved'"
            f" AND phase IN ({marks})",  # noqa: S608 - placeholders only
            (reason, failure_code, key.authorization_digest, key.nonce, *phases),
            on_applied=self._event("reservation_in_doubt", key, recorded_at_us),
        )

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
                row = hydrate_row(stored)
                if row.state != "reserved" or row.phase != PHASE_RESPONSE_RECEIVED:
                    raise LedgerTransitionError("reservation_ledger.finalize: row not in expected state")
                if row.dispatch_now_us is None or row.dispatch_lower_us is None:
                    raise LedgerTransitionError("dispatch_clock_missing")
                consumption = verify_records(row, execution_json, consumption_json)
                cx.execute(
                    "INSERT INTO consumption (authorization_digest, nonce, execution_digest,"
                    " execution_json, consumption_digest, consumption_json) VALUES (?,?,?,?,?,?)",
                    (key.authorization_digest, key.nonce, sha256_prefixed(execution_json), execution_json,
                     sha256_prefixed(consumption_json), consumption_json),
                )
                moved = cx.execute(
                    "UPDATE reservation SET state = 'consumed' WHERE authorization_digest = ?"
                    " AND nonce = ? AND state = 'reserved' AND phase = 3",
                    (key.authorization_digest, key.nonce),
                ).rowcount
                if moved != 1:
                    raise LedgerTransitionError("reservation_ledger.finalize: row not in expected state")
                consumed_us = parse_timestamp_utc_micros(consumption.consumed_at_utc, allow_whole_seconds=True)
                self._event("reservation_consumed", key, consumed_us)(cx)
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
        if sha256_prefixed(ex) != row[2] or sha256_prefixed(co) != row[4]:
            raise LedgerIntegrityError("reservation_ledger: consumption bytes do not verify")
        reservation = None if res_row is None else hydrate_row(res_row)
        if reservation is None or reservation.state != "consumed" or reservation.phase != PHASE_RESPONSE_RECEIVED:
            raise LedgerIntegrityError("reservation_ledger: consumption without a finalized reservation")
        verify_records(reservation, ex, co)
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
        authenticated_clock_us: int | None = None,
    ) -> QuarantineRecord:
        """Open a blocking restoration quarantine under exclusive lease (ADR-0002 §3.7).

        ``authenticated_clock_us`` only dates the ``quarantine_entered`` event; when omitted the event
        carries ``lost_window_end_us``, the latest instant the operator vouched for. With a recorder bound, an
        id the event log would refuse is rejected here, before any lock or transaction.
        """
        validate_new_quarantine_id(quarantine_id, tx_event_recorder=self._recorder)
        return self._run_exclusive_tx(
            "enter_quarantine",
            lambda cx: enter_quarantine_in_tx(
                cx,
                quarantine_id=quarantine_id,
                restored_point_us=restored_point_us,
                lost_window_end_us=lost_window_end_us,
                reason_code=reason_code,
                export_diff_nonces=export_diff_nonces,
                tx_event_recorder=self._recorder,
                authenticated_clock_us=authenticated_clock_us,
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
        qid, checked_recon, clock_us, rec_bytes, rec_digest = prepare_verified_lift(
            quarantine_id=quarantine_id,
            reconciliation=reconciliation,
            verifier=verifier,
            authenticated_clock_us=authenticated_clock_us,
        )
        return self._run_exclusive_tx(
            "lift_quarantine",
            lambda cx: lift_quarantine_in_tx(
                cx, qid=qid, reconciliation=checked_recon, rec_bytes=rec_bytes, rec_digest=rec_digest,
                tx_event_recorder=self._recorder, authenticated_clock_us=clock_us,
            ),
        )

    def quarantine_status(self) -> RestorationQuarantineStatus:
        """Return verified active and lifted restoration quarantines."""
        with self._read_tx() as cx:
            return read_quarantine_status_in_tx(cx)

    def _run_exclusive_tx(self, name: str, action: Callable[[TxAdapter], _T]) -> _T:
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

    def _run_exclusive_pg(self, name: str, action: Callable[[TxAdapter], _T]) -> _T:
        rec_conn = self.raw_connection()
        locked = False
        try:
            try:
                got = pg_exec(rec_conn, "SELECT pg_catalog.pg_try_advisory_lock(%s)", (self._advisory_lock_key,))
            except Exception as exc:
                if is_driver_error(exc):
                    raise self._storage_failure(exc) from None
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
    def _pg_exclusive_txn(self, name: str, conn: Any) -> Iterator[TxAdapter]:
        yield from self._pg_write_txn(name, conn)

    def _recover_in_tx(self, cx: TxAdapter, min_phase: int) -> tuple[ReservationKey, ...]:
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
        # Events come last: every row lock is already held before the recorder takes its chain lock.
        for key in keys:
            self._event("reservation_in_doubt", key)(cx)
        return keys


def _bound_key(record: AuthorizationReservationRecord, authorization: AuthorizationReceipt) -> ReservationKey:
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
    return ReservationKey(auth_loc.content_digest, authorization.single_use_nonce)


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
