"""Durable one-way reservation ledger (ADR-0001 §12.4). NON-PRODUCTION reference over SQLite.

Guarantees, all enforced twice (compare-and-set in code AND triggers/constraints in the schema):

* ``(authorization_digest, nonce)`` is the primary key and ``nonce`` is globally unique.
* The only transitions are ``reserved -> consumed`` and ``reserved -> in_doubt``; terminal rows are
  immutable and rows are never deleted. ``phase`` only moves forward: 0 reserved, 1 claimed,
  2 dispatch-started, 3 response-received.
* A ``consumed`` row requires phase 3 and an existing append-only ``consumption`` row, written in
  the same transaction.
* Every stored envelope is re-hashed on read; any mismatch raises ``LedgerIntegrityError``.

Local-disk SQLite only (WAL, ``synchronous=FULL``, ``BEGIN IMMEDIATE``). Never place the file on
network storage. Wall-clock time is never read here; callers pass already-authenticated values.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Final

from smart_ads.contracts.effects import (
    AuthorizationReceipt, AuthorizationReservationRecord, ExecutionReceipt,
    AuthorizationConsumptionRecord, EffectProof, verify_four_record_effect_proof,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros

from tools.provider_runtime.ports import (
    LedgerIntegrityError,
    LedgerTransitionError,
    RecoveryBlockedError,
    ReservationConflictError,
)

FaultHook = Callable[[str], None]
PHASE_RESERVED: Final[int] = 0
PHASE_CLAIMED: Final[int] = 1
PHASE_DISPATCH_STARTED: Final[int] = 2
PHASE_RESPONSE_RECEIVED: Final[int] = 3
_BUSY_TIMEOUT_S: Final[float] = 30.0
_LEGACY_VERSION: Final[int] = 20260101
_USER_VERSION: Final[int] = 20261212

_SCHEMA: Final[str] = """
CREATE TABLE IF NOT EXISTS reservation (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  reservation_digest TEXT NOT NULL UNIQUE,
  reservation_json BLOB NOT NULL,
  authorization_json BLOB NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('reserved','consumed','in_doubt')),
  phase INTEGER NOT NULL CHECK (phase BETWEEN 0 AND 3),
  in_doubt_reason TEXT CHECK (in_doubt_reason IN
    ('pre_dispatch_freshness_failure','pre_mutation_conflict_or_drift','ambiguous_external_effect')),
  failure_code TEXT,
  response_digest TEXT,
  authority_epoch INTEGER NOT NULL,
  authority_digest TEXT NOT NULL,
  selection_digest TEXT NOT NULL,
  fingerprint_digest TEXT NOT NULL,
  clock_lower_us INTEGER NOT NULL,
  clock_now_us INTEGER NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  UNIQUE (nonce),
  CHECK ((state = 'in_doubt') = (in_doubt_reason IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS consumption (
  authorization_digest TEXT NOT NULL,
  nonce TEXT NOT NULL,
  execution_digest TEXT NOT NULL,
  execution_json BLOB NOT NULL,
  consumption_digest TEXT NOT NULL,
  consumption_json BLOB NOT NULL,
  PRIMARY KEY (authorization_digest, nonce),
  FOREIGN KEY (authorization_digest, nonce) REFERENCES reservation (authorization_digest, nonce)
);
CREATE TRIGGER IF NOT EXISTS reservation_guard BEFORE UPDATE ON reservation
BEGIN
  SELECT RAISE(ABORT, 'reservation_terminal_immutable') WHERE OLD.state <> 'reserved';
  SELECT RAISE(ABORT, 'reservation_identity_immutable') WHERE
    NEW.authorization_digest <> OLD.authorization_digest OR NEW.nonce <> OLD.nonce
    OR NEW.reservation_digest <> OLD.reservation_digest
    OR NEW.reservation_json <> OLD.reservation_json
    OR NEW.authorization_json <> OLD.authorization_json
    OR NEW.authority_digest <> OLD.authority_digest OR NEW.selection_digest <> OLD.selection_digest
    OR NEW.authority_epoch <> OLD.authority_epoch OR NEW.clock_lower_us <> OLD.clock_lower_us
    OR NEW.clock_now_us <> OLD.clock_now_us
    OR NEW.fingerprint_digest <> OLD.fingerprint_digest;
  SELECT RAISE(ABORT, 'reservation_phase_skip') WHERE NEW.phase > OLD.phase + 1;
  SELECT RAISE(ABORT, 'reservation_phase_regression') WHERE NEW.phase < OLD.phase;
  SELECT RAISE(ABORT, 'consumed_requires_phase_3_and_consumption_row') WHERE NEW.state = 'consumed'
    AND (OLD.phase <> 3 OR NOT EXISTS (SELECT 1 FROM consumption c
      WHERE c.authorization_digest = NEW.authorization_digest AND c.nonce = NEW.nonce));
END;
CREATE TRIGGER IF NOT EXISTS reservation_no_delete BEFORE DELETE ON reservation
BEGIN SELECT RAISE(ABORT, 'reservation_rows_are_never_deleted'); END;
CREATE TRIGGER IF NOT EXISTS consumption_append_only BEFORE UPDATE ON consumption
BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END;
CREATE TRIGGER IF NOT EXISTS consumption_no_delete BEFORE DELETE ON consumption
BEGIN SELECT RAISE(ABORT, 'consumption_is_append_only'); END;
"""

# Keep existing rows and their original reservation clock. A legacy phase-3
# response has no dispatch sample and must be reconciled, never backfilled.
_CLOCK_DDL = (
    "ALTER TABLE reservation ADD COLUMN dispatch_now_us INTEGER",
    "ALTER TABLE reservation ADD COLUMN dispatch_lower_us INTEGER",
    """CREATE TRIGGER dispatch_clock_guard BEFORE UPDATE ON reservation
    BEGIN
      SELECT RAISE(ABORT, 'dispatch_clock_immutable') WHERE
        (NEW.dispatch_now_us IS NOT OLD.dispatch_now_us OR NEW.dispatch_lower_us IS NOT OLD.dispatch_lower_us)
        AND NOT (OLD.phase = 2 AND NEW.phase = 3);
      SELECT RAISE(ABORT, 'invalid_dispatch_clock') WHERE
        ((OLD.phase = 2 AND NEW.phase = 3) OR NEW.state = 'consumed') AND
        (typeof(NEW.dispatch_now_us) <> 'integer' OR typeof(NEW.dispatch_lower_us) <> 'integer'
         OR NEW.dispatch_now_us < OLD.clock_now_us OR NEW.dispatch_lower_us < OLD.clock_lower_us
         OR NEW.dispatch_lower_us > NEW.dispatch_now_us);
    END""",
)


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _schema_fingerprint(cx: sqlite3.Connection) -> frozenset[tuple[str, str]]:
    rows = cx.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table','trigger')")
    return frozenset((r["name"], r["sql"]) for r in rows)


def _expected_fingerprint(*, legacy: bool = False) -> frozenset[tuple[str, str]]:
    """Schema as SQLite itself normalizes it, built once in a throwaway in-memory database."""
    cx = sqlite3.connect(":memory:", isolation_level=None)
    cx.row_factory = sqlite3.Row
    try:
        cx.executescript(_SCHEMA)
        if not legacy:
            for statement in _CLOCK_DDL:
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


class ReservationLedger:
    """SQLite-backed one-way reservation ledger; open one instance per process."""

    def __init__(self, path: Path | str, *, fault_hook: FaultHook | None = None) -> None:
        text = os.fspath(path)
        if text == ":memory:" or text.startswith("file:") or not text:
            raise ClosedValidationError("reservation_ledger.path: a real local file path is required")
        self._path = text
        self._lock_path = text + ".lock"
        self._fault_hook = fault_hook
        self._initialize()

    def _fault(self, point: str) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point)

    def _connect(self) -> sqlite3.Connection:
        cx = sqlite3.connect(self._path, timeout=_BUSY_TIMEOUT_S, isolation_level=None)
        cx.row_factory = sqlite3.Row
        cx.execute("PRAGMA journal_mode=WAL")
        cx.execute("PRAGMA synchronous=FULL")
        cx.execute("PRAGMA foreign_keys=ON")
        return cx

    def _initialize(self) -> None:
        cx = self._connect()
        try:
            if not _schema_fingerprint(cx) and cx.execute("PRAGMA user_version").fetchone()[0] == 0:
                cx.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA)
            else:
                cx.execute("BEGIN IMMEDIATE")
            version = cx.execute("PRAGMA user_version").fetchone()[0]
            if version in (0, _LEGACY_VERSION) and _schema_fingerprint(cx) == _expected_fingerprint(legacy=True):
                for statement in _CLOCK_DDL:
                    cx.execute(statement)
                cx.execute(f"PRAGMA user_version={_USER_VERSION}")
                version = _USER_VERSION
            if version != _USER_VERSION or _schema_fingerprint(cx) != _expected_fingerprint():
                raise LedgerIntegrityError("reservation_ledger: schema objects missing or tampered")
            cx.execute("COMMIT")
        finally:
            cx.close()

    @contextmanager
    def _txn(self, name: str) -> Iterator[sqlite3.Connection]:
        cx = self._connect()
        try:
            cx.execute("BEGIN IMMEDIATE")
            try:
                yield cx
                self._fault(f"ledger.{name}.before_commit")
                cx.execute("COMMIT")
            except BaseException:
                if cx.in_transaction:
                    cx.execute("ROLLBACK")
                raise
            self._fault(f"ledger.{name}.after_commit")
        finally:
            cx.close()

    @contextmanager
    def shared_lease(self) -> Iterator[None]:
        """Executors hold this shared lock from claim to terminal state; ``recover`` needs exclusive."""
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            yield
        finally:
            os.close(fd)

    def reserve(
        self,
        *,
        record: AuthorizationReservationRecord,
        authorization: AuthorizationReceipt,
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
                cx.execute(
                    "INSERT INTO reservation (authorization_digest, nonce, reservation_digest,"
                    " reservation_json, authorization_json, state, phase, authority_epoch,"
                    " authority_digest, selection_digest, fingerprint_digest, clock_lower_us,"
                    " clock_now_us) VALUES (?,?,?,?,?, 'reserved', 0, ?,?,?,?,?,?)",
                    (key.authorization_digest, key.nonce, _sha(rec_bytes), rec_bytes, auth_bytes,
                     facts.authority_epoch, facts.authority_digest, facts.selection_digest,
                     facts.fingerprint_digest, facts.clock_lower_us, facts.clock_now_us),
                )
        except sqlite3.IntegrityError:
            raise ReservationConflictError("reservation_ledger.reserve: pair or nonce already reserved") from None
        return key

    def get(self, locator: ArtifactLocator) -> ReservationRow | None:
        """Return the verified row addressed by its reservation locator, or None."""
        return self._select("reservation_digest = ?", (locator.content_digest,))

    def get_by_key(self, key: ReservationKey) -> ReservationRow | None:
        """Return the verified row for ``key``, or None."""
        return self._select("authorization_digest = ? AND nonce = ?", (key.authorization_digest, key.nonce))

    def _select(self, where: str, params: tuple[str, ...]) -> ReservationRow | None:
        cx = self._connect()
        try:
            row = cx.execute(f"SELECT * FROM reservation WHERE {where}", params).fetchone()  # noqa: S608
        finally:
            cx.close()
        return None if row is None else _hydrate(row)

    def _cas(self, name: str, sql: str, params: tuple[object, ...]) -> None:
        try:
            with self._txn(name) as cx:
                if cx.execute(sql, params).rowcount != 1:
                    raise LedgerTransitionError(f"reservation_ledger.{name}: row not in expected state")
        except sqlite3.IntegrityError:
            raise LedgerTransitionError(f"reservation_ledger.{name}: transition rejected by schema") from None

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
            " WHERE authorization_digest = ?"
            " AND nonce = ? AND state = 'reserved' AND phase = 2",
            (response_digest, dispatch_now_us, dispatch_lower_us, key.authorization_digest, key.nonce),
        )

    def _advance(self, name: str, key: ReservationKey, source: int, target: int) -> None:
        self._cas(
            name,
            "UPDATE reservation SET phase = ? WHERE authorization_digest = ? AND nonce = ?"
            " AND state = 'reserved' AND phase = ?",
            (target, key.authorization_digest, key.nonce, source),
        )

    def mark_in_doubt(
        self, key: ReservationKey, *, reason: str, failure_code: str, phases: tuple[int, ...]
    ) -> None:
        """``reserved -> in_doubt`` (terminal); only from one of ``phases``."""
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
            # A transient projection for the existing chain validator only. Never
            # sign, publish or persist this as evidence of an authorized effect.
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
                # A concurrent response may commit a newer clock right up to BEGIN IMMEDIATE.
                stored = cx.execute(
                    "SELECT * FROM reservation WHERE authorization_digest = ? AND nonce = ?",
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
        except sqlite3.IntegrityError:
            raise LedgerTransitionError("reservation_ledger.finalize: transition rejected by schema") from None

    def get_consumption(self, key: ReservationKey) -> StoredConsumption | None:
        """Return the verified append-only execution/consumption bytes for ``key``."""
        cx = self._connect()
        try:
            row = cx.execute(
                "SELECT * FROM consumption WHERE authorization_digest = ? AND nonce = ?",
                (key.authorization_digest, key.nonce),
            ).fetchone()
        finally:
            cx.close()
        if row is None:
            return None
        ex, co = bytes(row["execution_json"]), bytes(row["consumption_json"])
        if _sha(ex) != row["execution_digest"] or _sha(co) != row["consumption_digest"]:
            raise LedgerIntegrityError("reservation_ledger: consumption bytes do not verify")
        reservation = self.get_by_key(key)
        if reservation is None or reservation.state != "consumed" or reservation.phase != PHASE_RESPONSE_RECEIVED:
            raise LedgerIntegrityError("reservation_ledger: consumption without a finalized reservation")
        # Terminal records from before the migration have no dispatch clock.
        self._verify_records(reservation, ex, co)
        return StoredConsumption(ex, co, row["execution_digest"], row["consumption_digest"])

    def recover(self, *, include_unclaimed: bool = False) -> tuple[ReservationKey, ...]:
        """Turn orphaned ``reserved`` rows into terminal ``in_doubt`` (worker loss).

        Requires the exclusive lock, i.e. no executor holds a lease. Unclaimed (phase 0) rows are
        left alone unless ``include_unclaimed``; no I/O is possible for them under this ledger.
        """
        fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RecoveryBlockedError("reservation_ledger.recover: executors are active") from None
            return self._recover_locked(PHASE_RESERVED if include_unclaimed else PHASE_CLAIMED)
        finally:
            os.close(fd)

    def _recover_locked(self, min_phase: int) -> tuple[ReservationKey, ...]:
        with self._txn("recover") as cx:
            rows = cx.execute(
                "SELECT authorization_digest, nonce FROM reservation WHERE state = 'reserved' AND phase >= ?",
                (min_phase,),
            ).fetchall()
            keys = tuple(ReservationKey(r["authorization_digest"], r["nonce"]) for r in rows)
            for key in keys:
                cx.execute(
                    "UPDATE reservation SET state = 'in_doubt',"
                    " in_doubt_reason = 'ambiguous_external_effect', failure_code = 'worker_loss_recovered'"
                    " WHERE authorization_digest = ? AND nonce = ? AND state = 'reserved'",
                    (key.authorization_digest, key.nonce),
                )
        return keys


def _hydrate(row: sqlite3.Row) -> ReservationRow:
    rec_bytes, auth_bytes = bytes(row["reservation_json"]), bytes(row["authorization_json"])
    if _sha(rec_bytes) != row["reservation_digest"]:
        raise LedgerIntegrityError("reservation_ledger: reservation bytes do not verify")
    try:
        record = AuthorizationReservationRecord.from_dict(json.loads(rec_bytes))
        authorization = AuthorizationReceipt.from_dict(json.loads(auth_bytes))
    except (ValueError, TypeError, KeyError):
        raise LedgerIntegrityError("reservation_ledger: stored envelope does not parse") from None
    auth_loc = authorization.locator()
    if (
        _sha(auth_bytes) != row["authorization_digest"]
        or auth_loc.content_digest != row["authorization_digest"]
        or record.authorization_locator != auth_loc
        or record.single_use_nonce != row["nonce"]
        or authorization.single_use_nonce != row["nonce"]
        or record.locator().content_digest != row["reservation_digest"]
    ):
        raise LedgerIntegrityError("reservation_ledger: stored row is inconsistent")
    facts = ReservationFacts(
        row["authority_epoch"], row["authority_digest"], row["selection_digest"],
        row["fingerprint_digest"], row["clock_lower_us"], row["clock_now_us"],
    )
    return ReservationRow(
        key=ReservationKey(row["authorization_digest"], row["nonce"]),
        reservation_locator=record.locator(),
        record=record,
        authorization=authorization,
        state=row["state"],
        phase=row["phase"],
        in_doubt_reason=row["in_doubt_reason"],
        failure_code=row["failure_code"],
        facts=facts,
        dispatch_now_us=row["dispatch_now_us"],
        dispatch_lower_us=row["dispatch_lower_us"],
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
