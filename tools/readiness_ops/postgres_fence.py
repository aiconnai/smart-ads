"""NON-PRODUCTION. Persistent writer exclusivity per ceremony, enforced by PostgreSQL in the writing transaction.

``PostgresFence`` is the supervisor side (enroll, replace, revoke, inspect). ``FencedWriter`` is the writer side.
``fence_effect`` is the primitive for code that owns its transaction, and ``fenced_connection_factory`` adapts
stores that open their own, such as ``LiveCertHeadStore``. ``FencedWriter.record_time_floor`` keeps the highest
accepted clock sample next to the lease. See ``POSTGRES_FENCE.md``, ``TIME_FLOOR.md`` and
``sql/002_ceremony_writer_fence.sql``. Connections are injected, in autocommit mode with tuple rows and a pinned
``search_path``. Driver errors are redacted. No result here authorizes an operational effect.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Final

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros, validate_sha256_prefixed
from smart_ads.ports.cell_runtime import ClockAttestation
from tools.provider_runtime.backends import sqlstate_of
from tools.readiness_ops.ceremony_identity import _digest, _successor
from tools.readiness_ops.custody import _inspection, _validated

ConnectionFactory = Callable[[], Any]
SQL_PATH: Final[Path] = Path(__file__).resolve().parent / "sql" / "002_ceremony_writer_fence.sql"
FENCE_TRIGGERS: Final[frozenset[str]] = frozenset({
    "ceremony_fence_insert_guard", "ceremony_fence_update_guard", "ceremony_fence_floor_guard",
    "ceremony_fence_no_delete", "ceremony_fence_no_truncate", "ceremony_fence_effect_guard",
    "ceremony_fence_effect_no_rewrite", "ceremony_fence_effect_no_truncate",
})
_TABLES: Final[tuple[str, str]] = ("ceremony_writer_fence", "ceremony_writer_effect")
_ROW_GUARD, _TRUNCATE_GUARD = "ceremony_fence_row_guard", "ceremony_fence_truncate_guard"
_AUTHORITY: Final[str] = "extract(epoch FROM pg_catalog.pg_postmaster_start_time())::text"
_SETTINGS: Final[tuple[str, ...]] = (
    "SET LOCAL lock_timeout = '5s'", "SET LOCAL statement_timeout = '30s'",
    "SET LOCAL idle_in_transaction_session_timeout = '30s'",
)
_NAME: Final[re.Pattern[str]] = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_EFFECT: Final[re.Pattern[str]] = re.compile(r"[a-z0-9][a-z0-9:_.-]{0,127}")
_DML: Final[re.Pattern[str]] = re.compile(r"\s*(?:SELECT|INSERT|UPDATE|DELETE|MERGE|WITH)\b", re.IGNORECASE)


class FenceError(ClosedValidationError):
    """The fence refused the operation. The transaction did not commit."""


class FenceConflictError(FenceError):
    """The ceremony already exists, or its generation or head is not the expected one."""


class FenceLostError(FenceError):
    """The lease was replaced or revoked, is unknown, or predates a restart of the authority."""


class FenceDuplicateEffectError(FenceError):
    """This ceremony already recorded the effect identifier."""


class FenceTimeFloorError(FenceError):
    """The clock sample is below the time already recorded for this ceremony."""


class FenceUnavailableError(FenceError):
    """The authority could not answer. Nothing was committed by this call."""


class FenceOutcomeUnknownError(FenceError):
    """COMMIT was sent without a trustworthy answer. Reconcile before any new attempt."""


class FenceTamperError(FenceError):
    """Persisted state or schema failed verification."""


class FenceNotInstalledError(FenceError):
    """A required table or function is missing."""


@dataclass(frozen=True, slots=True)
class WriterLease:
    """Private to one writer process. The token is the credential, the generation alone grants nothing."""

    ceremony_digest: str
    generation: int
    token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class EffectReceipt:
    """Recorded effect. It proves a database commit only when read back or returned after COMMIT."""

    ceremony_digest: str
    effect_id: str
    generation: int
    head_digest: str
    payload_digest: str


@dataclass(frozen=True, slots=True)
class TimeFloor:
    """Highest clock sample of one ceremony and the generation that recorded it.

    ``attestation`` is ``None`` only while the floor is still the instant of the enrolled head. The fence checks
    its shape and its instants, never its signature. A reader that relies on it must verify the signature.
    """

    ceremony_digest: str
    generation: int
    instant_us: int
    lower_us: int
    attestation: ClockAttestation | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class FenceStatus:
    """State read from the database. ``authority_current`` is computed by the server on each read."""

    ceremony_digest: str
    generation: int
    lease_state: str
    authority_current: bool
    head_digest: str
    checkpoint: dict[str, Any]
    lease_hash: str = field(repr=False)
    time_floor: TimeFloor


def _quiet(action: Callable[[], Any]) -> None:
    try:
        action()
    except Exception:  # noqa: BLE001 - cleanup must not mask the primary outcome
        pass


def _classified(exc: Exception) -> ClosedValidationError:
    """Closed, redacted error for any driver or callback failure raised before COMMIT."""
    if isinstance(exc, ClosedValidationError):
        return exc
    state, kind = sqlstate_of(exc) or "", type(exc).__name__
    if state[:2] in {"08", "53", "57", "58"} or state in {"55P03", "25P03"} or (
            not state and kind in {"OperationalError", "InterfaceError", "ConnectionTimeout"}):
        return FenceUnavailableError(f"fence: authority unavailable ({kind})")
    if state in {"42P01", "42883", "3F000"}:
        return FenceNotInstalledError("fence: required table or function is missing")
    if state[:2] == "40" or state == "23505":
        return FenceConflictError(f"fence: concurrent modification ({kind})")
    text = str(exc)
    if "ceremony_fence_lease_lost" in text:
        return FenceLostError("fence: lease is not current")
    if "ceremony_fence_floor_regression" in text:
        return FenceTimeFloorError("fence: time floor cannot regress")
    if "ceremony_fence_" in text:
        return FenceError("fence: database guard refused the write")
    return FenceError(f"fence: operation failed ({kind})")


def _commit(cur: Any) -> None:
    try:
        cur.execute("COMMIT")
    except Exception as exc:  # noqa: BLE001 - redact driver text
        state = sqlstate_of(exc) or ""
        if state[:2] in {"23", "40"} and state != "40003":
            raise _classified(exc) from None  # the server reported a completed rollback
        raise FenceOutcomeUnknownError("fence: commit outcome unknown, reconcile before retrying") from None


def _run_tx(connect: ConnectionFactory, work: Callable[[Any], Any]) -> Any:
    try:
        conn = connect()
    except Exception as exc:  # noqa: BLE001 - redact DSN and driver text
        raise FenceUnavailableError(f"fence: connection failed ({type(exc).__name__})") from None
    try:
        cur = None
        try:
            cur = conn.cursor()
            cur.execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            for setting in _SETTINGS:
                cur.execute(setting)
            result = work(cur)
        except Exception as exc:  # noqa: BLE001 - redact driver and callback text
            if cur is not None:
                _quiet(lambda: cur.execute("ROLLBACK"))
            raise _classified(exc) from None
        _commit(cur)
        return result
    finally:
        _quiet(conn.close)


def _sha(value: object, name: str) -> str:
    return validate_sha256_prefixed(value, field_name=name)


def _generation(value: object) -> int:
    if type(value) is not int or value < 1:
        raise FenceError("fence: invalid generation")
    return value


def _lease(value: object) -> WriterLease:
    if type(value) is not WriterLease or type(value.token) is not str or not value.token:
        raise FenceError("fence: expected WriterLease")
    _sha(value.ceremony_digest, "lease.ceremony_digest")
    _generation(value.generation)
    return value


def _token_hash(token: str) -> str:
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


def _new_token(cur: Any) -> str:
    cur.execute("SELECT pg_catalog.gen_random_uuid()::text || pg_catalog.gen_random_uuid()::text")
    return cur.fetchone()[0]


def _checked(inspection: Any, trusted_digest: str) -> dict[str, Any]:
    try:
        return _inspection(inspection, trusted_digest)
    except Exception:  # noqa: BLE001 - malformed evidence always fails closed
        raise FenceError("fence: inconsistent checkpoint inspection") from None


def _signed_sample(document: dict[str, Any]) -> tuple[ClockAttestation, int, int]:
    """Closed signed attestation with its instant and lower bound, in microseconds. No key is available here."""
    sample = ClockAttestation.from_dict(document, require_signed=True)
    instant = parse_timestamp_utc_micros(sample.now_utc, field_name="time_floor.now_utc")
    return sample, instant, instant - 1000 * sample.uncertainty_ms


def _stored_floor(ceremony_digest: str, generation: int, lease_hash: str, stored: list[Any]) -> TimeFloor:
    """Rebuild the floor and require it to match its own attestation, generation and lease."""
    instant, lower, recorded, text, proof = stored
    sample: ClockAttestation | None = None
    try:
        matches = 1 <= recorded <= generation and (recorded != generation or proof == lease_hash)
        if text is None:
            matches = matches and recorded == 1
        else:
            sample, *bounds = _signed_sample(loads_strict_json(text.encode("utf-8")))
            matches = matches and bounds == [instant, lower]
    except Exception:  # noqa: BLE001 - any unreadable floor is tampering
        matches = False
    if not matches:
        raise FenceTamperError("fence: stored time floor failed verification")
    return TimeFloor(ceremony_digest, recorded, instant, lower, sample)


def _read(cur: Any, ceremony_digest: str, *, lock: bool) -> FenceStatus:
    """Read one ceremony and verify the stored head and floor. The lock lasts until the transaction ends."""
    cur.execute(
        "SELECT release_digest, head_digest, head_json, head_sequence, generation, lease_hash, lease_state, "
        "floor_instant_us, floor_lower_us, floor_generation, floor_attestation, floor_proof, "
        f"authority = {_AUTHORITY} FROM ceremony_writer_fence WHERE ceremony_digest = %s"  # noqa: S608
        + (" FOR UPDATE" if lock else ""), (ceremony_digest,))
    row = cur.fetchone()
    if row is None:
        raise FenceConflictError("fence: ceremony is not enrolled")
    release, digest, text, sequence, generation, lease_hash, state, *stored, current = row
    try:
        head = _validated(loads_strict_json(text.encode("utf-8")), digest)
        matches = (head["ceremony_digest"], head["release_digest"], head["sequence"]) == (ceremony_digest, release, sequence)
    except Exception:  # noqa: BLE001 - any unreadable head is tampering
        matches = False
    if not matches:
        raise FenceTamperError("fence: stored head failed verification")
    floor = _stored_floor(ceremony_digest, generation, lease_hash, stored)
    return FenceStatus(ceremony_digest, generation, state, current is True, digest, head, lease_hash, floor)


def _hold(cur: Any, lease: WriterLease, expected_head_digest: str) -> FenceStatus:
    """Lock the ceremony, then require the caller to hold its current lease and know its current head."""
    status = _read(cur, lease.ceremony_digest, lock=True)
    if (status.lease_state != "active" or not status.authority_current or status.generation != lease.generation
            or status.lease_hash != _token_hash(lease.token)):
        raise FenceLostError("fence: lease is not current")
    if status.head_digest != expected_head_digest:
        raise FenceConflictError("fence: head is not the expected one")
    return status


def _effect_id(value: object) -> str:
    if type(value) is not str or _EFFECT.fullmatch(value) is None:
        raise FenceError("fence: invalid effect identifier")
    return value


def _find_effect(cur: Any, ceremony_digest: str, effect_id: str, *, own_tx: bool = False) -> EffectReceipt | None:
    cur.execute(
        "SELECT generation, head_digest, payload_digest FROM ceremony_writer_effect "
        "WHERE ceremony_digest = %s AND effect_id = %s"
        + (" AND tx_id = pg_catalog.pg_current_xact_id()" if own_tx else ""), (ceremony_digest, effect_id))
    row = cur.fetchone()
    return None if row is None else EffectReceipt(ceremony_digest, effect_id, *row)


def _require_open_transaction(cur: Any) -> None:
    """Outside a transaction block each statement gets its own transaction identifier."""
    seen = set()
    for _ in range(2):
        cur.execute("SELECT pg_catalog.pg_current_xact_id()::text")
        seen.add(cur.fetchone()[0])
    if len(seen) != 1:
        raise FenceError("fence: an open transaction is required")


def _record_effect(cur: Any, lease: WriterLease, receipt: EffectReceipt) -> None:
    _require_open_transaction(cur)
    _hold(cur, lease, receipt.head_digest)
    if _find_effect(cur, lease.ceremony_digest, receipt.effect_id) is not None:
        raise FenceDuplicateEffectError("fence: effect already recorded")
    cur.execute(
        "INSERT INTO ceremony_writer_effect "
        "(ceremony_digest, effect_id, generation, head_digest, payload_digest, lease_proof) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (lease.ceremony_digest, receipt.effect_id, lease.generation, receipt.head_digest, receipt.payload_digest,
         lease.token))
    if _find_effect(cur, lease.ceremony_digest, receipt.effect_id, own_tx=True) != receipt:
        raise FenceTamperError("fence: recorded effect differs")


def fence_effect(cur: Any, lease: WriterLease, *, expected_head_digest: str, effect_id: str,
                 payload_digest: str) -> EffectReceipt:
    """Record one effect in the caller's open transaction and hold the ceremony until that transaction ends.

    Call it BEFORE the destination writes, on the same connection. On any error the caller must roll back.
    The returned receipt is provisional until the caller's COMMIT succeeds.
    """
    held = _lease(lease)
    receipt = EffectReceipt(held.ceremony_digest, _effect_id(effect_id), held.generation,
                            _sha(expected_head_digest, "expected_head_digest"), _sha(payload_digest, "payload_digest"))
    try:
        _record_effect(cur, held, receipt)
    except Exception as exc:  # noqa: BLE001 - redact driver text
        raise _classified(exc) from None
    return receipt


class FencedCursor:
    """Narrow view given to a destination callback: one DML statement per call, no transaction control."""

    __slots__ = ("_cur",)

    def __init__(self, cur: Any) -> None:
        self._cur = cur

    def _active(self) -> Any:
        if self._cur is None:
            raise FenceError("fence: cursor used after its transaction")
        return self._cur

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> FencedCursor:
        cur = self._active()
        if type(sql) is not str or ";" in sql or _DML.match(sql) is None:
            raise FenceError("fence: only a single DML statement is allowed")
        cur.execute(sql, params)
        return self

    def fetchone(self) -> Any:
        return self._active().fetchone()

    def fetchall(self) -> Any:
        return self._active().fetchall()

    @property
    def rowcount(self) -> int:
        return self._active().rowcount

    def close(self) -> None:
        self._cur = None


class FencedWriter:
    """Writer side. It can advance the head and write effects, never obtain a lease."""

    def __init__(self, connect: ConnectionFactory, lease: WriterLease) -> None:
        if not callable(connect):
            raise FenceError("fence: expected connection factory")
        self._connect, self._lease = connect, _lease(lease)

    def write(self, expected_head_digest: str, effect_id: str, payload_digest: str,
              apply: Callable[[FencedCursor], Any]) -> EffectReceipt:
        """Record the effect and run ``apply`` in one transaction. Both commit or neither does."""
        if not callable(apply):
            raise FenceError("fence: expected destination callback")

        def work(cur: Any) -> EffectReceipt:
            receipt = fence_effect(cur, self._lease, expected_head_digest=expected_head_digest,
                                   effect_id=effect_id, payload_digest=payload_digest)
            view = FencedCursor(cur)
            try:
                apply(view)
            finally:
                view.close()
            # A swallowed SQL error leaves the transaction aborted, and COMMIT would silently roll back.
            _hold(cur, self._lease, receipt.head_digest)
            if _find_effect(cur, receipt.ceremony_digest, receipt.effect_id, own_tx=True) != receipt:
                raise FenceTamperError("fence: recorded effect differs")
            return receipt

        return _run_tx(self._connect, work)

    def advance(self, inspection: dict[str, Any], trusted_digest: str) -> None:
        """Move the persisted head to a verified successor of the current one."""
        current = _checked(inspection, trusted_digest)
        predecessor = current["predecessor"]
        if predecessor is None:
            raise FenceConflictError("fence: checkpoint is not a successor")

        def work(cur: Any) -> None:
            status = _hold(cur, self._lease, predecessor)
            try:
                _successor(status.checkpoint, predecessor, current)
                valid = _digest(current) == trusted_digest
            except Exception:  # noqa: BLE001 - any inconsistent succession fails closed
                valid = False
            if not valid:
                raise FenceConflictError("fence: checkpoint is not a valid successor")
            cur.execute("UPDATE ceremony_writer_fence SET head_digest = %s, head_json = %s, head_sequence = %s "
                        "WHERE ceremony_digest = %s AND generation = %s",
                        (trusted_digest, canonicalize_jcs(current).decode("utf-8"), current["sequence"],
                         self._lease.ceremony_digest, self._lease.generation))
            if cur.rowcount != 1:
                raise FenceConflictError("fence: concurrent modification")

        _run_tx(self._connect, work)

    def record_time_floor(self, expected_head_digest: str, attestation: ClockAttestation) -> TimeFloor:
        """Persist a clock sample the caller already authenticated. Use the sample only after this returns.

        One transaction locks the ceremony, checks lease and head, and refuses a sample below the stored floor or
        the head. An equal sample is accepted. After ``FenceOutcomeUnknownError`` take a new sample.
        """
        _sha(expected_head_digest, "expected_head_digest")
        if type(attestation) is not ClockAttestation:
            raise FenceError("fence: expected ClockAttestation")
        text = canonicalize_jcs(attestation.to_dict()).decode("utf-8")
        sample, instant, lower = _signed_sample(loads_strict_json(text.encode("utf-8")))
        lease = self._lease
        expected = TimeFloor(lease.ceremony_digest, lease.generation, instant, lower, sample)

        def work(cur: Any) -> TimeFloor:
            status = _hold(cur, lease, expected_head_digest)
            floor, head = status.time_floor, status.checkpoint
            if instant < max(floor.instant_us, head["instant_us"]) or lower < max(floor.lower_us, head["lower_us"]):
                raise FenceTimeFloorError("fence: time floor cannot regress")
            cur.execute(
                "UPDATE ceremony_writer_fence SET floor_instant_us = %s, floor_lower_us = %s, floor_generation = %s, "
                "floor_attestation = %s, floor_proof = %s WHERE ceremony_digest = %s AND generation = %s",
                (instant, lower, lease.generation, text, lease.token, lease.ceremony_digest, lease.generation))
            if cur.rowcount != 1:
                raise FenceConflictError("fence: concurrent modification")
            if _read(cur, lease.ceremony_digest, lock=True).time_floor != expected:
                raise FenceTamperError("fence: recorded time floor differs")
            return expected

        return _run_tx(self._connect, work)


class _SessionCursor:
    """Cursor whose write transactions record the effect immediately after BEGIN."""

    def __init__(self, cur: Any, register: Callable[[Any], Any]) -> None:
        self._cur, self._register, self._open = cur, register, False

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> _SessionCursor:
        words = sql.upper().split()
        verb = words[0] if words else ""
        if verb not in {"BEGIN", "ROLLBACK"} and not self._open:
            raise FenceError("fence: an explicit transaction is required")
        self._cur.execute(sql, params)
        if verb == "BEGIN":
            if words[1:3] != ["READ", "ONLY"]:
                self._register(self._cur)
            self._open = True  # a refused registration leaves only ROLLBACK available
        elif verb in {"COMMIT", "ROLLBACK"}:
            self._open = False
        return self

    def fetchone(self) -> Any:
        return self._cur.fetchone()

    def fetchall(self) -> Any:
        return self._cur.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def close(self) -> None:
        self._cur.close()


class _Session:
    def __init__(self, conn: Any, register: Callable[[Any], Any]) -> None:
        self._conn, self._register = conn, register

    def cursor(self) -> _SessionCursor:
        return _SessionCursor(self._conn.cursor(), self._register)

    def close(self) -> None:
        self._conn.close()


def fenced_connection_factory(connect: ConnectionFactory, lease: WriterLease, *, expected_head_digest: str,
                              effect_id: str, payload_digest: str) -> ConnectionFactory:
    """Connections for a trusted store that issues its own ``BEGIN``/``COMMIT``, e.g. ``LiveCertHeadStore``.

    Its first committed write transaction records ``effect_id`` and any later one is refused as a duplicate.
    ``BEGIN READ ONLY`` passes through. Install the store schema beforehand with a plain factory.
    """
    if not callable(connect):
        raise FenceError("fence: expected connection factory")
    held = _lease(lease)

    def register(cur: Any) -> None:
        for setting in _SETTINGS:
            cur.execute(setting)
        fence_effect(cur, held, expected_head_digest=expected_head_digest, effect_id=effect_id,
                     payload_digest=payload_digest)

    return lambda: _Session(connect(), register)


def _current_schema(cur: Any) -> str:
    cur.execute("SELECT pg_catalog.current_schema()")
    row = cur.fetchone()
    if row is None or type(row[0]) is not str or _NAME.fullmatch(row[0]) is None or row[0].startswith("pg_"):
        raise FenceError("fence: permanent current_schema required")
    return row[0]


def _triggers(cur: Any, schema: str, tables: tuple[str, str]) -> dict[str, str]:
    cur.execute("SELECT t.tgname::text, t.tgenabled::text FROM pg_catalog.pg_trigger t "
                "JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid "
                "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = %s AND c.relname IN (%s, %s) AND NOT t.tgisinternal", (schema, *tables))
    return dict(cur.fetchall())


def _verify_schema(cur: Any, schema: str) -> None:
    found = _triggers(cur, schema, _TABLES)
    if found.keys() != FENCE_TRIGGERS or set(found.values()) != {"A"}:
        raise FenceTamperError("fence: partial, disabled or tampered schema")


def _install(cur: Any) -> bool:
    schema = _current_schema(cur)
    key = hashlib.sha256(f"smart_ads/readiness_ops/ceremony_writer_fence/v1|{schema}".encode("utf-8")).digest()
    cur.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (int.from_bytes(key[:8], "big", signed=True),))
    cur.execute("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = %s AND c.relname IN (%s, %s)", (schema, *_TABLES))
    if cur.fetchone()[0] == 0:
        cur.execute(SQL_PATH.read_text(encoding="utf-8"))
        return True
    _verify_schema(cur, schema)
    return False


def _protect(cur: Any, table: str) -> bool:
    schema = _current_schema(cur)
    _verify_schema(cur, schema)
    cur.execute("SELECT a.attnotnull FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid "
                "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relname = %s "
                "AND c.relkind = 'r' AND a.attname = 'ceremony_digest' AND a.atttypid = 'pg_catalog.text'::regtype "
                "AND NOT a.attisdropped", (schema, table))
    row = cur.fetchone()
    if row is None or row[0] is not True:
        raise FenceError("fence: destination needs a ceremony_digest TEXT NOT NULL column")
    found = {name: state for name, state in _triggers(cur, schema, (table, table)).items()
             if name in {_ROW_GUARD, _TRUNCATE_GUARD}}
    if found:
        cur.execute("SELECT t.tgtype FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname=%s AND c.relname=%s AND t.tgname=%s", (schema, table, _ROW_GUARD))
        # AFTER ROW for insert, update and delete. Reject older BEFORE-only installations.
        if cur.fetchone() != (29,):
            raise FenceTamperError("fence: destination requires final row validation")
        if len(found) != 2 or set(found.values()) != {"A"}:
            raise FenceTamperError("fence: destination guard is partial or disabled")
        return False
    target = f'"{schema}"."{table}"'
    cur.execute(f"CREATE TRIGGER {_ROW_GUARD} AFTER INSERT OR UPDATE OR DELETE ON {target} FOR EACH ROW "
                f"EXECUTE FUNCTION \"{schema}\".ceremony_fence_destination_fn('{schema}')")
    cur.execute(f"CREATE TRIGGER {_TRUNCATE_GUARD} BEFORE TRUNCATE ON {target} FOR EACH STATEMENT "
                f"EXECUTE FUNCTION \"{schema}\".ceremony_fence_forbidden_fn()")
    for name in (_ROW_GUARD, _TRUNCATE_GUARD):
        cur.execute(f"ALTER TABLE {target} ENABLE ALWAYS TRIGGER {name}")
    return True


class PostgresFence:
    """Supervisor side. Keep it, and the database role behind it, away from writer processes."""

    def __init__(self, connect: ConnectionFactory) -> None:
        if not callable(connect):
            raise FenceError("fence: expected connection factory")
        self._connect = connect

    def install_schema(self) -> bool:
        """Create the schema, or verify the existing one. Returns ``True`` when created."""
        return _run_tx(self._connect, _install)

    def protect_destination(self, table: str) -> bool:
        """Make a table of the current schema refuse any row change outside a fenced transaction."""
        if type(table) is not str or _NAME.fullmatch(table) is None or table in _TABLES:
            raise FenceError("fence: invalid destination table")
        return _run_tx(self._connect, lambda cur: _protect(cur, table))

    def enroll(self, inspection: dict[str, Any], trusted_digest: str) -> WriterLease:
        """Enroll a ceremony once, forever, with the head instant as its first time floor.

        A lost answer is recovered with ``status`` and ``replace``.
        """
        first = _checked(inspection, trusted_digest)
        if first["sequence"] != 1:
            raise FenceConflictError("fence: only an initial checkpoint can be enrolled")

        def work(cur: Any) -> WriterLease:
            token = _new_token(cur)
            cur.execute(
                "INSERT INTO ceremony_writer_fence (ceremony_digest, release_digest, head_digest, head_json, "
                "head_sequence, generation, lease_hash, lease_state, authority, floor_instant_us, floor_lower_us, "
                "floor_generation, floor_proof) "
                f"VALUES (%s, %s, %s, %s, 1, 1, %s, 'active', {_AUTHORITY}, %s, %s, 1, %s) "  # noqa: S608
                "ON CONFLICT DO NOTHING",
                (first["ceremony_digest"], first["release_digest"], trusted_digest,
                 canonicalize_jcs(first).decode("utf-8"), _token_hash(token), first["instant_us"], first["lower_us"],
                 _token_hash(token)))
            if cur.rowcount != 1:
                raise FenceConflictError("fence: ceremony already enrolled")
            return WriterLease(first["ceremony_digest"], 1, token)

        return _run_tx(self._connect, work)

    def replace(self, ceremony_digest: str, *, expected_generation: int, expected_head_digest: str) -> WriterLease:
        """Grant the next generation iff generation and head match. Waits for a writer already in its transaction.

        The time floor is inherited unchanged.
        """
        _sha(ceremony_digest, "ceremony_digest")
        _sha(expected_head_digest, "expected_head_digest")
        following = _generation(expected_generation) + 1

        def work(cur: Any) -> WriterLease:
            token = _new_token(cur)
            cur.execute(
                "UPDATE ceremony_writer_fence SET generation = %s, lease_hash = %s, lease_state = 'active', "
                f"authority = {_AUTHORITY} "  # noqa: S608
                "WHERE ceremony_digest = %s AND generation = %s AND head_digest = %s",
                (following, _token_hash(token), ceremony_digest, expected_generation, expected_head_digest))
            if cur.rowcount != 1:
                raise FenceConflictError("fence: generation or head is not the expected one")
            _read(cur, ceremony_digest, lock=True)
            return WriterLease(ceremony_digest, following, token)

        return _run_tx(self._connect, work)

    def revoke(self, ceremony_digest: str, *, expected_generation: int) -> None:
        """Permanently end one generation. Only ``replace`` can grant the next one."""
        _sha(ceremony_digest, "ceremony_digest")
        _generation(expected_generation)

        def work(cur: Any) -> None:
            cur.execute("UPDATE ceremony_writer_fence SET lease_state = 'revoked' "
                        "WHERE ceremony_digest = %s AND generation = %s", (ceremony_digest, expected_generation))
            if cur.rowcount != 1:
                raise FenceConflictError("fence: generation is not the expected one")

        _run_tx(self._connect, work)

    def status(self, ceremony_digest: str) -> FenceStatus:
        """Observation only. It never replaces the check made inside the writing transaction."""
        _sha(ceremony_digest, "ceremony_digest")
        return _run_tx(self._connect, lambda cur: _read(cur, ceremony_digest, lock=False))

    def reconcile_effect(self, ceremony_digest: str, effect_id: str) -> EffectReceipt | None:
        """Wait for any in-flight writer of the ceremony, then report the committed effect or its absence."""
        _sha(ceremony_digest, "ceremony_digest")
        _effect_id(effect_id)

        def work(cur: Any) -> EffectReceipt | None:
            _read(cur, ceremony_digest, lock=True)
            return _find_effect(cur, ceremony_digest, effect_id)

        return _run_tx(self._connect, work)
