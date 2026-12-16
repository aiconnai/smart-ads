"""Transactional access to the PostgreSQL register rows (NON-PRODUCTION).

Only the restricted-runtime surface lives here: observe (row SHARE lock held until the
transaction ends), the atomic floor compare-and-swap and, when `002_decomposition_head.sql` is
applied, the row-locked Stage-5 decomposition-head compare-and-swap. Connections are INJECTED
through a zero-argument factory; this module imports no database driver and reads no
environment, file or network configuration. Any DB-API 2.0 connection that uses the
`format`/`pyformat` paramstyle (psycopg 3, psycopg 2) and is NOT in autocommit mode works.

An optional `tx_event_recorder(cur, "d4", "d4_floor_cas", entity_ref, None, recorded_at_utc)`
is called with the SAME cursor, inside the CAS transaction and before `COMMIT`, only after a
CAS returned true: a failure in the recorder rolls back the CAS too, and `None` changes nothing.
Both CAS operations use the one D4 event type of the ledger vocabulary (both advance the floor
version); `entity_ref` tells them apart. The recorder gets a `RecorderCursor`, which hides the
connection and refuses transaction control, so it cannot commit the CAS without its event. The
transaction is still probed afterwards, also when the recorder raised: a recorder may hold its own
reference to the connection, and a COMMIT of an aborted transaction is silently a ROLLBACK in
PostgreSQL.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import re
from typing import Any, Final, NoReturn, Protocol, TypeVar

from smart_ads.contracts.scalars import ClosedValidationError
from tools.d4_runtime.errors import (
    IN_FAILED_TRANSACTION,
    UNDEFINED_FUNCTION,
    CommitOutcomeUnknownError,
    NotInstalledError,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
    sqlstate_of,
    translate_db_error,
    unchained,
)

T = TypeVar("T")
TxEventRecorder = Callable[[Any, str, str, str, "str | None", str], Any]
EVENT_RUNTIME_KIND: Final[str] = "d4"
EVENT_TYPE_FLOOR_CAS: Final[str] = "d4_floor_cas"

ROW_COLUMNS: Final[tuple[str, ...]] = (
    "installation_authority", "cell_id", "head_register", "checkpoint_register",
    "decomposition_head_register", "allow_synthetic_dispositions", "config_bytes",
    "config_digest", "key_head_locator", "key_head_digest", "key_head_epoch",
    "checkpoint_locator", "floor_epoch", "floor_head_digest", "floor_seq",
    "decomposition_head_locator", "decomposition_floor_epoch", "last_clock_lower_utc",
)
TIMEOUT_SQL: Final[str] = (
    "SELECT set_config('lock_timeout', %s::text, true), "
    "set_config('statement_timeout', %s::text, true)"
)
OBSERVE_SQL: Final[str] = (
    "SELECT " + ", ".join(ROW_COLUMNS) + " FROM smart_ads_d4.observe_state(%s::text, %s::text)"
)
CAS_SQL: Final[str] = (
    "SELECT smart_ads_d4.cas_floor(%s::text, %s::text, %s::text, %s::text, "
    "%s::bigint, %s::text, %s::text, %s::bigint, %s::text, %s::text, %s::text)"
)
# Stage-5 statements: the functions exist only after sql/002_decomposition_head.sql.
LOCK_SQL: Final[str] = (
    "SELECT " + ", ".join(ROW_COLUMNS) + " FROM smart_ads_d4.lock_state(%s::text, %s::text)"
)
DECOMPOSITION_CAS_SQL: Final[str] = (
    "SELECT smart_ads_d4.cas_decomposition_head(%s::text, %s::text, %s::text, %s::text, %s::text, "
    "%s::bigint, %s::text, %s::text, %s::text, %s::text, %s::bigint, %s::text, %s::bigint, %s::text)"
)
STAGE5_NOT_INSTALLED: Final[str] = (
    "runtime: Stage-5 decomposition head CAS requires sql/002_decomposition_head.sql"
)
# Top-level transaction id: fails if the transaction is aborted, changes if it was ended.
XACT_SQL: Final[str] = "SELECT pg_catalog.pg_current_xact_id()::text"
ROLLBACK_SQL: Final[str] = "ROLLBACK"
XACT_STATUS_SQL: Final[str] = "SELECT pg_catalog.pg_xact_status(%s::text::xid8)"
_MAX_TIMEOUT_MS: Final[int] = 600_000
_TX_CONTROL: Final[frozenset[str]] = frozenset({
    "ABORT", "BEGIN", "COMMIT", "END", "PREPARE", "RELEASE", "ROLLBACK", "SAVEPOINT", "START",
})
_FIRST_KEYWORD: Final[re.Pattern[str]] = re.compile(r"[ \t\r\n]*([A-Za-z]+)", re.ASCII)


class Cursor(Protocol):
    def execute(self, query: str, params: tuple[Any, ...] = ...) -> Any: ...
    def fetchone(self) -> tuple[Any, ...] | None: ...
    def close(self) -> Any: ...


class Connection(Protocol):
    def cursor(self) -> Cursor: ...
    def commit(self) -> Any: ...
    def rollback(self) -> Any: ...
    def close(self) -> Any: ...


@dataclass(frozen=True)
class RegisterRow:
    """One `smart_ads_d4.installation` row exactly as stored (all values untrusted)."""

    installation_authority: str
    cell_id: str
    head_register: str
    checkpoint_register: str
    decomposition_head_register: str
    allow_synthetic_dispositions: bool
    config_bytes: bytes
    config_digest: str
    key_head_locator: str
    key_head_digest: str
    key_head_epoch: int
    checkpoint_locator: str
    floor_epoch: int
    floor_head_digest: str | None
    floor_seq: int
    decomposition_head_locator: str | None
    decomposition_floor_epoch: int
    last_clock_lower_utc: str | None

    @classmethod
    def from_values(cls, values: object) -> "RegisterRow":
        if not isinstance(values, (tuple, list)) or len(values) != len(ROW_COLUMNS):
            raise RuntimeUnavailableError("runtime: unexpected register row shape")
        items = dict(zip(ROW_COLUMNS, values))
        raw = items["config_bytes"]
        if isinstance(raw, (memoryview, bytearray)):
            raw = bytes(raw)
        items["config_bytes"] = raw
        row = cls(**items)
        row._check_types()
        return row

    def _check_types(self) -> None:
        strings = (
            self.installation_authority, self.cell_id, self.head_register, self.checkpoint_register,
            self.decomposition_head_register, self.config_digest, self.key_head_locator,
            self.key_head_digest, self.checkpoint_locator,
        )
        optional = (self.floor_head_digest, self.decomposition_head_locator, self.last_clock_lower_utc)
        ints = (self.key_head_epoch, self.floor_epoch, self.floor_seq, self.decomposition_floor_epoch)
        ok = (
            all(type(v) is str for v in strings)
            and all(v is None or type(v) is str for v in optional)
            and all(type(v) is int for v in ints)
            and type(self.config_bytes) is bytes
            and type(self.allow_synthetic_dispositions) is bool
        )
        if not ok:
            raise RuntimeUnavailableError("runtime: unexpected register column types")


@dataclass(frozen=True)
class DecompositionCas:
    """Arguments of one `cas_decomposition_head()` call, built while the row is locked."""

    decomposition_head_register: str
    checkpoint_register: str
    head_register: str
    old_floor: tuple[int, str | None, str]
    expected_head_locator: str
    old_decomposition_head_locator: str | None
    old_decomposition_floor_epoch: int
    new_decomposition_head_locator: str
    new_decomposition_floor_epoch: int
    clock_lower: str
    entity_ref: str

    def params(self, authority: str, cell_id: str) -> tuple[Any, ...]:
        return (
            authority, cell_id, self.decomposition_head_register, self.checkpoint_register,
            self.head_register, self.old_floor[0], self.old_floor[1], self.old_floor[2],
            self.expected_head_locator, self.old_decomposition_head_locator,
            self.old_decomposition_floor_epoch, self.new_decomposition_head_locator,
            self.new_decomposition_floor_epoch, self.clock_lower,
        )


class RecorderCursor:
    """The only view of the CAS cursor that an injected `tx_event_recorder` receives.

    It offers `execute`, `fetchone`, `fetchall` and `rowcount`. Any other attribute (notably
    `connection` and `close`) and any SQL that is not one plain, non-transactional statement is
    refused before it reaches the driver. SQL must be a `str` that starts with its keyword (no
    leading comment); apart from one trailing `;`, a semicolon is refused even inside a literal, so
    pass such values as parameters. A refusal is remembered: a recorder that swallows the error
    still fails the CAS. This contains mistakes; it is no sandbox for hostile in-process code.
    """

    __slots__ = ("__cursor", "__refusal")

    def __init__(self, cursor: Any) -> None:
        self.__cursor = cursor
        self.__refusal: str | None = None

    def __refuse(self, message: str) -> NoReturn:
        self.__refusal = message
        raise ProtectedRuntimeError(message)

    def __getattr__(self, name: str) -> NoReturn:
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)  # optional language protocols, never a driver feature
        self.__refuse("runtime: event recorder used a forbidden cursor attribute")

    def execute(self, query: str, params: Any = None) -> "RecorderCursor":
        keyword = _FIRST_KEYWORD.match(query) if type(query) is str else None
        if keyword is None or ";" in query.rstrip().removesuffix(";"):
            self.__refuse("runtime: event recorder SQL must be one plain statement")
        if keyword.group(1).upper() in _TX_CONTROL:
            self.__refuse("runtime: event recorder attempted transaction control")
        if params is None:
            self.__cursor.execute(query)
        else:
            self.__cursor.execute(query, params)
        return self

    def fetchone(self) -> Any:
        return self.__cursor.fetchone()

    def fetchall(self) -> Any:
        return self.__cursor.fetchall()

    @property
    def rowcount(self) -> int:
        return self.__cursor.rowcount

    def raise_if_refused(self) -> None:
        """Repeat an earlier refusal that the recorder may have swallowed."""
        if self.__refusal is not None:
            raise ProtectedRuntimeError(self.__refusal)


class CallerCallbackError(ProtectedRuntimeError):
    """A caller-supplied Stage-5 callback failed: the CAS was rolled back, nothing was written."""

    @classmethod
    def of(cls, exc: Exception) -> "CallerCallbackError":
        """Keep the text of a verification rejection; redact every other exception.

        A rejection is a `ClosedValidationError`, or a plain `ValueError` raised by the code of
        `tools.governance` itself: its verifiers have no type of their own. A plain `ValueError`
        from anywhere else is redacted, because the standard library uses it to quote its input
        (`int(text)`, the port of a malformed DSN).
        """
        if isinstance(exc, ClosedValidationError) or (type(exc) is ValueError and _raised_by_governance(exc)):
            return cls(str(exc))
        return cls(f"runtime: Stage-5 verification callback failed ({type(exc).__name__})")


def _raised_by_governance(exc: Exception) -> bool:
    """True if the innermost Python frame of the traceback is a `tools.governance` module."""
    trace = exc.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    return trace is not None and str(trace.tb_frame.f_globals.get("__name__")).startswith("tools.governance.")


def _timeout_text(value: object, name: str) -> str:
    if type(value) is not int or not 1 <= value <= _MAX_TIMEOUT_MS:
        raise NotInstalledError(f"runtime: invalid {name}")
    return f"{value}ms"


def _quiet(fn: Callable[[], Any]) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001 - best-effort cleanup; never mask the real outcome
        pass


class PostgresRegisters:
    """Runs each operation in its own short transaction on a freshly injected connection."""

    def __init__(
        self, connection_factory: Callable[[], Connection], *,
        lock_timeout_ms: int = 5_000, statement_timeout_ms: int = 15_000,
        tx_event_recorder: TxEventRecorder | None = None,
    ) -> None:
        if not callable(connection_factory):
            raise NotInstalledError("runtime: connection factory not injected")
        if tx_event_recorder is not None and not callable(tx_event_recorder):
            raise NotInstalledError("runtime: tx_event_recorder must be callable")
        self._factory = connection_factory
        self._recorder = tx_event_recorder
        self._timeouts = (
            _timeout_text(lock_timeout_ms, "lock_timeout_ms"),
            _timeout_text(statement_timeout_ms, "statement_timeout_ms"),
        )

    def _record(self, cur: Cursor, entity_ref: str, recorded_at_utc: str | None) -> None:
        """Run the injected recorder on the CAS cursor, before COMMIT (no-op when not injected)."""
        if self._recorder is None:
            return
        if type(recorded_at_utc) is not str:
            raise ProtectedRuntimeError("runtime: event timestamp unavailable")
        before, view = self._xact_id(cur), RecorderCursor(cur)
        failure: BaseException | None = None
        try:
            self._recorder(view, EVENT_RUNTIME_KIND, EVENT_TYPE_FLOOR_CAS, entity_ref, None, recorded_at_utc)
        except BaseException as exc:  # noqa: BLE001 - re-raised below, unless the CAS may be durable
            failure = exc
        # Checked first: a failure or a refusal alone would claim that nothing was written.
        aborted = self._aborted_or_open(cur, before)
        if isinstance(failure, ProtectedRuntimeError):
            raise unchained(failure) from None
        if isinstance(failure, Exception):
            raise translate_db_error(failure) from None
        if failure is not None:
            raise failure from None
        if aborted is not None:
            raise aborted from None
        view.raise_if_refused()

    def _aborted_or_open(self, cur: Cursor, before: str) -> ProtectedRuntimeError | None:
        """None if transaction `before` is still open, its error if it was aborted.

        Anything else (ended behind the view's back, connection lost) leaves the CAS in doubt and
        raises `CommitOutcomeUnknownError`.
        """
        aborted: ProtectedRuntimeError | None = None
        try:
            if self._scalar(cur, XACT_SQL, ()) == before:
                return None
        except Exception as exc:  # noqa: BLE001 - classified by SQLSTATE
            if sqlstate_of(exc) == IN_FAILED_TRANSACTION:
                aborted = translate_db_error(exc)
        if aborted is not None and self._was_rolled_back(cur, before):
            return aborted
        raise CommitOutcomeUnknownError("runtime: event recorder ended the CAS transaction")

    def _was_rolled_back(self, cur: Cursor, before: str) -> bool:
        """Leave the aborted transaction and ask the server what became of `before`.

        The aborted one may be a LATER transaction: the recorder committed the CAS and then failed.
        """
        try:
            cur.execute(ROLLBACK_SQL, ())
            return self._scalar(cur, XACT_STATUS_SQL, (before,)) == "aborted"
        except Exception:  # noqa: BLE001 - no proof of a rollback
            return False

    @staticmethod
    def _scalar(cur: Cursor, sql: str, params: tuple[Any, ...]) -> Any:
        cur.execute(sql, params)
        row = cur.fetchone()
        return row[0] if row is not None and len(row) == 1 else None

    def _xact_id(self, cur: Cursor) -> str:
        self._execute(cur, XACT_SQL, ())
        row = cur.fetchone()
        if row is None or len(row) != 1 or type(row[0]) is not str:
            raise RuntimeUnavailableError("runtime: unexpected transaction identifier")
        return row[0]

    def _open(self) -> Connection:
        try:
            conn = self._factory()
        except Exception as exc:  # noqa: BLE001
            raise translate_db_error(exc) from None
        needed = ("cursor", "commit", "rollback", "close")
        if not all(callable(getattr(conn, name, None)) for name in needed):
            raise RuntimeUnavailableError("runtime: injected connection lacks the DB-API surface")
        if getattr(conn, "autocommit", False):
            _quiet(conn.close)
            raise RuntimeUnavailableError("runtime: injected connection must not use autocommit")
        return conn

    @staticmethod
    def _execute(cur: Cursor, sql: str, params: tuple[Any, ...]) -> None:
        try:
            cur.execute(sql, params)
        except Exception as exc:  # noqa: BLE001
            raise translate_db_error(exc) from None

    def _run(self, body: Callable[[Cursor], T]) -> T:
        """Run one transaction; whatever it raises leaves without a chain.

        `raise ... from None` only hides `__context__`: it can still hold a driver error, or the
        exception that the caller was handling when it called the adapter. The bare `raise` below
        does not attach a new one.
        """
        try:
            return self._transaction(body)
        except BaseException as exc:
            unchained(exc)
            raise

    def _transaction(self, body: Callable[[Cursor], T]) -> T:
        conn = self._open()
        try:
            cur = conn.cursor()
            try:
                self._execute(cur, TIMEOUT_SQL, self._timeouts)
                result = body(cur)
            finally:
                _quiet(cur.close)
            try:
                conn.commit()
            except Exception:  # noqa: BLE001
                raise CommitOutcomeUnknownError("runtime: commit outcome unknown") from None
            return result
        except BaseException as exc:
            _quiet(conn.rollback)
            if isinstance(exc, ProtectedRuntimeError) or not isinstance(exc, Exception):
                raise
            raise translate_db_error(exc) from None
        finally:
            _quiet(conn.close)

    @staticmethod
    def _execute_stage5(cur: Cursor, sql: str, params: tuple[Any, ...]) -> None:
        """Like `_execute`, but an undefined function means 002 is missing: fail closed."""
        try:
            cur.execute(sql, params)
        except Exception as exc:  # noqa: BLE001
            if sqlstate_of(exc) == UNDEFINED_FUNCTION:
                raise NotInstalledError(STAGE5_NOT_INSTALLED) from None
            raise translate_db_error(exc) from None

    def observe(
        self, authority: str, cell_id: str,
        under_lock: Callable[[RegisterRow], T] | None = None,
    ) -> tuple[RegisterRow, T | None]:
        """Read the row under a SHARE lock; run `under_lock(row)` BEFORE the lock is released.

        Exceptions from `under_lock` roll the transaction back (releasing the lock). Only a
        `ProtectedRuntimeError` keeps its message; anything else is redacted.
        """
        def body(cur: Cursor) -> tuple[RegisterRow, T | None]:
            self._execute(cur, OBSERVE_SQL, (authority, cell_id))
            values = cur.fetchone()
            if values is None:
                raise NotInstalledError("runtime: installation not found")
            row = RegisterRow.from_values(values)
            return row, (under_lock(row) if under_lock is not None else None)
        return self._run(body)

    @staticmethod
    def _bool_result(cur: Cursor) -> bool:
        result = cur.fetchone()
        if result is None or len(result) != 1 or type(result[0]) is not bool:
            raise RuntimeUnavailableError("runtime: unexpected CAS result")
        return result[0]

    def cas_floor(
        self, *, authority: str, cell_id: str, checkpoint_register: str, head_register: str,
        old: tuple[int, str | None, str], new: tuple[int, str | None],
        expected_head_locator: str, clock_lower: str | None,
    ) -> bool:
        """Single atomic CAS; True only if the full old floor AND the live head matched."""
        params = (
            authority, cell_id, checkpoint_register, head_register,
            old[0], old[1], old[2], new[0], new[1], expected_head_locator, clock_lower,
        )

        def body(cur: Cursor) -> bool:
            self._execute(cur, CAS_SQL, params)
            swapped = self._bool_result(cur)
            if swapped and self._recorder is not None:
                # A true result proves old[2] == 'v:<seq>', so the new version is v:<seq + 1>.
                new_seq = int(old[2][2:]) + 1
                self._record(cur, f"{checkpoint_register}#v:{new_seq}", clock_lower)
            return swapped
        return self._run(body)

    def cas_decomposition_head(
        self, authority: str, cell_id: str, prepare: Callable[[RegisterRow], DecompositionCas],
    ) -> bool:
        """Lock the row FOR UPDATE, let `prepare(row)` verify under the lock, then run the CAS.

        `prepare` runs between the locking read and the CAS, inside one transaction; turn any
        caller callback failure into a `CallerCallbackError` so that it stays meaningful.
        """
        def body(cur: Cursor) -> bool:
            self._execute_stage5(cur, LOCK_SQL, (authority, cell_id))
            values = cur.fetchone()
            if values is None:
                raise NotInstalledError("runtime: installation not found")
            cas = prepare(RegisterRow.from_values(values))
            self._execute_stage5(cur, DECOMPOSITION_CAS_SQL, cas.params(authority, cell_id))
            swapped = self._bool_result(cur)
            if swapped:
                self._record(cur, cas.entity_ref, cas.clock_lower)
            return swapped
        return self._run(body)
