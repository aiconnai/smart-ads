"""Transactional access to the PostgreSQL register rows (NON-PRODUCTION).

Only the restricted-runtime surface lives here: observe (row SHARE lock held until the
transaction ends) and the atomic floor compare-and-swap. Connections are INJECTED
through a zero-argument factory; this module imports no database driver and reads no
environment, file or network configuration. Any DB-API 2.0 connection that uses the
`format`/`pyformat` paramstyle (psycopg 3, psycopg 2) and is NOT in autocommit mode works.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol, TypeVar

from tools.d4_runtime.errors import (
    CommitOutcomeUnknownError,
    NotInstalledError,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
    translate_db_error,
)

T = TypeVar("T")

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
_MAX_TIMEOUT_MS: Final[int] = 600_000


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
    ) -> None:
        if not callable(connection_factory):
            raise NotInstalledError("runtime: connection factory not injected")
        self._factory = connection_factory
        self._timeouts = (
            _timeout_text(lock_timeout_ms, "lock_timeout_ms"),
            _timeout_text(statement_timeout_ms, "statement_timeout_ms"),
        )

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
            result = cur.fetchone()
            if result is None or len(result) != 1 or type(result[0]) is not bool:
                raise RuntimeUnavailableError("runtime: unexpected CAS result")
            return result[0]
        return self._run(body)
