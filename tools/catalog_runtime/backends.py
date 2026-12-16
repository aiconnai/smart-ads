"""Ledger SQL dialects and connection factories (NON-PRODUCTION, ADR-0001 §§5.3, 12.4).

The ledger speaks plain DB-API 2.0 with explicit ``BEGIN``/``COMMIT``/``ROLLBACK`` statements, so every
connection handed to it MUST be in autocommit mode (``sqlite3`` with ``isolation_level=None``; ``psycopg``
with ``autocommit=True``).  No driver is imported here: a PostgreSQL connection factory is injected by the
caller, which keeps the smart-ads dependency lock untouched.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from typing import Any, Final

RETRYABLE_SQLSTATES: Final[frozenset[str]] = frozenset({"40001", "40P01"})
"""Serialization failure and deadlock: PostgreSQL has already aborted the whole transaction."""
ConnectionFactory = Callable[[], Any]
"""Zero-argument callable returning a NEW autocommit DB-API connection on every call."""


@dataclass(frozen=True, slots=True)
class LedgerDialect:
    """Closed set of statement differences between the supported ledger engines."""

    name: str
    placeholder: str
    begin_write: str
    begin_read: str
    row_lock_suffix: str

    def sql(self, text: str) -> str:
        """Translate ``?`` placeholders into this dialect's parameter style."""
        return text if self.placeholder == "?" else text.replace("?", self.placeholder)


SQLITE_DIALECT = LedgerDialect(
    name="sqlite", placeholder="?", begin_write="BEGIN IMMEDIATE", begin_read="BEGIN", row_lock_suffix="",
)
POSTGRESQL_DIALECT = LedgerDialect(
    name="postgresql", placeholder="%s", begin_write="BEGIN ISOLATION LEVEL READ COMMITTED",
    begin_read="BEGIN READ ONLY ISOLATION LEVEL REPEATABLE READ", row_lock_suffix=" FOR UPDATE",
)


def retryable_sqlstate(exc: BaseException) -> str | None:
    """Return ``40001`` or ``40P01`` when ``exc`` carries one of them (``sqlstate`` or ``pgcode``)."""
    for name in ("sqlstate", "pgcode"):
        state = getattr(exc, name, None)
        if isinstance(state, str) and state:
            return state if state in RETRYABLE_SQLSTATES else None
    return None


def sqlite_connection_factory(path: Path | str, *, busy_timeout_seconds: float = 30.0) -> ConnectionFactory:
    """Return a factory of autocommit SQLite connections (WAL, ``synchronous=FULL``) on LOCAL disk only.

    WAL requires shared memory between processes on one host; never place the file on a network share.
    """
    if not isinstance(path, (str, Path)) or not str(path):
        raise ValueError("sqlite_connection_factory: path must be a non-empty str or Path")
    if type(busy_timeout_seconds) is not float or busy_timeout_seconds <= 0.0:
        raise ValueError("sqlite_connection_factory: busy_timeout_seconds must be a positive float")
    target = str(path)

    def connect() -> sqlite3.Connection:
        conn = sqlite3.connect(target, timeout=busy_timeout_seconds, isolation_level=None)
        cur = conn.cursor()
        try:
            for pragma in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"):
                cur.execute(pragma)
                cur.fetchall()
        finally:
            cur.close()
        return conn

    return connect


__all__ = [
    "ConnectionFactory", "LedgerDialect", "POSTGRESQL_DIALECT", "RETRYABLE_SQLSTATES", "SQLITE_DIALECT",
    "retryable_sqlstate", "sqlite_connection_factory",
]
