"""Temporary SQLite stand-in for the writer side of the PostgreSQL fence.

It translates the exact statements issued by ``postgres_fence`` and ``LiveCertHeadStore`` and repeats the lease checks
of ``ceremony_fence_effect_guard_fn`` and ``ceremony_fence_floor_guard_fn``. It exercises the real Python code without a server. It is NOT evidence about
PostgreSQL locking, triggers or restarts, which only the opt-in PostgreSQL cases cover.
"""
from __future__ import annotations

import hashlib
from itertools import count
from pathlib import Path
import sqlite3
from typing import Any

from tools.readiness_ops.live_certification_db import PG_TRIGGERS, SQLITE_HEAD_DIALECT, LiveCertHeadStore
from tools.readiness_ops.postgres_fence import _AUTHORITY, FENCE_TRIGGERS

_TABLES = (
    "CREATE TABLE ceremony_writer_fence (ceremony_digest TEXT PRIMARY KEY, release_digest TEXT, head_digest TEXT, "
    "head_json TEXT, head_sequence INTEGER, generation INTEGER, lease_hash TEXT UNIQUE, lease_state TEXT, authority TEXT, "
    "floor_instant_us INTEGER, floor_lower_us INTEGER, floor_generation INTEGER, floor_attestation TEXT, "
    "floor_proof TEXT)",
    "CREATE TABLE ceremony_writer_effect (ceremony_digest TEXT, effect_id TEXT, generation INTEGER, head_digest TEXT, "
    "payload_digest TEXT, lease_proof TEXT, tx_id TEXT, PRIMARY KEY (ceremony_digest, effect_id))",
)
_HELD = ("SELECT 1 FROM ceremony_writer_fence WHERE ceremony_digest = ? AND generation = ? AND head_digest = ? "
         "AND lease_hash = ? AND lease_state = 'active'")
_FLOOR = ("SELECT floor_instant_us, floor_lower_us FROM ceremony_writer_fence WHERE ceremony_digest = ? "
          "AND generation = ? AND lease_hash = ? AND lease_state = 'active'")


class _Cursor:
    def __init__(self, conn: sqlite3.Connection, ids: Any) -> None:
        self._conn, self._cur, self._ids = conn, conn.cursor(), ids
        self._tx, self._rows, self._flag = "", None, False

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
        self._rows, self._flag = None, "authority = " in sql and sql.startswith("SELECT release_digest")
        canned = self._canned(sql, params)
        if canned is not None:
            self._rows = canned
            return
        if sql.startswith("BEGIN"):
            self._tx = str(next(self._ids))
            sql = "BEGIN" if "READ ONLY" in sql else "BEGIN IMMEDIATE"
        if sql.startswith("INSERT INTO ceremony_writer_effect"):
            self._effect(*params)
            return
        if sql.startswith("UPDATE ceremony_writer_fence SET floor_instant_us"):
            params = self._guarded_floor(*params)
        current = f"'{self._tx if self._conn.in_transaction else next(self._ids)}'"
        for old, new in (("pg_catalog.pg_current_xact_id()::text", current), ("pg_catalog.pg_current_xact_id()", current),
                         (_AUTHORITY, "'synthetic'"), (" FOR UPDATE", ""), ("%s", "?")):
            sql = sql.replace(old, new)
        self._cur.execute(sql, params or ())

    def _canned(self, sql: str, params: Any) -> list[tuple[Any, ...]] | None:
        if sql.startswith("SET LOCAL") or "pg_advisory_xact_lock" in sql:
            return []
        if "pg_catalog.pg_trigger" in sql:
            return [(name, "A") for name in (FENCE_TRIGGERS if params else PG_TRIGGERS)]
        if "pg_catalog.current_schema()" in sql:
            return [("synthetic",)]
        if "gen_random_uuid" in sql:
            return [(f"private-lease-{next(self._ids)}",)]
        return None

    def _effect(self, ceremony: str, effect: str, generation: int, head: str, payload: str, token: str) -> None:
        proof = "sha256:" + hashlib.sha256(token.encode()).hexdigest()
        if self._cur.execute(_HELD, (ceremony, generation, head, proof)).fetchone() is None:
            raise RuntimeError("ceremony_fence_lease_lost")
        self._cur.execute("INSERT INTO ceremony_writer_effect VALUES (?, ?, ?, ?, ?, ?, ?)",
                          (ceremony, effect, generation, head, payload, proof, self._tx))

    def _guarded_floor(self, instant: int, lower: int, recorded: int, attestation: str, token: str, ceremony: str,
                       generation: int) -> tuple[Any, ...]:
        proof = "sha256:" + hashlib.sha256(token.encode()).hexdigest()
        floor = self._cur.execute(_FLOOR, (ceremony, generation, proof)).fetchone()
        if floor is None:
            raise RuntimeError("ceremony_fence_lease_lost")
        if recorded != generation or instant < floor[0] or lower < floor[1]:
            raise RuntimeError("ceremony_fence_floor_regression")
        return instant, lower, recorded, attestation, proof, ceremony, generation

    def fetchone(self) -> Any:
        if self._rows is not None:
            return self._rows[0] if self._rows else None
        row = self._cur.fetchone()
        return (*row[:-1], bool(row[-1])) if row is not None and self._flag else row

    def fetchall(self) -> list[Any]:
        return self._cur.fetchall() if self._rows is None else self._rows

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def close(self) -> None:
        self._cur.close()


class _Connection:
    def __init__(self, conn: sqlite3.Connection, ids: Any) -> None:
        self._conn, self._ids = conn, ids

    def cursor(self) -> _Cursor:
        return _Cursor(self._conn, self._ids)

    def close(self) -> None:
        self._conn.close()


class FenceShim:
    """One temporary file holding the fence and the certification head, as one PostgreSQL schema would."""

    def __init__(self, path: Path) -> None:
        self._path, self._ids = path, count(1)
        LiveCertHeadStore(self._sqlite, SQLITE_HEAD_DIALECT).install_schema()
        conn = self._sqlite()
        for statement in _TABLES:
            conn.execute(statement)
        conn.close()

    def _sqlite(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA recursive_triggers = ON")
        return conn

    def connect(self) -> _Connection:
        return _Connection(self._sqlite(), self._ids)


class LostAck:
    """The transaction of one effect commits, but its answer never arrives. Other transactions are unaffected."""

    def __init__(self, inner: Any, effect_id: str = "publication:initial") -> None:
        self._inner, self._effect_id, self._effect = inner, effect_id, False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def cursor(self) -> LostAck:
        return LostAck(self._inner.cursor(), self._effect_id)

    def execute(self, sql: str, params: Any = None) -> None:
        self._inner.execute(sql, params)
        if sql.startswith("INSERT INTO ceremony_writer_effect") and params[1] == self._effect_id:
            self._effect = True
        if self._effect and sql == "COMMIT":
            raise ConnectionError("private driver text")
