"""In-memory MODEL of the SQL functions, for the normal (no-database) suite only.

This is not a SQL engine: it matches the exact statement strings exported by
`tools.d4_runtime.registers` / `admin` and re-implements the documented semantics of
`observe_state`, `cas_floor`, `install_installation` and `publish_key_state`. A single mutex
stands in for the row SHARE / UPDATE locks and is held from the first locking statement until
commit/rollback/close. The real SQL is exercised only by the opt-in PostgreSQL tests.
"""
from __future__ import annotations

import threading
from typing import Any

from tools.d4_runtime import admin, registers

SECRET = "hunter2-DO-NOT-LEAK"


class FakeDbError(Exception):
    """Driver-like error: carries `sqlstate` and a message that embeds a secret."""

    def __init__(self, message: str, sqlstate: str | None = None) -> None:
        super().__init__(f"{message} (password={SECRET})")
        self.sqlstate = sqlstate


class FakeServer:
    def __init__(self, lock_wait_s: float = 3.0) -> None:
        self.rows: dict[tuple[str, str], dict[str, Any]] = {}
        self.mutex = threading.Lock()
        self.lock_wait_s = lock_wait_s
        self.events: list[str] = []
        self.timeouts: list[tuple[Any, ...]] = []
        self.opened = self.commits = self.rollbacks = self.closed = 0
        self.fail_commit = False
        self.fail_execute: Exception | None = None
        self.autocommit = False

    def connect(self) -> "FakeConnection":
        self.opened += 1
        conn = FakeConnection(self)
        conn.autocommit = self.autocommit
        return conn


class FakeConnection:
    autocommit = False

    def __init__(self, server: FakeServer) -> None:
        self.server, self.holding, self.staged = server, False, None

    def cursor(self) -> "FakeCursor":
        return FakeCursor(self)

    def lock(self) -> None:
        if self.holding:
            return
        if not self.server.mutex.acquire(timeout=self.server.lock_wait_s):
            raise FakeDbError("canceling statement due to lock timeout", "55P03")
        self.holding = True

    def _release(self) -> None:
        if self.holding:
            self.holding = False
            self.server.mutex.release()

    def commit(self) -> None:
        if self.server.fail_commit:
            raise FakeDbError("server closed the connection unexpectedly", "08006")
        if self.staged is not None:
            key, row = self.staged
            self.server.rows[key] = row
        self.staged = None
        self.server.commits += 1
        self.server.events.append("commit")
        self._release()

    def rollback(self) -> None:
        self.staged = None
        self.server.rollbacks += 1
        self.server.events.append("rollback")
        self._release()

    def close(self) -> None:
        self._release()
        self.server.closed += 1


class FakeCursor:
    def __init__(self, conn: FakeConnection) -> None:
        self.conn, self.result = conn, None

    def close(self) -> None:
        return None

    def fetchone(self) -> Any:
        return self.result

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        server = self.conn.server
        if server.fail_execute is not None:
            raise server.fail_execute
        handlers = {
            registers.TIMEOUT_SQL: self._timeouts, registers.OBSERVE_SQL: self._observe,
            registers.CAS_SQL: self._cas, admin.INSTALL_SQL: self._install,
            admin.PUBLISH_SQL: self._publish,
        }
        handler = handlers.get(sql)
        if handler is None:
            raise FakeDbError("syntax error at or near unexpected statement", "42601")
        handler(*params)

    def _timeouts(self, *params: Any) -> None:
        self.conn.server.timeouts.append(params)
        self.result = ("", "")

    def _row(self, authority: str, cell_id: str) -> dict[str, Any]:
        self.conn.lock()
        row = self.conn.server.rows.get((authority, cell_id))
        if row is None:
            raise FakeDbError("installation not found", "SAD05")
        return dict(row)

    def _observe(self, authority: str, cell_id: str) -> None:
        self.conn.lock()
        row = self.conn.server.rows.get((authority, cell_id))
        self.conn.server.events.append("observe")
        self.result = None if row is None else tuple(row[c] for c in registers.ROW_COLUMNS)

    def _cas(self, authority, cell_id, ckpt_reg, head_reg, old_epoch, old_digest, old_version,
             new_epoch, new_digest, expected_head, clock_lower) -> None:
        row = self._row(authority, cell_id)
        if row["checkpoint_register"] != ckpt_reg or row["head_register"] != head_reg:
            raise FakeDbError("register mismatch", "SAD05")
        if new_epoch < row["floor_epoch"]:
            raise FakeDbError("floor rollback", "SAD01")
        if (new_epoch == row["floor_epoch"] and row["floor_head_digest"] is not None
                and new_digest != row["floor_head_digest"]):
            raise FakeDbError("floor same-epoch fork", "SAD02")
        current = (row["floor_epoch"], row["floor_head_digest"], f"v:{row['floor_seq']}", row["key_head_locator"])
        if (old_epoch, old_digest, old_version, expected_head) != current:
            self.result = (False,)
            return
        if new_epoch > 0 and new_digest != row["key_head_digest"]:
            raise FakeDbError("new floor digest differs from head", "SAD03")
        if new_epoch != row["key_head_epoch"]:
            raise FakeDbError("new floor epoch differs from head epoch", "SAD04")
        marks = [m for m in (row["last_clock_lower_utc"], clock_lower) if m is not None]
        row.update(floor_epoch=new_epoch, floor_head_digest=new_digest, floor_seq=row["floor_seq"] + 1,
                   last_clock_lower_utc=max(marks) if marks else None)
        self.conn.staged = ((authority, cell_id), row)
        self.result = (True,)

    def _install(self, authority, cell_id, head_reg, ckpt_reg, decomp_reg, allow, config_bytes,
                 config_digest, head_locator, head_digest, head_epoch, ckpt_locator, floor_epoch,
                 floor_digest, clock_lower) -> None:
        self.conn.lock()
        if (authority, cell_id) in self.conn.server.rows:
            raise FakeDbError("duplicate key value violates unique constraint", "23505")
        row = dict(zip(registers.ROW_COLUMNS, (
            authority, cell_id, head_reg, ckpt_reg, decomp_reg, allow, config_bytes, config_digest,
            head_locator, head_digest, head_epoch, ckpt_locator, floor_epoch, floor_digest, 1,
            None, 0, clock_lower)))
        self.conn.staged = ((authority, cell_id), row)
        self.result = ("",)

    def _publish(self, authority, cell_id, expected_head, new_head, new_digest, new_epoch, new_ckpt) -> None:
        row = self._row(authority, cell_id)
        if expected_head != row["key_head_locator"]:
            self.result = (False,)
            return
        if new_epoch < row["key_head_epoch"]:
            raise FakeDbError("key-state head rollback", "SAD06")
        if new_epoch == row["key_head_epoch"] and new_head != row["key_head_locator"]:
            raise FakeDbError("key-state head same-epoch fork", "SAD07")
        row.update(key_head_locator=new_head, key_head_digest=new_digest, key_head_epoch=new_epoch,
                   checkpoint_locator=new_ckpt, floor_epoch=new_epoch, floor_head_digest=new_digest,
                   floor_seq=row["floor_seq"] + 1)
        self.conn.staged = ((authority, cell_id), row)
        self.result = (True,)
