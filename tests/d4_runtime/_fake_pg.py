"""In-memory MODEL of the SQL functions, for the normal (no-database) suite only.

This is not a SQL engine: it matches the exact statement strings exported by
`tools.d4_runtime.registers` / `admin` and re-implements the documented semantics of
`observe_state`, `cas_floor`, `install_installation`, `publish_key_state` and the Stage-5
`lock_state` / `cas_decomposition_head`. A single mutex stands in for the row SHARE / UPDATE
locks and is held from the first locking statement until commit/rollback/close. As in
PostgreSQL, a failed statement aborts the transaction and COMMIT of an aborted transaction is a
silent ROLLBACK. The real SQL is exercised only by the opt-in PostgreSQL tests.
"""
from __future__ import annotations

import threading
from typing import Any

from tools.d4_runtime import admin, registers
from tools.governance.locator import timestamp

SECRET = "hunter2-DO-NOT-LEAK"
# Event sink used by the recorder tests; the real-PostgreSQL tests create the same table.
EVENT_SQL = (
    "INSERT INTO smart_ads_d4.test_events (runtime_kind, event_type, entity_ref, nonce, recorded_at_utc) "
    "VALUES (%s, %s, %s, %s, %s)"
)


class FakeDbError(Exception):
    """Driver-like error: carries `sqlstate` and a message that embeds a secret."""

    def __init__(self, message: str, sqlstate: str | None = None) -> None:
        super().__init__(f"{message} (password={SECRET})")
        self.sqlstate = sqlstate


def _is_utc_second(value: str) -> bool:
    """Like the cast and round trip in 002: a real calendar second in the fixed-width format."""
    try:
        return timestamp(value).isoformat() == value.replace("Z", "+00:00")
    except ValueError:
        return False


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
        self.stage5_installed = True  # False models a database with 001 but without 002
        self.recorded: list[tuple[Any, ...]] = []
        self.next_xact = 1
        self.xact_status: dict[str, str] = {}

    def connect(self) -> "FakeConnection":
        self.opened += 1
        conn = FakeConnection(self)
        conn.autocommit = self.autocommit
        return conn


class FakeConnection:
    autocommit = False

    def __init__(self, server: FakeServer) -> None:
        self.server, self.holding, self.staged = server, False, None
        self.staged_events: list[tuple[Any, ...]] = []
        self.aborted, self.xact = False, None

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
        if self.aborted:
            self.rollback()
            return
        if self.staged is not None:
            key, row = self.staged
            self.server.rows[key] = row
        self.server.recorded.extend(self.staged_events)
        self._end("committed")
        self.server.commits += 1
        self.server.events.append("commit")
        self._release()

    def _end(self, status: str) -> None:
        if self.xact is not None:
            self.server.xact_status[str(self.xact)] = status
        self.staged, self.staged_events, self.aborted, self.xact = None, [], False, None

    def rollback(self) -> None:
        self._end("aborted")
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
        if sql == registers.ROLLBACK_SQL:
            self.conn.rollback()
            return
        if self.conn.aborted:
            raise FakeDbError("current transaction is aborted", "25P02")
        try:
            self._dispatch(sql, params)
        except Exception:
            self.conn.aborted = True
            raise

    def _dispatch(self, sql: str, params: tuple[Any, ...]) -> None:
        server = self.conn.server
        if server.fail_execute is not None:
            raise server.fail_execute
        handlers = {
            registers.TIMEOUT_SQL: self._timeouts, registers.OBSERVE_SQL: self._observe,
            registers.CAS_SQL: self._cas, admin.INSTALL_SQL: self._install,
            admin.PUBLISH_SQL: self._publish, registers.XACT_SQL: self._xact_id,
            registers.XACT_STATUS_SQL: self._xact_status, EVENT_SQL: self._record_event,
        }
        if server.stage5_installed:
            handlers |= {registers.LOCK_SQL: self._lock_state, registers.DECOMPOSITION_CAS_SQL: self._cas_decomposition}
        elif sql in (registers.LOCK_SQL, registers.DECOMPOSITION_CAS_SQL):
            raise FakeDbError("function does not exist", "42883")
        handler = handlers.get(sql)
        if handler is None:
            raise FakeDbError("syntax error at or near unexpected statement", "42601")
        handler(*params)

    def _timeouts(self, *params: Any) -> None:
        self.conn.server.timeouts.append(params)
        self.result = ("", "")

    def _xact_id(self) -> None:
        if self.conn.xact is None:
            self.conn.xact, self.conn.server.next_xact = self.conn.server.next_xact, self.conn.server.next_xact + 1
        self.result = (str(self.conn.xact),)

    def _xact_status(self, xact: str) -> None:
        self.result = (self.conn.server.xact_status.get(xact, "in progress"),)

    def _record_event(self, *event: Any) -> None:
        self.conn.server.events.append("event")
        self.conn.staged_events.append(event)
        self.result = None

    def _row(self, authority: str, cell_id: str) -> dict[str, Any]:
        self.conn.lock()
        row = self.conn.server.rows.get((authority, cell_id))
        if row is None:
            raise FakeDbError("installation not found", "SAD05")
        return dict(row)

    def _observe(self, authority: str, cell_id: str) -> None:
        self._read_locked(authority, cell_id, "observe")

    def _lock_state(self, authority: str, cell_id: str) -> None:
        self._read_locked(authority, cell_id, "lock")

    def _read_locked(self, authority: str, cell_id: str, event: str) -> None:
        self.conn.lock()
        row = self.conn.server.rows.get((authority, cell_id))
        self.conn.server.events.append(event)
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

    def _cas_decomposition(
        self, authority, cell_id, decomp_reg, ckpt_reg, head_reg, old_floor_epoch, old_floor_digest,
        old_floor_version, expected_head, old_decomp, old_decomp_epoch, new_decomp, new_decomp_epoch, clock_lower,
    ) -> None:
        row = self._row(authority, cell_id)
        self.conn.server.events.append("stage5-cas")
        registers_now = (row["decomposition_head_register"], row["checkpoint_register"], row["head_register"])
        if registers_now != (decomp_reg, ckpt_reg, head_reg):
            raise FakeDbError("register mismatch", "SAD05")
        if new_decomp is None or old_decomp_epoch is None or new_decomp_epoch != old_decomp_epoch + 1:
            raise FakeDbError("decomposition head epoch gap", "SAD11")
        if new_decomp_epoch < row["decomposition_floor_epoch"]:
            raise FakeDbError("decomposition head rollback", "SAD09")
        current = (row["floor_epoch"], row["floor_head_digest"], f"v:{row['floor_seq']}", row["key_head_locator"],
                   row["decomposition_head_locator"], row["decomposition_floor_epoch"])
        expected = (old_floor_epoch, old_floor_digest, old_floor_version, expected_head, old_decomp, old_decomp_epoch)
        if expected != current:
            self.result = (False,)
            return
        # SAD10 (same-epoch fork) is unreachable here, exactly as in the SQL: see 002, step 4.
        if clock_lower is None or clock_lower < (row["last_clock_lower_utc"] or ""):
            raise FakeDbError("clock watermark regression", "SAD08")
        if not _is_utc_second(clock_lower):
            raise FakeDbError("invalid clock watermark", "SAD08")
        row.update(decomposition_head_locator=new_decomp, decomposition_floor_epoch=new_decomp_epoch,
                   floor_seq=row["floor_seq"] + 1, last_clock_lower_utc=clock_lower)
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
