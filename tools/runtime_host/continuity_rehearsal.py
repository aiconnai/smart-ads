"""Synthetic, local continuity drill. No provider, production factory or authorization."""
from __future__ import annotations

from contextlib import closing, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import multiprocessing
from pathlib import Path
import signal
import sqlite3
from tempfile import TemporaryDirectory
import threading
import time

from . import continuity as c
from .ledger_exporter import BackupReceipt, LedgerExporter, LogicalBackup
from tools.runtime_ops.external_anchor import ExternalAnchorRecord


def _require(condition: bool) -> None:
    if not condition:
        raise RuntimeError("continuity rehearsal failed")


def _receipt(data: bytes) -> BackupReceipt:
    return BackupReceipt("cell-object:sha256:" + sha256(data).hexdigest(), len(data))


class _Backup(LogicalBackup):
    def __init__(self, root: Path, stop: threading.Event, mode: str, ready):
        self.root, self.stop, self.mode, self.ready = root, stop, mode, ready

    def export_once(self):
        self.stop.set()
        if self.mode == "unavailable":
            raise OSError("synthetic archive offline")
        data = (self.root / "source.db").read_bytes()
        if self.mode == "interrupt":
            (self.root / "partial").write_bytes(data[:32])
            self.ready.set()
            threading.Event().wait(30)
            raise TimeoutError
        receipt = _receipt(data)
        (self.root / receipt.object_ref.split(":")[-1]).write_bytes(data)
        return receipt


class _Ledger(LedgerExporter):
    def __init__(self, stop: threading.Event):
        self.stop = stop

    def export_once(self):
        self.stop.set()
        return ExternalAnchorRecord(
            "rehearsal", 1, 1, "sha256:" + "a" * 64, 0, None, 1,
            "sha256:" + "c" * 64, "2026-12-15T12:00:00Z", "sha256:" + "b" * 64,
        )


def _attempt(root: Path, role: str, mode: str = "ok", ready=None) -> list[dict]:
    stop = threading.Event()
    output = StringIO()
    with redirect_stdout(output):
        c._worker(root, role, 60, stop, lambda name: (
            _Ledger(stop) if name == "ledger" else _Backup(root, stop, mode, ready)
        ))
    return [json.loads(line) for line in output.getvalue().splitlines()]


def _restore(root: Path, expected: BackupReceipt) -> None:
    receipt = c.latest_backup(root)
    _require(receipt == expected)
    data = (root / receipt.object_ref.split(":")[-1]).read_bytes()
    _require(_receipt(data) == receipt)
    target = root / "restored.db"
    with target.open("xb") as output:
        output.write(data)
    with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)) as db:
        _require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        _require(db.execute("SELECT seq FROM events").fetchall() == [(1,)])


def heartbeat_missing(last_probe: int | None, now: int, interval: int = 60) -> bool:
    """Supervisor model, using monotonic seconds, independent of worker receipts."""
    return last_probe is None or now < last_probe or now - last_probe > interval


def _observe(root: Path, child, previous: int | None, now: int) -> int | None:
    """A stale running journal cannot renew a dead worker's heartbeat."""
    running = c._probe(root, "backup", 60)["running"]
    return now if running and child.is_alive() else previous


def run_rehearsal(directory: Path) -> dict:
    """Run in an empty private directory. Call from a standalone process."""
    root = c._directory(directory)
    _require(not any(root.iterdir()))
    with closing(sqlite3.connect(root / "source.db", isolation_level=None)) as db:
        db.execute("CREATE TABLE events(seq INTEGER PRIMARY KEY)")
        db.execute("INSERT INTO events VALUES (1)")
    _attempt(root, "ledger")
    _attempt(root, "backup")
    checkpoint = c.latest_backup(root)
    with closing(sqlite3.connect(root / "source.db", isolation_level=None)) as db:
        db.execute("INSERT INTO events VALUES (2)")
    _require(_attempt(root, "backup", "unavailable")[-1]["alert"] == "attempt_failed")
    _require("failed" in c._probe(root, "backup", 60)["alerts"])
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Event()
    child = ctx.Process(target=_attempt, args=(root, "backup", "interrupt", ready))
    child.start()
    try:
        _require(ready.wait(20))
        observed = int(time.monotonic())
        last_probe = _observe(root, child, None, observed)
        _require(not heartbeat_missing(last_probe, observed))
        child.kill()
        child.join(20)
        _require(child.exitcode == -signal.SIGKILL)
        later = observed + 61
        _require(heartbeat_missing(_observe(root, child, last_probe, later), later))
    finally:
        if child.is_alive():
            child.kill()
            child.join()
        child.close()
    _require((root / "partial").stat().st_size == 32)
    _require(c._probe(root, "backup", 60)["running"])
    future = c._now() + c.RPO_SECONDS
    _require("delayed" in c._probe(root, "backup", 60, now=future)["alerts"])
    _require("rpo" in c._probe(root, "ledger", 60, now=future)["alerts"])
    started = time.monotonic_ns()
    _restore(root, checkpoint)
    elapsed = time.monotonic_ns() - started
    restart_started = time.monotonic_ns()
    _require(_attempt(root, "backup")[0]["alert"] == "interrupted")
    _require(c.latest_backup(root) == _receipt((root / "source.db").read_bytes()))
    _attempt(root, "ledger")
    for role in ("ledger", "backup"):
        _require(c._probe(root, role, 60)["alerts"] == [])
    restart = time.monotonic_ns() - restart_started
    return dict(restart_ms=(restart + 999999) // 1000000, status="PASS", effect_authorized=False, synthetic=True, recovery_ms=(elapsed + 999999) // 1000000,
                operational_targets="NOT_EVALUATED", simulated_gap_events=1)


if __name__ == "__main__":
    try:
        with TemporaryDirectory() as directory:
            print(json.dumps(run_rehearsal(Path(directory)), sort_keys=True))
    except Exception:
        print(json.dumps(dict(status="BLOCKED", effect_authorized=False, synthetic=True)))
        raise SystemExit(1)
