"""NON-PRODUCTION supervised ledger/backup workers and offline probe, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack, closing
from dataclasses import asdict
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import sys
import threading
import time

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, loads_strict_json
from ._host_config import integer, load_factory, required
from .ledger_exporter import (
    BackupReceipt, EXPORT_INTERVAL_SECONDS, LedgerExporter, LogicalBackup, run_periodic,
)
from tools.runtime_ops.external_anchor import ExternalAnchorRecord


RPO_SECONDS = 300
WORKERS = {"ledger": LedgerExporter, "backup": LogicalBackup}
Factory = Callable[[str], LedgerExporter | LogicalBackup]


def _now() -> int:
    return int(time.time())


def _emit(**fields) -> None:
    print(json.dumps({"effect_authorized": False, **fields}, sort_keys=True), flush=True)


def _directory(path: Path) -> Path:
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise ValueError
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError
    return path


def _journal(directory: Path, role: str, *, readonly: bool) -> sqlite3.Connection:
    path = directory / (role + ".sqlite")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError
    return sqlite3.connect(path.as_uri() + ("?mode=ro" if readonly else "?mode=rwc"),
                           uri=True, timeout=2, isolation_level=None)


def _receipt(result: object) -> dict:
    if type(result) is not BackupReceipt:
        raise ValueError
    if (type(result.size_bytes) is not int or not 5 < result.size_bytes <= MAX_JCS_SAFE_INT or type(result.chunked) is not bool
            or not re.fullmatch(r"cell-object:sha256:[0-9a-f]{64}", result.object_ref)):
        raise ValueError
    return asdict(result)


def _decode_backup(raw: object) -> BackupReceipt:
    try:
        if type(raw) is str:
            fields = loads_strict_json(raw.encode("utf-8"))
            if isinstance(fields, dict) and fields.keys() == {"object_ref", "size_bytes", "chunked"}:
                receipt = BackupReceipt(**fields)
                _receipt(receipt)
                return receipt
    except (TypeError, ValueError, RecursionError):
        pass
    raise ValueError("backup unavailable")


def _validate_ledger_receipt(raw: object) -> None:
    if type(raw) is not str:
        raise ValueError
    fields = loads_strict_json(raw.encode("utf-8"))
    if not isinstance(fields, dict) or fields.keys() != {"anchor_seq", "ledger_event_seq"}:
        raise ValueError
    for key, minimum in (("anchor_seq", 1), ("ledger_event_seq", 0)):
        value = fields[key]
        if type(value) is not int or not minimum <= value <= MAX_JCS_SAFE_INT:
            raise ValueError


def latest_backup(directory: Path) -> BackupReceipt:
    """Local restore hint only. Read and verify all chunks before using an archive."""
    with closing(_journal(_directory(directory), "backup", readonly=True)) as db:
        row = db.execute("SELECT receipt FROM attempts WHERE state='ok' ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        raise ValueError("backup unavailable")
    return _decode_backup(row[0])


def _probe(directory: Path, role: str, interval: int, *, now: int | None = None) -> dict:
    path = directory / (role + ".sqlite")
    if not path.exists():
        return {"alerts": ["missing"], "age_seconds": None}
    with closing(_journal(directory, role, readonly=True)) as db:
        db.execute("BEGIN")
        latest = db.execute("SELECT started, state, cadence FROM attempts ORDER BY id DESC LIMIT 1").fetchone()
        last_ok = db.execute("SELECT started, receipt FROM attempts WHERE state='ok' ORDER BY id DESC LIMIT 1").fetchone()
        if last_ok is not None:
            if role == "backup":
                _decode_backup(last_ok[1])
            else:
                _validate_ledger_receipt(last_ok[1])
        finished = db.execute("SELECT state FROM attempts WHERE state!='running' ORDER BY id DESC LIMIT 1").fetchone()
    if not latest:
        return {"alerts": ["missing"], "age_seconds": None}
    now = _now() if now is None else now
    started, state, cadence = latest
    if state not in ("ok", "failed", "running") or not 0 < started <= now:
        raise ValueError
    alerts = []
    if cadence != interval:
        alerts.append("schedule_mismatch")
    if finished == ("failed",):
        alerts.append("failed")
    # Conservative age of the snapshot, never the upload completion time or
    # the date of an unchanged external anchor on an idle, healthy ledger.
    age = None
    if last_ok is None:
        alerts.append("no_success")
    else:
        if not 0 < last_ok[0] <= started:
            raise ValueError
        age = now - last_ok[0]
        if role == "ledger" and age >= RPO_SECONDS:
            alerts.append("rpo")
    # A check that started on schedule gets one slot to finish. Keep the RPO
    # independent, and never grant this grace to a failed or missed slot.
    # Integer wall timestamps can straddle a second at scheduler wake-up.
    on_time = (state == "running" and last_ok is not None and finished == ("ok",)
               and started - last_ok[0] <= interval + 1)
    if (age is not None and age > interval and not on_time) or now - started > interval:
        alerts.append("delayed")
    return {"alerts": alerts, "age_seconds": age, "running": state == "running"}


def _worker(directory: Path, role: str, interval: int, stop: threading.Event, factory: Factory) -> None:
    # One owner per role on one POSIX host. A crash releases the lock, but
    # never claims a successful upload for the unfinished attempt.
    fd = os.open(directory / (role + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as lock, ExitStack() as resources:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = resources.enter_context(closing(_journal(directory, role, readonly=False)))
        db.execute("PRAGMA synchronous=FULL")
        db.execute("""CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY, started INTEGER NOT NULL, cadence INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('running','failed','ok')), receipt TEXT)""")
        if db.execute("UPDATE attempts SET state='failed' WHERE state='running'").rowcount:
            _emit(worker=role, alert="interrupted")
        task = factory(role)
        if not isinstance(task, WORKERS[role]):
            raise ValueError

        def attempt() -> None:
            started = _now()
            last = db.execute("SELECT started FROM attempts ORDER BY id DESC LIMIT 1").fetchone()
            if started <= 0 or (last and started < last[0]):
                raise ValueError
            row = db.execute("INSERT INTO attempts(started,cadence,state) VALUES (?,?,'running')",
                             (started, interval)).lastrowid
            try:
                result = task.export_once()
                if role == "backup":
                    receipt = _receipt(result)
                elif type(result) is ExternalAnchorRecord:
                    receipt = {"anchor_seq": result.anchor_seq, "ledger_event_seq": result.ledger_event_seq}
                else:
                    raise ValueError
                if _now() < started:
                    raise ValueError
            except Exception:
                db.execute("UPDATE attempts SET state='failed' WHERE id=?", (row,))
                _emit(worker=role, alert="attempt_failed", **_probe(directory, role, interval))
                return
            db.execute("UPDATE attempts SET state='ok', receipt=? WHERE id=?", (json.dumps(receipt), row))
            _emit(worker=role, **_probe(directory, role, interval))

        def failed(code: str) -> None:
            raise RuntimeError(code)

        run_periodic(attempt, interval, stop, failed, "journal_unavailable",
                     on_success=None, callback_failure_code="callback_failed")


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None,
         factory: Factory | None = None, stop: threading.Event | None = None) -> int:
    """A supervisor runs ledger and backup separately and polls status independently."""
    args = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    try:
        if len(args) != 1 or args[0] not in (*WORKERS, "status"):
            raise ValueError
        role = args[0]
        directory = _directory(Path(required(env, "SMART_ADS_CONTINUITY_DIR")))
        intervals = {"ledger": EXPORT_INTERVAL_SECONDS}
        if role != "ledger":
            intervals["backup"] = integer(env.get("SMART_ADS_BACKUP_INTERVAL_SECONDS", "3600"),
                                          minimum=60, maximum=3600)
        if role == "status":
            report = {name: _probe(directory, name, cadence) for name, cadence in intervals.items()}
            _emit(**report)
            return int(any(item["alerts"] for item in report.values()))
        if factory is None:
            factory = load_factory(required(env, "SMART_ADS_CONTINUITY_FACTORY"))
        _worker(directory, role, intervals[role], stop or threading.Event(), factory)
        return 0
    except Exception:
        _emit(alert="continuity_unavailable")
        return 2


if __name__ == "__main__":
    shutdown = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: shutdown.set())
    raise SystemExit(main(stop=shutdown))
