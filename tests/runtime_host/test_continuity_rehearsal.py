"""Regression tests for the isolated continuity rehearsal."""
from contextlib import closing
import sqlite3

import pytest

from tools.runtime_host import continuity_rehearsal as drill


def test_restore_last_complete_snapshot_before_restart(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.setenv("SMART_ADS_CONTINUITY_FACTORY", "not_allowed:factory")
    result = drill.run_rehearsal(tmp_path)
    assert result["status"] == "PASS"
    assert result["operational_targets"] == "NOT_EVALUATED"
    assert result["effect_authorized"] is False and result["synthetic"] is True
    assert result["recovery_ms"] >= 0
    assert result["restart_ms"] >= 0
    with closing(sqlite3.connect(tmp_path / "backup.sqlite")) as db:
        assert db.execute("SELECT state FROM attempts ORDER BY id").fetchall() == [
            ("ok",), ("failed",), ("failed",), ("ok",),
        ]
    for name, count in (("restored.db", 1), ("source.db", 2)):
        with closing(sqlite3.connect(tmp_path / name)) as db:
            assert db.execute("SELECT count(*) FROM events").fetchone() == (count,)


def test_no_overwrite(tmp_path):
    tmp_path.chmod(0o700)
    source = tmp_path / "source.db"
    source.write_bytes(b"existing")
    with pytest.raises(RuntimeError):
        drill.run_rehearsal(tmp_path)
    assert source.read_bytes() == b"existing"


def test_corrupt_archive_never_reaches_restore(tmp_path):
    tmp_path.chmod(0o700)
    (tmp_path / "source.db").write_bytes(b"snapshot")
    drill._attempt(tmp_path, "backup")
    receipt = drill.c.latest_backup(tmp_path)
    (tmp_path / receipt.object_ref.split(":")[-1]).write_bytes(b"modified")
    with pytest.raises(RuntimeError):
        drill._restore(tmp_path, receipt)
    assert not (tmp_path / "restored.db").exists()


@pytest.mark.parametrize("last,now,missing", [(None, 1, True), (2, 1, True), (1, 61, False), (1, 62, True)])
def test_supervisor_heartbeat_independent_of_worker_status(last, now, missing):
    assert drill.heartbeat_missing(last, now) is missing


@pytest.mark.parametrize("alive,running", [(False, True), (True, False), (True, True)])
def test_only_live_worker_and_running_probe_refresh_heartbeat(tmp_path, monkeypatch, alive, running):
    from types import SimpleNamespace

    child = SimpleNamespace(is_alive=lambda: alive)
    monkeypatch.setattr(drill.c, "_probe", lambda *_: {"running": running})
    observed = drill._observe(tmp_path, child, 1, 62)
    assert drill.heartbeat_missing(observed, 62) == (not (alive and running))
