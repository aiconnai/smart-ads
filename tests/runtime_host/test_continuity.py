"""Deterministic, offline continuity rehearsals. No connections or subprocesses."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from tests.runtime_host.test_tigris_store import _anchor
from tools.runtime_host import continuity as c, ledger_exporter
from tools.runtime_host.ledger_exporter import BackupReceipt, LedgerExporter, LogicalBackup

REF = "cell-object:sha256:" + "a" * 64
SECRET = "private diagnostic"


@pytest.fixture
def environment(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    now = [10000]
    monkeypatch.setattr(c, "_now", lambda: now[0])
    monkeypatch.setattr(ledger_exporter, "time", SimpleNamespace(monotonic=lambda: now[0]))
    return {"SMART_ADS_CONTINUITY_DIR": str(tmp_path), "SMART_ADS_CONTINUITY_FACTORY": "example:factory"}, now


class Stop:
    def __init__(self, now, attempts=1):
        self.now, self.attempts, self.waits = now, attempts, []

    def is_set(self):
        return self.attempts == 0

    def wait(self, seconds):
        self.attempts -= 1
        self.waits.append(seconds)
        if self.attempts:
            self.now[0] += seconds


class Ledger(LedgerExporter):
    def __init__(self):
        pass

    def export_once(self):
        return _anchor(1, 1)


class Backup(LogicalBackup):
    def __init__(self):
        pass

    def export_once(self):
        return BackupReceipt(REF, 8000, chunked=True)


def factory(role):
    return Ledger() if role == "ledger" else Backup()


def test_restart_and_offline_status(environment, capsys, tmp_path):
    env, now = environment
    assert c.main(["status"], env=env) == 1
    assert not list(tmp_path.iterdir())
    for role in ("ledger", "backup"):
        stop = Stop(now)
        assert c.main([role], env=env, factory=factory, stop=stop) == 0
        assert stop.waits == [60 if role == "ledger" else 3600]
    assert c.main(["status"], env=env) == 0
    assert REF not in capsys.readouterr().out
    now[0] += 300
    assert c.main(["status"], env=env) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ledger"]["age_seconds"] == 300
    assert "rpo" in report["ledger"]["alerts"]
    assert report["backup"]["alerts"] == []
    assert c.main(["ledger"], env=env, factory=factory, stop=Stop(now)) == 0
    assert c.main(["status"], env=env) == 0
    assert c.latest_backup(tmp_path) == BackupReceipt(REF, 8000, chunked=True)


@pytest.mark.parametrize("interval", ["", "0", "59", "3601", "-1", "1.5", " 120", SECRET])
def test_bad_config_never_launches(environment, capsys, interval):
    env, now = environment
    env["SMART_ADS_BACKUP_INTERVAL_SECONDS"] = interval
    assert c.main(["backup"], env=env, factory=lambda _: pytest.fail(), stop=Stop(now)) == 2
    assert SECRET not in capsys.readouterr().out


def test_paused_backup_does_not_block_ledger_or_monitor(environment, capsys):
    env, now = environment
    env["SMART_ADS_BACKUP_INTERVAL_SECONDS"] = "120"

    class SlowBackup(Backup):
        def export_once(self):
            now[0] += 125
            assert c.main(["ledger"], env=env, factory=factory, stop=Stop(now)) == 0
            assert c.main(["status"], env=env) == 1
            assert c.main(["backup"], env=env, stop=Stop(now), factory=lambda _: pytest.fail()) == 2
            return super().export_once()

    stop = Stop(now)
    assert c.main(["backup"], env=env, factory=lambda _: SlowBackup(), stop=stop) == 0
    assert stop.waits == [115]
    ledger, status, duplicate, backup = map(json.loads, capsys.readouterr().out.splitlines())
    assert ledger["alerts"] == []
    assert status["backup"]["running"] and "delayed" in status["backup"]["alerts"]
    assert duplicate["alert"] == "continuity_unavailable"
    assert backup["age_seconds"] == 125 and backup["alerts"] == ["delayed"]


def test_no_success_on_crash_and_restart(environment, capsys):
    env, now = environment

    class Interrupted(Ledger):
        def export_once(self):
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        c.main(["ledger"], env=env, factory=lambda _: Interrupted(), stop=Stop(now))
    assert c.main(["status"], env=env) == 1
    assert "no_success" in json.loads(capsys.readouterr().out)["ledger"]["alerts"]
    assert c.main(["ledger"], env=env, factory=factory, stop=Stop(now)) == 0
    interrupted, recovered = map(json.loads, capsys.readouterr().out.splitlines())
    assert interrupted["alert"] == "interrupted"
    assert recovered["age_seconds"] == 0 and not recovered["alerts"]


@pytest.mark.parametrize("bad_receipt", [False, True])
def test_failure_preserves_receipt_and_next_success_clears_alarm(environment, tmp_path, capsys, bad_receipt):
    env, now = environment
    assert c.main(["backup"], env=env, factory=factory, stop=Stop(now)) == 0
    original = c.latest_backup(tmp_path)
    now[0] += 3601

    class Retry(Backup):
        first = True

        def export_once(self):
            if self.first:
                self.first = False
                if bad_receipt:
                    return BackupReceipt(SECRET, 10)
                raise RuntimeError(SECRET)
            assert c.latest_backup(tmp_path) == original
            assert c.main(["status"], env=env) == 1
            return BackupReceipt(REF, 11)

    assert c.main(["backup"], env=env, factory=lambda _: Retry(), stop=Stop(now, 2)) == 0
    output = capsys.readouterr().out
    assert SECRET not in output and REF not in output
    _, failed, status, recovered = map(json.loads, output.splitlines())
    assert failed["alert"] == "attempt_failed" and failed["age_seconds"] == 3601
    assert "failed" in status["backup"]["alerts"]
    assert recovered["alerts"] == [] and c.latest_backup(tmp_path).size_bytes == 11


def test_bad_factory_redaction_and_clock_regression(environment, capsys, monkeypatch):
    env, now = environment
    monkeypatch.setattr(c, "load_factory", lambda spec: factory)
    assert c.main(["ledger"], env=env, stop=Stop(now)) == 0
    now[0] -= 1
    assert c.main(["status"], env=env) == 2
    assert c.main(["ledger"], env=env, stop=Stop(now)) == 2

    def bad_factory(_):
        raise ValueError(SECRET)

    assert c.main(["ledger"], env=env, factory=bad_factory, stop=Stop(now)) == 2
    assert SECRET not in capsys.readouterr().out


def test_probe_cannot_create_unconfigured_state_or_use_shared_directory(environment, tmp_path):
    env, now = environment
    assert c.main(["ledger"], env={}, factory=factory, stop=Stop(now)) == 2
    tmp_path.chmod(0o755)
    assert c.main(["backup"], env=env, factory=factory, stop=Stop(now)) == 2
    assert not list(tmp_path.iterdir())


def test_cadence_mismatch_after_config_change(environment, capsys):
    env, now = environment
    assert c.main(["backup"], env=env, factory=factory, stop=Stop(now)) == 0
    capsys.readouterr()
    env["SMART_ADS_BACKUP_INTERVAL_SECONDS"] = "120"
    assert c.main(["status"], env=env) == 1
    assert json.loads(capsys.readouterr().out)["backup"]["alerts"] == ["schedule_mismatch"]


@pytest.mark.parametrize("jitter", [0, 1])
def test_regular_export_has_one_slot_to_finish_without_masking_rpo(environment, capsys, jitter):
    env, now = environment
    assert c.main(["backup"], env=env, factory=factory, stop=Stop(now)) == 0
    assert c.main(["ledger"], env=env, factory=factory, stop=Stop(now)) == 0
    capsys.readouterr()
    now[0] += 60 + jitter

    observations = []

    class Checked(Ledger):
        def export_once(self):
            for elapsed in (1, 60, 179 - jitter):
                now[0] += elapsed
                code = c.main(["status"], env=env)
                ledger = json.loads(capsys.readouterr().out)["ledger"]
                observations.append((code, ledger["age_seconds"], ledger["alerts"]))
            return super().export_once()

    assert c.main(["ledger"], env=env, factory=lambda _: Checked(), stop=Stop(now)) == 0
    assert observations == [
        (0, 61 + jitter, []),
        (1, 121 + jitter, ["delayed"]),
        (1, 300, ["rpo", "delayed"]),
    ]


def test_journal_failure_after_upload_exits_with_alert(environment, tmp_path, capsys):
    env, now = environment
    stop = Stop(now, 3)

    class DiskFailure(Backup):
        def export_once(self):
            from contextlib import closing
            import sqlite3

            with closing(sqlite3.connect(tmp_path / "backup.sqlite")) as con:
                con.execute("""CREATE TRIGGER full BEFORE UPDATE ON attempts
                               BEGIN SELECT RAISE(ABORT, 'private diagnostic'); END""")
            return super().export_once()

    assert c.main(["backup"], env=env, factory=lambda _: DiskFailure(), stop=stop) == 2
    assert stop.waits == []
    failure = json.loads(capsys.readouterr().out)
    assert failure == {"alert": "continuity_unavailable", "effect_authorized": False}
    with pytest.raises(ValueError):
        c.latest_backup(tmp_path)


@pytest.mark.parametrize("running", [False, True])
@pytest.mark.parametrize("mutation", [
    None, '{"object_ref":', 'null', '{}', '{"object_ref":"private diagnostic"}',
    json.dumps(dict(object_ref=REF, size_bytes=8000)),
    json.dumps(dict(object_ref=REF, size_bytes=8000, chunked=1)),
    json.dumps(dict(object_ref=REF, size_bytes=8000, chunked=True))[:-1] + ', "chunked":false}',
])
def test_malformed_last_success_never_reports_healthy(environment, tmp_path, capsys, mutation, running):
    from contextlib import closing
    import sqlite3

    env, now = environment
    for role in ("ledger", "backup", "backup"):
        assert c.main([role], env=env, factory=factory, stop=Stop(now)) == 0
    assert c.main(["status"], env=env) == 0
    capsys.readouterr()
    with closing(sqlite3.connect(tmp_path / "backup.sqlite", isolation_level=None)) as con:
        con.execute("UPDATE attempts SET receipt=? WHERE id=2", (mutation,))
        if running:
            con.execute("INSERT INTO attempts(started,cadence,state) VALUES (?,3600,'running')", (now[0],))
    assert c.main(["status"], env=env) == 2
    assert json.loads(capsys.readouterr().out) == {"alert": "continuity_unavailable", "effect_authorized": False}
    with pytest.raises(ValueError, match="backup unavailable"):
        c.latest_backup(tmp_path)


@pytest.mark.parametrize("raw", [
    None, "{}", '{"anchor_seq":0,"ledger_event_seq":0}', '{"anchor_seq":1,"ledger_event_seq":-1}',
    '{"anchor_seq":true,"ledger_event_seq":1}', '{"anchor_seq":2,"anchor_seq":1,"ledger_event_seq":0}',
])
def test_corrupt_last_ledger_receipt_blocks_status(environment, tmp_path, capsys, raw):
    from contextlib import closing
    import sqlite3

    env, now = environment
    for role in ("ledger", "backup"):
        assert c.main([role], env=env, factory=factory, stop=Stop(now)) == 0
    capsys.readouterr()
    with closing(sqlite3.connect(tmp_path / "ledger.sqlite", isolation_level=None)) as db:
        db.execute("UPDATE attempts SET receipt=?", (raw,))
    assert c.main(["status"], env=env) == 2
    assert json.loads(capsys.readouterr().out)["alert"] == "continuity_unavailable"


def test_duplicate_worker_does_not_initialize_journal(environment, tmp_path, capsys):
    import fcntl

    env, now = environment
    with (tmp_path / "backup.lock").open("wb") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert c.main(["backup"], env=env, factory=factory, stop=Stop(now)) == 2
        assert not (tmp_path / "backup.sqlite").exists()
        capsys.readouterr()
        assert c.main(["status"], env=env) == 1
        assert json.loads(capsys.readouterr().out)["backup"]["alerts"] == ["missing"]
