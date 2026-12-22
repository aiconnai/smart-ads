"""Local synthetic set: real files and journal lock, in-memory database double. No PostgreSQL."""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import traceback
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tools.governance.journal_fs import _exclusive, journal_members
from tools.runtime_host.joint_backup import JointBackupError, backup, restore
from tools.runtime_host.joint_backup_pg import Layout, Postgres18Database

RUN, CEREMONY, HEAD = ("sha256:" + c * 64 for c in "abc")
SECRET = "synthetic-private-sentinel"


def _digest(value: Any) -> str:
    return "sha256:" + sha256(canonicalize_jcs(value)).hexdigest()


class _Database:
    def __init__(self, system_id: str, state: dict | None = None) -> None:
        self.system_id, self.state, self.restores = system_id, state, 0

    def identity(self) -> dict[str, str]:
        return {"system_id": self.system_id, "database": "synthetic"}

    def require_empty(self) -> None:
        if self.state is not None:
            raise ValueError(SECRET)

    def inventory(self) -> dict[str, str]:
        return {"synthetic": _digest(self.state["rows"])}

    def ceremony(self, ceremony_digest: str) -> dict[str, Any]:
        return deepcopy(self.state["ceremony"])

    def dump(self, output: Path) -> None:
        output.write_text(json.dumps(self.state))

    def restore(self, archive: Path) -> None:
        self.restores += 1
        self.state = json.loads(archive.read_text())

    def quarantine(self, ceremony_digest: str, generation: int) -> None:
        assert (ceremony_digest, generation) == (CEREMONY, 1)
        self.state["ceremony"]["lease_state"] = "revoked"


def _private(path: Path, data: str, mode: int = 0o600) -> None:
    path.write_text(data)
    path.chmod(mode)


@pytest.fixture
def world(tmp_path: Path) -> SimpleNamespace:
    root = tmp_path.resolve()
    volume = root / "source"
    for path in (volume, volume / "journal", volume / "store", volume / "store/sha256"):
        path.mkdir(mode=0o700)
    _private(volume / "journal/executor.lock", RUN)
    with _exclusive(volume / "journal", RUN) as directory:
        members = journal_members(directory)
    _private(volume / "store/sha256/object", "immutable", 0o444)
    ceremony = {"ceremony_digest": CEREMONY, "head_digest": HEAD, "generation": 1, "lease_state": "active",
                "snapshot": _digest({"run": RUN, "files": members}), "members": members}
    source = _Database("1", {"rows": ["reservation"], "ceremony": ceremony})
    return SimpleNamespace(root=root, volume=volume, source=source, target=_Database("2"))


def _backup(world: SimpleNamespace, name: str = "set"):
    return backup(world.volume, world.root / name, world.source, ceremony_digest=CEREMONY, run_digest=RUN)


def _restore(world: SimpleNamespace, trusted: str, name: str = "set", target: str = "restored"):
    return restore(world.root / name, world.root / target, world.target, trusted_manifest_digest=trusted)


def _tree(root: Path) -> dict[str, tuple[int, bytes | None]]:
    """Independent oracle: every path with its mode and bytes."""
    return {str(p.relative_to(root)): (stat.S_IMODE(p.stat().st_mode), p.read_bytes() if p.is_file() else None)
            for p in (root, *root.rglob("*"))}


def _untouched(world: SimpleNamespace) -> None:
    assert world.target.state is None and world.target.restores == 0
    assert not (world.root / "restored").exists() and not list(world.root.glob(".*"))


def test_round_trip_without_source(world: SimpleNamespace) -> None:
    _private(world.volume / "journal/intent.json", "{}")
    original, expected = _tree(world.volume), deepcopy(world.source.state)
    receipt = _backup(world)
    world.volume.rename(world.root / "offline")
    world.source.state = None
    report = _restore(world, receipt.manifest_digest)
    assert _tree(world.root / "restored") == original
    expected["ceremony"]["lease_state"] = "revoked"
    assert world.target.state == expected
    assert (report.head_digest, report.generation, report.effect_authorized) == (HEAD, 1, False)
    assert {"quiescence_ms", "copy_ms", "dump_ms"} <= receipt.timings_ms.keys()
    assert {"verify_set_ms", "database_restore_ms", "validation_ms"} <= report.timings_ms.keys()
    assert not list(world.root.glob(".*"))


def test_older_and_mixed_sets_are_refused(world: SimpleNamespace) -> None:
    older = _backup(world, "older")
    _private(world.volume / "journal/intent.json", "{}")
    world.source.state["rows"].append("publication")
    latest = _backup(world)
    with pytest.raises(JointBackupError, match="not the trusted set"):
        _restore(world, latest.manifest_digest, name="older")
    for member in ("database.dump", "volume", "manifest.json"):
        mixed = world.root / f"mixed-{member}"
        shutil.copytree(world.root / "set", mixed)
        if member == "volume":
            shutil.rmtree(mixed / member)
            shutil.copytree(world.root / "older" / member, mixed / member)
        else:
            shutil.copyfile(world.root / "older" / member, mixed / member)
        with pytest.raises(JointBackupError, match="trusted set|differ from the manifest"):
            _restore(world, latest.manifest_digest, name=mixed.name)
    assert older.manifest_digest != latest.manifest_digest
    _untouched(world)


@pytest.mark.parametrize("damage", ["extra", "missing", "bytes", "mode", "symlink", "top-level"])
def test_altered_members_are_refused(world: SimpleNamespace, damage: str) -> None:
    receipt = _backup(world)
    member = world.root / "set/volume/store/sha256/object"
    if damage == "extra":
        _private(world.root / "set/volume/extra", "x")
    elif damage == "top-level":
        _private(world.root / "set/extra", "x")
    elif damage == "mode":
        member.chmod(0o400)
    else:
        member.chmod(0o600)
        if damage == "bytes":
            member.write_text("different")
            member.chmod(0o444)
        else:
            member.unlink()
        if damage == "symlink":
            member.symlink_to(world.volume / "store/sha256/object")
    with pytest.raises(JointBackupError):
        _restore(world, receipt.manifest_digest)
    _untouched(world)


def test_destination_must_be_empty_new_and_on_another_cluster(world: SimpleNamespace) -> None:
    receipt = _backup(world)
    (world.root / "occupied").mkdir()
    with pytest.raises(JointBackupError, match="destination refused"):
        _restore(world, receipt.manifest_digest, target="occupied")
    for database in (_Database("1"), _Database("2", {"rows": [], "ceremony": {}})):
        with pytest.raises(JointBackupError, match="destination refused"):
            restore(world.root / "set", world.root / "restored", database,
                    trusted_manifest_digest=receipt.manifest_digest)
        assert database.restores == 0
    _untouched(world)


def test_active_executor_blocks_capture(world: SimpleNamespace) -> None:
    with _exclusive(world.volume / "journal", RUN), pytest.raises(JointBackupError, match="quiescence refused"):
        _backup(world)
    assert not (world.root / "set").exists() and not list(world.root.glob(".*"))


@pytest.mark.parametrize("change", ["database", "object"])
def test_change_during_capture_is_refused(world: SimpleNamespace, change: str) -> None:
    dump = world.source.dump

    def racing(output: Path) -> None:
        dump(output)
        if change == "database":
            world.source.state["rows"].append("late")
        else:
            _private(world.volume / "store/sha256/late", "late")

    world.source.dump = racing
    with pytest.raises(JointBackupError, match="confirm refused"):
        _backup(world)
    assert not (world.root / "set").exists() and not list(world.root.glob(".*"))


def test_journal_behind_the_fenced_head_is_refused(world: SimpleNamespace) -> None:
    ceremony = world.source.state["ceremony"]
    ceremony["members"]["publish.json"] = "0" * 64
    ceremony["snapshot"] = _digest({"run": RUN, "files": ceremony["members"]})
    with pytest.raises(JointBackupError, match="observe refused"):
        _backup(world)


def test_restored_database_mismatch_publishes_nothing(world: SimpleNamespace) -> None:
    receipt = _backup(world)
    load = world.target.restore

    def partial(archive: Path) -> None:
        load(archive)
        world.target.state["rows"].clear()

    world.target.restore = partial
    with pytest.raises(JointBackupError, match="validation refused"):
        _restore(world, receipt.manifest_digest)
    assert not (world.root / "restored").exists() and not list(world.root.glob(".*"))
    assert world.target.state["ceremony"]["lease_state"] == "active"


def test_database_failure_is_redacted(world: SimpleNamespace) -> None:
    def broken(output: Path) -> None:
        raise RuntimeError(SECRET)

    world.source.dump = broken
    with pytest.raises(JointBackupError, match="^joint_backup: dump refused$") as caught:
        _backup(world)
    assert SECRET not in "".join(traceback.format_exception(caught.value))


def _adapter(run: Any) -> Postgres18Database:
    return Postgres18Database(
        dsn=f"host=db.example.test dbname=ceremony user=operator password={SECRET}",
        layout=Layout(("ledger",), "head", "fence"), connect=lambda **_: pytest.fail("no connection expected"),
        pg_dump="/opt/pg18/pg_dump", pg_restore="/opt/pg18/pg_restore", run=run,
        base_env={"PGHOST": "ambient", "PG18_CID_A": "kept"},
    )


def test_adapter_keeps_password_out_of_argv(tmp_path: Path) -> None:
    calls = []

    def run(command: list[str], **options: Any) -> Any:
        calls.append((command, options["env"]))
        if command[1] == "--version":
            name = os.path.basename(command[0])
            return subprocess.CompletedProcess(command, 0, stdout=f"{name} (PostgreSQL) 18.6\n".encode())
        if command[0].endswith("pg_dump"):
            options["stdout"].write(b"PGDMP-synthetic")
        return subprocess.CompletedProcess(command, 0)

    database = _adapter(run)
    database.dump(tmp_path / "dump")
    database.restore(tmp_path / "dump")
    assert [c[0][1] for c in calls].count("--version") == 2
    for command, env in calls:
        assert SECRET not in " ".join(command) and env["PGPASSWORD"] == SECRET
        assert "PGHOST" not in env and env["PG18_CID_A"] == "kept"
    assert not any(arg.startswith("--schema") for command, _ in calls for arg in command)
    assert "--single-transaction" in calls[-1][0]


@pytest.mark.parametrize("failure", ["version", "timeout", "exit"])
def test_adapter_tool_failure_is_redacted(tmp_path: Path, failure: str) -> None:
    def run(command: list[str], **options: Any) -> Any:
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 1, stderr=SECRET.encode())
        if failure == "exit" and command[1] != "--version":
            raise subprocess.CalledProcessError(1, command, stderr=SECRET.encode())
        major = 17 if failure == "version" else 18
        return subprocess.CompletedProcess(command, 0, stdout=f"pg_dump (PostgreSQL) {major}.1".encode())

    with pytest.raises(JointBackupError, match="transfer tool failed") as caught:
        _adapter(run).dump(tmp_path / "dump")
    trace = "".join(traceback.format_exception(caught.value))
    assert SECRET not in trace and "db.example.test" not in trace


@pytest.mark.parametrize("restoring", [False, True])
def test_uncertain_parent_sync(world, monkeypatch, restoring):
    from tools.runtime_host import joint_backup as joint
    receipt = _backup(world) if restoring else None
    original = joint._sync

    def fail_parent(path):
        if path == world.root:
            raise OSError(SECRET)
        original(path)

    with monkeypatch.context() as ctx:
        ctx.setattr(joint, "_sync", fail_parent)
        with pytest.raises(joint.PublicationUncertain) as error:
            _restore(world, receipt.manifest_digest) if restoring else _backup(world)
    assert SECRET not in str(error.value)
    if restoring:
        assert (world.root / "restored").exists() and world.target.restores == 1
        assert world.target.state["ceremony"]["lease_state"] == "revoked"
    else:
        with pytest.raises(JointBackupError):
            joint.reconcile_set(world.root / "set", trusted_manifest_digest=HEAD)
        confirmed = joint.reconcile_set(world.root / "set", trusted_manifest_digest=error.value.manifest_digest)
        assert confirmed.manifest_digest == error.value.manifest_digest
