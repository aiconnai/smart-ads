"""NON-PRODUCTION joint backup and restore of database, journal and objects, effect_authorized: false.

``backup`` captures one quiesced set and returns the digest of its manifest. Keep that digest outside the set,
under separate custody. ``restore`` accepts only the set matching the digest it is given, writes into an empty
database and a path that does not exist yet, and never connects to the source. Neither function calls a provider,
collects or publishes. The database side is injected; see ``joint_backup_pg`` and ``joint_backup.md``.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import time
from typing import Any, BinaryIO, Final, Protocol

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tools.governance.journal_fs import _exclusive, journal_members

SCHEMA: Final[str] = "smart_ads/runtime_host/joint_backup/v1"
JOURNAL: Final[str] = "journal"
_MANIFEST, _DUMP, _VOLUME = "manifest.json", "database.dump", "volume"
_SHA: Final[re.Pattern[str]] = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_MANIFEST: Final[int] = 16 * 1024 * 1024


class JointBackupError(ValueError):
    """Redacted failure. A PublicationUncertain requires reconciliation before any retry."""


class PublicationUncertain(JointBackupError):
    """Target visible, but its durability is unconfirmed. Never overwrite the target."""

    def __init__(self, manifest_digest: str):
        super().__init__("joint_backup: parent sync uncertain")
        self.manifest_digest = manifest_digest


def _publish(staging: Path, target: Path, digest: str) -> None:
    _require(not os.path.lexists(target))
    os.rename(staging, target)
    try:
        _sync(target.parent)
    except OSError:
        raise PublicationUncertain(digest) from None


class SnapshotDatabase(Protocol):
    """Database side of the set. Every method must raise instead of returning a partial answer."""

    def identity(self) -> dict[str, str]:
        """``system_id`` and ``database`` of the server being read or written."""

    def require_empty(self) -> None:
        """Refuse a destination that holds any user object."""

    def inventory(self) -> dict[str, str]:
        """One digest per user schema, covering definitions and rows."""

    def ceremony(self, ceremony_digest: str) -> dict[str, Any]:
        """Fence state of one ceremony, including the head ``snapshot`` and journal ``members``."""

    def dump(self, output: Path) -> None:
        """Create ``output`` with a consistent snapshot of the whole database."""

    def restore(self, archive: Path) -> None:
        """Load the archive in a single transaction."""

    def quarantine(self, ceremony_digest: str, generation: int) -> None:
        """Revoke the restored lease. Only an explicit replacement may grant another."""


@dataclass(frozen=True, slots=True)
class JointReceipt:
    manifest_digest: str
    timings_ms: dict[str, int]


@dataclass(frozen=True, slots=True)
class RestoreReport:
    manifest_digest: str
    ceremony_digest: str
    head_digest: str
    generation: int
    timings_ms: dict[str, int]
    effect_authorized: bool = False


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("joint_backup: check failed")


@contextmanager
def _stage(timings: dict[str, int], name: str) -> Iterator[None]:
    """Time one stage and replace any failure with its name only."""
    start = time.monotonic_ns()
    try:
        yield
    except JointBackupError:
        raise
    except Exception:
        raise JointBackupError(f"joint_backup: {name} refused") from None
    finally:
        timings[f"{name}_ms"] = (time.monotonic_ns() - start + 999_999) // 1_000_000


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _read_file(path: Path, sink: BinaryIO | None = None) -> dict[str, Any]:
    digest, size = hashlib.sha256(), 0
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode))
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
            if sink is not None:
                sink.write(chunk)
    return {"mode": stat.S_IMODE(info.st_mode), "size": size, "sha256": "sha256:" + digest.hexdigest()}


def _scan(root: Path) -> dict[str, Any]:
    """Modes and content of a tree of real directories and regular files. Anything else is refused."""
    directories: dict[str, int] = {}
    files: dict[str, Any] = {}
    pending = [(root, ".")]
    while pending:
        path, name = pending.pop()
        info = os.lstat(path)
        _require(stat.S_ISDIR(info.st_mode))
        directories[name] = stat.S_IMODE(info.st_mode)
        for child in os.listdir(path):
            relative = child if name == "." else f"{name}/{child}"
            if stat.S_ISDIR(os.lstat(path / child).st_mode):
                pending.append((path / child, relative))
            else:
                files[relative] = _read_file(path / child)
    return {"directories": directories, "files": files}


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy_file(source: Path, target: Path, expected: dict[str, Any], mode: int) -> None:
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as sink:
        seen = _read_file(source, sink)
        sink.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
    _require((seen["size"], seen["sha256"]) == (expected["size"], expected["sha256"]))


def _copy_tree(source: Path, target: Path, tree: dict[str, Any]) -> None:
    """Copy exactly the listed members, checking each content while it is written."""
    order = sorted(tree["directories"], key=lambda name: (name != ".", name.count("/"), name))
    for name in order:
        (target / name).mkdir(mode=0o700)
    for name, expected in tree["files"].items():
        _copy_file(source / name, target / name, expected, expected["mode"])
    for name in reversed(order):
        os.chmod(target / name, tree["directories"][name])
        _sync(target / name)


def _staging(target: Path) -> Path:
    staging = target.parent / f".{target.name}.{secrets.token_hex(8)}.partial"
    staging.mkdir(mode=0o700)
    return staging


def _journal_snapshot(directory: int, run_digest: str, ceremony: dict[str, Any]) -> str:
    """Require the journal to contain everything the fenced head already recorded."""
    members, head = journal_members(directory), ceremony["members"]
    _require(head.items() <= members.items())
    _require(_sha256(canonicalize_jcs({"run": run_digest, "files": head})) == ceremony["snapshot"])
    return _sha256(canonicalize_jcs({"run": run_digest, "files": members}))


def _capture(timings: dict[str, int], volume: Path, staging: Path, database: SnapshotDatabase,
             directory: int, ceremony_digest: str, run_digest: str) -> dict[str, Any]:
    def observe() -> dict[str, Any]:
        ceremony = database.ceremony(ceremony_digest)
        _require(ceremony["ceremony_digest"] == ceremony_digest)
        return {"source": database.identity(), "ceremony": ceremony, "schemas": database.inventory(),
                "journal_snapshot": _journal_snapshot(directory, run_digest, ceremony), "volume": _scan(volume)}

    with _stage(timings, "observe"):
        before = observe()
    with _stage(timings, "copy"):
        _copy_tree(volume, staging / _VOLUME, before["volume"])
    with _stage(timings, "dump"):
        database.dump(staging / _DUMP)
        os.chmod(staging / _DUMP, 0o600)
        _sync(staging / _DUMP)
        dump = _read_file(staging / _DUMP)
        _require(dump["size"] > 0)
    with _stage(timings, "confirm"):
        _require(observe() == before)
    return {"schema": SCHEMA, "effect_authorized": False, "run_digest": run_digest, "dump": dump, **before}


def _publish_set(staging: Path, destination: Path, manifest: dict[str, Any]) -> str:
    raw = canonicalize_jcs(manifest)
    _require(len(raw) <= _MAX_MANIFEST)
    fd = os.open(staging / _MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(fd)
    _sync(staging)
    _publish(staging, destination, _sha256(raw))
    return _sha256(raw)


def backup(volume: Path, destination: Path, database: SnapshotDatabase, *,
           ceremony_digest: str, run_digest: str) -> JointReceipt:
    """Capture ``volume`` (holding ``journal/`` and the objects) and the database while no executor runs.

    The journal lock is held for the whole capture. State is read before and after the copy and the dump; any
    difference refuses the set. Writers that ignore the lock must be stopped by the operator.
    """
    timings: dict[str, int] = {}
    with _stage(timings, "preflight"):
        _require(volume.is_absolute() and destination.is_absolute() and not os.path.lexists(destination))
        _require(not destination.resolve().is_relative_to(volume.resolve()))
        staging = _staging(destination)
    try:
        with _stage(timings, "quiescence"), _exclusive(volume / JOURNAL, run_digest) as directory:
            manifest = _capture(timings, volume, staging, database, directory, ceremony_digest, run_digest)
        with _stage(timings, "publish"):
            digest = _publish_set(staging, destination, manifest)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return JointReceipt(digest, timings)


def _read_manifest(stream: BinaryIO) -> bytes:
    """Bound allocation to this regular file and reject changes in length before digest verification."""
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _MAX_MANIFEST:
        raise JointBackupError("joint_backup: invalid manifest size or type")
    raw = stream.read(info.st_size + 1)
    if len(raw) != info.st_size:
        raise JointBackupError("joint_backup: manifest size changed")
    return raw


def _load(backup_set: Path, trusted_digest: str) -> dict[str, Any]:
    """Authenticate the manifest against the external digest, then every member against the manifest."""
    _require(type(trusted_digest) is str and _SHA.fullmatch(trusted_digest) is not None)
    _require(backup_set.is_absolute() and set(os.listdir(backup_set)) == {_MANIFEST, _DUMP, _VOLUME})
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(backup_set / _MANIFEST, flags), "rb") as stream:
        raw = _read_manifest(stream)
    if _sha256(raw) != trusted_digest:
        raise JointBackupError("joint_backup: not the trusted set (older, replaced or altered)")
    manifest = loads_strict_json(raw)
    _require(manifest["schema"] == SCHEMA and canonicalize_jcs(manifest) == raw)
    dump = _read_file(backup_set / _DUMP)
    if ((dump["size"], dump["sha256"]) != (manifest["dump"]["size"], manifest["dump"]["sha256"])
            or _scan(backup_set / _VOLUME) != manifest["volume"]):
        raise JointBackupError("joint_backup: members differ from the manifest (mixed or altered set)")
    return manifest


def _stage_set(backup_set: Path, staging: Path, manifest: dict[str, Any]) -> None:
    """Private verified copy of the set. The journal is checked before the database is touched."""
    _copy_file(backup_set / _DUMP, staging / _DUMP, manifest["dump"], 0o600)
    _copy_tree(backup_set / _VOLUME, staging / _VOLUME, manifest["volume"])
    with _exclusive(staging / _VOLUME / JOURNAL, manifest["run_digest"]) as directory:
        snapshot = _journal_snapshot(directory, manifest["run_digest"], manifest["ceremony"])
        _require(snapshot == manifest["journal_snapshot"])


def restore(backup_set: Path, volume: Path, database: SnapshotDatabase, *,
            trusted_manifest_digest: str) -> RestoreReport:
    """Restore into an empty database on another cluster and into ``volume``, which must not exist.

    ``volume`` appears only after database parity and lease revocation. After a refusal from
    ``database_restore`` onwards, discard the destination database before trying again.
    """
    timings: dict[str, int] = {}
    with _stage(timings, "verify_set"):
        manifest = _load(backup_set, trusted_manifest_digest)
        ceremony = manifest["ceremony"]
    with _stage(timings, "destination"):
        _require(volume.is_absolute() and not os.path.lexists(volume))
        target_identity = dict(database.identity())
        _require(target_identity["system_id"] != manifest["source"]["system_id"])
        database.require_empty()
        staging = _staging(volume)
    try:
        with _stage(timings, "copy"):
            _stage_set(backup_set, staging, manifest)
        with _stage(timings, "database_restore"):
            database.restore(staging / _DUMP)
        with _stage(timings, "validation"):
            _require(database.inventory() == manifest["schemas"])
            _require(database.ceremony(ceremony["ceremony_digest"]) == ceremony)
        with _stage(timings, "quarantine"):
            database.quarantine(ceremony["ceremony_digest"], ceremony["generation"])
            _require(database.identity() == target_identity)
            _require(database.ceremony(ceremony["ceremony_digest"]) == dict(ceremony, lease_state="revoked"))
        with _stage(timings, "publish"):
            _publish(staging / _VOLUME, volume, trusted_manifest_digest)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return RestoreReport(trusted_manifest_digest, ceremony["ceremony_digest"], ceremony["head_digest"],
                         ceremony["generation"], timings)

def reconcile_set(backup_set: Path, *, trusted_manifest_digest: str) -> JointReceipt:
    """Confirm an independently anchored backup after an uncertain parent sync."""
    timings: dict[str, int] = {}
    with _stage(timings, "reconcile"):
        _load(backup_set, trusted_manifest_digest)
        _sync(backup_set.parent)
    return JointReceipt(trusted_manifest_digest, timings)
