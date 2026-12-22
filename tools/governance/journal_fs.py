"""NON-PRODUCTION POSIX journal guard for single-writer rehearsals."""
from __future__ import annotations

import fcntl
import hashlib
import os
import stat
from contextlib import contextmanager
from pathlib import Path

from tools.governance.jcs import canonicalize as canonicalize_jcs
from tools.governance.decomposition_fs import open_dir_nofollow


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("host contract refused")


def _private(fd: int, mode: int) -> None:
    info = os.fstat(fd)
    _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode)
    if mode == 0o600:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)


@contextmanager
def _exclusive(journal: Path, run_digest: str):
    """All cooperating processes use one pre-enrolled, never replaced inode."""
    _require(journal.is_absolute())
    directory = open_dir_nofollow(journal)
    try:
        _private(directory, 0o700)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open("executor.lock", flags, dir_fd=directory), "rb") as lock:
            _private(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _require(lock.read(73) == run_digest.encode("ascii"))
            yield directory
            _require(os.path.samestat(os.fstat(directory), os.stat(journal, follow_symlinks=False)))
            _require(os.path.samestat(os.fstat(lock.fileno()),
                                      os.stat("executor.lock", dir_fd=directory, follow_symlinks=False)))
    finally:
        os.close(directory)


def journal_members(directory: int) -> dict[str, str]:
    files = {}
    for name in os.listdir(directory):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
            _private(stream.fileno(), 0o600)
            _require(os.fstat(stream.fileno()).st_size <= 65536)
            files[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return files


def _snapshot(directory: int, run_digest: str) -> str:
    files = journal_members(directory)
    return "sha256:" + hashlib.sha256(canonicalize_jcs({"run": run_digest, "files": files})).hexdigest()


def checkpoint_digest(journal: Path, run_digest: str) -> str:
    """For independent enrollment only. Never derive the expected value at admission."""
    with _exclusive(journal, run_digest) as directory:
        return _snapshot(directory, run_digest)


def is_fresh(directory: int) -> bool:
    return os.listdir(directory) == ["executor.lock"]


def has_only_runner_entries(directory: int, run_digest: str) -> bool:
    prefix = run_digest.removeprefix("sha256:")
    stages = ("collect", "collected", "sealed", "publish", "ack", "complete", "inventory")
    return set(os.listdir(directory)) <= {"executor.lock", *(f"{prefix}.{s}.json" for s in stages)}


@contextmanager
def durable_ledger(ledger: Path, journal_fd: int):
    """Keep closure entries outside the journal and sync even an idempotent retry."""
    info = os.fstat(journal_fd)
    fd = open_dir_nofollow(ledger, protected_ids={(info.st_dev, info.st_ino): "journal"})
    try:
        _private(fd, 0o700)
        yield
        _require(os.path.samestat(os.fstat(fd), os.stat(ledger, follow_symlinks=False)))
        os.fsync(fd)
    finally:
        os.close(fd)
