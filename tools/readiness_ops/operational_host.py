"""Read-only single-writer contract for a future 7B host. No live composition."""
from __future__ import annotations

import fcntl
import hashlib
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import canonicalize_jcs
from tools.governance.decomposition_fs import open_dir_nofollow
from tools.readiness_ops import ceremony
from tools.readiness_ops.certification_runner import CertificationRunner


@dataclass(frozen=True, slots=True)
class HostContract:
    journal: Path
    run_digest: str
    checkpoint_digest: str
    candidate_target: str
    reference_target: str
    persistent: bool = False
    fenced: bool = False
    supervised: bool = False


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


def _snapshot(directory: int, run_digest: str) -> str:
    files = {}
    for name in os.listdir(directory):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
            _private(stream.fileno(), 0o600)
            _require(os.fstat(stream.fileno()).st_size <= 65536)
            files[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return "sha256:" + hashlib.sha256(canonicalize_jcs({"run": run_digest, "files": files})).hexdigest()


def checkpoint_digest(journal: Path, run_digest: str) -> str:
    """For independent enrollment only. Never derive the expected value at admission."""
    with _exclusive(journal, run_digest) as directory:
        return _snapshot(directory, run_digest)


def assess(config: HostContract, evidence: dict, pins: dict, *, at: str, uncertainty_ms: int) -> dict:
    """Diagnose a fresh start only. Previous intent always requires separate recovery."""
    result = {"scope": "operational_contract", "status": "BLOCKED", "effect_authorized": False,
              "journal_state": "not_evaluated"}
    try:
        _require(type(config) is HostContract)
        _require(config.persistent is True and config.fenced is True and config.supervised is True)
        inventory = ceremony.assess(evidence, pins, at=at, uncertainty_ms=uncertainty_ms)
        _require(inventory["status"] == "PASS" and inventory["effect_authorized"] is False)
        for side, target in (("candidate", config.candidate_target), ("reference", config.reference_target)):
            auth = AuthorizationReceipt.from_dict(evidence[side], require_signed=True)
            _require(auth.subject.provider_target_ref == target)
            _require(auth.migration_run_context_locator.content_digest == config.run_digest)
        runner = CertificationRunner(config.journal, config.run_digest)
        with _exclusive(config.journal, config.run_digest) as directory:
            result["journal_state"] = runner.status().status
            _require(result["journal_state"] == "new" and os.listdir(directory) == ["executor.lock"])
            _require(_snapshot(directory, config.run_digest) == config.checkpoint_digest)
        return dict(result, status="PASS", evidence_digest=inventory["evidence_digest"],
                    pins_digest=inventory["pins_digest"])
    except Exception:
        return result
