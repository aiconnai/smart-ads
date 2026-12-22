"""Private copies for the synthetic drill only. Never connect to the source on restore."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess

from tests.runtime_ops import test_pg18_restore_and_exit_drills as pg


@dataclass(frozen=True)
class Anchor:
    checkpoint: str
    members: tuple[tuple[str, bytes], ...]


def _members(root):
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("invalid member")
        if path.is_file():
            entries.append((str(path.relative_to(root)), sha256(path.read_bytes()).digest()))
    return tuple(entries)


def _invoke(command, data=None):
    try:
        result = subprocess.run(command, input=data, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        raise ValueError("disposable database transfer failed") from None
    if result.returncode:
        raise ValueError("disposable database transfer failed")
    return result.stdout


def backup(source, archive, specs, checkpoint):
    archive.mkdir(mode=0o700)
    shutil.copytree(source, archive / "volume", symlinks=True)
    if specs:
        dump, _ = pg._require_pg18_clis()
        payload = _invoke([dump, "--format=custom", "--strict-names", "--no-owner", "--no-privileges",
                           *(f"--schema={s.schema}" for s in specs), f"--dbname={specs[0].target}"])
        if not payload:
            raise ValueError("empty dump")
        (archive / "database.dump").write_bytes(payload)
    anchor = Anchor(checkpoint, _members(archive))
    if _members(source) != _members(archive / "volume"):
        raise ValueError("unstable source")
    return anchor


def restore(archive: Path, target: Path, specs, anchor: Anchor, trusted: Anchor):
    if anchor != trusted:
        raise ValueError("stale backup")
    staging = target.parent / (target.name + "-staging")
    shutil.copytree(archive, staging, symlinks=True)
    if _members(staging) != anchor.members:
        raise ValueError("inconsistent copy")
    if specs:
        _, restore_tool = pg._require_pg18_clis()
        _invoke([restore_tool, "--format=custom", "--single-transaction", "--exit-on-error",
                 "--no-owner", "--no-privileges", f"--dbname={specs[0].target}"],
                (staging / "database.dump").read_bytes())
    (staging / "volume").rename(target)
