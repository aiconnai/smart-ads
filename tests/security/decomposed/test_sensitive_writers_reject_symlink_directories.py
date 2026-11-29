from __future__ import annotations

import os
from pathlib import Path

import pytest

from tooling.governance.private_output import (
    UnsafeOutputPathError,
    ensure_private_directory,
    write_private_json,
)


def test_sensitive_writers_reject_symlink_directories(tmp_path: Path) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    symlink_dir = tmp_path / "symlink_dir"
    symlink_dir.symlink_to(target_dir, target_is_directory=True)

    with pytest.raises(UnsafeOutputPathError):
        write_private_json(symlink_dir / "rows.json", {"classification": "private"})

    assert not (target_dir / "rows.json").exists()

    # A nested symlink target makes the lexical parent (tmp_path) differ from the
    # on-disk parent (tmp_path / "outer"), so a collapsed 'link/..' lands somewhere
    # observable instead of coinciding with the real resolution.
    nested_target = tmp_path / "outer" / "inner"
    nested_target.mkdir(parents=True)
    nested_link = tmp_path / "nested_link"
    nested_link.symlink_to(nested_target, target_is_directory=True)

    with pytest.raises(UnsafeOutputPathError):
        write_private_json(nested_link / ".." / "escaped.json", {"classification": "private"})
    with pytest.raises(UnsafeOutputPathError):
        ensure_private_directory(nested_link / ".." / "escaped_dir")

    for parent in (tmp_path, tmp_path / "outer", nested_target):
        assert not (parent / "escaped.json").exists()
        assert not (parent / "escaped_dir").exists()


def test_multi_level_parent_traversal_does_not_create_orphans_and_enforces_mode(
    tmp_path: Path,
) -> None:
    with pytest.raises(UnsafeOutputPathError):
        write_private_json(
            tmp_path / "missing_a" / "missing_b" / ".." / ".." / "out.json",
            {"classification": "private"},
        )
    assert not (tmp_path / "missing_a").exists()

    dir_0755 = tmp_path / "dir_0755"
    sub = dir_0755 / "sub"
    sub.mkdir(parents=True)
    os.chmod(dir_0755, 0o755)
    written = write_private_json(sub / ".." / "out.json", {"classification": "private"}, private_parent=True)
    assert written == dir_0755 / "sub" / ".." / "out.json"
    assert (dir_0755 / "out.json").exists()
    assert (os.stat(dir_0755).st_mode & 0o777) == 0o700
