from __future__ import annotations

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
