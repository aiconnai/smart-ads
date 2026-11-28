from __future__ import annotations

from pathlib import Path

import pytest

from tooling.governance.private_output import UnsafeOutputPathError, write_private_json


def test_sensitive_writers_reject_symlink_directories(tmp_path: Path) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    symlink_dir = tmp_path / "symlink_dir"
    symlink_dir.symlink_to(target_dir, target_is_directory=True)

    with pytest.raises(UnsafeOutputPathError):
        write_private_json(symlink_dir / "rows.json", {"classification": "private"})

    assert not (target_dir / "rows.json").exists()
