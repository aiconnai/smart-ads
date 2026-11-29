from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

import pytest

from tests.security.decomposed.write_test_csv import write_test_csv
from tests.security.decomposed.write_test_html import write_test_html
from tests.security.decomposed.write_test_json import write_test_json
from tooling.governance.private_output import UnsafeOutputPathError, ensure_private_directory


@pytest.mark.parametrize(
    ("suffix", "writer"),
    [
        ("csv", write_test_csv),
        ("json", write_test_json),
        ("html", write_test_html),
    ],
)
def test_sensitive_writers_reject_symlink_file_targets(
    tmp_path: Path,
    suffix: str,
    writer: Callable[[Path], Path],
) -> None:
    output_dir = tmp_path / "annex"
    dir_fd = ensure_private_directory(output_dir)
    os.close(dir_fd)

    target = tmp_path / f"outside.{suffix}"
    target.write_text("sentinel", encoding="utf-8")
    symlink_path = output_dir / f"leak.{suffix}"
    symlink_path.symlink_to(target)

    with pytest.raises(UnsafeOutputPathError):
        writer(symlink_path)

    assert symlink_path.is_symlink()
    assert target.read_text(encoding="utf-8") == "sentinel"
