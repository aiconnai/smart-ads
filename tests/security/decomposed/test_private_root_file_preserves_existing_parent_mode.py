from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TextIO

from tooling.governance.private_output import write_private_text


def test_private_root_file_preserves_existing_parent_mode(tmp_path: Path) -> None:
    os.chmod(tmp_path, 0o755)
    target = tmp_path / "leads_raw.csv"

    def _render(handle: TextIO) -> None:
        handle.write("id\n1\n")

    written = write_private_text(target, _render, private_parent=False)
    assert written == target
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text(encoding="utf-8") == "id\n1\n"
