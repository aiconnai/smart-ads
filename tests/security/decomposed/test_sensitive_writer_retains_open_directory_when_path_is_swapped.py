from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import TextIO

from tooling.governance.private_output import write_private_text


def test_sensitive_writer_retains_open_directory_when_path_is_swapped(tmp_path: Path) -> None:
    output_dir = tmp_path / "annex"
    retained_dir = tmp_path / "retained"
    attacker_dir = tmp_path / "attacker"
    attacker_dir.mkdir()

    def _render(handle: TextIO) -> None:
        output_dir.rename(retained_dir)
        output_dir.symlink_to(attacker_dir, target_is_directory=True)
        json.dump({"classification": "private"}, handle)

    write_private_text(output_dir / "rows.json", _render)

    retained_file = retained_dir / "rows.json"
    assert retained_file.exists()
    assert stat.S_IMODE(retained_file.stat().st_mode) == 0o600
    assert json.loads(retained_file.read_text(encoding="utf-8")) == {"classification": "private"}
    assert not (attacker_dir / "rows.json").exists()
