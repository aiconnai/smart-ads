from __future__ import annotations

import os
import stat
from pathlib import Path

from tests.security.decomposed.write_test_csv import write_test_csv
from tests.security.decomposed.write_test_html import write_test_html
from tests.security.decomposed.write_test_json import write_test_json


def test_sensitive_writers_enforce_private_modes_under_permissive_umask(tmp_path: Path) -> None:
    out_dir = tmp_path / "annex"
    csv_path = out_dir / "leads.csv"
    json_path = out_dir / "leads.json"
    html_path = out_dir / "leads.html"

    previous_umask = os.umask(0)
    try:
        write_test_csv(csv_path)
        write_test_json(json_path)
        write_test_html(html_path)
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(out_dir.stat().st_mode) == 0o700
    for target in (csv_path, json_path, html_path):
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
