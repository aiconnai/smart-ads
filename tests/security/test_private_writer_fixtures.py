from __future__ import annotations

import csv
import json
import stat
from pathlib import Path

from tests.security.decomposed.write_test_csv import write_test_csv
from tests.security.decomposed.write_test_html import write_test_html
from tests.security.decomposed.write_test_json import write_test_json


def test_private_writer_fixtures_write_utf8_and_private_modes(tmp_path: Path) -> None:
    out_dir = tmp_path / "annex"
    csv_path, json_path, html_path = out_dir / "f.csv", out_dir / "f.json", out_dir / "f.html"
    write_test_csv(csv_path)
    write_test_json(json_path)
    write_test_html(html_path)
    assert stat.S_IMODE(out_dir.stat().st_mode) == 0o700
    for target in (csv_path, json_path, html_path):
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        assert list(csv.DictReader(handle)) == [{"classification": "private"}]
    assert json.loads(json_path.read_text(encoding="utf-8")) == {"classification": "private"}
    assert "Private" in html_path.read_text(encoding="utf-8")
