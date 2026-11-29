from __future__ import annotations

from pathlib import Path

from tooling.governance.private_output import normalize_private_output_path


def test_private_output_normalization_does_not_exempt_arbitrary_root_paths() -> None:
    arbitrary = Path("/evil/out.json")
    normalized = normalize_private_output_path(arbitrary)
    assert normalized == Path("/evil/out.json")
    assert normalized.is_absolute()
    assert str(normalized).startswith("/")

    collapsed = normalize_private_output_path(Path("/evil//nested/./out.json"))
    assert collapsed == Path("/evil/nested/out.json")
    assert str(collapsed).startswith("/")

    relative = normalize_private_output_path(Path("annex/./out.json"))
    assert relative == Path("annex/out.json")
    assert not relative.is_absolute()
