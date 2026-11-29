from __future__ import annotations

from pathlib import Path

from tooling.governance.private_output import write_private_csv


def write_test_csv(path: Path) -> Path:
    """Write a synthetic private CSV fixture atomically."""
    return write_private_csv(path, [{"classification": "private"}])
