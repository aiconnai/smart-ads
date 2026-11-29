from __future__ import annotations

from pathlib import Path

from tooling.governance.private_output import write_private_json


def write_test_json(path: Path) -> Path:
    """Write a synthetic private JSON fixture atomically."""
    return write_private_json(path, {"classification": "private"})
