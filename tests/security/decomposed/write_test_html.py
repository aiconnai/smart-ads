from __future__ import annotations

from pathlib import Path

from tooling.governance.private_output import write_private_html


def write_test_html(path: Path) -> Path:
    """Write a synthetic private HTML fixture atomically."""
    return write_private_html(path, "<!doctype html><title>Private</title>")
