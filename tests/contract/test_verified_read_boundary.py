"""Only seam parity needs the public MCP handler types to compare projections."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from smart_ads.application import load_verified_snapshot_rows, mcp_read_handler, verified_read

_APPLICATION = Path(__file__).resolve().parents[2] / "src" / "smart_ads" / "application"


def test_public_snapshot_loader_is_reexported_without_a_second_implementation() -> None:
    assert load_verified_snapshot_rows is mcp_read_handler.load_verified_snapshot_rows
    assert load_verified_snapshot_rows is verified_read.load_verified_snapshot_rows


@pytest.mark.parametrize("module", ("conductor", "duckdb_execution", "seam_parity", "verified_read"))
def test_verified_reads_do_not_depend_on_mcp_verification_internals(module: str) -> None:
    path = _APPLICATION / f"{module}.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):  # Include local imports inside functions.
        if not isinstance(node, (ast.ImportFrom, ast.Import)):
            continue
        source = (node.module or "") if isinstance(node, ast.ImportFrom) else ""
        for alias in node.names:
            imported = f"{source}.{alias.name}".strip(".")
            parts = imported.split(".")
            if "mcp_read_handler" in parts:
                assert module == "seam_parity" and alias.name in {"McpVerifiedReadIndex", "VerifiedStoreMcpReadHandler"}, imported
            if module != "seam_parity":
                assert "transports" not in parts, imported
            if "verified_read" in parts:
                assert not alias.name.startswith("_"), imported
