"""AST hygiene, packaging isolation, and runbook checks for ``tools/runtime_ops``."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "runtime_ops"
FILES = sorted(PACKAGE.glob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {"__future__", "collections", "dataclasses", "hashlib", "typing", "smart_ads", "tools"}
)
FORBIDDEN_TIME_ATTRS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone"})


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_runtime_ops_modules_are_discovered() -> None:
    assert {"__init__.py", "table_digest.py", "restore_verify.py"} <= {p.name for p in FILES}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_size_limits_and_no_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in production code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_modules_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state NON-PRODUCTION"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_isolation_rules(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            tops = [alias.name.split(".")[0] for alias in node.names]
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            tops, modules = [(node.module or "").split(".")[0]], [node.module or ""]
        else:
            tops, modules = [], []
        for top, module in zip(tops, modules):
            assert top in ALLOWED_TOP_LEVEL, f"{path.name}: import {module!r} not allowlisted"
            assert not module.startswith("tools.governance"), f"{path.name}: forbidden governance import"
        if isinstance(node, ast.Attribute):
            assert node.attr not in FORBIDDEN_TIME_ATTRS, f"{path.name}: ambient clock .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, (
                f"{path.name}: forbidden builtin {node.id}"
            )


def test_wheel_sources_never_import_runtime_ops() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        assert "runtime_ops" not in path.read_text(encoding="utf-8"), path


def test_exit_and_restore_runbook_is_vendor_neutral_and_complete() -> None:
    runbook = (PACKAGE / "EXIT-AND-RESTORE-RUNBOOK.md").read_text(encoding="utf-8")
    for required in ("NON-PRODUCTION", "effect_authorized: false", "R-01", "R-06", "R-07", "pg_dump", "pg_restore"):
        assert required in runbook
    lower = runbook.lower()
    for vendor in ("neon", "fly.io", "supabase", "aws", "cloudflare", "password=", "secret="):
        assert vendor not in lower
