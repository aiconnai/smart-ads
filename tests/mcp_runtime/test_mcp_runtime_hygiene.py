"""AST hygiene, packaging isolation, SQL portability, and Containerfile checks for ``tools/mcp_runtime``."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys

import pytest

from tools.mcp_runtime.pointer_verify import (
    _EXPECTED_HISTORY_COLS,
    _EXPECTED_POINTER_COLS,
)

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "mcp_runtime"
FILES = sorted(PACKAGE.rglob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {
        "__future__",
        "collections",
        "dataclasses",
        "functools",
        "gzip",
        "hashlib",
        "http",
        "io",
        "math",
        "pathlib",
        "re",
        "sqlite3",
        "sys",
        "tarfile",
        "threading",
        "time",
        "typing",
        "urllib",
        "smart_ads",
        "tools",
    }
)
FORBIDDEN_TIME_ATTRS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone"})


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_mcp_runtime_modules_are_discovered() -> None:
    assert {
        "__init__.py",
        "__main__.py",
        "atomic_swap.py",
        "oci_layout.py",
        "pointer_verify.py",
        "remote_object_store.py",
        "served_pointer.py",
        "server.py",
    } <= {p.name for p in FILES}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_size_limits_and_no_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in mcp_runtime code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_modules_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state NON-PRODUCTION"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_mcp_runtime_isolation_rules(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            pairs = [(alias.name.split(".")[0], alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import forbidden"
            mod = node.module or ""
            top = mod.split(".")[0]
            pairs = [(top, f"tools.{alias.name}") for alias in node.names] if mod == "tools" else [(top, mod)]
        else:
            pairs = []
        for top, module in pairs:
            assert top in ALLOWED_TOP_LEVEL, f"{path.name}: import {module!r} not allowlisted"
            if top == "tools":
                assert module == "tools.mcp_runtime" or module.startswith("tools.mcp_runtime."), (
                    f"{path.name}: forbidden tools import {module!r}"
                )
        if isinstance(node, ast.Attribute):
            assert node.attr not in FORBIDDEN_TIME_ATTRS, f"{path.name}: ambient clock .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, (
                f"{path.name}: forbidden builtin {node.id}"
            )


def _extract_sql_table_columns(sql_dir: Path) -> dict[str, tuple[str, ...]]:
    tables: dict[str, tuple[str, ...]] = {}
    for sql_file in sorted(sql_dir.glob("*.sql")):
        text = sql_file.read_text(encoding="utf-8")
        for match in re.finditer(r"CREATE TABLE(?:\s+IF NOT EXISTS)?\s+([a-z_][a-z0-9_]*)\s*\((.*?)\);", text, re.S):
            tname, body = match.group(1), match.group(2)
            cols: list[str] = []
            depth = 0
            for raw_line in body.splitlines():
                line = raw_line.strip().rstrip(",")
                if depth == 0 and line and not line.upper().startswith(("PRIMARY ", "UNIQUE ", "CHECK ", "FOREIGN ", "CONSTRAINT ")):
                    cols.append(line.split()[0])
                depth += raw_line.count("(") - raw_line.count(")")
            tables[tname] = tuple(cols)
    return tables


def test_mcp_runtime_sql_columns_match_verifier() -> None:
    sql_cols = _extract_sql_table_columns(PACKAGE / "sql")
    assert set(sql_cols) == {"served_snapshot_pointer", "served_snapshot_history"}
    assert sql_cols["served_snapshot_pointer"] == tuple(c[0] for c in _EXPECTED_POINTER_COLS)
    assert sql_cols["served_snapshot_history"] == tuple(c[0] for c in _EXPECTED_HISTORY_COLS)


def test_mcp_runtime_sql_migrations_are_plain_portable_sql() -> None:
    sql_files = sorted(p for p in (PACKAGE / "sql").iterdir() if p.is_file())
    assert [p.name for p in sql_files] == ["001_served_snapshot_pointer.sql"]
    raw = sql_files[0].read_text(encoding="utf-8")
    upper = raw.upper()
    assert "CREATE EXTENSION" not in upper
    assert "?" not in raw
    for bad_clock in (
        "NOW()", "NOW (", "CLOCK_TIMESTAMP", "CURRENT_TIMESTAMP", "CURRENT_DATE",
        "CURRENT_TIME", "LOCALTIMESTAMP", "LOCALTIME", "TRANSACTION_TIMESTAMP",
        "STATEMENT_TIMESTAMP", "TIMEOFDAY",
    ):
        assert bad_clock not in upper
    blocks = re.split(r"(?i)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+", raw)[1:]
    assert blocks
    for block in blocks:
        header = re.split(r"(?i)\bAS\s+\$\$", block, maxsplit=1)[0]
        assert "SECURITY INVOKER" in header
        assert "SET search_path = pg_catalog, pg_temp" in header
    for vendor in ("neon", "supabase", "fly.io", "pg_cron"):
        assert vendor not in raw.lower()


def test_wheel_sources_never_import_mcp_runtime() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        tree = _tree(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "tools.mcp_runtime" not in alias.name, path
                    assert alias.name.split(".")[0] != "tools", path
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert "tools.mcp_runtime" not in node.module, path
                assert node.module.split(".")[0] != "tools", path


def test_containerfile_and_readme_are_vendor_neutral_and_non_root() -> None:
    cf = (PACKAGE / "Containerfile").read_text(encoding="utf-8")
    assert "USER 65532:65532" in cf
    assert "COPY --chown=0:0" in cf
    assert "chmod -R go-w /app/tools/mcp_runtime" in cf
    assert 'smart_ads.effect_authorized="false"' in cf
    assert 'smart_ads.runtime_mode="mcp_runtime_non_production"' in cf
    assert "NON-PRODUCTION" in cf
    assert 'ENTRYPOINT ["python3", "-I", "/app/tools/mcp_runtime/__main__.py"]' in cf
    readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    assert "NON-PRODUCTION" in readme
    assert "effect_authorized: false" in readme
    for text in (cf.lower(), readme.lower()):
        for vendor in ("neon", "fly.io", "supabase", "aws", "cloudflare", "password=", "secret="):
            assert vendor not in text


def test_unconfigured_entrypoint_fails_closed_under_isolated_python() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", str(PACKAGE / "__main__.py")],
        cwd=str(ROOT),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 2
    assert '"effect_authorized":false' in proc.stderr
    assert '"status":"unconfigured"' in proc.stderr
