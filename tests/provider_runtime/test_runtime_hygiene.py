"""AST hygiene for ``tools/provider_runtime``: repo limits, isolation rules, non-production labelling."""
from __future__ import annotations

import ast
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "provider_runtime"
FILES = sorted(PACKAGE.glob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {"__future__", "collections", "contextlib", "dataclasses", "fcntl", "hashlib", "json", "os",
     "pathlib", "sqlite3", "typing", "smart_ads", "tools"}
)
FORBIDDEN_OS_ATTRS = frozenset(
    {"environ", "getenv", "putenv", "system", "popen", "fork", "execv", "execve", "spawnv", "kill", "urandom"}
)
FORBIDDEN_TIME_ATTRS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone"})


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_package_files_are_discovered() -> None:
    names = {p.name for p in FILES}
    assert {"__init__.py", "backends.py", "executor.py", "ports.py", "quarantine.py",
            "reservation_ledger.py", "reservation_rows.py", "reservation_service.py", "revalidation.py",
            "sealing.py", "sqlite_ddl.py", "tx_events.py"} <= names


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_repo_size_limits_and_no_assert_statements(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in production code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_modules_are_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state it is non-production"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_isolation_no_network_env_shell_clock_or_local_adapter_fallback(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            tops = [alias.name.split(".")[0] for alias in node.names]
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import forbidden"
            tops, modules = [(node.module or "").split(".")[0]], [node.module or ""]
        else:
            tops, modules = [], []
        for top, module in zip(tops, modules):
            assert top in ALLOWED_TOP_LEVEL, f"{path.name}: import {module!r} is outside the allowed set"
            assert not module.startswith("tools.governance"), f"{path.name}: local runtime fallback import"
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os":
                assert node.attr not in FORBIDDEN_OS_ATTRS, f"{path.name}: os.{node.attr}"
            assert node.attr not in FORBIDDEN_TIME_ATTRS, f"{path.name}: ambient clock .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, (
                f"{path.name}: forbidden builtin {node.id}"
            )


def test_wheel_sources_never_import_the_runtime_package() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        assert "provider_runtime" not in path.read_text(encoding="utf-8"), path


def test_pg_sql_migrations_are_plain_portable_sql() -> None:
    from tools.provider_runtime.backends import PG_MIGRATIONS, SQL_DIR, read_pg_migration_sql  # noqa: PLC0415

    on_disk = {p.name for p in SQL_DIR.iterdir() if p.is_file()}
    declared = {fname for _, fname in PG_MIGRATIONS}
    assert on_disk == declared
    for fname in declared:
        raw = read_pg_migration_sql(fname)
        upper = raw.upper()
        assert "CREATE EXTENSION" not in upper
        for bad_clock in (
            "NOW()", "NOW (", "CLOCK_TIMESTAMP", "CURRENT_TIMESTAMP", "CURRENT_DATE",
            "CURRENT_TIME", "LOCALTIMESTAMP", "LOCALTIME", "TRANSACTION_TIMESTAMP",
            "STATEMENT_TIMESTAMP", "TIMEOFDAY",
        ):
            assert bad_clock not in upper, f"{fname}: forbidden ambient clock {bad_clock}"
        assert "?" not in raw
        blocks = re.split(r"(?i)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+", raw)[1:]
        assert blocks or fname != "001_initial_reservation_ledger.sql"
        for block in blocks:
            header = re.split(r"(?i)\bAS\s+\$\$", block, maxsplit=1)[0]
            assert "SECURITY INVOKER" in header
            assert "SET search_path = pg_catalog, pg_temp" in header
        for vendor in ("neon", "supabase", "fly.io", "pg_cron"):
            assert vendor not in raw.lower()
