"""AST hygiene, packaging isolation, schema-drift, and runbook checks for ``tools/runtime_ops``."""
from __future__ import annotations

import ast
from pathlib import Path
import re

import pytest

from tools.d4_runtime.registers import ROW_COLUMNS as D4_ROW_COLUMNS
from tools.provider_runtime.backends import (
    _EXPECTED_PG_CONSUMPTION_COLS,
    _EXPECTED_PG_MIGRATIONS_COLS,
    _EXPECTED_PG_QUARANTINED_NONCE_COLS,
    _EXPECTED_PG_QUARANTINE_COLS,
    _EXPECTED_PG_RESERVATION_COLS,
)
from tools.runtime_ops.ledger_events import _EXPECTED_COLS as _EXPECTED_LEDGER_EVENT_COLS
from tools.runtime_ops.table_digest import _RUNTIME_TABLE_SPECS

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "runtime_ops"
FILES = sorted(PACKAGE.rglob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {"__future__", "collections", "dataclasses", "hashlib", "pathlib", "typing", "smart_ads", "tools"}
)
FORBIDDEN_TIME_ATTRS = frozenset({"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone"})


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_runtime_ops_modules_are_discovered() -> None:
    assert {
        "__init__.py",
        "external_anchor.py",
        "ledger_events.py",
        "observability.py",
        "restore_verify.py",
        "table_digest.py",
    } <= {p.name for p in FILES}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_size_limits_and_no_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in runtime_ops code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_modules_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state NON-PRODUCTION"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_runtime_ops_isolation_rules(path: Path) -> None:
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            pairs = [(alias.name.split(".")[0], alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import forbidden"
            mod = node.module or ""
            top = mod.split(".")[0]
            if mod == "tools":
                pairs = [(top, f"tools.{alias.name}") for alias in node.names]
            else:
                pairs = [(top, mod)]
        else:
            pairs = []
        for top, module in pairs:
            assert top in ALLOWED_TOP_LEVEL, f"{path.name}: import {module!r} not allowlisted"
            if top == "tools":
                assert module == "tools.runtime_ops" or module.startswith("tools.runtime_ops."), (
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


def test_runtime_table_specs_match_authoritative_schemas() -> None:
    d4_specs = _RUNTIME_TABLE_SPECS["d4"]
    assert len(d4_specs) == 1 and d4_specs[0][0] == "installation"
    assert d4_specs[0][2] == D4_ROW_COLUMNS

    prov_by_table = {name: cols for name, _, cols in _RUNTIME_TABLE_SPECS["provider"]}
    assert set(prov_by_table) == {
        "consumption",
        "quarantined_nonce",
        "reservation",
        "reservation_schema_migrations",
        "restoration_quarantine",
    }
    assert prov_by_table["consumption"] == tuple(c[0] for c in _EXPECTED_PG_CONSUMPTION_COLS)
    assert prov_by_table["quarantined_nonce"] == tuple(c[0] for c in _EXPECTED_PG_QUARANTINED_NONCE_COLS)
    assert prov_by_table["reservation"] == tuple(c[0] for c in _EXPECTED_PG_RESERVATION_COLS)
    assert prov_by_table["reservation_schema_migrations"] == tuple(c[0] for c in _EXPECTED_PG_MIGRATIONS_COLS)
    assert prov_by_table["restoration_quarantine"] == tuple(c[0] for c in _EXPECTED_PG_QUARANTINE_COLS)

    catalog_sql_cols = _extract_sql_table_columns(ROOT / "tools" / "catalog_runtime" / "sql")
    cat_by_table = {name: cols for name, _, cols in _RUNTIME_TABLE_SPECS["catalog"]}
    assert set(cat_by_table) == set(catalog_sql_cols)
    for tname, cols in cat_by_table.items():
        assert cols == catalog_sql_cols[tname], f"column drift in catalog.{tname}"

    ops_sql_cols = _extract_sql_table_columns(PACKAGE / "sql")
    assert set(ops_sql_cols) == {"ledger_event"}
    assert ops_sql_cols["ledger_event"] == tuple(c[0] for c in _EXPECTED_LEDGER_EVENT_COLS), (
        "column drift in runtime_ops.ledger_event"
    )


def test_wheel_sources_never_import_runtime_ops() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        assert "runtime_ops" not in path.read_text(encoding="utf-8"), path


def test_exit_and_restore_runbook_is_vendor_neutral_and_complete() -> None:
    runbook = (PACKAGE / "EXIT-AND-RESTORE-RUNBOOK.md").read_text(encoding="utf-8")
    for required in (
        "NON-PRODUCTION",
        "effect_authorized: false",
        "R-01",
        "R-04",
        "R-05",
        "R-06",
        "R-07",
        "A-19",
        "ledger_event",
        "pg_dump",
        "pg_restore",
        "TARGET_ADMIN_DSN",
        "LOGIN",
        "--single-transaction",
    ):
        assert required in runbook
    assert "-d postgres" not in runbook
    lower = runbook.lower()
    for vendor in ("neon", "fly.io", "supabase", "aws", "cloudflare", "password=", "secret="):
        assert vendor not in lower


def test_runtime_ops_sql_migrations_are_plain_portable_sql() -> None:
    sql_files = sorted(p for p in (PACKAGE / "sql").iterdir() if p.is_file())
    assert [p.name for p in sql_files] == ["001_ledger_event.sql"]
    for path in sql_files:
        raw = path.read_text(encoding="utf-8")
        upper = raw.upper()
        assert "CREATE EXTENSION" not in upper
        assert "?" not in raw
        for bad_clock in (
            "NOW()", "NOW (", "CLOCK_TIMESTAMP", "CURRENT_TIMESTAMP", "CURRENT_DATE",
            "CURRENT_TIME", "LOCALTIMESTAMP", "LOCALTIME", "TRANSACTION_TIMESTAMP",
            "STATEMENT_TIMESTAMP", "TIMEOFDAY",
        ):
            assert bad_clock not in upper, f"{path.name}: forbidden ambient clock {bad_clock}"
        blocks = re.split(r"(?i)CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+", raw)[1:]
        assert blocks
        for block in blocks:
            header = re.split(r"(?i)\bAS\s+\$\$", block, maxsplit=1)[0]
            assert "SECURITY INVOKER" in header
            assert "SET search_path = pg_catalog, pg_temp" in header
        for vendor in ("neon", "supabase", "fly.io", "pg_cron"):
            assert vendor not in raw.lower()
