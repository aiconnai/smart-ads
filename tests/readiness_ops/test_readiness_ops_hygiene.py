"""AST hygiene, packaging isolation, and non-production checks for ``tools/readiness_ops``."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "tools" / "readiness_ops"
FILES = sorted(PACKAGE.rglob("*.py"))
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49
ALLOWED_TOP_LEVEL = frozenset(
    {
        "__future__",
        "argparse",
        "collections",
        "dataclasses",
        "datetime",
        "decimal",
        "hashlib",
        "hmac",
        "http",
        "math",
        "pathlib",
        "re",
        "sys",
        "threading",
        "time",
        "typing",
        "urllib",
        "smart_ads",
        "tools",
    }
)
ALLOWED_TOOLS_PREFIXES = (
    "tools.readiness_ops.",
    "tools.d4_runtime.",
    "tools.governance.",
    "tools.provider_runtime.",
)
EXACT_TOOLS_MODULES = frozenset({"tools.readiness_ops"})
FORBIDDEN_TIME_ATTRS = frozenset(
    {"now", "utcnow", "today", "fromtimestamp", "utcfromtimestamp", "astimezone", "time", "time_ns", "gmtime", "localtime"}
)


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_readiness_ops_modules_are_discovered() -> None:
    assert {
        "__init__.py",
        "authenticated_clock.py",
        "cert7b_cli.py",
        "cert7b_external_verify.py",
        "cert7b_run_lineage.py",
        "clock_issuer.py",
        "live_certification_db.py",
        "live_certification_service.py",
        "meta_reference_harness.py",
        "meta_transport_adapter.py",
        "pipeboard_transport.py",
        "verified_d4_admin.py",
    } <= {p.name for p in FILES}
    assert (PACKAGE / "sql" / "001_live_certification_head.sql").is_file()


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_readiness_ops_size_limits_and_no_asserts(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert len(source.splitlines()) <= MAX_FILE_LINES
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            assert length <= MAX_FUNCTION_LINES, f"{path.name}:{node.lineno} {node.name} has {length} lines"
        assert not isinstance(node, ast.Assert), f"{path.name}:{node.lineno} assert in readiness_ops code"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_readiness_ops_modules_labelled_non_production(path: Path) -> None:
    doc = ast.get_docstring(_tree(path)) or ""
    assert "NON-PRODUCTION" in doc, f"{path.name} must state NON-PRODUCTION"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_readiness_ops_isolation_rules(path: Path) -> None:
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
                assert module in EXACT_TOOLS_MODULES or module.startswith(ALLOWED_TOOLS_PREFIXES), (
                    f"{path.name}: forbidden tools import {module!r}"
                )
        if isinstance(node, ast.Attribute):
            assert node.attr not in FORBIDDEN_TIME_ATTRS, f"{path.name}: ambient clock .{node.attr}"
        if isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__", "open"}, (
                f"{path.name}: forbidden builtin {node.id}"
            )
        if isinstance(node, ast.Attribute) and node.attr == "environ":
            raise AssertionError(f"{path.name}: os.environ read forbidden")


def test_wheel_sources_never_import_readiness_ops() -> None:
    for path in sorted((ROOT / "src" / "smart_ads").rglob("*.py")):
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] != "tools", path
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] != "tools", path


def test_readiness_ops_readme_is_vendor_neutral_and_non_production() -> None:
    readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    assert "NON-PRODUCTION" in readme
    assert "effect_authorized: false" in readme
    lower = readme.lower()
    for bad in ("password=", "secret=", "token=", "neon", "fly.io", "supabase", "aws"):
        assert bad not in lower
