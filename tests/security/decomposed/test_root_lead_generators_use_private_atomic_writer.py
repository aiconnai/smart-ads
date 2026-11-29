from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _call_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                names.add(node.func.attr)
    return names


def _imported_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize(
    ("rel_path", "expected_call"),
    [
        ("tests/security/decomposed/write_test_csv.py", "write_private_csv"),
        ("tests/security/decomposed/write_test_json.py", "write_private_json"),
        ("tests/security/decomposed/write_test_html.py", "write_private_html"),
    ],
)
def test_fixture_helpers_use_private_atomic_writer(rel_path: str, expected_call: str) -> None:
    source = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=rel_path)
    calls = _call_names(tree)
    imports = _imported_roots(tree)
    assert expected_call in calls
    assert "write_text" not in calls
    assert "open" not in calls
    assert "src" not in imports
    assert "smart_ads" not in imports


def test_private_output_module_enforces_atomic_no_follow_and_zero_asserts() -> None:
    rel_path = "tooling/governance/private_output.py"
    source = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=rel_path)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    calls = _call_names(tree)
    imports = _imported_roots(tree)
    assert "replace" in calls
    assert "O_NOFOLLOW" in source
    assert "0o600" in source
    assert "0o700" in source
    assert "src" not in imports
    assert "smart_ads" not in imports


def test_codex_receipt_writer_uses_private_atomic_writer() -> None:
    rel_path = "tooling/governance/write_codex_receipt.py"
    source = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=rel_path)
    calls = _call_names(tree)
    imports = _imported_roots(tree)
    assert "write_private_text" in calls
    assert "write_text" not in calls
    assert "write_bytes" not in calls
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "open":
                raise AssertionError("builtin open() is forbidden in write_codex_receipt.py")
            if isinstance(node.func, ast.Attribute) and node.func.attr == "open":
                assert isinstance(node.func.value, ast.Name) and node.func.value.id == "os"
    assert "src" not in imports
    assert "smart_ads" not in imports
