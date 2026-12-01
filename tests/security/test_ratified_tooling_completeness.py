from __future__ import annotations

import ast
import json
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

from tests.contract.test_packaging_boundary import (
    EXPECTED_PACKAGED_MODULES,
    SDIST_ALLOWLIST_RE,
    WHEEL_ALLOWLIST_RE,
    scan_wheel_wide_ast_violations,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DISPOSITIONS_PATH = (
    REPO_ROOT
    / "docs"
    / "governance"
    / "decomposition"
    / "ratification"
    / "dispositions.ratified.json"
)
CODEX_GATE_PATH = REPO_ROOT / "tooling" / "governance" / "codex-gate.sh"
TOOLING_GOVERNANCE_DIR = REPO_ROOT / "tooling" / "governance"
TESTS_SECURITY_DIR = REPO_ROOT / "tests" / "security"
DECOMPOSED_TESTS_DIR = TESTS_SECURITY_DIR / "decomposed"
SRC_SMART_ADS_DIR = REPO_ROOT / "src" / "smart_ads"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

REQUIRED_EXTRA_TEST = "tests/security/test_private_writer_fixtures.py"
EXPECTED_RATIFIED_COUNT = 23
EXPECTED_NOMINAL_COUNT = 24
EXPECTED_CONTROL_PATH_COUNT = 13
EXPECTED_PACKAGED_MODULE_COUNT = 101
MAX_FILE_LINES = 800
MAX_FUNCTION_LINES = 49

RATIFIED_CODEX_GATE_ENTRYPOINTS = frozenset(
    {
        "tooling/governance/codex-gate.sh",
        "tooling/governance/build_codex_manifest.py",
        "tooling/governance/write_codex_receipt.py",
        "tooling/governance/build_trusted_policy.py",
        "tooling/governance/validate_codex_range.py",
        "tooling/governance/scan_codex_payload.py",
    }
)


def _load_ratified_tooling_paths() -> list[str]:
    payload = json.loads(DISPOSITIONS_PATH.read_text(encoding="utf-8"))
    entries = payload["entries"]
    distinct = {
        entry["target_path"]
        for entry in entries
        if entry.get("target_repository") == "aiconnai/smart-ads"
        and entry.get("target_layer") == "repository_tooling"
    }
    return sorted(distinct)


def _iter_python_files(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*.py")
        if "__pycache__" not in path.parts
    )


def _extract_control_paths(gate_source: str) -> list[str]:
    match = re.search(
        r"CONTROL_PATHS=\(\n(.*?)\n\)",
        gate_source,
        flags=re.DOTALL,
    )
    if match is None:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def _collect_ast_budget_violations(
    path: Path, *, forbid_assert: bool
) -> list[str]:
    rel = path.relative_to(REPO_ROOT).as_posix()
    source = path.read_text(encoding="utf-8")
    violations: list[str] = []
    line_count = len(source.splitlines())
    if line_count > MAX_FILE_LINES:
        violations.append(f"{rel}: {line_count} lines exceeds {MAX_FILE_LINES}")
    tree = ast.parse(source, filename=rel)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_line = node.end_lineno or node.lineno
            fn_lines = end_line - node.lineno + 1
            if fn_lines > MAX_FUNCTION_LINES:
                violations.append(
                    f"{rel}:{node.lineno} {node.name} has {fn_lines} lines (> {MAX_FUNCTION_LINES})"
                )
        elif forbid_assert and isinstance(node, ast.Assert):
            violations.append(f"{rel}:{node.lineno} contains forbidden assert")
    return violations


def _module_name_from_src_path(path: Path) -> str:
    rel_parts = path.relative_to(SRC_SMART_ADS_DIR).with_suffix("").parts
    if rel_parts == ("__init__",):
        return "smart_ads"
    if rel_parts[-1] == "__init__":
        return ".".join(("smart_ads", *rel_parts[:-1]))
    return ".".join(("smart_ads", *rel_parts))


def test_ratified_repository_tooling_completeness_1_to_1() -> None:
    distinct_paths = _load_ratified_tooling_paths()
    assert len(distinct_paths) == EXPECTED_RATIFIED_COUNT

    nominal_paths = sorted(set(distinct_paths) | {REQUIRED_EXTRA_TEST})
    assert len(nominal_paths) == EXPECTED_NOMINAL_COUNT

    for rel_path in nominal_paths:
        target = REPO_ROOT / rel_path
        assert not target.is_symlink(), f"Target must not be a symlink: {rel_path}"
        assert target.exists(), f"Missing ratified target: {rel_path}"
        assert stat.S_ISREG(target.lstat().st_mode), f"Not a regular file: {rel_path}"

    ratified_decomposed = {
        path for path in distinct_paths if path.startswith("tests/security/decomposed/")
    }
    disk_decomposed = {
        path.relative_to(REPO_ROOT).as_posix()
        for path in _iter_python_files(DECOMPOSED_TESTS_DIR)
    }
    assert disk_decomposed == ratified_decomposed

    syntax_check = subprocess.run(
        ["/bin/bash", "-n", str(CODEX_GATE_PATH)],
        cwd=str(REPO_ROOT),
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert syntax_check.returncode == 0, syntax_check.stderr


def test_tooling_and_security_python_ast_budgets_and_zero_asserts() -> None:
    assert sys.version_info >= (3, 12)

    tooling_files = _iter_python_files(TOOLING_GOVERNANCE_DIR)
    security_files = _iter_python_files(TESTS_SECURITY_DIR)
    assert tooling_files
    assert security_files

    violations: list[str] = []
    for path in tooling_files:
        violations.extend(_collect_ast_budget_violations(path, forbid_assert=True))
    for path in security_files:
        violations.extend(_collect_ast_budget_violations(path, forbid_assert=False))

    assert not violations, "\n".join(violations)


def test_codex_gate_control_paths_complete() -> None:
    gate_source = CODEX_GATE_PATH.read_text(encoding="utf-8")
    control_paths = _extract_control_paths(gate_source)

    codex_scan_paths = {
        path.relative_to(REPO_ROOT).as_posix()
        for path in _iter_python_files(TOOLING_GOVERNANCE_DIR / "codex_scan")
    }
    expected_controls = (
        codex_scan_paths
        | RATIFIED_CODEX_GATE_ENTRYPOINTS
        | {
            "tooling/governance/_codex_sys.py",
            "tooling/governance/private_output.py",
            "tooling/governance/codex-attestation.txt",
        }
    )

    assert len(expected_controls) == EXPECTED_CONTROL_PATH_COUNT
    assert len(control_paths) == EXPECTED_CONTROL_PATH_COUNT
    assert set(control_paths) == expected_controls

    for rel_path in control_paths:
        target = REPO_ROOT / rel_path
        assert not target.is_symlink(), f"Control path cannot be symlink: {rel_path}"
        assert target.is_file(), f"Missing control path: {rel_path}"

    safe_transport = TOOLING_GOVERNANCE_DIR / "safe_meta_read_transport.py"
    assert safe_transport.is_file()


def test_packaging_boundary_and_src_smart_ads_isolation() -> None:
    assert len(EXPECTED_PACKAGED_MODULES) == EXPECTED_PACKAGED_MODULE_COUNT

    src_files = _iter_python_files(SRC_SMART_ADS_DIR)
    discovered_modules = {_module_name_from_src_path(path) for path in src_files}
    assert discovered_modules == EXPECTED_PACKAGED_MODULES

    violations: list[str] = []
    for path in src_files:
        source = path.read_text(encoding="utf-8")
        violations.extend(scan_wheel_wide_ast_violations(source, filename=str(path)))
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in {"tooling", "tests"}:
                        violations.append(f"{path}:{node.lineno}: forbidden import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in {"tooling", "tests"}:
                    violations.append(f"{path}:{node.lineno}: forbidden from-import {node.module}")
    assert not violations, "\n".join(violations)

    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    targets = pyproject["tool"]["hatch"]["build"]["targets"]
    assert targets["wheel"]["only-include"] == ["src/smart_ads"]
    assert targets["wheel"]["sources"] == ["src"]
    assert targets["sdist"]["only-include"] == ["src/smart_ads"]

    for root in (TOOLING_GOVERNANCE_DIR, TESTS_SECURITY_DIR):
        for path in sorted(root.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            assert WHEEL_ALLOWLIST_RE.fullmatch(rel) is None, rel
            assert SDIST_ALLOWLIST_RE.fullmatch(f"smart_ads-0.1.0/{rel}") is None, rel
