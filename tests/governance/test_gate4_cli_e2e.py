"""Stub-free end-to-end `PASS` of the 4 Subprojeto 15 Gate-4 CLI commands over the real isolated wheel worker.

The world (`_s15_pass_world`) is fully signed under one anchor-signed key registry and its manifest closure has no placeholder
locator; every run is `--require-signed` and registry-pinned (no `--allow-unpinned`), with all role / identity / clock pins.
"""
from __future__ import annotations

import argparse
import ast
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs
from tests.governance import _s15_pass_world as pw
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import gate4_cli
from tools.governance.jcs import canonicalize, loads_strict

_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_BUDGETS = {"_s15_pass_upstream.py": 550, "_s15_pass_world.py": 550, "test_gate4_cli_e2e.py": 150}
_HEAD_PARAM = {"verify-manifest-validation": "validation_record_locator", "verify-readiness-attestation": "attestation_locator",
               "verify-gate4-verification": "gate4_record_locator", "verify-cutover-execution": "cutover_result_locator"}
_WORKER_TIMEOUT = "300"  # the full 19-slot re-verification re-checks every signature against the 31-key registry


def _expect(condition: object, message: str = "expectation failed") -> None:
    """`assert` replacement: an explicit raise keeps every check live under `python -O`."""
    if not condition:
        raise AssertionError(message)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("gate4_e2e_whl"))


@pytest.fixture(scope="module")
def pass_world(tmp_path_factory: pytest.TempPathFactory) -> pw.S15PassWorld:
    return pw.seed_s15_pass_world(tmp_path_factory.mktemp("gate4_e2e_world"))


def _store_snapshot(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted((root / "sha256").iterdir())}


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="gate4-e2e")
    gate4_cli.register_gate4_subparsers(parser.add_subparsers(dest="command", required=True))
    return parser.parse_args(argv)


def _run_pinned(world: pw.S15PassWorld, wheel: Path, cmd: str, tmp: Path) -> tuple[int, dict[str, Any]]:
    """`--require-signed` + `--key-registry-snapshot-digest`: never `--allow-unpinned`, never a stubbed verifier."""
    params, out = tmp / "params.json", tmp / "result.json"
    params.write_bytes(canonicalize(world.params_for(cmd)))
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(world.root), "--params", str(params), "--out", str(out), "--require-signed",
            "--key-registry-snapshot-digest", world.registry_digest, "--worker-timeout", _WORKER_TIMEOUT]
    args = _parse(argv)
    _expect(args.require_signed is True and args.allow_unpinned is False, "signed, pinned CLI flags")
    rc = gate4_cli.run_gate4_command(args)
    return rc, loads_strict(out.read_text(encoding="utf-8"))


def test_params_pin_every_role_identity_and_never_unpinned(pass_world: pw.S15PassWorld) -> None:
    for cmd in pw.CLI_COMMANDS:
        params = pass_world.params_for(cmd)
        _expect(not any(k.startswith("_cli_") or k == "allow_unpinned" for k in params), f"{cmd}: CLI-owned names absent")
        for name in ("role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids", "cert_7b_role_key_ids",
                     "expected_clock_key_id", "expected_validator_identity", "resolved_live_certification", "replay"):
            _expect(params.get(name), f"{cmd}: {name} pinned")
        _expect(set(params["replay"]["cert_7b_algorithm_digests"]) == {"candidate", "reference"}, f"{cmd}: packaged 7B projector pinned")
        _expect(len(set(params["role_key_ids"].values())) == len(params["role_key_ids"]), f"{cmd}: pairwise-distinct role keys")


@pytest.mark.parametrize("cmd", pw.CLI_COMMANDS)
def test_real_wheel_signed_pinned_cli_passes_end_to_end(
    cmd: str, pass_world: pw.S15PassWorld, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = _store_snapshot(pass_world.root)
    rc, out = _run_pinned(pass_world, built_wheel, cmd, tmp_path)
    err = capsys.readouterr().err
    _expect(rc == 0 and out.get("status") == "PASS", f"{cmd}: rc={rc} status={out.get('status')!r} err={err!r}")
    expected = {"verified": pw.VERIFIED[cmd], "require_signed": True, "registry_pinned": True, "roles_and_identities_pinned": True,
                "allow_unpinned": False, "pinned_registry_digest": pass_world.registry_digest}
    for name, value in expected.items():
        _expect(out.get(name) == value, f"{cmd}: {name}={out.get(name)!r} != {value!r}")
    head = pass_world.params_for(cmd)[_HEAD_PARAM[cmd]]["content_digest"]
    _expect(head in canonicalize_jcs(out["result"]).decode("utf-8"), f"{cmd}: verified result names the head record {head}")
    _expect("pr45-worker-" in out["smart_ads_file"] and str(REPO_ROOT / "src") not in out["smart_ads_file"], "smart_ads from the wheel")
    _expect(_store_snapshot(pass_world.root) == before, f"{cmd}: store mutated by a read-only verification")


def _function_spans(tree: ast.AST) -> list[tuple[str, int]]:
    return [(n.name, (n.end_lineno or n.lineno) - n.lineno + 1) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def test_e2e_ast_budgets_no_asserts_and_no_attribution() -> None:
    with pytest.raises(AssertionError, match="boom"):
        _expect(False, "boom")
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code", "anthropic" + ".com")
    for name, max_lines in _BUDGETS.items():
        src = (_TESTS_GOV / name).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=name)
        _expect(len(src.splitlines()) <= max_lines, f"{name}: {len(src.splitlines())} lines > {max_lines}")
        _expect(not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), f"{name}: ast.Assert forbidden (-O strips assert)")
        _expect(all(span <= 49 for _, span in _function_spans(tree)), f"{name}: function > 49 lines {_function_spans(tree)}")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
