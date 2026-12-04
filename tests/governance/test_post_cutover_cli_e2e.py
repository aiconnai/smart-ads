"""Stub-free end-to-end `PASS` of the 4 Subprojeto 16 CLI commands over the real isolated wheel worker."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts.jcs import canonicalize_jcs
from tests.governance import _s16_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import post_cutover_cli
from tools.governance.jcs import canonicalize, loads_strict

_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_WORKER_TIMEOUT = "120"


def _expect(condition: object, message: str = "expectation failed") -> None:
    """`assert` replacement so every check stays live under `python -O`."""
    if not condition:
        raise AssertionError(message)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("post_cutover_e2e_whl"))


@pytest.fixture(scope="module")
def pass_world(tmp_path_factory: pytest.TempPathFactory) -> fx.S16World:
    keys = fx.make_keys(tmp_path_factory.mktemp("post_cutover_e2e_keys"))
    return fx.seed_s16_world(tmp_path_factory.mktemp("post_cutover_e2e_world"), keys, include_completion=True)


def _store_snapshot(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted((root / "sha256").iterdir())}


def _run_pinned(world: fx.S16World, wheel: Path, cmd: str, tmp: Path) -> tuple[int, dict[str, Any]]:
    params_path, out_path = tmp / "params.json", tmp / "result.json"
    params_path.write_bytes(canonicalize(world.params_for(cmd)))
    parser = argparse.ArgumentParser(prog="post-cutover-e2e")
    post_cutover_cli.register_post_cutover_subparsers(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args([
        cmd, "--wheel", str(wheel), "--store-root", str(world.root), "--params", str(params_path),
        "--out", str(out_path), "--require-signed", "--key-registry-snapshot-digest", world.registry_digest,
        "--worker-timeout", _WORKER_TIMEOUT,
    ])
    _expect(args.require_signed is True and args.allow_unpinned is False, "signed pinned CLI flags")
    rc = post_cutover_cli.run_post_cutover_command(args)
    return rc, loads_strict(out_path.read_text(encoding="utf-8"))


def test_params_pin_all_roles_clock_and_never_unpinned(pass_world: fx.S16World) -> None:
    for cmd in fx.CLI_COMMANDS:
        params = pass_world.params_for(cmd)
        _expect(not any(k.startswith("_cli_") or k == "allow_unpinned" for k in params), f"{cmd}: CLI names absent")
        expected_roles = set(
            S16_STABILIZATION_ROLE_KEYS if "stabilization" in cmd else S16_INCIDENT_ROLLBACK_ROLE_KEYS
        )
        _expect(set(params["role_key_ids"]) == expected_roles, f"{cmd}: role set exact")
        _expect(len(set(params["role_key_ids"].values())) == len(expected_roles), f"{cmd}: distinct role keys")
        _expect(params.get("expected_clock_key_id") == pass_world.keys["clock"].key_id, f"{cmd}: clock key pinned")
        _expect(params.get("clock") and params.get("previous_clock"), f"{cmd}: monotonic clocks supplied")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_signed_pinned_cli_passes_end_to_end(
    cmd: str, pass_world: fx.S16World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = _store_snapshot(pass_world.root)
    rc, out = _run_pinned(pass_world, built_wheel, cmd, tmp_path)
    err = capsys.readouterr().err
    _expect(rc == 0 and out.get("status") == "PASS", f"{cmd}: rc={rc} err={err!r}")
    expected = {
        "verified": fx.VERIFIED[cmd], "require_signed": True, "registry_pinned": True,
        "roles_and_identities_pinned": True, "allow_unpinned": False,
        "pinned_registry_digest": pass_world.registry_digest,
    }
    for name, value in expected.items():
        _expect(out.get(name) == value, f"{cmd}: {name}={out.get(name)!r} != {value!r}")
    head_param, _ = fx.HEAD_PARAM[cmd]
    head_digest = pass_world.params_for(cmd)[head_param]["content_digest"]
    _expect(head_digest in canonicalize_jcs(out["result"]).decode("utf-8"), f"{cmd}: head digest present")
    _expect("pr45-worker-" in out["smart_ads_file"] and str(REPO_ROOT / "src") not in out["smart_ads_file"], "wheel import")
    _expect(_store_snapshot(pass_world.root) == before, f"{cmd}: store mutated by read-only verification")


def test_e2e_ast_budgets_zero_asserts_and_zero_attribution() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for name, max_lines in (("_s16_cli_fixtures.py", 550), ("test_post_cutover_cli_e2e.py", 150)):
        src = (_TESTS_GOV / name).read_text(encoding="utf-8")
        _expect(len(src.splitlines()) <= max_lines, f"{name} exceeds {max_lines} lines")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            _expect(not isinstance(node, ast.Assert), f"{name}: assert at line {getattr(node, 'lineno', 0)}")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = (node.end_lineno or node.lineno) - node.lineno + 1
                _expect(span <= 49, f"{name}.{node.name}: {span} lines > 49")
