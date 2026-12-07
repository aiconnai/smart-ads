"""Stub-free end-to-end `PASS` of all 8 Subprojeto 17 CLI commands over the real isolated wheel worker."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application.legacy_surface_verification import S17_RETIREMENT_ROLE_KEYS
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts.jcs import canonicalize_jcs
from tests.governance import _s17_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import retirement_cli
from tools.governance.jcs import canonicalize, loads_strict

_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_PROFILE_KEYS = frozenset({
    "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids",
    "cert_7b_role_key_ids", "cert_7b_algorithm_digests", "incident_role_key_ids", "retention_role_key_ids",
    "retirement_role_key_ids", "expected_clock_key_id", "expected_gate4_verifier_identity",
    "expected_validator_identity", "stabilization_retention_root_set_head_locator",
})


def _expect(condition: object, message: str = "expectation failed") -> None:
    """`assert` replacement so every check stays live under `python -O`."""
    if not condition:
        raise AssertionError(message)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("retirement_e2e_whl"))


@pytest.fixture(scope="module")
def s17_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("retirement_e2e_keys"))


@pytest.fixture(scope="module")
def s17_world(s17_keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S17World:
    return fx.seed_s17_world(tmp_path_factory.mktemp("s17_e2e_world"), s17_keys)


def _store_snapshot(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted((root / "sha256").iterdir())}


def _run_pinned(
    world: fx.S17World, wheel: Path, cmd: str, tmp: Path,
    *, digest: str | None = None, params_override: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    tmp.mkdir(parents=True, exist_ok=True)
    params_path, out_path = tmp / "params.json", tmp / "result.json"
    params_path.write_bytes(canonicalize(world.params_for(cmd) if params_override is None else params_override))
    parser = argparse.ArgumentParser(prog="retirement-e2e")
    retirement_cli.register_retirement_subparsers(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args([
        cmd, "--wheel", str(wheel), "--store-root", str(world.root), "--params", str(params_path),
        "--out", str(out_path), "--key-registry-snapshot-digest", digest or world.registry_digest,
        "--worker-timeout", "300",
    ])
    rc = int(args.func(args))
    return rc, loads_strict(out_path.read_text(encoding="utf-8")) if out_path.exists() else None


def test_params_pin_all_13_profile_keys_and_no_cli_keys(s17_world: fx.S17World) -> None:
    for cmd in fx.CLI_COMMANDS:
        params = s17_world.params_for(cmd)
        _expect(not any(k.startswith("_cli_") or k == "allow_unpinned" for k in params), f"{cmd}: CLI keys absent")
        prof = params["profile"]
        _expect(set(prof) == _PROFILE_KEYS, f"{cmd}: profile keys mismatch")
        _expect(set(prof["role_key_ids"]) == set(S16_STABILIZATION_ROLE_KEYS), f"{cmd}: S16 roles")
        _expect(set(prof["retirement_role_key_ids"]) == set(S17_RETIREMENT_ROLE_KEYS), f"{cmd}: S17 roles")
        _expect(len(set(prof["retirement_role_key_ids"].values())) == 8, f"{cmd}: distinct S17 keys")
        _expect(prof["expected_clock_key_id"] == s17_world.keys["clock"].key_id, f"{cmd}: clock pin")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_signed_pinned_cli_passes_end_to_end(
    cmd: str, s17_world: fx.S17World, built_wheel: Path,
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    before = _store_snapshot(s17_world.root)
    rc, out = _run_pinned(s17_world, built_wheel, cmd, tmp_path)
    err = capsys.readouterr().err
    _expect(rc == 0 and out is not None and out.get("status") == "PASS", f"{cmd}: rc={rc} err={err!r}")
    assert_out = out or {}
    _expect(assert_out.get("verified") in fx.VERIFIED[cmd], f"{cmd}: verified={assert_out.get('verified')!r}")
    for key, val in (("require_signed", True), ("registry_pinned", True), ("pinned_registry_digest", s17_world.registry_digest)):
        _expect(assert_out.get(key) == val, f"{cmd}: {key}={assert_out.get(key)!r} != {val!r}")
    head_param, _ = fx.HEAD_PARAM[cmd]
    head_digest = s17_world.params_for(cmd)[head_param]["content_digest"]
    _expect(head_digest in canonicalize_jcs(assert_out["result"]).decode("utf-8"), f"{cmd}: digest in result")
    _expect("pr45-worker-" in assert_out["smart_ads_file"] and str(REPO_ROOT / "src") not in assert_out["smart_ads_file"], "wheel import")
    _expect(_store_snapshot(s17_world.root) == before, f"{cmd}: store mutated by read-only verification")


def test_real_wheel_fail_closed_tampered_digest_and_missing_replay(
    s17_world: fx.S17World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    before = _store_snapshot(s17_world.root)
    rc_d, out_d = _run_pinned(s17_world, built_wheel, "verify-retirement-effect", tmp_path / "bad_dig", digest="sha256:" + "0" * 64)
    err_d = capsys.readouterr().err
    _expect(rc_d == 1 and out_d is None and "does not match the pinned digest" in err_d, f"tampered digest: rc={rc_d} err={err_d!r}")
    bad_params = {**s17_world.params_for("verify-legacy-deployment-readback"), "surface_enumerator_replays": {}}
    rc_r, out_r = _run_pinned(s17_world, built_wheel, "verify-legacy-deployment-readback", tmp_path / "no_replay", params_override=bad_params)
    err_r = capsys.readouterr().err
    _expect(rc_r == 1 and out_r is None and err_r.strip(), f"missing replay must fail closed: rc={rc_r}")
    _expect(_store_snapshot(s17_world.root) == before, "failed runs must not mutate store")


def test_e2e_ast_budgets_zero_asserts_and_zero_attribution() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for name, max_lines in (("_s17_cli_fixtures.py", 550), ("test_retirement_cli_e2e.py", 150)):
        src = (_TESTS_GOV / name).read_text(encoding="utf-8")
        _expect(len(src.splitlines()) <= max_lines, f"{name} exceeds {max_lines} lines")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
        tree = ast.parse(src, filename=name)
        for node in ast.walk(tree):
            _expect(not isinstance(node, ast.Assert), f"{name}: assert at line {getattr(node, 'lineno', 0)}")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                span = (node.end_lineno or node.lineno) - node.lineno + 1
                _expect(span <= 49, f"{name}.{node.name}: {span} lines > 49")
