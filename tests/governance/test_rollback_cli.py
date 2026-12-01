"""Tests for the wheel-backed Subprojeto 14 rollback-drill governance CLI (toggle result, query log, test receipt)."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path
from typing import Any

import pytest

from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.governance import _s14_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import cli as gov_cli, gov1_wheel, pr45_worker_rollback_ops, rollback_cli
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.pr45_wheel_runner import invoke_pr45_worker

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_ACTIONS = {cmd: cmd.replace("-", "_") for cmd in fx.CLI_COMMANDS}
_VERIFIED = {
    "verify-rollback-toggle-result": "rollback_toggle_result", "verify-rollback-query-log": "rollback_query_log",
    "verify-rollback-test-receipt": "rollback_test_receipt",
}
_INJECTED = ("store", "signature_verifier", "step2_signature_verifier", "require_signed")
_NEW_MODULES = (
    "smart_ads.application.rollback_drill_checks", "smart_ads.application.rollback_verification",
    "smart_ads.contracts.rollback_events", "smart_ads.contracts.rollback_execution", "smart_ads.contracts.rollback_protocol",
)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("rollback_whl"))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("rollback_keys"))


@pytest.fixture(scope="module")
def world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S14World:
    return fx.seed_s14_world(tmp_path_factory.mktemp("rollback_world"), keys)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rollback-test")
    sub = parser.add_subparsers(dest="command", required=True)
    rollback_cli.register_rollback_subparsers(sub)
    return parser


def _invoke(argv: list[str]) -> int:
    args = _build_parser().parse_args(argv)
    return int(args.func(args))


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def _dummy_env(tmp_path: Path) -> tuple[Path, Path]:
    wheel = tmp_path / "dummy.whl"
    wheel.write_bytes(b"not-a-real-wheel")
    store = tmp_path / "store"
    store.mkdir()
    return wheel, store


def _check_ast_budget(tree: ast.AST, *, label: str, forbidden_roots: tuple[str, ...], forbid_assert: bool) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_roots), f"{label}: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_roots), f"{label}: {node.module}"
        elif forbid_assert and isinstance(node, ast.Assert):
            pytest.fail(f"{label}:{node.lineno}: ast.Assert forbidden")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 49, f"{label}:{node.name} has {span} lines (> 49)"


def test_ast_invariants_rollback_files_and_worker_source() -> None:
    for name in ("rollback_cli.py", "pr45_worker_rollback_ops.py"):
        path = _TOOLS_GOV / name
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{name} exceeds 550 lines"
        _check_ast_budget(ast.parse(src, filename=str(path)), label=name, forbidden_roots=("smart_ads",), forbid_assert=True)
    for name in ("test_rollback_cli.py", "_s14_cli_fixtures.py"):
        tsrc = (_TESTS_GOV / name).read_text(encoding="utf-8")
        assert len(tsrc.splitlines()) <= 550, f"{name} exceeds 550 lines"
        _check_ast_budget(ast.parse(tsrc), label=name, forbidden_roots=(), forbid_assert=False)
    worker = pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE
    _check_ast_budget(ast.parse(worker), label="WORKER_ROLLBACK_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"), forbid_assert=True)


def test_no_ai_attribution_in_owned_files() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    owned = (_TOOLS_GOV / "rollback_cli.py", _TOOLS_GOV / "pr45_worker_rollback_ops.py", _TESTS_GOV / "test_rollback_cli.py",
             _TESTS_GOV / "_s14_cli_fixtures.py")
    for path in owned:
        assert not any(n in path.read_text(encoding="utf-8").lower() for n in needles), path.name


def test_packaged_module_lockstep_is_93() -> None:
    assert len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 93 == len(_EXPECTED_PACKAGED_MODULES)
    assert set(_EXPECTED_PACKAGED_MODULES) == gov1_wheel.EXPECTED_PACKAGED_MODULES
    assert set(_NEW_MODULES) <= gov1_wheel.EXPECTED_PACKAGED_MODULES
    assert list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8"))


def test_worker_source_defines_own_dispatcher_and_handlers() -> None:
    src = pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE
    names = {n.name for n in ast.parse(src).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    assert {f"_op_{a}" for a in _ACTIONS.values()} <= names and "_RegistryPinnedVerifier" in names
    assert "ROLLBACK_ACTION_HANDLERS" in src
    assert "raise SystemExit(_run_worker_main(ROLLBACK_ACTION_HANDLERS))" in src
    for action in _ACTIONS.values():
        assert f'"{action}": _op_{action}' in src


def test_command_set_and_parser_registration() -> None:
    assert rollback_cli.ROLLBACK_CLI_COMMANDS == frozenset(_ACTIONS)
    parser = _build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(sub_action.choices) == set(_ACTIONS)
    base = ["verify-rollback-test-receipt", "--wheel", "w", "--store-root", "s", "--params", "p"]
    args = parser.parse_args(base)
    assert args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60
    assert args.key_registry_snapshot_digest is None and not hasattr(args, "pubkey_raw_base64")
    assert parser.parse_args([*base, "--allow-unsigned"]).require_signed is False
    with pytest.raises(SystemExit) as exc:
        parser.parse_args([*base, "--require-signed", "--allow-unsigned"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["verify-rollback-query-log", "--store-root", "s"])
    assert exc.value.code == 2


def test_main_cli_registers_rollback_commands() -> None:
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(_ACTIONS) <= set(sub_action.choices)
    args = parser.parse_args(["verify-rollback-query-log", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.func is rollback_cli._handle_rollback_command
    custom = argparse.ArgumentParser()
    rollback_cli.register_rollback_subparsers(custom.add_subparsers(dest="command", required=True), handler=lambda _a: 7)
    args = custom.parse_args(["verify-rollback-toggle-result", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.func(args) == 7


@pytest.mark.parametrize("cmd,action", sorted(_ACTIONS.items()))
def test_dispatch_attaches_cli_trust_settings_and_never_a_single_pubkey(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {"x": 1})
    seen: dict[str, Any] = {}

    def fake_invoke(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": "PASS"}

    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", fake_invoke)
    base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    digest = "sha256:" + "ab" * 32
    assert _invoke(base) == 1 and not seen
    assert "--key-registry-snapshot-digest required" in capsys.readouterr().err
    assert _invoke([*base, "--key-registry-snapshot-digest", digest]) == 0
    assert seen["action"] == action and seen["require_signed"] is True and seen["pubkey_raw_base64"] is None
    assert seen["params"] == {"x": 1, "_cli_pinned_registry_digest": digest, "_cli_allow_unpinned": False}
    assert seen["ops_source"] is pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE
    assert _invoke([*base, "--allow-unpinned"]) == 0
    assert seen["params"] == {"x": 1, "_cli_pinned_registry_digest": None, "_cli_allow_unpinned": True}
    assert _invoke([*base, "--allow-unsigned"]) == 0 and seen["require_signed"] is False
    capsys.readouterr()
    assert _invoke([*base, "--key-registry-snapshot-digest", digest]) == 0
    assert loads_strict(capsys.readouterr().out)["status"] == "PASS"


@pytest.mark.parametrize("bad", ["sha256:ABC", "sha256:" + "A" * 64, "md5:" + "a" * 32, "a" * 64, "sha256:" + "a" * 63])
def test_malformed_registry_digest_rejected_before_worker(
    bad: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-rollback-query-log", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    assert _invoke([*argv, "--key-registry-snapshot-digest", bad]) == 1
    assert "expected 'sha256:<64_lowercase_hex>'" in capsys.readouterr().err


@pytest.mark.parametrize(
    "payload,needle",
    [
        *[({name: "x"}, "worker-injected names forbidden") for name in _INJECTED],
        ({"_cli_pinned_registry_digest": "sha256:" + "0" * 64}, "CLI-owned names forbidden"),
        ({"_cli_allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"_cli_anything": 1}, "CLI-owned names forbidden"),
        ({"allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"nested": [{"priv_pem": "SECRET"}]}, "private key field"),
    ],
)
def test_reserved_and_private_params_rejected_before_worker(
    payload: dict[str, Any], needle: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", payload)
    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-rollback-test-receipt", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
    assert _invoke(argv) == 1
    assert needle in capsys.readouterr().err


def test_path_errors_and_output_preflight(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    arr, dup = tmp_path / "arr.json", tmp_path / "dup.json"
    arr.write_text("[1]", encoding="utf-8")
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    for bad in (arr, dup):
        assert _invoke(["verify-rollback-toggle-result", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad), "--allow-unpinned"]) == 1
    link = tmp_path / "link.whl"
    link.symlink_to(wheel)
    ok = _write_json(tmp_path / "p.json", {})
    base = ["--store-root", str(store), "--params", str(ok), "--allow-unpinned"]
    assert _invoke(["verify-rollback-toggle-result", "--wheel", str(link), *base]) == 1
    assert _invoke(["verify-rollback-toggle-result", "--wheel", str(wheel), *base, "--worker-timeout", "1"]) == 1
    existing = _write_json(tmp_path / "out.json", {"keep": True})
    out_link = tmp_path / "out_link.json"
    out_link.symlink_to(existing)
    common = ["verify-rollback-query-log", "--wheel", str(wheel), *base]
    assert _invoke([*common, "--out", str(existing)]) == 1
    assert _invoke([*common, "--out", str(out_link), "--allow-overwrite"]) == 1
    assert loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}
    assert capsys.readouterr().err.count("error:") == 6
    with pytest.raises(ValueError, match="unsupported command"):
        rollback_cli.run_rollback_command(argparse.Namespace(command="verify-other"))


# --- Real-wheel worker behaviour that needs no seeded world ---


def _loc_dict(schema: str, tag: str) -> dict[str, Any]:
    return fx.dummy(f"smart_ads/{schema}/v1", tag).to_dict()


@pytest.mark.parametrize("cmd", sorted(_ACTIONS))
def test_wheel_worker_rejects_unknown_empty_and_worker_side_reserved_params(
    cmd: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, store = _dummy_env(tmp_path)
    cases = [("unk", {"definitely_not_an_argument": 1}, "unknown arguments"), ("empty", {}, "missing required argument")]
    for name, payload, needle in cases:
        params = _write_json(tmp_path / f"{name}.json", payload)
        argv = [cmd, "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
        assert _invoke(argv) == 1
        assert needle in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra,needle",
    [
        ({"store": "x"}, "worker-injected names forbidden"),
        ({"require_signed": False}, "worker-injected names forbidden"),
        ({"_cli_sneaky": True}, "CLI-owned names forbidden"),
        ({"allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"_cli_allow_unpinned": "yes"}, "_cli_allow_unpinned: expected bool"),
        ({"_cli_pinned_registry_digest": "sha256:zz"}, "_cli_pinned_registry_digest: expected"),
    ],
)
def test_worker_enforces_reserved_names_even_when_the_cli_is_bypassed(
    extra: dict[str, Any], needle: str, built_wheel: Path, tmp_path: Path
) -> None:
    _, store = _dummy_env(tmp_path)
    params = {"receipt_locator": _loc_dict("rollback_test_receipt", "r"), "_cli_allow_unpinned": True, **extra}
    with pytest.raises(ValueError, match=needle):
        invoke_pr45_worker(wheel_path=built_wheel, store_root=store, action="verify_rollback_test_receipt", params=params,
                           require_signed=True, ops_source=pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE)


def test_worker_requires_registry_digest_when_signed_and_not_explicitly_unpinned(built_wheel: Path, tmp_path: Path) -> None:
    _, store = _dummy_env(tmp_path)
    params = {"receipt_locator": _loc_dict("rollback_test_receipt", "r"), "_cli_allow_unpinned": False}
    with pytest.raises(ValueError, match="key_registry_snapshot_digest: required when signed"):
        invoke_pr45_worker(wheel_path=built_wheel, store_root=store, action="verify_rollback_test_receipt", params=params,
                           require_signed=True, ops_source=pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE)


def test_worker_rejects_wrongly_typed_clock_and_locator_params(built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, store = _dummy_env(tmp_path)
    for name, extra in (("clock", {"clock": {"$schema": "smart_ads/clock_attestation/v1"}}), ("loc", {"receipt_locator": {"$schema": "smart_ads/artifact_locator/v1"}})):
        payload = {"receipt_locator": _loc_dict("rollback_test_receipt", "r"), **extra}
        params = _write_json(tmp_path / f"{name}.json", payload)
        argv = ["verify-rollback-test-receipt", "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
        assert _invoke(argv) == 1
        assert "error:" in capsys.readouterr().err


# --- Real-wheel E2E: signed Ed25519 store with a 10-role registry-pinned rollback world ---


def _run(
    w: fx.S14World, wheel: Path, params: dict[str, Any], tmp: Path, *, cmd: str = "verify-rollback-toggle-result",
    root: Path | None = None, digest: str | None = None, extra: tuple[str, ...] = (),
) -> tuple[int, Path]:
    params_path = _write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(root or w.root), "--params", str(params_path),
            "--key-registry-snapshot-digest", digest or w.registry_digest, "--out", str(out), *extra]
    return _invoke(argv), out


def _pass_data(w: fx.S14World, wheel: Path, cmd: str, tmp: Path) -> dict[str, Any]:
    rc, out = _run(w, wheel, w.params_for(cmd), tmp, cmd=cmd)
    assert rc == 0
    data: dict[str, Any] = loads_strict(out.read_text(encoding="utf-8"))
    return data


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_signed_pass_for_every_command_is_read_only(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path) -> None:
    before = fx.store_names(world.root)
    data = _pass_data(world, built_wheel, cmd, tmp_path)
    assert data["status"] == "PASS" and data["verified"] == _VERIFIED[cmd] and data["require_signed"] is True
    assert data["registry_pinned"] is True and data["pinned_registry_digest"] == world.registry_digest
    assert data["allow_unpinned"] is False and "pubkey_pinned" not in data
    assert data["smart_ads_file"].endswith("smart_ads/__init__.py")
    assert data["result"]["role_key_ids_verified"] is True
    assert isinstance(data["result"]["clock_lower_us"], int) and isinstance(data["result"]["clock_upper_us"], int)
    assert fx.store_names(world.root) == before


def test_real_wheel_results_bind_the_seeded_world(world: fx.S14World, built_wheel: Path, tmp_path: Path) -> None:
    toggle = _pass_data(world, built_wheel, "verify-rollback-toggle-result", tmp_path / "t")["result"]
    assert toggle["toggle_result_locator"] == world.locs["result"].to_dict()
    assert toggle["effect_proof_locator"] == world.locs["proof"].to_dict()
    assert toggle["authorization_locator"] == world.locs["auth"].to_dict()
    log = _pass_data(world, built_wheel, "verify-rollback-query-log", tmp_path / "q")["result"]
    assert log["query_log_locator"] == world.locs["log"].to_dict() and log["stats"]["gateway_success_count"] == 200
    rec = _pass_data(world, built_wheel, "verify-rollback-test-receipt", tmp_path / "r")["result"]
    assert rec["receipt_locator"] == world.locs["receipt"].to_dict()
    assert rec["toggle_result_verified"]["toggle_result_locator"] == world.locs["result"].to_dict()
    assert rec["query_log_verified"]["stats"]["legacy_success_count"] == 400


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_wrong_registry_digest_rejected(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path, cmd=cmd, digest="sha256:" + "0" * 64)
    assert rc == 1 and not out.exists()
    assert "does not match the pinned digest" in capsys.readouterr().err


def test_real_wheel_missing_registry_digest_needs_explicit_opt_out(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = _write_json(tmp_path / "params.json", world.params_for("verify-rollback-toggle-result"))
    base = ["verify-rollback-toggle-result", "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(params)]
    assert _invoke(base) == 1
    assert "--key-registry-snapshot-digest required" in capsys.readouterr().err
    out = tmp_path / "unpinned.json"
    assert _invoke([*base, "--allow-unpinned", "--out", str(out)]) == 0
    data = loads_strict(out.read_text(encoding="utf-8"))
    assert data["status"] == "PASS" and data["registry_pinned"] is False and data["pinned_registry_digest"] is None
    assert data["allow_unpinned"] is True and data["require_signed"] is True and data["result"]["role_key_ids_verified"] is True


def test_real_wheel_allow_unpinned_drops_role_pins_but_default_requires_them(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd = "verify-rollback-test-receipt"
    no_roles = {k: v for k, v in world.params_for(cmd).items() if k != "expected_role_key_ids"}
    rc, out = _run(world, built_wheel, no_roles, tmp_path / "pinned", cmd=cmd)
    assert rc == 1 and not out.exists() and "expected_role_key_ids: required" in capsys.readouterr().err
    rc, out = _run(world, built_wheel, no_roles, tmp_path / "open", cmd=cmd, extra=("--allow-unpinned",))
    data = loads_strict(out.read_text(encoding="utf-8"))
    assert rc == 0 and data["result"]["role_key_ids_verified"] is False
    assert data["registry_pinned"] is True and data["allow_unpinned"] is True


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_non_distinct_role_key_ids_rejected(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    roles = {**world.role_ids, "rollback_verifier": world.role_ids["hermes_runtime"]}
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), "expected_role_key_ids": roles}, tmp_path, cmd=cmd)
    assert rc == 1 and not out.exists()
    assert "pairwise distinct" in capsys.readouterr().err


def test_real_wheel_wrong_role_pin_rejected(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    roles = {**world.role_ids, "consumer_routing_verifier": world.role_ids["policy_owner"], "policy_owner": world.role_ids["consumer_routing_verifier"]}
    rc, out = _run(world, built_wheel, {**world.params_for("verify-rollback-toggle-result"), "expected_role_key_ids": roles}, tmp_path)
    assert rc == 1 and not out.exists()
    assert "integrity.key_id: does not match expected_role_key_ids" in capsys.readouterr().err


def test_real_wheel_record_signed_by_wrong_role_key_rejected(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = fx.seed_s14_world(tmp_path / "w", keys, signer={"result": "rollback_verifier"})
    rc, out = _run(w, built_wheel, w.params_for("verify-rollback-toggle-result"), tmp_path / "run")
    assert rc == 1 and not out.exists()
    assert "rollback_toggle_result.integrity.key_id" in capsys.readouterr().err


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_unresolvable_locators_fail_closed(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swap = {
        "verify-rollback-toggle-result": {"toggle_result_locator": _loc_dict("rollback_toggle_result", "ghost")},
        "verify-rollback-query-log": {"query_log_locator": _loc_dict("rollback_query_log", "ghost")},
        "verify-rollback-test-receipt": {"receipt_locator": _loc_dict("rollback_test_receipt", "ghost")},
    }[cmd]
    before = fx.store_names(world.root)
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), **swap}, tmp_path, cmd=cmd)
    assert rc == 1 and not out.exists() and "error:" in capsys.readouterr().err
    assert fx.store_names(world.root) == before


def _tampered_run(world: fx.S14World, wheel: Path, tmp: Path, *, name: str, extra: tuple[str, ...]) -> tuple[int, Path]:
    root = fx.copy_store(world, tmp / "store_copy")
    fx.tamper_object(root, world.locs[name])
    return _run(world, wheel, world.params_for("verify-rollback-toggle-result"), tmp, root=root, extra=extra)


def test_real_wheel_rejects_tampered_store_object(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _tampered_run(world, built_wheel, tmp_path, name="result", extra=())
    assert rc == 1 and not out.exists()
    assert "SHA-256 mismatch" in capsys.readouterr().err


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_allow_unsigned_never_passes_the_rollback_verifiers(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The S14 verifiers authenticate every bound `ClockAttestation`, which needs a signature verifier: unsigned mode fails closed."""
    params = {k: v for k, v in world.params_for(cmd).items() if k not in ("clock", "previous_clock")}
    rc, out = _run(world, built_wheel, params, tmp_path, cmd=cmd, extra=("--allow-unsigned",))
    assert rc == 1 and not out.exists()
    assert "signature_verifier required to authenticate ClockAttestation" in capsys.readouterr().err


def test_real_wheel_allow_unsigned_rejects_tampered_store_object(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _tampered_run(world, built_wheel, tmp_path, name="proof", extra=("--allow-unsigned",))
    assert rc == 1 and not out.exists()
    err = capsys.readouterr().err
    assert "error:" in err and "PASS" not in err


def _bad_sig_clock(clock: dict[str, Any]) -> dict[str, Any]:
    integ = dict(clock["integrity"])
    sig = str(integ["signature_base64"])
    integ["signature_base64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    return {**clock, "integrity": integ}


@pytest.mark.parametrize(
    "build,needle",
    [
        (lambda w: {k: v for k, v in w.clock.items() if k != "integrity"}, "missing=['integrity']"),
        (lambda w: {**w.clock, "now_utc": "2026-12-01T12:01:20.000000Z"}, "integrity.content_digest"),
        (lambda w: _bad_sig_clock(w.clock), "Ed25519 signature verification failed"),
        (lambda w: w.sign_clock("authorizer"), "clock.integrity.key_id: does not match expected_clock_key_id"),
        (lambda w: w.sign_clock("clock", ms=fx.T0 + 30_000), "later than clock upper bound"),
    ],
    ids=["unsigned", "forged_digest", "bad_signature", "wrong_clock_signer", "stale_clock"],
)
def test_real_wheel_rejects_unsigned_or_forged_clock(
    build: Any, needle: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cmd = "verify-rollback-test-receipt"
    params = {**world.params_for(cmd), "clock": build(world)}
    params.pop("previous_clock")
    rc, out = _run(world, built_wheel, params, tmp_path, cmd=cmd)
    assert rc == 1 and not out.exists()
    assert needle in capsys.readouterr().err


def test_real_wheel_signed_mode_requires_a_clock(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = {k: v for k, v in world.params_for("verify-rollback-query-log").items() if k not in ("clock", "previous_clock")}
    rc, out = _run(world, built_wheel, params, tmp_path, cmd="verify-rollback-query-log")
    assert rc == 1 and not out.exists()
    assert "clock: ClockAttestation required when require_signed=True" in capsys.readouterr().err


@pytest.mark.parametrize(("qid", "dispatch"), [("l-000", fx.T0 - 15), ("b-000", fx.T0 + 215)])
def test_real_wheel_rejects_ambiguous_guard_band_dispatch(qid: str, dispatch: int, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def move(raw: list[dict[str, Any]]) -> None:
        for d in raw:
            if d["query_id"] == qid:
                d.update(dispatch_epoch_ms=dispatch, completion_epoch_ms=dispatch + 20, latency_ms=20)

    w = fx.seed_s14_world(tmp_path / "w", keys, entries=(move,))
    for idx, cmd in enumerate(("verify-rollback-query-log", "verify-rollback-test-receipt")):
        rc, out = _run(w, built_wheel, w.params_for(cmd), tmp_path / f"run{idx}", cmd=cmd)
        assert rc == 1 and not out.exists()
        assert "guard band" in capsys.readouterr().err


def test_registry_pinned_verifier_bounds_s14_timestamps_unknown_to_the_worker_core(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`drained_at_utc` is absent from `_ENVELOPE_TS_FIELDS`; only the pinned wrapper can enforce signer validity on it."""
    until = {"routing_runtime": "2026-12-01T12:00:00Z"}
    w = fx.seed_s14_world(tmp_path / "w", keys, key_until=until)
    for idx, cmd in enumerate(("verify-rollback-toggle-result", "verify-rollback-query-log", "verify-rollback-test-receipt")):
        rc, out = _run(w, built_wheel, w.params_for(cmd), tmp_path / f"run{idx}", cmd=cmd)
        assert rc == 1 and not out.exists()
        assert "envelope timestamp outside signer validity interval" in capsys.readouterr().err


def test_symlinked_store_root_and_params_rejected(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd = "verify-rollback-toggle-result"
    params = _write_json(tmp_path / "params.json", world.params_for(cmd))
    root_link, params_link = tmp_path / "root_link", tmp_path / "params_link.json"
    root_link.symlink_to(world.root, target_is_directory=True)
    params_link.symlink_to(params)
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path / "a", root=root_link)
    assert rc == 1 and not out.exists() and "symlink path forbidden" in capsys.readouterr().err
    argv = [cmd, "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(params_link),
            "--key-registry-snapshot-digest", world.registry_digest]
    assert _invoke(argv) == 1
    assert "symlink path forbidden" in capsys.readouterr().err
