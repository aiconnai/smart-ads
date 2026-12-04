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
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import invoke_pr45_worker

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_ACTIONS = {cmd: cmd.replace("-", "_") for cmd in fx.CLI_COMMANDS}
_VERIFIED = dict(zip(fx.CLI_COMMANDS, ("rollback_toggle_result", "rollback_query_log", "rollback_test_receipt")))
_LOCATOR_PARAM = dict(zip(fx.CLI_COMMANDS, ("toggle_result_locator", "query_log_locator", "receipt_locator")))
_INJECTED = ("store", "signature_verifier", "step2_signature_verifier", "require_signed")
_WORKER_SRC = pr45_worker_rollback_ops.WORKER_ROLLBACK_OPS_SOURCE
_OWNED_TOOLS = ("rollback_cli.py", "pr45_worker_rollback_ops.py")
_OWNED_TESTS = ("test_rollback_cli.py", "_s14_cli_fixtures.py")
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


def _expect(condition: object, message: str = "expectation failed") -> None:
    """`assert` replacement: an explicit raise keeps every check live under `python -O`, which strips `assert` statements."""
    if not condition:
        raise AssertionError(message)


def _expect_eq(actual: object, expected: object, message: str = "") -> None:
    _expect(actual == expected, f"{message}: {actual!r} != {expected!r}")


def _expect_in(needle: str, haystack: str) -> None:
    _expect(needle in haystack, f"{needle!r} not found in {haystack!r}")


def _expect_fail_closed(rc: int, out: Path, capsys: pytest.CaptureFixture[str], needle: str) -> None:
    err = capsys.readouterr().err
    _expect(rc == 1 and not out.exists(), f"expected fail-closed run, got rc={rc} out_exists={out.exists()}: {err!r}")
    _expect_in(needle, err)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rollback-test")
    sub = parser.add_subparsers(dest="command", required=True)
    rollback_cli.register_rollback_subparsers(sub)
    return parser


def _invoke(argv: list[str]) -> int:
    args = _build_parser().parse_args(argv)
    return int(args.func(args))


def _check_ast_budget(tree: ast.AST, *, label: str, forbidden_roots: tuple[str, ...]) -> None:
    """No `ast.Assert`, no forbidden imports, every function body `<= 49` lines."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _expect(not alias.name.startswith(forbidden_roots), f"{label}: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            _expect(not node.module.startswith(forbidden_roots), f"{label}: {node.module}")
        elif isinstance(node, ast.Assert):
            raise AssertionError(f"{label}:{node.lineno}: ast.Assert forbidden (use _expect: -O strips assert)")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            _expect(span <= 49, f"{label}:{node.name} has {span} lines (> 49)")


def test_ast_invariants_rollback_files_and_worker_source() -> None:
    """One budget pass over the 4 owned files (550 lines / 49-line functions / 0 `ast.Assert` / no AI attribution)."""
    with pytest.raises(AssertionError, match="boom"):
        _expect(False, "boom")
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for directory, names, roots in ((_TOOLS_GOV, _OWNED_TOOLS, ("smart_ads",)), (_TESTS_GOV, _OWNED_TESTS, ())):
        for name in names:
            src = (directory / name).read_text(encoding="utf-8")
            _expect(len(src.splitlines()) <= 550, f"{name} exceeds 550 lines")
            _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
            _check_ast_budget(ast.parse(src, filename=name), label=name, forbidden_roots=roots)
    _check_ast_budget(ast.parse(_WORKER_SRC), label="WORKER_ROLLBACK_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"))


def test_packaged_module_lockstep_is_105() -> None:
    _expect(len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 105 == len(_EXPECTED_PACKAGED_MODULES), "packaged module count")
    _expect_eq(set(_EXPECTED_PACKAGED_MODULES), gov1_wheel.EXPECTED_PACKAGED_MODULES, "packaged module lockstep")
    _expect(set(_NEW_MODULES) <= gov1_wheel.EXPECTED_PACKAGED_MODULES, "new rollback modules packaged")
    _expect(list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8")), "sorted")


def test_worker_source_defines_own_dispatcher_and_handlers() -> None:
    names = {n.name for n in ast.parse(_WORKER_SRC).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    _expect({f"_op_{a}" for a in _ACTIONS.values()} <= names and "_RegistryPinnedVerifier" in names, "worker handlers")
    _expect("ROLLBACK_ACTION_HANDLERS" in _WORKER_SRC, "handler table")
    _expect("raise SystemExit(_run_worker_main(ROLLBACK_ACTION_HANDLERS))" in _WORKER_SRC, "worker main")
    for action in _ACTIONS.values():
        _expect(f'"{action}": _op_{action}' in _WORKER_SRC, action)


def _worker_constant(name: str) -> Any:
    """Literal value of a top-level worker-source constant (unwraps a `frozenset({...})` call)."""
    for node in ast.parse(_WORKER_SRC).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value.args[0] if isinstance(node.value, ast.Call) else node.value)
    raise AssertionError(f"worker source defines no constant {name}")


def test_cli_and_worker_agree_on_injected_and_cli_owned_names(tmp_path: Path) -> None:
    _expect_eq(frozenset(_worker_constant("_ROLLBACK_INJECTED_NAMES")), rollback_cli._ROLLBACK_INJECTED_NAMES, "injected names")
    _expect_eq(set(_INJECTED), rollback_cli._ROLLBACK_INJECTED_NAMES, "injected names (test table)")
    owned = {_worker_constant("_ROLLBACK_CLI_DIGEST"), _worker_constant("_ROLLBACK_CLI_UNPINNED")}
    params = fx.write_json(tmp_path / "p.json", {"x": 1})
    ns = argparse.Namespace(command="verify-rollback-query-log", params=str(params))
    _, attached = rollback_cli._build_rollback_dispatch(ns, registry_digest=None, allow_unpinned=False)
    _expect_eq(set(attached) - {"x"}, owned, "names the CLI attaches vs names the worker pops")
    _expect(all(n.startswith(rollback_cli._CLI_PARAM_PREFIX) for n in owned), "reserved prefix")
    _expect(f'startswith("{rollback_cli._CLI_PARAM_PREFIX}")' in _WORKER_SRC and 'k == "allow_unpinned"' in _WORKER_SRC, "worker reservation")


def test_command_set_and_parser_registration() -> None:
    _expect(rollback_cli.ROLLBACK_CLI_COMMANDS == frozenset(_ACTIONS), "command set")
    parser = _build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(sub_action.choices) == set(_ACTIONS), "registered subcommands")
    base = ["verify-rollback-test-receipt", "--wheel", "w", "--store-root", "s", "--params", "p"]
    args = parser.parse_args(base)
    _expect(args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60, "defaults")
    _expect(args.key_registry_snapshot_digest is None and not hasattr(args, "pubkey_raw_base64"), "no single pubkey flag")
    _expect(parser.parse_args([*base, "--allow-unsigned"]).require_signed is False, "--allow-unsigned")
    for bad in ([*base, "--require-signed", "--allow-unsigned"], ["verify-rollback-query-log", "--store-root", "s"]):
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(bad)
        _expect(exc.value.code == 2, f"usage error for {bad}")


def test_main_cli_registers_rollback_commands() -> None:
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(_ACTIONS) <= set(sub_action.choices), "main CLI registers rollback commands")
    args = parser.parse_args(["verify-rollback-query-log", "--wheel", "w", "--store-root", "s", "--params", "p"])
    _expect(args.func is rollback_cli._handle_rollback_command, "default handler")
    custom = argparse.ArgumentParser()
    rollback_cli.register_rollback_subparsers(custom.add_subparsers(dest="command", required=True), handler=lambda _a: 7)
    args = custom.parse_args(["verify-rollback-toggle-result", "--wheel", "w", "--store-root", "s", "--params", "p"])
    _expect(args.func(args) == 7, "custom handler")


@pytest.mark.parametrize("cmd,action", sorted(_ACTIONS.items()))
def test_dispatch_attaches_cli_trust_settings_and_never_a_single_pubkey(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {"x": 1})
    seen: dict[str, Any] = {}

    def fake_invoke(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": "PASS"}

    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", fake_invoke)
    base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    digest = "sha256:" + "ab" * 32
    _expect(_invoke(base) == 1 and not seen, "signed run without digest or --allow-unpinned must not reach the worker")
    _expect_in("--key-registry-snapshot-digest required", capsys.readouterr().err)
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest]) == 0, "pinned run")
    _expect(seen["action"] == action and seen["require_signed"] is True and seen["pubkey_raw_base64"] is None, "dispatch")
    _expect_eq(seen["params"], {"x": 1, "_cli_pinned_registry_digest": digest, "_cli_allow_unpinned": False}, "pinned params")
    _expect(seen["ops_source"] is _WORKER_SRC, "ops_source")
    _expect(_invoke([*base, "--allow-unpinned"]) == 0, "explicitly unpinned run")
    _expect_eq(seen["params"], {"x": 1, "_cli_pinned_registry_digest": None, "_cli_allow_unpinned": True}, "unpinned params")
    _expect(_invoke([*base, "--allow-unsigned"]) == 0 and seen["require_signed"] is False, "unsigned run")
    capsys.readouterr()
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest]) == 0, "pinned run (stdout)")
    _expect(loads_strict(capsys.readouterr().out)["status"] == "PASS", "stdout JSON")


@pytest.mark.parametrize("cmd", sorted(_ACTIONS))
@pytest.mark.parametrize("extra", [(), ("--allow-unpinned",)])
def test_allow_unsigned_with_registry_digest_is_a_usage_error_before_the_worker(
    cmd: str, extra: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unsigned", *extra]
    _expect(_invoke([*argv, "--key-registry-snapshot-digest", "sha256:" + "ab" * 32]) == 1, "contradictory flags rejected")
    _expect_in("--allow-unsigned contradicts --key-registry-snapshot-digest", capsys.readouterr().err)


@pytest.mark.parametrize("bad", ["sha256:ABC", "sha256:" + "A" * 64, "md5:" + "a" * 32, "a" * 64, "sha256:" + "a" * 63])
def test_malformed_registry_digest_rejected_before_worker(
    bad: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-rollback-query-log", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    _expect(_invoke([*argv, "--key-registry-snapshot-digest", bad]) == 1, "malformed digest rejected")
    _expect_in("expected 'sha256:<64_lowercase_hex>'", capsys.readouterr().err)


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
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", payload)
    monkeypatch.setattr(rollback_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-rollback-test-receipt", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
    _expect(_invoke(argv) == 1, "reserved/private params rejected")
    _expect_in(needle, capsys.readouterr().err)


def test_path_errors_and_output_preflight(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    arr, dup = tmp_path / "arr.json", tmp_path / "dup.json"
    arr.write_text("[1]", encoding="utf-8")
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    for bad in (arr, dup):
        _expect(_invoke(["verify-rollback-toggle-result", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad), "--allow-unpinned"]) == 1, str(bad))
    link = tmp_path / "link.whl"
    link.symlink_to(wheel)
    ok = fx.write_json(tmp_path / "p.json", {})
    base = ["--store-root", str(store), "--params", str(ok), "--allow-unpinned"]
    _expect(_invoke(["verify-rollback-toggle-result", "--wheel", str(link), *base]) == 1, "symlinked wheel")
    _expect(_invoke(["verify-rollback-toggle-result", "--wheel", str(wheel), *base, "--worker-timeout", "1"]) == 1, "bad wheel")
    existing = fx.write_json(tmp_path / "out.json", {"keep": True})
    out_link = tmp_path / "out_link.json"
    out_link.symlink_to(existing)
    common = ["verify-rollback-query-log", "--wheel", str(wheel), *base]
    _expect(_invoke([*common, "--out", str(existing)]) == 1, "existing output without --allow-overwrite")
    _expect(_invoke([*common, "--out", str(out_link), "--allow-overwrite"]) == 1, "symlinked output")
    _expect(loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}, "existing output untouched")
    _expect_in("error:", capsys.readouterr().err)
    with pytest.raises(ValueError, match="unsupported command"):
        rollback_cli.run_rollback_command(argparse.Namespace(command="verify-other"))


# --- Real-wheel worker behaviour that needs no seeded world ---


@pytest.mark.parametrize("cmd", sorted(_ACTIONS))
def test_wheel_worker_rejects_unknown_empty_and_worker_side_reserved_params(
    cmd: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, store = fx.dummy_env(tmp_path)
    cases = [("unk", {"definitely_not_an_argument": 1}, "unknown arguments"), ("empty", {}, "missing required argument")]
    for name, payload, needle in cases:
        params = fx.write_json(tmp_path / f"{name}.json", payload)
        argv = [cmd, "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
        _expect(_invoke(argv) == 1, name)
        _expect_in(needle, capsys.readouterr().err)


def _bypass(wheel: Path, store: Path, params: dict[str, Any], *, require_signed: bool = True) -> None:
    invoke_pr45_worker(wheel_path=wheel, store_root=store, action="verify_rollback_test_receipt", params=params,
                       require_signed=require_signed, ops_source=_WORKER_SRC)


@pytest.mark.parametrize(
    "extra,needle",
    [
        *[({name: "x"}, "worker-injected names forbidden") for name in _INJECTED],
        ({"_cli_sneaky": True}, "CLI-owned names forbidden"),
        ({"allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"_cli_allow_unpinned": "yes"}, "_cli_allow_unpinned: expected bool"),
        ({"_cli_pinned_registry_digest": "sha256:zz"}, "_cli_pinned_registry_digest: expected"),
        ({"_cli_allow_unpinned": False}, "key_registry_snapshot_digest: required when signed"),
    ],
)
def test_worker_enforces_reserved_names_even_when_the_cli_is_bypassed(
    extra: dict[str, Any], needle: str, built_wheel: Path, tmp_path: Path
) -> None:
    _, store = fx.dummy_env(tmp_path)
    params = {"receipt_locator": fx.loc_dict("rollback_test_receipt", "r"), "_cli_allow_unpinned": True, **extra}
    with pytest.raises(ValueError, match=needle):
        _bypass(built_wheel, store, params)


def test_worker_rejects_unsigned_mode_with_a_registry_digest_even_when_the_cli_is_bypassed(built_wheel: Path, tmp_path: Path) -> None:
    _, store = fx.dummy_env(tmp_path)
    params = {"receipt_locator": fx.loc_dict("rollback_test_receipt", "r"), "_cli_pinned_registry_digest": "sha256:" + "ab" * 32}
    with pytest.raises(ValueError, match="contradicts unsigned mode"):
        _bypass(built_wheel, store, params, require_signed=False)


def test_worker_rejects_wrongly_typed_clock_and_locator_params(built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, store = fx.dummy_env(tmp_path)
    for name, extra in (("clock", {"clock": {"$schema": "smart_ads/clock_attestation/v1"}}), ("loc", {"receipt_locator": {"$schema": "smart_ads/artifact_locator/v1"}})):
        payload = {"receipt_locator": fx.loc_dict("rollback_test_receipt", "r"), **extra}
        params = fx.write_json(tmp_path / f"{name}.json", payload)
        argv = ["verify-rollback-test-receipt", "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
        _expect(_invoke(argv) == 1, name)
        _expect_in("error:", capsys.readouterr().err)


# --- Real-wheel E2E: signed Ed25519 store with a 10-role registry-pinned rollback world ---


def _run(
    w: fx.S14World, wheel: Path, params: dict[str, Any], tmp: Path, *, cmd: str = "verify-rollback-toggle-result",
    root: Path | None = None, digest: str | None = None, extra: tuple[str, ...] = (), pin: bool = True,
) -> tuple[int, Path]:
    """Run one command; `pin=False` omits the registry digest (needed for `--allow-unsigned`, which contradicts it)."""
    params_path = fx.write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(root or w.root), "--params", str(params_path), "--out", str(out), *extra]
    if pin:
        argv += ["--key-registry-snapshot-digest", digest or w.registry_digest]
    return _invoke(argv), out


def _pass_data(w: fx.S14World, wheel: Path, cmd: str, tmp: Path) -> dict[str, Any]:
    rc, out = _run(w, wheel, w.params_for(cmd), tmp, cmd=cmd)
    _expect(rc == 0, f"{cmd} expected PASS, rc={rc}")
    data: dict[str, Any] = loads_strict(out.read_text(encoding="utf-8"))
    return data


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_signed_pass_for_every_command_is_read_only(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path) -> None:
    before = fx.store_names(world.root)
    data = _pass_data(world, built_wheel, cmd, tmp_path)
    _expect(data["status"] == "PASS" and data["verified"] == _VERIFIED[cmd] and data["require_signed"] is True, "PASS envelope")
    _expect(data["registry_pinned"] is True and data["pinned_registry_digest"] == world.registry_digest, "registry pinned")
    _expect(data["allow_unpinned"] is False and "pubkey_pinned" not in data, "no unpinned / single pubkey")
    _expect(data["smart_ads_file"].endswith("smart_ads/__init__.py"), "smart_ads file")
    _expect(data["result"]["role_key_ids_verified"] is True, "role pins verified")
    _expect(isinstance(data["result"]["clock_lower_us"], int) and isinstance(data["result"]["clock_upper_us"], int), "clock bounds")
    _expect(fx.store_names(world.root) == before, "store untouched")


def test_real_wheel_results_bind_the_seeded_world(world: fx.S14World, built_wheel: Path, tmp_path: Path) -> None:
    toggle = _pass_data(world, built_wheel, "verify-rollback-toggle-result", tmp_path / "t")["result"]
    _expect_eq(toggle["toggle_result_locator"], world.locs["result"].to_dict(), "toggle result locator")
    _expect_eq(toggle["effect_proof_locator"], world.locs["proof"].to_dict(), "effect proof locator")
    _expect_eq(toggle["authorization_locator"], world.locs["auth"].to_dict(), "authorization locator")
    log = _pass_data(world, built_wheel, "verify-rollback-query-log", tmp_path / "q")["result"]
    _expect(log["query_log_locator"] == world.locs["log"].to_dict() and log["stats"]["gateway_success_count"] == 200, "query log")
    rec = _pass_data(world, built_wheel, "verify-rollback-test-receipt", tmp_path / "r")["result"]
    _expect_eq(rec["receipt_locator"], world.locs["receipt"].to_dict(), "receipt locator")
    _expect_eq(rec["toggle_result_verified"]["toggle_result_locator"], world.locs["result"].to_dict(), "receipt toggle result")
    _expect_eq(rec["query_log_verified"]["stats"]["legacy_success_count"], 400, "legacy success count")
    _expect_eq(rec["query_log_verified"]["stats"]["dispatch_rate_per_second"], 10, "derived dispatch rate")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_wrong_registry_digest_rejected(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path, cmd=cmd, digest="sha256:" + "0" * 64)
    _expect_fail_closed(rc, out, capsys, "does not match the pinned digest")


def test_real_wheel_missing_registry_digest_needs_explicit_opt_out(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = fx.write_json(tmp_path / "params.json", world.params_for("verify-rollback-toggle-result"))
    base = ["verify-rollback-toggle-result", "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(params)]
    _expect(_invoke(base) == 1, "signed run without digest rejected")
    _expect_in("--key-registry-snapshot-digest required", capsys.readouterr().err)
    out = tmp_path / "unpinned.json"
    _expect(_invoke([*base, "--allow-unpinned", "--out", str(out)]) == 0, "explicit opt-out passes")
    data = loads_strict(out.read_text(encoding="utf-8"))
    _expect(data["status"] == "PASS" and data["registry_pinned"] is False and data["pinned_registry_digest"] is None, "unpinned envelope")
    _expect(data["allow_unpinned"] is True and data["require_signed"] is True and data["result"]["role_key_ids_verified"] is True, "still signed")


def test_real_wheel_allow_unpinned_drops_role_pins_but_default_requires_them(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd = "verify-rollback-test-receipt"
    no_roles = {k: v for k, v in world.params_for(cmd).items() if k != "expected_role_key_ids"}
    rc, out = _run(world, built_wheel, no_roles, tmp_path / "pinned", cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "expected_role_key_ids: required")
    rc, out = _run(world, built_wheel, no_roles, tmp_path / "open", cmd=cmd, extra=("--allow-unpinned",))
    data = loads_strict(out.read_text(encoding="utf-8"))
    _expect(rc == 0 and data["result"]["role_key_ids_verified"] is False, "open run passes without role pins")
    _expect(data["registry_pinned"] is True and data["allow_unpinned"] is True, "registry still pinned")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
@pytest.mark.parametrize(
    "swap,needle",
    [
        ({"rollback_verifier": "hermes_runtime"}, "pairwise distinct"),
        ({"consumer_routing_verifier": "policy_owner", "policy_owner": "consumer_routing_verifier"}, "does not match expected_role_key_ids"),
    ],
    ids=["non_distinct", "wrong_pin"],
)
def test_real_wheel_bad_role_pins_rejected(cmd: str, swap: dict[str, str], needle: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    roles = {**world.role_ids, **{role: world.role_ids[other] for role, other in swap.items()}}
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), "expected_role_key_ids": roles}, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, needle)


@pytest.fixture(scope="module")
def wrong_signer_world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S14World:
    """The toggle result is signed by `rollback_verifier` instead of `consumer_routing_verifier`."""
    return fx.seed_s14_world(tmp_path_factory.mktemp("rollback_wrong_signer"), keys, signer={"result": "rollback_verifier"})


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_record_signed_by_wrong_role_key_rejected(cmd: str, wrong_signer_world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(wrong_signer_world, built_wheel, wrong_signer_world.params_for(cmd), tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "rollback_toggle_result.integrity.key_id")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_unresolvable_locators_fail_closed(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swap = {_LOCATOR_PARAM[cmd]: fx.loc_dict(_VERIFIED[cmd], "ghost")}
    before = fx.store_names(world.root)
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), **swap}, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "error:")
    _expect(fx.store_names(world.root) == before, "store untouched")


def test_real_wheel_signed_query_log_requires_effect_proof_locator(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd = "verify-rollback-query-log"
    _expect("effect_proof_locator" in world.params_for(cmd), "fixture params must carry effect_proof_locator when signed")
    params = {k: v for k, v in world.params_for(cmd).items() if k != "effect_proof_locator"}
    rc, out = _run(world, built_wheel, params, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "effect_proof_locator: required when require_signed=True")


def _tampered_run(world: fx.S14World, wheel: Path, tmp: Path, *, cmd: str, name: str, extra: tuple[str, ...]) -> tuple[int, Path]:
    root = fx.copy_store(world, tmp / "store_copy")
    fx.tamper_object(root, world.locs[name])
    return _run(world, wheel, world.params_for(cmd), tmp, cmd=cmd, root=root, extra=extra, pin="--allow-unsigned" not in extra)


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_rejects_tampered_store_object(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _tampered_run(world, built_wheel, tmp_path, cmd=cmd, name="result", extra=())
    _expect_fail_closed(rc, out, capsys, "SHA-256 mismatch")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_allow_unsigned_never_passes_the_rollback_verifiers(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The S14 verifiers authenticate every bound `ClockAttestation`, which needs a signature verifier: unsigned mode fails closed."""
    params = {k: v for k, v in world.params_for(cmd).items() if k not in ("clock", "previous_clock")}
    rc, out = _run(world, built_wheel, params, tmp_path, cmd=cmd, extra=("--allow-unsigned",), pin=False)
    _expect_fail_closed(rc, out, capsys, "signature_verifier required to authenticate ClockAttestation")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_allow_unsigned_rejects_tampered_store_object(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _tampered_run(world, built_wheel, tmp_path, cmd=cmd, name="proof", extra=("--allow-unsigned",))
    err = capsys.readouterr().err
    _expect(rc == 1 and not out.exists() and "error:" in err and "PASS" not in err, f"unsigned tampered run must fail closed: {err!r}")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_allow_unsigned_with_registry_digest_is_rejected_end_to_end(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path, cmd=cmd, extra=("--allow-unsigned",))
    _expect_fail_closed(rc, out, capsys, "--allow-unsigned contradicts --key-registry-snapshot-digest")


@pytest.mark.parametrize(
    "build,needle",
    [
        (lambda w: {k: v for k, v in w.clock.items() if k != "integrity"}, "missing=['integrity']"),
        (lambda w: {**w.clock, "now_utc": "2026-12-01T12:01:20.000000Z"}, "integrity.content_digest"),
        (lambda w: fx.bad_sig_clock(w.clock), "Ed25519 signature verification failed"),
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
    _expect_fail_closed(rc, out, capsys, needle)


def test_real_wheel_signed_mode_requires_a_clock(world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = {k: v for k, v in world.params_for("verify-rollback-query-log").items() if k not in ("clock", "previous_clock")}
    rc, out = _run(world, built_wheel, params, tmp_path, cmd="verify-rollback-query-log")
    _expect_fail_closed(rc, out, capsys, "clock: ClockAttestation required when require_signed=True")


@pytest.mark.parametrize(("qid", "dispatch"), [("l-000", fx.T0 - 15), ("b-000", fx.T0 + 215)])
def test_real_wheel_rejects_ambiguous_guard_band_dispatch(qid: str, dispatch: int, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def move(raw: list[dict[str, Any]]) -> None:
        for d in raw:
            if d["query_id"] == qid:
                d.update(dispatch_epoch_ms=dispatch, completion_epoch_ms=dispatch + 20, latency_ms=20)

    w = fx.seed_s14_world(tmp_path / "w", keys, entries=(move,))
    for idx, cmd in enumerate(("verify-rollback-query-log", "verify-rollback-test-receipt")):
        rc, out = _run(w, built_wheel, w.params_for(cmd), tmp_path / f"run{idx}", cmd=cmd)
        _expect_fail_closed(rc, out, capsys, "guard band")


def test_registry_pinned_verifier_bounds_s14_timestamps_unknown_to_the_worker_core(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`drained_at_utc` is absent from `_ENVELOPE_TS_FIELDS`; only the pinned wrapper can enforce signer validity on it."""
    w = fx.seed_s14_world(tmp_path / "w", keys, key_until={"routing_runtime": "2026-12-01T12:00:00Z"})
    for idx, cmd in enumerate(fx.CLI_COMMANDS):
        rc, out = _run(w, built_wheel, w.params_for(cmd), tmp_path / f"run{idx}", cmd=cmd)
        _expect_fail_closed(rc, out, capsys, "envelope timestamp outside signer validity interval")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_symlinked_store_root_and_params_rejected(cmd: str, world: fx.S14World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = fx.write_json(tmp_path / "params.json", world.params_for(cmd))
    root_link, params_link = tmp_path / "root_link", tmp_path / "params_link.json"
    root_link.symlink_to(world.root, target_is_directory=True)
    params_link.symlink_to(params)
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path / "a", cmd=cmd, root=root_link)
    _expect_fail_closed(rc, out, capsys, "symlink path forbidden")
    argv = [cmd, "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(params_link),
            "--key-registry-snapshot-digest", world.registry_digest]
    _expect(_invoke(argv) == 1, "symlinked params rejected")
    _expect_in("symlink path forbidden", capsys.readouterr().err)
