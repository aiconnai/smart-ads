"""Tests for the wheel-backed Subprojeto 16 stabilization & incident-rollback CLI."""
from __future__ import annotations

import argparse
import ast
import inspect
import os
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage import object_store as object_store_mod
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application import incident_rollback_verification as irv, stabilization_verification as stv
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.contract import test_packaging_boundary as boundary
from tests.governance import _s16_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tests.security import test_ratified_tooling_completeness as completeness
from tests.unit._s16_readiness_fixtures import make_completion_retention_head, make_inc_events_stub, put_inc_auth_stub
from tools.governance import cli as gov_cli, gov1_wheel, p1 as gov_p1, post_cutover_cli, pr45_worker_post_cutover_ops
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES, invoke_pr45_worker

_TOOLS_GOV, _TESTS_GOV = REPO_ROOT / "tools" / "governance", REPO_ROOT / "tests" / "governance"
_ACTIONS = {cmd: cmd.replace("-", "_") for cmd in fx.CLI_COMMANDS}
_INJECTED = ("store", "signature_verifier", "require_signed", "routing_analyzer")
_WORKER_SRC = pr45_worker_post_cutover_ops.WORKER_POST_CUTOVER_OPS_SOURCE
_OWNED_TOOLS = ("post_cutover_cli.py", "pr45_worker_post_cutover_ops.py")
_OWNED_TESTS = ("test_post_cutover_cli.py", "_s16_cli_fixtures.py")
_NEW_MODULES = (
    "smart_ads.application.incident_rollback_verification",
    "smart_ads.application.stabilization_verification",
    "smart_ads.contracts.incident_rollback",
    "smart_ads.contracts.stabilization",
)
_BASE_PARAMS = ("store", "bucket_locator", "cutover_effect_proof_locator", "cutover_execution_result_locator")
_TAIL_PARAMS = ("clock", "previous_clock", "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids", "cert_7b_role_key_ids", "cert_7b_algorithm_digests")
_TAIL_VER = ("signature_verifier", "require_signed", "allow_unpinned", "expected_clock_key_id", "routing_analyzer")
_ID_PINS = ("expected_gate4_verifier_identity", "expected_validator_identity")
_SIGNATURES = {
    stv.verify_stabilization_hour_bucket: (*_BASE_PARAMS, *_TAIL_PARAMS, *_ID_PINS, *_TAIL_VER, "require_healthy"),
    stv.verify_stabilization_period_completion: ("store", "completion_locator", "observed_incident_rollback_locators", "cutover_effect_proof_locator", *_TAIL_PARAMS, "incident_role_key_ids", "retention_role_key_ids", "retention_root_set_head_locator", *_ID_PINS, *_TAIL_VER),
    irv.verify_incident_rollback_result: ("store", "effect_proof_locator", "incident_rollback_result_locator", *_TAIL_PARAMS, *_TAIL_VER, "expected_capability_registry_key_id", *_ID_PINS, "observed_live_certification_head_locator"),
    irv.verify_incident_rollback_receipt: ("store", "receipt_locator", "observed_injected_query_ids", *_TAIL_PARAMS, *_TAIL_VER, "expected_capability_registry_key_id", *_ID_PINS, "observed_live_certification_head_locator"),
}


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("s16_whl"))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("s16_keys"))


@pytest.fixture(scope="module")
def head_world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S16World:
    return fx.seed_s16_world(tmp_path_factory.mktemp("s16_head_world"), keys, include_completion=False)


def _expect(c: object, m: str = "expectation failed") -> None:
    if not c:
        raise AssertionError(m)
def _expect_eq(a: object, b: object, m: str = "") -> None: _expect(a == b, f"{m}: {a!r} != {b!r}")
def _expect_in(needle: str, haystack: str) -> None: _expect(needle in haystack, f"{needle!r} not found in {haystack!r}")
def _expect_fail_closed(rc: int, out: Path, capsys: pytest.CaptureFixture[str], needle: str) -> None:
    err = capsys.readouterr().err
    _expect(rc == 1 and not out.exists(), f"expected fail-closed, got rc={rc} out={out.exists()}: {err!r}")
    _expect_in(needle, err)
def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="post-cutover-test")
    post_cutover_cli.register_post_cutover_subparsers(p.add_subparsers(dest="command", required=True))
    return p
def _invoke(argv: list[str]) -> int:
    a = _build_parser().parse_args(argv)
    return int(a.func(a))


def _check_ast_budget(tree: ast.AST, *, label: str, forbidden_roots: tuple[str, ...]) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _expect(not alias.name.startswith(forbidden_roots), f"{label}: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            _expect(not node.module.startswith(forbidden_roots), f"{label}: {node.module}")
        elif isinstance(node, ast.Assert):
            raise AssertionError(f"{label}: plain assert at line {node.lineno}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            _expect(span <= 49, f"{label}.{node.name}: {span} lines > 49")


def _worker_constant(name: str) -> Any:
    for node in ast.parse(_WORKER_SRC).body:
        if not isinstance(node, ast.Assign):
            continue
        for t in node.targets:
            if isinstance(t, ast.Name) and t.id == name:
                val = node.value.args[0] if isinstance(node.value, ast.Call) else node.value
                if isinstance(val, ast.GeneratorExp):
                    it = val.generators[0].iter
                    if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) and it.func.attr == "split":
                        return frozenset(f"smart_ads/{k}/v1" for k in ast.literal_eval(it.func.value).split())
                return ast.literal_eval(val)
            if isinstance(t, ast.Tuple) and isinstance(node.value, ast.Tuple):
                for elt, val in zip(t.elts, node.value.elts):
                    if isinstance(elt, ast.Name) and elt.id == name:
                        return ast.literal_eval(val)
    raise AssertionError(f"worker source defines no constant {name}")


def test_ast_budgets_zero_asserts_and_cli_wiring() -> None:
    with pytest.raises(AssertionError, match="boom"):
        _expect(False, "boom")
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for directory, names, roots in ((_TOOLS_GOV, _OWNED_TOOLS, ("smart_ads",)), (_TESTS_GOV, _OWNED_TESTS, ())):
        for name in names:
            src = (directory / name).read_text(encoding="utf-8")
            _expect(len(src.splitlines()) <= 550, f"{name} exceeds 550 lines")
            _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
            _check_ast_budget(ast.parse(src, filename=name), label=name, forbidden_roots=roots)
    _check_ast_budget(ast.parse(_WORKER_SRC), label="WORKER_POST_CUTOVER_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"))
    cli_src = (_TOOLS_GOV / "cli.py").read_text(encoding="utf-8")
    _expect("    post_cutover_cli,\n" in cli_src and "post_cutover_cli.register_post_cutover_subparsers(sub)" in cli_src, "cli.py wiring")


def test_packaged_module_lockstep_is_105_across_every_registry() -> None:
    _expect(len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 105 == len(_EXPECTED_PACKAGED_MODULES), "module count")
    _expect_eq(set(_EXPECTED_PACKAGED_MODULES), gov1_wheel.EXPECTED_PACKAGED_MODULES, "certification_7a vs gov1_wheel")
    _expect_eq(boundary.EXPECTED_PACKAGED_MODULES, gov1_wheel.EXPECTED_PACKAGED_MODULES, "boundary vs gov1_wheel")
    _expect_eq(completeness.EXPECTED_PACKAGED_MODULE_COUNT, 105, "completeness count")
    _expect(set(_NEW_MODULES) <= gov1_wheel.EXPECTED_PACKAGED_MODULES and len(set(_NEW_MODULES)) == 4, "4 S16 modules")
    _expect(list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8")), "sorted")


def test_worker_dispatcher_and_verifier_signature_parity(tmp_path: Path) -> None:
    names = {n.name for n in ast.parse(_WORKER_SRC).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    _expect("_op_verify_stabilization_hour_bucket" in names and "_RegistryPinnedVerifier" in names, "worker handlers")
    _expect("raise SystemExit(_run_post_cutover_worker_main(POST_CUTOVER_ACTION_HANDLERS))" in _WORKER_SRC, "worker main")
    for cmd, action in _ACTIONS.items():
        _expect(f'"{action}":' in _WORKER_SRC and f'"{fx.VERIFIED[cmd]}"' in _WORKER_SRC, cmd)
    for fn, expected in _SIGNATURES.items():
        params = inspect.signature(fn).parameters
        _expect_eq(tuple(params), expected, fn.__name__)
        _expect(all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params.values()), f"{fn.__name__} kwonly")
    _expect_eq(frozenset(_worker_constant("_POST_CUTOVER_INJECTED_NAMES")), post_cutover_cli._POST_CUTOVER_INJECTED_NAMES, "injected")
    _expect_eq(set(_INJECTED), post_cutover_cli._POST_CUTOVER_INJECTED_NAMES, "injected test table")
    p = fx.write_json(tmp_path / "p.json", {"x": 1})
    _, attached = post_cutover_cli._build_post_cutover_dispatch(argparse.Namespace(command=fx.CLI_COMMANDS[0], params=str(p)), registry_digest=None, allow_unpinned=False)
    _expect_eq(set(attached) - {"x"}, {_worker_constant("_POST_CUTOVER_CLI_DIGEST"), _worker_constant("_POST_CUTOVER_CLI_HEAD"), _worker_constant("_POST_CUTOVER_CLI_PRE_HEADS"), _worker_constant("_POST_CUTOVER_CLI_UNPINNED")}, "owned")
    _expect(len(_worker_constant("_POST_CUTOVER_TIMELESS_SCHEMAS")) == 23, "23 timeless schemas")


def test_command_set_and_parser_registration() -> None:
    _expect(post_cutover_cli.POST_CUTOVER_CLI_COMMANDS == frozenset(_ACTIONS), "command set")
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(_ACTIONS) <= set(sub_action.choices), "main CLI registers S16 commands")
    base = ["verify-stabilization-hour-bucket", "--wheel", "w", "--store-root", "s", "--params", "p"]
    args = parser.parse_args(base)
    _expect(args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60, "defaults")
    _expect(parser.parse_args(["verify-stabilization-period-completion", *base[1:]]).worker_timeout == 300, "completion default timeout")
    _expect(args.key_registry_snapshot_digest is None and not hasattr(args, "pubkey_raw_base64"), "no single pubkey flag")
    _expect(parser.parse_args([*base, "--allow-unsigned"]).require_signed is False, "--allow-unsigned")


@pytest.mark.parametrize("cmd,action", sorted(_ACTIONS.items()))
def test_pre_worker_dispatch_and_trust_flags(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {"x": 1})
    seen: dict[str, Any] = {}
    monkeypatch.setattr(post_cutover_cli, "invoke_pr45_worker", lambda **kw: seen.update(kw) or {"status": "PASS"})
    base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    digest = "sha256:" + "ab" * 32
    _expect(_invoke(base) == 1 and not seen, "signed without digest or --allow-unpinned")
    _expect_in("--key-registry-snapshot-digest required", capsys.readouterr().err)
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest]) == 0, "pinned run")
    _expect(seen["action"] == action and seen["require_signed"] is True and seen["pubkey_raw_base64"] is None and seen["allowed_statuses"] == ("PASS",), "dispatch")
    _expect_eq(seen["params"], {"x": 1, "_cli_pinned_registry_digest": digest, "_cli_current_key_state_head_digest": None, "_cli_pre_head_registry_digests": None, "_cli_allow_unpinned": False}, "pinned params")
    pre_d = "sha256:" + "cd" * 32
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest, "--current-key-state-head-digest", digest, "--pre-head-registry-digest", pre_d]) == 0, "pre-head dispatch")
    _expect_eq(seen["params"]["_cli_pre_head_registry_digests"], [pre_d], "pre-head forwarded")
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest, "--pre-head-registry-digest", pre_d]) == 1, "pre-head without head")
    _expect_in("--pre-head-registry-digest requires --current-key-state-head-digest", capsys.readouterr().err)
    _expect(_invoke([*base, "--allow-unpinned"]) == 0, "explicit unpinned")
    _expect(seen["allowed_statuses"] == ("UNANCHORED_DIAGNOSTIC",), "unpinned diagnostic status")
    for flag, msg in (("--allow-unpinned", "contradicts pinned registry/head digest"), ("--allow-unsigned", "contradicts pinned registry/head digest")):
        _expect(_invoke([*base, flag, "--key-registry-snapshot-digest", digest]) == 1, f"{flag} + reg")
        _expect_in(msg, capsys.readouterr().err)
        _expect(_invoke([*base, flag, "--current-key-state-head-digest", digest]) == 1, f"{flag} + head")
        _expect_in(msg, capsys.readouterr().err)
        _expect(_invoke([*base, flag, "--pre-head-registry-digest", pre_d]) == 1, f"{flag} + pre-head")
        _expect_in(msg, capsys.readouterr().err)


@pytest.mark.parametrize(
    "payload,needle",
    [
        *[({name: "x"}, "worker-injected names forbidden") for name in _INJECTED],
        ({"_cli_pinned_registry_digest": "sha256:" + "0" * 64}, "CLI-owned names forbidden"),
        ({"_cli_allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"allow_unpinned": True}, "CLI-owned names forbidden"),
        ({"nested": [{"priv_pem": "SECRET"}]}, "private key field"),
    ],
)
def test_reserved_and_private_params_rejected_before_worker(
    payload: dict[str, Any], needle: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", payload)
    monkeypatch.setattr(post_cutover_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-incident-rollback-result", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
    _expect(_invoke(argv) == 1, "rejected before worker")
    _expect_in(needle, capsys.readouterr().err)


def test_path_errors_malformed_digest_and_output_preflight(built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    ok = fx.write_json(tmp_path / "p.json", {})
    _expect(_invoke(["verify-stabilization-hour-bucket", "--wheel", str(wheel), "--store-root", str(store),
                     "--params", str(ok), "--key-registry-snapshot-digest", "sha256:ABC"]) == 1, "bad digest")
    _expect_in("expected 'sha256:<64_lowercase_hex>'", capsys.readouterr().err)
    existing = fx.write_json(tmp_path / "out.json", {"keep": True})
    (out_link := tmp_path / "out_link.json").symlink_to(existing)
    common = ["verify-incident-rollback-receipt", "--wheel", str(wheel), "--store-root", str(store), "--allow-unpinned", "--params", str(ok)]
    _expect(_invoke([*common, "--out", str(existing)]) == 1, "existing out")
    _expect(_invoke([*common, "--out", str(out_link), "--allow-overwrite"]) == 1, "symlink out")
    _expect(loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}, "existing out untouched")
    with pytest.raises(ClosedValidationError, match="read-only"):
        FilesystemCellObjectStore(store, read_only=True).put_bytes(b"ro-deny")
    empty = tmp_path / "empty_store"
    empty.mkdir()
    _expect(_invoke(["verify-stabilization-hour-bucket", "--wheel", str(wheel), "--store-root", str(empty),
                     "--params", str(ok), "--allow-unpinned"]) == 1, "missing sha256 fails before worker")
    _expect_in("store_root.sha256", capsys.readouterr().err)
    _expect(not (empty / "sha256").exists(), "failed CLI must not mutate empty store_root")
    with pytest.raises(ValueError, match="sha256"):
        invoke_pr45_worker(wheel_path=built_wheel, store_root=empty, action="verify_stabilization_hour_bucket",
                           params={"_cli_allow_unpinned": True}, require_signed=True, ops_source=_WORKER_SRC)
    _expect(not (empty / "sha256").exists(), "direct worker must not create sha256 in empty store")
    with pytest.raises(ValueError, match="unsupported command"):
        post_cutover_cli.run_post_cutover_command(argparse.Namespace(command="verify-other"))
@pytest.mark.parametrize(
    "extra,needle,require_signed",
    [
        *[({name: "x"}, "worker-injected names forbidden", True) for name in _INJECTED],
        ({"_cli_sneaky": True}, "CLI-owned names forbidden", True),
        ({"allow_unpinned": True}, "CLI-owned names forbidden", True),
        ({"_cli_allow_unpinned": False}, "key_registry_snapshot_digest: required when signed", True),
        ({"_cli_pinned_registry_digest": "sha256:" + "ab" * 32, "_cli_allow_unpinned": True}, "contradicts pinned registry/head digest", True),
        ({"_cli_pinned_registry_digest": "sha256:" + "ab" * 32}, "contradicts unsigned mode", False),
    ],
)
def test_worker_enforces_trust_rules_on_direct_bypass(
    extra: dict[str, Any], needle: str, require_signed: bool, built_wheel: Path, tmp_path: Path
) -> None:
    _, store = fx.dummy_env(tmp_path)
    params = {"bucket_locator": fx.loc("smart_ads/stabilization_hour_bucket/v1", "b").to_dict(),
              "cutover_effect_proof_locator": fx.loc("smart_ads/effect_proof/v1", "p").to_dict(),
              "_cli_allow_unpinned": True, **extra}
    if not require_signed:
        params.pop("_cli_allow_unpinned")
    with pytest.raises(ValueError, match=needle):
        invoke_pr45_worker(wheel_path=built_wheel, store_root=store, action="verify_stabilization_hour_bucket",
                           params=params, require_signed=require_signed, ops_source=_WORKER_SRC)


def test_registry_pinned_verifier_bounds_s16_and_nested_timestamps(
    keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path
) -> None:
    until = {r: fx.EXPIRED_UNTIL for r in fx.EXPIRED_PROBE_ROLES}
    w = fx.seed_s16_world(tmp_path / "w", keys, include_completion=False, key_until=until)
    cases = fx.timestamp_probe_cases(w)
    out = invoke_pr45_worker(
        wheel_path=built_wheel, store_root=w.root, action="probe_registry_pinned",
        params={"digest": w.registry_digest, "envelopes": [{"envelope": env, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[env["$schema"]]}
                                                           for _, env, _ in cases]},
        require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC),
    )
    for (label, _, expected), actual in zip(cases, out["results"], strict=True):
        _expect(expected in actual, f"{label}: expected {expected!r} in {actual!r}")
def _run_cli(w: fx.S16World, wheel: Path, cmd: str, tmp: Path, *, digest: str | None = None, head_digest: str | None = None,
             pre_heads: tuple[str, ...] = (), root: Path | None = None, allow_unpinned: bool = False) -> tuple[int, Path]:
    params_path = fx.write_json(tmp / "params.json", w.params_for(cmd))
    out = tmp / "result.json"
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(root or w.root), "--params", str(params_path), "--out", str(out)]
    if allow_unpinned:
        argv.append("--allow-unpinned")
    else:
        argv += ["--key-registry-snapshot-digest", digest or w.registry_digest]
        if (hd := head_digest or (w.head_loc.content_digest if w.head_loc is not None else None)) is not None:
            argv += ["--current-key-state-head-digest", hd]
        for ph in pre_heads:
            argv += ["--pre-head-registry-digest", ph]
    return _invoke(argv), out
@pytest.mark.parametrize("cmd", ("verify-stabilization-hour-bucket", "verify-incident-rollback-result", "verify-incident-rollback-receipt"))
def test_real_wheel_negatives_tamper_wrong_digest_and_wrong_role(
    cmd: str, head_world: fx.S16World, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = _run_cli(head_world, built_wheel, cmd, tmp_path / "wrong_dig", digest="sha256:" + "0" * 64)
    _expect_fail_closed(rc, out, capsys, "does not match the pinned digest")
    tampered = fx.copy_store(head_world.root, tmp_path / "tampered_store")
    head_param, role = fx.HEAD_PARAM[cmd]
    fx.tamper_object(tampered, ArtifactLocator.from_dict(head_world.params_for(cmd)[head_param]))
    rc_t, out_t = _run_cli(head_world, built_wheel, cmd, tmp_path / "t", root=tampered)
    _expect_fail_closed(rc_t, out_t, capsys, "SHA-256 mismatch")
    wrong_w = fx.seed_s16_world(tmp_path / "wrong_signer", keys, include_completion=False, signer={cmd: "clock"})
    rc_w, out_w = _run_cli(wrong_w, built_wheel, cmd, tmp_path / "w")
    _expect_fail_closed(rc_w, out_w, capsys, f"role_key_ids[{role!r}]")
def test_real_wheel_rejects_unhealthy_flag_and_completion_missing_rollback_arg(
    head_world: fx.S16World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    params_h = fx.write_json(tmp_path / "uh.json", {**head_world.params_for("verify-stabilization-hour-bucket"), "require_healthy": False})
    out_h = tmp_path / "uh_out.json"
    rc_h = _invoke(["verify-stabilization-hour-bucket", "--wheel", str(built_wheel), "--store-root", str(head_world.root),
                    "--params", str(params_h), "--out", str(out_h), "--key-registry-snapshot-digest", head_world.registry_digest])
    _expect_fail_closed(rc_h, out_h, capsys, "CLI requires require_healthy=True")
    comp_params = fx.write_json(tmp_path / "missing_obs.json", {"completion_locator": fx.loc("smart_ads/stabilization_period_completion_record/v1", "c").to_dict()})
    out_c = tmp_path / "c_out.json"
    rc_c = _invoke(["verify-stabilization-period-completion", "--wheel", str(built_wheel), "--store-root", str(head_world.root),
                    "--params", str(comp_params), "--out", str(out_c), "--allow-unpinned"])
    _expect_fail_closed(rc_c, out_c, capsys, "observed_incident_rollback_locators")
def test_real_wheel_rejects_wrong_registry_role_or_action_grant(
    head_world: fx.S16World, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cmd = "verify-incident-rollback-result"
    spoof_p = dict(head_world.params_for(cmd))
    spoof_roles = dict(spoof_p["role_key_ids"])
    spoof_roles["incident_rollback_authorizer"] = keys["capability_registry_authority"].key_id
    spoof_p["role_key_ids"] = spoof_roles
    rc_s = _invoke([cmd, "--wheel", str(built_wheel), "--store-root", str(head_world.root), "--params", str(fx.write_json(tmp_path / "spoof.json", spoof_p)), "--out", str(tmp_path / "spoof_out.json"), "--key-registry-snapshot-digest", head_world.registry_digest])
    _expect_fail_closed(rc_s, tmp_path / "spoof_out.json", capsys, "role_key_ids['incident_rollback_authorizer']")
    wrong_role_w = fx.seed_s16_world(tmp_path / "bad_role", keys, include_completion=False, role_overrides={"incident_rollback_authorizer": "cutover_authorizer"})
    rc_r, out_r = _run_cli(wrong_role_w, built_wheel, cmd, tmp_path / "r")
    _expect_fail_closed(rc_r, out_r, capsys, "role_key_ids['incident_rollback_authorizer']")
    wrong_act_w = fx.seed_s16_world(tmp_path / "bad_act", keys, include_completion=False, action_overrides={"incident_rollback_authorizer": (("smart_ads/authorization_receipt/v1", "cutover_execution"),)})
    rc_a, out_a = _run_cli(wrong_act_w, built_wheel, cmd, tmp_path / "a")
    _expect_fail_closed(rc_a, out_a, capsys, "role_key_ids['incident_rollback_authorizer']")
    bad_action_env = fx.signed_envelope(head_world, {"$schema": "smart_ads/authorization_receipt/v1", "action": "shadow_mode_activation", "issued_at_utc": fx.TS_EARLY}, "cutover_authorizer")
    out_p = invoke_pr45_worker(wheel_path=built_wheel, store_root=head_world.root, action="probe_registry_pinned", params={"digest": head_world.registry_digest, "envelopes": [{"envelope": bad_action_env, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/authorization_receipt/v1"]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))
    _expect_in("disallowed schema/action", out_p["results"][0])
def test_real_wheel_unpinned_diagnostic_status_and_rotated_key_history(head_world: fx.S16World, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path) -> None:
    rc_u, out_u = _run_cli(head_world, built_wheel, "verify-stabilization-hour-bucket", tmp_path / "unp", allow_unpinned=True)
    _expect(rc_u == 0 and loads_strict(out_u.read_text(encoding="utf-8"))["status"] == "UNANCHORED_DIAGNOSTIC", "unpinned cannot claim PASS")
    rot_w = fx.seed_s16_world(tmp_path / "rotated", keys, include_completion=False, key_from={"rollback_verifier": "2026-12-01T14:00:00Z"})
    rc_r, out_r = _run_cli(rot_w, built_wheel, "verify-incident-rollback-receipt", tmp_path / "rot")
    _expect(rc_r == 0 and loads_strict(out_r.read_text(encoding="utf-8"))["status"] == "PASS", "historical cutover ref ignored on rotated key")


def test_real_wheel_rejects_out_inside_store_root(head_world: fx.S16World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ro_store = fx.copy_store(head_world.root, tmp_path / "ro_store")
    digest_hex = head_world.locs["bucket_0"].content_digest.split(":", 1)[1]
    cas_file = ro_store / "sha256" / digest_hex
    orig_bytes = cas_file.read_bytes()
    params_path = fx.write_json(tmp_path / "params.json", head_world.params_for("verify-stabilization-hour-bucket"))
    (ro_store / "sha256" / "scratch").mkdir()
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    (out_dir / "link").symlink_to(ro_store / "sha256" / "scratch")
    bads = [cas_file, out_dir / "link" / ".." / digest_hex]
    up_store = Path(str(ro_store).upper())
    if up_store.exists() and os.path.samefile(ro_store, up_store):
        bads.append(up_store / "sha256" / digest_hex)
    for bad_out in bads:
        rc = _invoke(["verify-stabilization-hour-bucket", "--wheel", str(built_wheel), "--store-root", str(ro_store), "--params", str(params_path), "--out", str(bad_out), "--allow-overwrite", "--key-registry-snapshot-digest", head_world.registry_digest])
        _expect(rc == 1 and capsys.readouterr().err.strip(), "reject --out targeting --store-root")
        _expect(cas_file.read_bytes() == orig_bytes, "CAS object inside store_root untouched")


def test_reject_out_inside_store_samestat_cross_platform(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = tmp_path / "ro_store"
    (store / "sha256").mkdir(parents=True)
    case_out = tmp_path / "RO_STORE" / "sha256" / ("a" * 64)
    real_stat = os.stat(store)
    monkeypatch.setattr(post_cutover_cli.os, "stat", lambda p, *a, _orig=os.stat, **kw: real_stat if Path(p).name.lower() == "ro_store" else _orig(p, *a, **kw))
    monkeypatch.setattr(post_cutover_cli.os, "lstat", lambda p, *a, _orig=os.lstat, **kw: real_stat if Path(p).name.lower() == "ro_store" else _orig(p, *a, **kw))
    with pytest.raises(ValueError, match="must not point inside --store-root"):
        post_cutover_cli._reject_out_inside_store(case_out, store)


def _build_post_window_inc_proof(store: FilesystemCellObjectStore, keys: dict[str, fx.Key], reg: ArtifactLocator, w: fx.S16World, after_ms: int) -> tuple[ArtifactLocator, ArtifactLocator]:
    cut, sf = store.get_json_artifact(w.locs["cut_loc"]), lambda d, r: fx._sign_put(store, keys, reg, d, r)
    run_loc = ArtifactLocator.from_dict(cut["migration_run_context_locator"])
    auth_b, pre_b, subj = put_inc_auth_stub(store, sf, run_loc, w.locs["cut_proof"], w.locs["cut_loc"], w.locs["bucket_0"], tag="cli-b", pre_iso=fx.iso_ms(after_ms - 120), issued_utc=fx.iso_ms(after_ms - 80), valid_until_utc=fx.iso_ms(after_ms + 60_000))
    evs = make_inc_events_stub(sf, run_loc, cut["flag_key"], cut["routing_target"], tog_iso=fx.iso_ms(after_ms - 50), ack_iso=fx.iso_ms(after_ms - 30), drn_iso=fx.iso_ms(after_ms - 10), rbk_iso=fx.iso_ms(after_ms + 100), tag="cli-b", unc_ms=0, tog_ms=after_ms - 50, ack_ms=after_ms - 30, drn_ms=after_ms - 10, rbk_ms=after_ms + 100, auth_loc=auth_b)
    clk_res = fx._make_clk(store, keys, reg, "inc-res-b", (after_ms + 1_000) * 1000)
    s_no = {k: v for k, v in subj.items() if k != "subject_kind"}
    inc_res = sf({"$schema": "smart_ads/incident_rollback_result/v1", "incident_rollback_result_id": "inc-after-b", **s_no, "toggle_event_locator": evs["tog"].to_dict(), "feature_flag_ack_locator": evs["ack"].to_dict(), "rollback_drain_locator": evs["drn"].to_dict(), "feature_flag_readback_locator": evs["rbk"].to_dict(), "final_flag_enabled": False, "effective_legacy_path_transition_at_utc": fx.iso_ms(after_ms), "completed_at_utc": fx.iso_ms(after_ms + 1_000), "clock_attestation_locator": clk_res.to_dict()}, "rollback_executor")
    base = {"migration_run_context_locator": cut["migration_run_context_locator"], "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    inc_proof_b = fx._put_effect_tail(store, keys, reg, base, subj, ("nonce-cli-b", auth_b, inc_res), ("reservation_service", "rollback_executor", "consumption_ledger", "readiness_builder"), (fx.iso_ms(after_ms - 60), fx.iso_ms(after_ms + 1_200), fx.iso_ms(after_ms + 1_400), fx.iso_ms(after_ms + 1_600)))
    return inc_res, inc_proof_b

def test_real_wheel_completion_ignores_post_window_effect_proof_under_new_registry(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = fx.seed_s16_world(tmp_path / "comp", keys, include_completion=True, include_incident=False)
    store, keys2 = FilesystemCellObjectStore(w.root), {**keys, "consumption_ledger": fx.Key(*fx.make_ed25519_keypair(tmp_path / "rot_cl", "cl2"))}
    reg_2 = fx._put_registry(store, keys2, epoch=2, issued_at_utc="2026-12-16T00:00:00Z", extra_entries=({**next(e for e in store.get_json_artifact(w.registry_loc)["entries"] if e["key_id"] == keys["consumption_ledger"].key_id), "lifecycle_state": "revoked"},))
    head_2, after_ms = fx.put_key_state_chain(store, keys, [w.registry_loc, reg_2]), fx.T_CUT_US // 1000 + 360 * 3_600_000
    inc_res, inc_proof_b = _build_post_window_inc_proof(store, keys2, reg_2, w, after_ms)
    sf2 = lambda d, r: fx._sign_put(store, keys2, reg_2, d, r)
    comp_clk2 = fx._make_clk(store, keys2, reg_2, "comp2", (after_ms - 3_600_000) * 1000)
    comp_2 = sf2({**{k: v for k, v in store.get_json_artifact(w.locs["comp"]).items() if k != "integrity"}, "completed_at_utc": fx.iso_ms(after_ms - 3_600_000), "clock_attestation_locator": comp_clk2.to_dict()}, "stabilization_verifier")
    run_loc = ArtifactLocator.from_dict(store.get_json_artifact(comp_2)["migration_run_context_locator"])
    rh1, _ = make_completion_retention_head(store, lambda d, r: fx._sign_put(store, keys, w.registry_loc, d, r), keys, w.registry_loc, cell_ref="cell:cli-ep2", run_loc=run_loc, comp_loc=w.locs["bucket_0"], issued_at_utc="2026-12-15T23:00:00Z", tag="cli-ep1")
    prev_roots = tuple(ArtifactLocator.from_dict(x) for x in store.get_json_artifact(rh1)["live_root_locators"])
    rh2, _ = make_completion_retention_head(store, sf2, keys2, reg_2, cell_ref="cell:cli-ep2", run_loc=run_loc, comp_loc=comp_2, issued_at_utc=fx.iso_ms(after_ms + 3_000), pred_loc=rh1, epoch=2, extra_roots=prev_roots, observed=(inc_res, inc_proof_b), tag="cli-ep2")
    w2 = fx.S16World(w.root, keys2, reg_2, {**w.locs, "comp": comp_2}, head_loc=head_2, ret_head_loc=rh2)
    obs_doc = {**w2.params_for("verify-stabilization-period-completion"), "observed_incident_rollback_locators": [inc_proof_b.to_dict()]}
    obs_params = fx.write_json(tmp_path / "obs_b.json", obs_doc)
    rc2 = _invoke(["verify-stabilization-period-completion", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(obs_params), "--out", str(out2 := tmp_path / "out_obs.json"), "--key-registry-snapshot-digest", reg_2.content_digest, "--current-key-state-head-digest", head_2.content_digest])
    d2 = loads_strict(out2.read_text(encoding="utf-8"))
    _expect(rc2 == 0 and d2["status"] == "PASS" and d2["roles_and_identities_pinned"] is True, "rotated consumption_ledger + retention head PASS")
    for p_k, f_k, frag in (("expected_gate4_verifier_identity", "verifier_build_digest", "verifier_build_digest"), ("expected_validator_identity", "binary_digest", "binary_digest")):
        bad_id_p = fx.write_json(tmp_path / f"b_{f_k}.json", {**obs_doc, p_k: {**obs_doc[p_k], f_k: fx.SHA_C}})
        _expect_fail_closed(_invoke(["verify-stabilization-period-completion", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(bad_id_p), "--out", str(tmp_path / f"o_{f_k}.json"), "--key-registry-snapshot-digest", reg_2.content_digest, "--current-key-state-head-digest", head_2.content_digest]), tmp_path / f"o_{f_k}.json", capsys, frag)
    ret_rh2 = fx.write_json(tmp_path / "ret_rh2.json", {"mode": "closure", "target_locators": [rh2.to_dict()]})
    _expect_fail_closed(gov_cli.main(["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(ret_rh2), "--out", str(tmp_path / "out_rh2n.json"), "--require-signed", "--key-registry-snapshot-digest", reg_2.content_digest]), tmp_path / "out_rh2n.json", capsys, "not in authenticated trust-anchor lineage")
    _expect_fail_closed(gov_cli.main(["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(ret_rh2), "--out", str(tmp_path / "out_rh2o.json"), "--require-signed", "--key-registry-snapshot-digest", w.registry_digest]), tmp_path / "out_rh2o.json", capsys, "not in authenticated trust-anchor lineage")
    _expect(gov_cli.main(["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(ret_rh2), "--out", str(tmp_path / "out_rh2p.json"), "--require-signed", "--key-registry-snapshot-digest", reg_2.content_digest, "--current-key-state-head-digest", head_2.content_digest]) == 0 and loads_strict((tmp_path / "out_rh2p.json").read_text(encoding="utf-8"))["status"] == "PASS", "rotation head closure passes")
    old_p = fx.write_json(tmp_path / "old_obs.json", {**w.params_for("verify-stabilization-period-completion"), "observed_incident_rollback_locators": [inc_proof_b.to_dict()]})
    _expect_fail_closed(_invoke(["verify-stabilization-period-completion", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(old_p), "--out", str(tmp_path / "out_old.json"), "--key-registry-snapshot-digest", w.registry_digest]), tmp_path / "out_old.json", capsys, "snapshot not in authenticated key-state predecessor lineage")
    f_store = FilesystemCellObjectStore(f_root := fx.copy_store(w.root, tmp_path / "foreign_reg"))
    f_reg = fx._put_registry(f_store, keys, epoch=1, issued_at_utc="2026-12-16T00:00:00Z", anchor_key=keys["upstream"])
    fx._sign_put(f_store, keys, f_reg, {**store.get_json_artifact(inc_res), "incident_rollback_result_id": "inc-foreign"}, "rollback_executor")
    _expect_fail_closed(_invoke(["verify-stabilization-period-completion", "--wheel", str(built_wheel), "--store-root", str(f_root), "--params", str(obs_params), "--out", str(tmp_path / "out_f.json"), "--key-registry-snapshot-digest", reg_2.content_digest, "--current-key-state-head-digest", head_2.content_digest]), tmp_path / "out_f.json", capsys, "foreign trust anchor")
def test_real_wheel_completion_rejects_coexisting_failing_store_bucket(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = fx.seed_s16_world(tmp_path / "comp_fail", keys, include_completion=True, include_incident=False)
    bad_store_root = fx.copy_store(w.root, tmp_path / "bad_bucket_store")
    bad_store = FilesystemCellObjectStore(bad_store_root)
    b0 = bad_store.get_json_artifact(w.locs["bucket_0"])
    fx._sign_put(bad_store, keys, w.registry_loc, {**b0, "bucket_id": "stab-000-breach", "gateway_query_count": 100_000, "error_count": 1, "slo_met": False}, "monitoring_verifier")
    rc, out = _run_cli(w, built_wheel, "verify-stabilization-period-completion", tmp_path / "run_bad", root=bad_store_root)
    _expect_fail_closed(rc, out, capsys, "disqualifying bucket detected in store")
def test_worker_pins_protected_release_verifier_on_legacy_seam_release(head_world: fx.S16World, keys: dict[str, fx.Key], built_wheel: Path) -> None:
    store = FilesystemCellObjectStore(head_world.root)
    auth = store.get_json_artifact(ArtifactLocator.from_dict(store.get_json_artifact(head_world.locs["cut_proof"])["authorization_locator"]))
    seam_loc = next(ArtifactLocator.from_dict(p) for p in auth["predecessor_locators"] if p["artifact_type"] == "smart_ads/legacy_seam_release/v1")
    seam_doc = {k: v for k, v in store.get_json_artifact(seam_loc).items() if k != "integrity"}
    bad_seam = gov_p1.sign_envelope({**seam_doc, "integrity": {"key_id": keys["upstream"].key_id, "key_registry_snapshot_locator": head_world.registry_loc.to_dict()}}, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_seam_release/v1"], keys["upstream"].pem)
    out = invoke_pr45_worker(wheel_path=built_wheel, store_root=head_world.root, action="probe_registry_pinned", params={"digest": head_world.registry_digest, "envelopes": [{"envelope": bad_seam, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/legacy_seam_release/v1"]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))
    _expect_in("registry role 'upstream' != 'protected_release_verifier'", out["results"][0])
def test_real_wheel_completion_rejects_noncanonical_case_and_json_suffix(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = fx.seed_s16_world(tmp_path / "comp_case", keys, include_completion=True, include_incident=False)
    for tag, bad_name in (("json_suf", "b" * 64 + ".JSON"), ("upper_hex", "A" * 64)):
        bad_root = fx.copy_store(w.root, tmp_path / f"bad_{tag}")
        (bad_root / "sha256" / bad_name).write_bytes(b"{}")
        with pytest.raises(ClosedValidationError, match="non-canonical case object"):
            FilesystemCellObjectStore(bad_root).iter_object_refs()
        rc, out = _run_cli(w, built_wheel, "verify-stabilization-period-completion", tmp_path / f"run_{tag}", root=bad_root)
        _expect_fail_closed(rc, out, capsys, "non-canonical case object")
    alias_root = fx.copy_store(w.root, tmp_path / "alias_only")
    (alias_root / "sha256" / ("A" * 64)).write_bytes(b"{}")
    if (alias_root / "sha256" / ("a" * 64)).exists():
        with pytest.raises(ClosedValidationError, match="non-canonical case alias"):
            FilesystemCellObjectStore(alias_root).get_bytes("cell-object:sha256:" + "a" * 64)
def test_r15_object_store_scandir_fallback(head_world: fx.S16World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(object_store_mod, "fcntl", None)
    _expect(FilesystemCellObjectStore(head_world.root).get_json_artifact(head_world.locs["bucket_0"])["$schema"] == "smart_ads/stabilization_hour_bucket/v1", "scandir canonical read")
    alias_root = fx.copy_store(head_world.root, tmp_path / "alias_scandir")
    (alias_root / "sha256" / ("A" * 64)).write_bytes(b"{}")
    if (alias_root / "sha256" / ("a" * 64)).exists():
        with pytest.raises(ClosedValidationError, match="non-canonical case alias"):
            FilesystemCellObjectStore(alias_root).get_bytes("cell-object:sha256:" + "a" * 64)
def test_r15_cli_prehead_anchor_historical_pin_and_rotation(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = fx.seed_r15_prehead_rotation_world(tmp_path / "r15", keys)
    w, pre = d["w"], (d["r1"].content_digest, d["r2"].content_digest)
    rc_ok, out_ok = _run_cli(w, built_wheel, "verify-stabilization-hour-bucket", tmp_path / "ok", pre_heads=pre)
    _expect(rc_ok == 0 and loads_strict(out_ok.read_text(encoding="utf-8"))["status"] == "PASS", "pre-head + mid-hour rotation pass")
    for label, sub_kw, err_sub in (
        ("no_pre", {}, "pre-head registry count mismatch"),
        ("pre_gap", {"pre_heads": (d["r1"].content_digest, d["r3"].content_digest)}, "pre-head epoch mismatch"),
        ("gap", {"head_loc": d["h_gap"], "pre_heads": pre}, "broken lineage continuity"),
        ("bad_anc", {"head_loc": d["h_bad_anc"], "pre_heads": pre}, "pinned trust anchor"),
    ):
        rc_b, out_b = _run_cli(fx.S16World(w.root, keys, d["r4"], w.locs, head_loc=sub_kw.get("head_loc", d["h_ok"])), built_wheel, "verify-stabilization-hour-bucket", tmp_path / label, pre_heads=sub_kw.get("pre_heads", ()))
        _expect_fail_closed(rc_b, out_b, capsys, err_sub)
    sch = "smart_ads/delivery_mode_decision_receipt/v1"
    env_ok = gov_p1.sign_envelope({"$schema": sch, "issued_at_utc": "2026-11-01T00:00:00Z", "integrity": {"key_id": keys["delivery_decision_owner"].key_id, "key_registry_snapshot_locator": d["r2"].to_dict()}}, PR45_CLI_P1_DOMAIN_PREFIXES[sch], keys["delivery_decision_owner"].pem)
    env_rev = gov_p1.sign_envelope({"$schema": sch, "issued_at_utc": "2026-12-01T13:00:00Z", "integrity": {"key_id": keys["delivery_decision_owner"].key_id, "key_registry_snapshot_locator": d["r4"].to_dict()}}, PR45_CLI_P1_DOMAIN_PREFIXES[sch], keys["delivery_decision_owner"].pem)
    res = invoke_pr45_worker(wheel_path=built_wheel, store_root=w.root, action="probe_registry_pinned", params={"digest": d["r4"].content_digest, "head_digest": d["h_ok"].content_digest, "pre_heads": list(pre), "envelopes": [{"envelope": env_ok, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[sch]}, {"envelope": env_rev, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[sch]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))
    _expect(res["results"][0] == "PASS" and "lifecycle_state is not active" in res["results"][1], f"historical revocation probe: {res}")
    lk = fx.seed_r16_late_key_and_bad_window(tmp_path / "r16_lk", keys)
    r_lk = invoke_pr45_worker(wheel_path=built_wheel, store_root=lk["root"], action="probe_registry_pinned", params={"digest": lk["r3"].content_digest, "head_digest": lk["h_late"].content_digest, "expected_pins": {"delivery_decision_owner": keys["delivery_decision_owner"].key_id}, "required_grants": {"delivery_decision_owner": [[sch, "delivery_mode_decide"]]}, "envelopes": [{"envelope": lk["env_l"], "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[sch]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))
    _expect(r_lk["results"] == ["PASS"], f"late-introduced active grant lineage failed: {r_lk}")
    for kh, frag in (("h_bad_unt", "invalid validity window or maximum_age_seconds"), ("h_bad_age", "invalid validity window or maximum_age_seconds"), ("h_bool_ep", "current_key_state: mismatch with head")):
        rw = invoke_pr45_worker(wheel_path=built_wheel, store_root=lk["root"], action="probe_registry_pinned", params={"digest": lk["r1"].content_digest, "head_digest": lk[kh].content_digest, "envelopes": [{"envelope": lk["env_l"], "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[sch]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))
        _expect_in(frag, rw["results"][0])


def test_real_wheel_multi_epoch_lineage_and_historical_grants(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path) -> None:
    w4, regs = fx.seed_multi_epoch_s16_world(tmp_path / "multi_ep", keys)
    rc, out = _run_cli(w4, built_wheel, "verify-stabilization-hour-bucket", tmp_path / "me_run")
    _expect(rc == 0 and loads_strict(out.read_text(encoding="utf-8"))["status"] == "PASS", "multi-epoch CLI replay passes")
    st = FilesystemCellObjectStore(w4.root)
    f_reg = fx._put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z", anchor_key=keys["upstream"])
    alt_same = fx._put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:01Z")
    no_act = fx._put_registry(st, keys, epoch=2, issued_at_utc="2026-09-01T18:00:00Z", action_overrides={"trust_anchor": (("smart_ads/key_authorization_registry/v1", "registry_issue"), ("smart_ads/current_key_state/v1", "current_key_state_issue"), ("smart_ads/current_key_state_head/v1", "current_key_state_head_issue"))})
    h_no_act = fx.put_key_state_chain(st, keys, [regs[1], no_act, regs[3], regs[4]])
    mk = lambda doc, reg, role: gov_p1.sign_envelope({**doc, "integrity": {"key_id": keys[role].key_id, "key_registry_snapshot_locator": reg.to_dict()}}, PR45_CLI_P1_DOMAIN_PREFIXES[doc["$schema"]], keys[role].pem)
    probe = lambda h_loc, v_name, envs: invoke_pr45_worker(wheel_path=built_wheel, store_root=w4.root, action="probe_registry_pinned", params={"digest": regs[4].content_digest, "head_digest": h_loc.content_digest, "verified_name": v_name, "envelopes": envs}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))["results"]
    r_main = probe(w4.head_loc, "stabilization_hour_bucket", [
        {"envelope": mk({"$schema": "smart_ads/delivery_mode_decision_receipt/v1", "decided_at_utc": "2026-09-02T00:00:00Z"}, regs[2], "upstream"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/delivery_mode_decision_receipt/v1"]},
        {"envelope": mk({"$schema": "smart_ads/migration_run_context/v1", "created_at_utc": "2026-09-02T00:00:00Z"}, f_reg, "trust_anchor"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/migration_run_context/v1"]},
        {"envelope": mk({"$schema": "smart_ads/migration_run_context/v1", "created_at_utc": "2026-09-02T00:00:00Z"}, alt_same, "trust_anchor"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/migration_run_context/v1"]},
        {"envelope": mk({"$schema": "smart_ads/stabilization_hour_bucket/v1", "evaluated_at_utc": "2026-09-06T00:00:00Z"}, regs[3], "monitoring_verifier"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/stabilization_hour_bucket/v1"]},
    ])
    for got, frag in zip(r_main, ("!= 'gate2_approver'", "foreign trust anchor", "authenticated key-state predecessor lineage", "must use pinned epoch")):
        _expect_in(frag, got)
    _expect_in("lacks grant", probe(h_no_act, None, [{"envelope": mk({"$schema": "smart_ads/migration_run_context/v1", "created_at_utc": "2026-09-02T00:00:00Z"}, no_act, "trust_anchor"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/migration_run_context/v1"]}])[0])
    rk1 = fx._put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z")
    rk2 = fx._put_registry(st, keys, epoch=2, issued_at_utc="2026-09-01T18:00:00Z")
    rk3 = fx._put_registry(st, keys, epoch=3, issued_at_utc="2026-09-05T00:00:00Z", lifecycle_overrides={keys["delivery_decision_owner"].key_id: "revoked"})
    rk4 = fx._put_registry(st, keys, epoch=4, issued_at_utc="2026-09-10T00:00:00Z", lifecycle_overrides={keys["delivery_decision_owner"].key_id: "revoked"})
    h_rk = fx.put_key_state_chain(st, keys, [rk1, rk2, rk3, rk4])
    late_rev = invoke_pr45_worker(wheel_path=built_wheel, store_root=w4.root, action="probe_registry_pinned", params={"digest": rk4.content_digest, "head_digest": h_rk.content_digest, "envelopes": [{"envelope": mk({"$schema": "smart_ads/delivery_mode_decision_receipt/v1", "decided_at_utc": "2026-09-06T00:00:00Z"}, rk2, "delivery_decision_owner"), "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/delivery_mode_decision_receipt/v1"]}]}, require_signed=True, ops_source=fx.probe_ops_source(_WORKER_SRC))["results"][0]
    _expect_in("postdates successor registry epoch issuance", late_rev)
def test_r20_incident_receipt_rollover_cli(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w2, stale, rev_rcpt, crv_new, w2_crv = fx.seed_r20_receipt_rollover_world(tmp_path / "r20", keys)
    rc_ok, out_ok = _run_cli(w2, built_wheel, "verify-incident-rollback-receipt", tmp_path / "ok")
    _expect(rc_ok == 0 and loads_strict(out_ok.read_text(encoding="utf-8"))["status"] == "PASS", "post-rollover rotated verifier+executor+clock passes")
    for tag, kw_world, frag in (
        ("st", fx.S16World(w2.root, w2.keys, w2.registry_loc, {**w2.locs, "inc_rcpt": stale}, head_loc=w2.head_loc), "must use pinned epoch"),
        ("rev_newpin", fx.S16World(w2.root, w2.keys, w2.registry_loc, {**w2.locs, "inc_rcpt": rev_rcpt}, head_loc=w2.head_loc), "role_key_ids['rollback_verifier']"),
        ("rev_oldpin", fx.S16World(w2.root, {**keys, "clock": w2.keys["clock"]}, w2.registry_loc, {**w2.locs, "inc_rcpt": rev_rcpt}, head_loc=w2.head_loc), "role_key_ids['rollback_verifier']"),
        ("rev_clkpin", fx.S16World(w2.root, {**w2.keys, "clock": keys["clock"]}, w2.registry_loc, w2.locs, head_loc=w2.head_loc), "role_key_ids['clock']"),
        ("timeless_rot", fx.S16World(w2_crv.root, {**w2_crv.keys, "consumer_routing_verifier": crv_new}, w2_crv.registry_loc, w2_crv.locs, head_loc=w2_crv.head_loc), "role_key_ids['consumer_routing_verifier']"),
        ("timeless_rev_oldpin", w2_crv, "not active"),
    ):
        rc_bad, out_bad = _run_cli(kw_world, built_wheel, "verify-incident-rollback-receipt", tmp_path / tag)
        _expect_fail_closed(rc_bad, out_bad, capsys, frag)
def test_r30_cert_7b_rotation_replay(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = fx.seed_s16_world(tmp_path / "r30_7b", keys, include_completion=False, include_incident=False)
    st, c7b_new, r7b_new = FilesystemCellObjectStore(w.root), fx.Key(*fx.make_ed25519_keypair(tmp_path / "rot_7b", "c7b2")), fx.Key(*fx.make_ed25519_keypair(tmp_path / "rot_7br", "r7b2"))
    r1_e = st.get_json_artifact(w.registry_loc)["entries"]
    r2 = fx._put_registry(st, k2 := {**keys, "candidate_execution": c7b_new, "certification_7b_record": r7b_new}, epoch=2, issued_at_utc="2026-12-01T12:30:00Z", extra_entries=(next(e for e in r1_e if e["key_id"] == keys["candidate_execution"].key_id), {**next(e for e in r1_e if e["key_id"] == keys["certification_7b_record"].key_id), "lifecycle_state": "revoked"}))
    b0_r2 = fx._sign_put(st, keys, r2, {**st.get_json_artifact(w.locs["bucket_0"]), "clock_attestation_locator": fx._make_clk(st, keys, r2, "r30-be", fx.T_CUT_US + 3_600_000_000).to_dict()}, "monitoring_verifier")
    w2 = fx.S16World(w.root, k2, r2, {**w.locs, "bucket_0": b0_r2}, head_loc=fx.put_key_state_chain(st, keys, [w.registry_loc, r2]))
    rc, out = _run_cli(w2, built_wheel, "verify-stabilization-hour-bucket", tmp_path / "ok")
    d = loads_strict(out.read_text(encoding="utf-8"))
    _expect(rc == 0 and d["status"] == "PASS" and d["roles_and_identities_pinned"] is True, f"rotated 7B replay failed: {d}")
    rc_bad, out_bad = _run_cli(fx.S16World(w.root, {**k2, "candidate_execution": keys["upstream"]}, r2, w2.locs, head_loc=w2.head_loc), built_wheel, "verify-stabilization-hour-bucket", tmp_path / "bad")
    _expect_fail_closed(rc_bad, out_bad, capsys, "!= 'candidate_execution'")
