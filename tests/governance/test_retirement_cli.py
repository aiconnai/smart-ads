"""Tests for the wheel-backed Subprojeto 17 legacy retirement & migration-completion CLI."""
from __future__ import annotations

import argparse
import ast
import hashlib
import inspect
import os
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application import (
    legacy_surface_verification as lsv,
    migration_completion_verification as mcv,
    retirement_verification as rv,
)
from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.legacy_deployment import EffectiveOperation
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.governance import _s17_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tools.governance import cli as gov_cli, gov1_wheel, gov1_wheel_profiles, p1 as gov_p1, post_cutover_cli, pr45_worker_post_cutover_ops, retirement_cli
from tools.governance import pr45_worker_retirement_ops as ret_ops
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import invoke_pr45_worker

_TOOLS_GOV, _TESTS_GOV = REPO_ROOT / "tools" / "governance", REPO_ROOT / "tests" / "governance"
_ACTIONS = {cmd: cmd.replace("-", "_") for cmd in fx.RETIREMENT_CLI_COMMANDS}
_INJECTED = ("store", "signature_verifier", "require_signed", "routing_analyzer", "surface_enumerator")
_PROFILE_KEYS = frozenset({
    "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids",
    "cert_7b_role_key_ids", "cert_7b_algorithm_digests", "incident_role_key_ids", "retention_role_key_ids",
    "retirement_role_key_ids", "expected_clock_key_id", "expected_gate4_verifier_identity",
    "expected_validator_identity", "stabilization_retention_root_set_head_locator",
})
_SIGNATURES = {
    lsv.verify_legacy_surface_enumeration_contract: ("contract_locator", "profile", "reference_time_utc"),
    lsv.verify_legacy_deployment_state_snapshot: ("snapshot_locator", "profile", "stabilization_completion_locator"),
    lsv.verify_legacy_deployment_readback: ("readback_locator", "profile", "stabilization_completion_locator"),
    lsv.verify_legacy_read_endpoint_inventory: ("inventory_locator", "profile", "stabilization_completion_locator"),
    rv.verify_retirement_effect: ("effect_proof_locator", "profile"),
    rv.verify_retirement_hour_bucket: ("bucket_locator", "profile", "retirement_effect_proof_locator"),
    rv.verify_retirement_verification_record: ("record_locator", "profile"),
    mcv.verify_migration_completion_record: ("record_locator", "profile"),
}
# SHA-256 of `WORKER_POST_CUTOVER_OPS_SOURCE` at the verified S16 parent commit 777523a (spec §4.2 byte parity).
_S16_POST_CUTOVER_OPS_SHA256 = "e12141726d6d31645bfb70653adbee445684160d83dd36dfb7744f4f27c70748"
_DIG = "sha256:" + "ab" * 32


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
    p = argparse.ArgumentParser(prog="retirement-test")
    retirement_cli.register_retirement_subparsers(p.add_subparsers(dest="command", required=True))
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


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("s17_whl"))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("s17_keys"))


@pytest.fixture(scope="module")
def world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S17World:
    return fx.seed_s17_world(tmp_path_factory.mktemp("s17_world"), keys)


def test_packaged_module_lockstep_is_114_across_wheel_and_7a() -> None:
    _expect(len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 114 == len(_EXPECTED_PACKAGED_MODULES), "114 modules")
    _expect_eq(set(_EXPECTED_PACKAGED_MODULES), gov1_wheel.EXPECTED_PACKAGED_MODULES, "certification_7a vs gov1_wheel")
    _expect(gov1_wheel_profiles._S17_ONLY_MODULES <= gov1_wheel.EXPECTED_PACKAGED_MODULES, "9 S17 modules included")
    _expect(len(gov1_wheel_profiles._S17_ONLY_MODULES) == 9, "9 S17 modules")
    _expect(list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8")), "sorted")


def test_verifier_signature_parity_and_s17_profile_shape() -> None:
    for fn, expected in _SIGNATURES.items():
        params = inspect.signature(fn).parameters
        _expect_eq(tuple(params), expected, fn.__name__)
        _expect(all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in list(params.values())[1:]), f"{fn.__name__} kwonly")
    _expect(len(lsv.S17_RETIREMENT_ROLE_KEYS) == 8, "8 S17 role keys")


def test_ast_budgets_zero_asserts_and_post_cutover_parity() -> None:
    with pytest.raises(AssertionError, match="boom"):
        _expect(False, "boom")
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for directory, name, max_l, roots in (
        (_TESTS_GOV, "_s17_cli_fixtures.py", 550, ()),
        (_TESTS_GOV, "test_retirement_cli.py", 550, ()),
        (_TESTS_GOV, "test_retirement_cli_e2e.py", 150, ()),
        (_TESTS_GOV, "test_retirement_cli_trust.py", 350, ()),
        (_TOOLS_GOV, "pr45_worker_post_cutover_ops.py", 550, ("smart_ads",)),
    ):
        src = (directory / name).read_text(encoding="utf-8")
        _expect(len(src.splitlines()) <= max_l, f"{name} exceeds {max_l} lines")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
        _check_ast_budget(ast.parse(src, filename=name), label=name, forbidden_roots=roots)
    post_src = pr45_worker_post_cutover_ops.WORKER_POST_CUTOVER_OPS_SOURCE
    _check_ast_budget(ast.parse(post_src), label="WORKER_POST_CUTOVER_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"))
    for s16_op in ("verify_stabilization_hour_bucket", "verify_stabilization_period_completion", "verify_incident_rollback_result", "verify_incident_rollback_receipt"):
        _expect_in(f'"{s16_op}":', post_src)
    for directory, name, roots in ((_TOOLS_GOV, "retirement_cli.py", ("smart_ads",)), (_TOOLS_GOV, "pr45_worker_retirement_ops.py", ("smart_ads",))):
        src = (directory / name).read_text(encoding="utf-8")
        _expect(len(src.splitlines()) <= 550, f"{name} exceeds 550 lines")
        _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
        _check_ast_budget(ast.parse(src, filename=name), label=name, forbidden_roots=roots)
    _expect(ret_ops.WORKER_RETIREMENT_OPS_SOURCE.startswith(pr45_worker_post_cutover_ops.WORKER_POST_CUTOVER_LIB_SOURCE), "shared lib prefix")
    _expect_eq(hashlib.sha256(post_src.encode("utf-8")).hexdigest(), _S16_POST_CUTOVER_OPS_SHA256, "S16 post-cutover byte parity vs 777523a")
    _check_ast_budget(ast.parse(ret_ops.WORKER_RETIREMENT_OPS_SOURCE), label="WORKER_RETIREMENT_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"))
    cli_src = (_TOOLS_GOV / "cli.py").read_text(encoding="utf-8")
    _expect("retirement_cli" in cli_src and "retirement_cli.register_retirement_subparsers(sub)" in cli_src, "cli.py wiring")


def test_command_set_strict_flags_and_no_unsigned_or_unpinned() -> None:
    _expect_eq(retirement_cli.RETIREMENT_CLI_COMMANDS, frozenset(_ACTIONS), "8 S17 commands")
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(_ACTIONS) <= set(sub_action.choices), "main CLI registers S17 commands")
    for cmd in _ACTIONS:
        opts = sub_action.choices[cmd]._option_string_actions
        _expect("--allow-unsigned" not in opts and "--allow-unpinned" not in opts, f"{cmd}: forbidden opt-out flag")
        _expect("--key-registry-snapshot-digest" in opts and opts["--key-registry-snapshot-digest"].required, f"{cmd}: pinned digest required")
    base = ["--wheel", "w", "--store-root", "s", "--params", "p", "--key-registry-snapshot-digest", "sha256:" + "ab" * 32]
    args = parser.parse_args(["verify-retirement-effect", *base])
    _expect(args.out is None and args.worker_timeout == 60, "default 60s timeout")
    for long_cmd in ("verify-retirement-verification-record", "verify-migration-completion-record"):
        _expect(parser.parse_args([long_cmd, *base]).worker_timeout == 300, f"{long_cmd}: 300s default timeout")
    cli_tree = ast.parse((_TOOLS_GOV / "retirement_cli.py").read_text(encoding="utf-8"))
    for node in ast.walk(cli_tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for sub_n in ast.walk(node):
                if isinstance(sub_n, ast.Constant) and isinstance(sub_n.value, str):
                    _expect(sub_n.value not in ("--allow-unsigned", "--allow-unpinned"), f"strict-only flag in {node.name}")


@pytest.mark.parametrize("cmd,action", sorted(_ACTIONS.items()))
def test_pre_worker_dispatch_and_trust_flags(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {"profile": {k: "v" for k in _PROFILE_KEYS}})
    seen: dict[str, Any] = {}
    monkeypatch.setattr(retirement_cli, "invoke_pr45_worker", lambda **kw: seen.update(kw) or {"status": "PASS"})
    base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    digest, pre_d = "sha256:" + "ab" * 32, "sha256:" + "cd" * 32
    with pytest.raises(SystemExit):
        _build_parser().parse_args(base)
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest]) == 0, "pinned dispatch")
    _expect(seen["action"] == action and seen["require_signed"] is True and seen["pubkey_raw_base64"] is None, "strict worker args")
    _expect(seen["allowed_statuses"] == ("PASS",) and seen["ops_source"] == ret_ops.WORKER_RETIREMENT_OPS_SOURCE, "ops + status")
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest, "--current-key-state-head-digest", digest, "--pre-head-registry-digest", pre_d]) == 0, "pre-head dispatch")
    _expect_eq(seen["params"]["_cli_pre_head_registry_digests"], [pre_d], "pre-head forwarded")
    _expect(_invoke([*base, "--key-registry-snapshot-digest", digest, "--pre-head-registry-digest", pre_d]) == 1, "pre-head without head")
    _expect_in("--pre-head-registry-digest requires --current-key-state-head-digest", capsys.readouterr().err)


@pytest.mark.parametrize(
    "payload",
    [
        *[{name: "x"} for name in _INJECTED],
        {"require_signed": False},
        {"allow_unpinned": True},
        {"_cli_pinned_registry_digest": "sha256:" + "0" * 64},
        {"profile": {"allow_unpinned": True}},
        {"profile": {"store": "x"}},
        {"profile": {"surface_enumerator": "x"}},
        {"profile": {"_cli_evil": 1}},
        {"nested": [{"priv_pem": "SECRET"}]},
        {"profile": {"nested": {"private_key_pem": "SECRET"}}},
    ],
)
def test_reserved_and_private_params_rejected_before_worker(
    payload: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", payload)
    monkeypatch.setattr(retirement_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-retirement-effect", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--key-registry-snapshot-digest", "sha256:" + "ab" * 32]
    _expect(_invoke(argv) == 1 and capsys.readouterr().err.strip(), "rejected before worker")


def test_path_errors_malformed_digest_out_inside_store_and_output_preflight(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    ok = fx.write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(retirement_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    def rejected(argv: list[str], needle: str) -> None:
        rc = _invoke(argv)
        err = capsys.readouterr().err
        _expect(rc == 1, f"expected rc=1, got {rc}: {err!r}")
        _expect_in(needle, err)
    rejected(["verify-retirement-effect", "--wheel", str(wheel), "--store-root", str(store), "--params", str(ok), "--key-registry-snapshot-digest", "sha256:ABC"], "expected 'sha256:<64_lowercase_hex>'")
    existing = fx.write_json(tmp_path / "out.json", {"keep": True})
    (out_link := tmp_path / "out_link.json").symlink_to(existing)
    common = ["verify-retirement-effect", "--wheel", str(wheel), "--store-root", str(store), "--key-registry-snapshot-digest", _DIG, "--params", str(ok)]
    rejected([*common, "--out", str(existing)], "out: output already exists without --allow-overwrite")
    rejected([*common, "--out", str(out_link), "--allow-overwrite"], "out: symlink output path forbidden")
    _expect(loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}, "existing untouched")
    rejected([*common, "--out", str(store / "sha256" / ("a" * 64)), "--allow-overwrite"], "--out must not point inside --store-root")
    empty = tmp_path / "empty_store"
    empty.mkdir()
    rejected(["verify-retirement-effect", "--wheel", str(wheel), "--store-root", str(empty), "--params", str(ok), "--key-registry-snapshot-digest", _DIG], "store_root.sha256: path does not exist")
    _expect(not (empty / "sha256").exists(), "empty store untouched")
    with pytest.raises(ValueError, match="unsupported command"):
        retirement_cli.run_retirement_command(argparse.Namespace(command="verify-other"))
    real_stat = os.stat(store)
    monkeypatch.setattr(post_cutover_cli.os, "stat", lambda p, *a, _o=os.stat, **kw: real_stat if Path(p).name.lower() == "store" else _o(p, *a, **kw))
    monkeypatch.setattr(post_cutover_cli.os, "lstat", lambda p, *a, _o=os.lstat, **kw: real_stat if Path(p).name.lower() == "store" else _o(p, *a, **kw))
    rejected([*common, "--out", str(tmp_path / "STORE" / "sha256" / ("b" * 64)), "--allow-overwrite"], "--out must not point inside --store-root")


_FORBIDDEN, _CLI_OWNED = "worker-injected/strict names forbidden", "CLI-owned names forbidden"


@pytest.mark.parametrize(
    "extra,require_signed,match",
    [
        *[({name: "x"}, True, _FORBIDDEN) for name in _INJECTED],
        ({"_cli_sneaky": True}, True, _CLI_OWNED),
        ({"allow_unpinned": True}, True, _FORBIDDEN),
        ({"_cli_allow_unpinned": True, "_cli_pinned_registry_digest": _DIG}, True, _CLI_OWNED),
        ({"_cli_pinned_registry_digest": None}, True, "key_registry_snapshot_digest: required"),
        ({}, False, "require_signed=True required"),
    ],
)
def test_worker_enforces_trust_rules_on_direct_bypass(
    extra: dict[str, Any], require_signed: bool, match: str, built_wheel: Path, tmp_path: Path
) -> None:
    _, store = fx.dummy_env(tmp_path)
    params: dict[str, Any] = {"profile": {k: "v" for k in _PROFILE_KEYS}, "_cli_pinned_registry_digest": _DIG, **extra}
    with pytest.raises(ValueError, match=match):
        invoke_pr45_worker(
            wheel_path=built_wheel, store_root=store, action="verify_retirement_effect",
            params=params, require_signed=require_signed, ops_source=ret_ops.WORKER_RETIREMENT_OPS_SOURCE,
        )


_LOC_NULL = "artifact_locator: expected JSON object mapping, got NoneType"
_REF_BAD = "reference_time_utc: expected non-empty UTC timestamp string"


@pytest.mark.parametrize(
    "cmd,key,value,match",
    [
        *[(c, "stabilization_completion_locator", v, m) for c in fx.RETIREMENT_CLI_COMMANDS[1:4] for v, m in ((None, _LOC_NULL), (..., "missing required argument 'stabilization_completion_locator'"))],
        *[(fx.RETIREMENT_CLI_COMMANDS[0], "reference_time_utc", v, m) for v, m in ((..., "missing required argument 'reference_time_utc'"), (None, _REF_BAD), (1_700_000_000, _REF_BAD), (True, _REF_BAD), ("", _REF_BAD))],
    ],
)
def test_worker_requires_stabilization_locator_and_reference_time(
    cmd: str, key: str, value: object, match: str, world: fx.S17World, built_wheel: Path
) -> None:
    """H1/M1: omitting or nulling the R4-1 ordering inputs fails closed inside the worker (no silent skip)."""
    base = world.params_for(cmd)
    params = {k: v for k, v in base.items() if k != key} if value is ... else {**base, key: value}
    with pytest.raises(ValueError, match=match):
        invoke_pr45_worker(
            wheel_path=built_wheel, store_root=world.root, action=_ACTIONS[cmd], require_signed=True,
            params={**params, "_cli_pinned_registry_digest": world.registry_digest}, ops_source=ret_ops.WORKER_RETIREMENT_OPS_SOURCE,
        )


def test_direct_s17_world_contract_snapshot_and_readonly_store(world: fx.S17World, keys: dict[str, fx.Key], tmp_path: Path) -> None:
    with pytest.raises(ClosedValidationError, match="read-only"):
        FilesystemCellObjectStore(world.root, read_only=True).put_bytes(b"ro-deny")
    by_kid = {k.key_id: k.raw32 for k in keys.values()}
    class _Ver:
        def verify_p1_envelope_signature(self, *, envelope: Any, domain_prefix: str, store: Any) -> None:
            gov_p1.verify_envelope(dict(envelope), domain_prefix, by_kid[envelope["integrity"]["key_id"]])
    class _Enum:
        def enumerate_legacy_surface(self, *, snapshot_locator: ArtifactLocator, enumeration_contract_locator: ArtifactLocator, deployment_source_locators: Any) -> Any:
            e = world.replays[f"{snapshot_locator.content_digest}|{enumeration_contract_locator.content_digest}"]
            return tuple(ArtifactLocator.from_dict(x) for x in e["deployment_source_locators"]), tuple(EffectiveOperation.from_dict(x) for x in e["effective_operations"])
    pd = world.profile_dict()
    prof = lsv.S17StrictProfile(
        store=FilesystemCellObjectStore(world.root, read_only=True), signature_verifier=_Ver(),
        role_key_ids=pd["role_key_ids"], rollback_role_key_ids=pd["rollback_role_key_ids"],
        shadow_operator_key_ids=pd["shadow_operator_key_ids"], shadow_effect_key_ids=pd["shadow_effect_key_ids"],
        cert_7b_role_key_ids=pd["cert_7b_role_key_ids"], cert_7b_algorithm_digests=pd["cert_7b_algorithm_digests"],
        incident_role_key_ids=pd["incident_role_key_ids"], retention_role_key_ids=pd["retention_role_key_ids"],
        retirement_role_key_ids=pd["retirement_role_key_ids"], expected_clock_key_id=pd["expected_clock_key_id"],
        expected_gate4_verifier_identity=ExpectedGate4VerifierIdentity(**pd["expected_gate4_verifier_identity"]),
        expected_validator_identity=ExpectedValidatorIdentity(**pd["expected_validator_identity"]),
        routing_analyzer=Cpython312AstConsumerRoutingAnalyzer(), surface_enumerator=_Enum(),
        stabilization_retention_root_set_head_locator=ArtifactLocator.from_dict(pd["stabilization_retention_root_set_head_locator"]),
    )
    _expect(lsv.verify_legacy_surface_enumeration_contract(world.locs["contract"], profile=prof, reference_time_utc=world.ref_time_utc).contract_locator == world.locs["contract"], "contract")
    _expect(lsv.verify_legacy_deployment_state_snapshot(world.locs["snap"], profile=prof, stabilization_completion_locator=world.locs["comp"]).snapshot_locator == world.locs["snap"], "snapshot")
    with pytest.raises(ClosedValidationError, match="outside"):
        lsv.verify_legacy_surface_enumeration_contract(world.locs["contract"], profile=prof, reference_time_utc="2099-01-01T00:00:00.000000Z")
    wrong_w = fx.resign_with_wrong_role(world, tmp_path / "wrong_role", "verify-legacy-surface-enumeration-contract", "clock")
    prof_w = lsv.S17StrictProfile(**{**{k: getattr(prof, k) for k in ("signature_verifier", "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids", "cert_7b_role_key_ids", "cert_7b_algorithm_digests", "incident_role_key_ids", "retention_role_key_ids", "retirement_role_key_ids", "expected_clock_key_id", "expected_gate4_verifier_identity", "expected_validator_identity", "routing_analyzer", "surface_enumerator")}, "store": FilesystemCellObjectStore(wrong_w.root, read_only=True), "stabilization_retention_root_set_head_locator": wrong_w.ret_head_loc})
    with pytest.raises(ClosedValidationError, match="retirement_role_key_ids"):
        lsv.verify_legacy_surface_enumeration_contract(wrong_w.locs["contract"], profile=prof_w)


@pytest.mark.parametrize("cmd", ("verify-legacy-surface-enumeration-contract", "verify-retirement-effect", "verify-migration-completion-record"))
def test_real_wheel_negatives_tamper_wrong_digest_and_wrong_role(
    cmd: str, world: fx.S17World, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def run_cmd(w: fx.S17World, sub: str, *, digest: str | None = None, root: Path | None = None) -> tuple[int, Path]:
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        p_file = fx.write_json(d / "params.json", w.params_for(cmd))
        out = d / "out.json"
        argv = [cmd, "--wheel", str(built_wheel), "--store-root", str(root or w.root), "--params", str(p_file), "--out", str(out), "--key-registry-snapshot-digest", digest or w.registry_digest]
        if w.head_loc is not None:
            argv += ["--current-key-state-head-digest", w.head_loc.content_digest]
        return _invoke(argv), out
    rc_d, out_d = run_cmd(world, "wrong_dig", digest="sha256:" + "0" * 64)
    _expect_fail_closed(rc_d, out_d, capsys, "does not match the pinned digest")
    tampered = fx.copy_store(world.root, tmp_path / "tampered")
    head_param, role = fx.HEAD_PARAM[cmd]
    fx.tamper_object(tampered, ArtifactLocator.from_dict(world.params_for(cmd)[head_param]))
    rc_t, out_t = run_cmd(world, "tamper", root=tampered)
    _expect_fail_closed(rc_t, out_t, capsys, "SHA-256 mismatch")
    wrong_w = fx.resign_with_wrong_role(world, tmp_path / "wrong_s", cmd, "clock")
    rc_w, out_w = run_cmd(wrong_w, "wrong_role")
    _expect_fail_closed(rc_w, out_w, capsys, role)
