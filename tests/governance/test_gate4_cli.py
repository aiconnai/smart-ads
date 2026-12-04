"""Tests for the wheel-backed Subprojeto 15 readiness / Gate-4 / cutover governance CLI."""
from __future__ import annotations

import argparse
import ast
import inspect
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application import gate4_cutover_verification as g4v, readiness_attestation_verification as rav
from smart_ads.application import readiness_manifest_verification as rmv
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.contract import test_packaging_boundary as boundary
from tests.governance import _s15_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tests.security import test_ratified_tooling_completeness as completeness
from tools.governance import cli as gov_cli, gate4_cli, gov1_wheel, pr45_worker_core, pr45_worker_gate4_ops, pr45_worker_pr5_ops
from tools.governance.jcs import loads_strict
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES, invoke_pr45_worker

_TOOLS_GOV, _TESTS_GOV = REPO_ROOT / "tools" / "governance", REPO_ROOT / "tests" / "governance"
_ACTIONS = {cmd: cmd.replace("-", "_") for cmd in fx.CLI_COMMANDS}
_INJECTED = ("store", "signature_verifier", "step2_signature_verifier", "require_signed", "parquet_codec")
_WORKER_SRC = pr45_worker_gate4_ops.WORKER_GATE4_OPS_SOURCE
_OWNED_TOOLS, _OWNED_TESTS = ("gate4_cli.py", "pr45_worker_gate4_ops.py"), ("test_gate4_cli.py", "_s15_cli_fixtures.py")
_NEW_MODULES = (*(f"smart_ads.application.{m}" for m in ("gate4_cutover_verification", "readiness_attestation_verification",
                                                          "readiness_manifest_slots", "readiness_manifest_verification")),
                *(f"smart_ads.contracts.{m}" for m in ("gate4_cutover", "pre_cutover_effects", "readiness_attestation", "readiness_manifest")))
_COMMON_SIG = ("expected_validator_identity", "clock", "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids", "shadow_effect_key_ids",
               "signature_verifier", "require_signed", "allow_unpinned", "expected_clock_key_id", "resolved_live_certification",
               "parquet_codec", "cert_7b_role_key_ids")
_SIGNATURES = {
    rmv.verify_manifest_validation_record: ("store", "validation_record_locator", "replay", *_COMMON_SIG),
    rav.verify_readiness_attestation: ("store", "effect_proof_locator", "attestation_locator", "replay", *_COMMON_SIG[:2], "previous_clock", *_COMMON_SIG[2:]),
    g4v.verify_gate4_verification_record: ("store", "gate4_record_locator", "replay", "expected_gate4_verifier_identity",
                                           *_COMMON_SIG[:2], "previous_clock", *_COMMON_SIG[2:]),
    g4v.verify_cutover_execution_result: ("store", "effect_proof_locator", "cutover_result_locator", "replay",
                                          "expected_gate4_verifier_identity", *_COMMON_SIG[:2], "previous_clock", *_COMMON_SIG[2:]),
}
_TS_FIELDS = tuple(f"{n}_at_utc" for n in (
    "accepted", "acked", "activated", "adjudicated", "admitted", "assembled", "attested", "captured", "certified", "committed", "completed",
    "consumed", "created", "decided", "drained", "effective_cutover", "evaluated", "executed", "finalized", "generated", "issued", "log_captured",
    "published", "readback", "reconciled", "recorded", "reserved", "resolved", "revalidated", "toggled", "transitioned", "validated", "verified",
)) + ("lower_bound_utc", "upper_bound_utc", "now_utc", "created_at", "generated_at", "certificate_issued_at_utc")  # B-1: clock + legacy


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("gate4_whl"))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, fx.Key]:
    return fx.make_keys(tmp_path_factory.mktemp("gate4_keys"))


@pytest.fixture(scope="module")
def world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S15World:
    return fx.seed_s15_world(tmp_path_factory.mktemp("gate4_world"), keys)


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
    parser = argparse.ArgumentParser(prog="gate4-test")
    gate4_cli.register_gate4_subparsers(parser.add_subparsers(dest="command", required=True))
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


def _worker_fn_source(src: str, name: str) -> str:
    return ast.unparse(next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name))


def _worker_constant(name: str) -> Any:
    """Literal value of a top-level worker-source constant (unwraps a `frozenset({...})` call)."""
    for node in ast.parse(_WORKER_SRC).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value.args[0] if isinstance(node.value, ast.Call) else node.value)
    raise AssertionError(f"worker source defines no constant {name}")


# --- Static / AST / lockstep parity ---
def test_ast_invariants_gate4_files_and_worker_source() -> None:
    """550 lines / 49-line functions / 0 `ast.Assert` / 0 `smart_ads` imports in tools / no AI attribution."""
    with pytest.raises(AssertionError, match="boom"):
        _expect(False, "boom")
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for directory, names, roots in ((_TOOLS_GOV, _OWNED_TOOLS, ("smart_ads",)), (_TESTS_GOV, _OWNED_TESTS, ())):
        for name in names:
            src = (directory / name).read_text(encoding="utf-8")
            _expect(len(src.splitlines()) <= 550, f"{name} exceeds 550 lines")
            _expect(not any(n in src.lower() for n in needles), f"{name}: AI attribution")
            _check_ast_budget(ast.parse(src, filename=name), label=name, forbidden_roots=roots)
    _check_ast_budget(ast.parse(_WORKER_SRC), label="WORKER_GATE4_OPS_SOURCE", forbidden_roots=("tools.governance", "tools"))
    cli_src = (_TOOLS_GOV / "cli.py").read_text(encoding="utf-8")
    _expect("    gate4_cli,\n" in cli_src and "gate4_cli.register_gate4_subparsers(sub)" in cli_src, "cli.py wiring")


def test_packaged_module_lockstep_is_105_across_every_registry() -> None:
    _expect(len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 105 == len(_EXPECTED_PACKAGED_MODULES), "packaged module count")
    _expect_eq(set(_EXPECTED_PACKAGED_MODULES), gov1_wheel.EXPECTED_PACKAGED_MODULES, "certification_7a vs gov1_wheel")
    _expect_eq(boundary.EXPECTED_PACKAGED_MODULES, gov1_wheel.EXPECTED_PACKAGED_MODULES, "packaging boundary test vs gov1_wheel")
    _expect_eq(completeness.EXPECTED_PACKAGED_MODULE_COUNT, 105, "ratified tooling completeness count")
    _expect(set(_NEW_MODULES) <= gov1_wheel.EXPECTED_PACKAGED_MODULES and len(set(_NEW_MODULES)) == 8, "8 S15 modules packaged")
    _expect(list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8")), "sorted")
    for name in ("test_shadow_cli.py", "test_rollback_cli.py"):
        src = (_TESTS_GOV / name).read_text(encoding="utf-8")
        _expect("== 105 == len(_EXPECTED_PACKAGED_MODULES)" in src and "== 101 ==" not in src, f"{name} lockstep")


def test_worker_source_defines_own_dispatcher_and_handlers() -> None:
    names = {n.name for n in ast.parse(_WORKER_SRC).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    _expect({f"_op_{a}" for a in _ACTIONS.values()} <= names and "_RegistryPinnedVerifier" in names, "worker handlers")
    _expect("raise SystemExit(_run_worker_main(GATE4_ACTION_HANDLERS))" in _WORKER_SRC, "worker main")
    for action in _ACTIONS.values():
        _expect(f'"{action}": _op_{action}' in _WORKER_SRC, action)
    for cmd, verified in fx.VERIFIED.items():
        _expect(f'"{verified}", ctx)' in _WORKER_SRC, f"{cmd} verified label")


def test_worker_binds_the_exact_verifier_signatures() -> None:
    for fn, expected in _SIGNATURES.items():
        params = inspect.signature(fn).parameters
        _expect_eq(tuple(params), expected, fn.__name__)
        _expect(all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params.values()), f"{fn.__name__} keyword-only")
        _expect(fn.__name__ in _WORKER_SRC, f"{fn.__name__} bound in worker")
    _expect_eq(tuple(f.name for f in rmv.ExpectedValidatorIdentity.__dataclass_fields__.values()),
               tuple(_worker_constant("_GATE4_VALIDATOR_FIELDS")), "validator identity fields")
    _expect_eq(tuple(g4v.ExpectedGate4VerifierIdentity.__dataclass_fields__), tuple(_worker_constant("_GATE4_VERIFIER_FIELDS")),
               "gate4 identity fields")


def test_worker_timestamp_fields_cover_every_s15_record_timestamp() -> None:
    _expect_eq(tuple(_worker_constant("_GATE4_TS_FIELDS")), _TS_FIELDS, "_GATE4_TS_FIELDS")
    _expect_eq(_worker_constant("_GATE4_TS_EXCLUDED"), {"valid_until_utc", "shadow_authorization_expires_at_utc"}, "expiry exclusions")
    _expect(len(_worker_constant("_GATE4_TIMELESS_SCHEMAS")) == 23, "exact timeless schema set")
    core_src = pr45_worker_core.WORKER_CORE_SOURCE
    for field in ("validated_at_utc", "attested_at_utc", "effective_cutover_at_utc", "generated_at_utc", "finalized_at_utc"):
        _expect(f'"{field}"' not in core_src, f"{field} unknown to the frozen worker core: only the pinned wrapper bounds it")


def test_decode_bytes_input_matches_the_pr5_worker_convention() -> None:
    _expect_eq(_worker_fn_source(_WORKER_SRC, "_decode_bytes_input"),
               _worker_fn_source(pr45_worker_pr5_ops.WORKER_PR5_OPS_SOURCE, "_decode_bytes_input"), "_decode_bytes_input parity")
    _expect("Cpython312AstConsumerRoutingAnalyzer()" in _WORKER_SRC and "StdlibParquetLandingCodec()" in _WORKER_SRC, "worker-owned")


def test_cli_and_worker_agree_on_injected_and_cli_owned_names(tmp_path: Path) -> None:
    _expect_eq(frozenset(_worker_constant("_GATE4_INJECTED_NAMES")), gate4_cli._GATE4_INJECTED_NAMES, "injected names")
    _expect_eq(set(_INJECTED), gate4_cli._GATE4_INJECTED_NAMES, "injected names (test table)")
    owned = {_worker_constant("_GATE4_CLI_DIGEST"), _worker_constant("_GATE4_CLI_UNPINNED")}
    params = fx.write_json(tmp_path / "p.json", {"x": 1})
    ns = argparse.Namespace(command="verify-gate4-verification", params=str(params))
    _, attached = gate4_cli._build_gate4_dispatch(ns, registry_digest=None, allow_unpinned=False)
    _expect_eq(set(attached) - {"x"}, owned, "names the CLI attaches vs names the worker pops")
    _expect(f'startswith("{gate4_cli._CLI_PARAM_PREFIX}")' in _WORKER_SRC and 'k == "allow_unpinned"' in _WORKER_SRC, "reservation")


def test_command_set_and_parser_registration() -> None:
    _expect(gate4_cli.GATE4_CLI_COMMANDS == frozenset(_ACTIONS), "command set")
    parser = _build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(sub_action.choices) == set(_ACTIONS), "registered subcommands")
    base = ["verify-cutover-execution", "--wheel", "w", "--store-root", "s", "--params", "p"]
    args = parser.parse_args(base)
    _expect(args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60, "defaults")
    _expect(args.key_registry_snapshot_digest is None and not hasattr(args, "pubkey_raw_base64"), "no single pubkey flag")
    _expect(parser.parse_args([*base, "--allow-unsigned"]).require_signed is False, "--allow-unsigned")
    for bad in ([*base, "--require-signed", "--allow-unsigned"], ["verify-manifest-validation", "--store-root", "s"]):
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(bad)
        _expect(exc.value.code == 2, f"usage error for {bad}")


def test_main_cli_registers_gate4_commands() -> None:
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    _expect(set(_ACTIONS) <= set(sub_action.choices), "main CLI registers gate4 commands")
    args = parser.parse_args(["verify-readiness-attestation", "--wheel", "w", "--store-root", "s", "--params", "p"])
    _expect(args.func is gate4_cli._handle_gate4_command, "default handler")
    custom = argparse.ArgumentParser()
    gate4_cli.register_gate4_subparsers(custom.add_subparsers(dest="command", required=True), handler=lambda _a: 7)
    args = custom.parse_args(["verify-gate4-verification", "--wheel", "w", "--store-root", "s", "--params", "p"])
    _expect(args.func(args) == 7, "custom handler")


# --- CLI pre-worker fail-closed rules (worker monkeypatched) ---
@pytest.mark.parametrize("cmd,action", sorted(_ACTIONS.items()))
def test_dispatch_attaches_cli_trust_settings_and_never_a_single_pubkey(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    params = fx.write_json(tmp_path / "p.json", {"x": 1})
    seen: dict[str, Any] = {}
    monkeypatch.setattr(gate4_cli, "invoke_pr45_worker", lambda **kw: seen.update(kw) or {"status": "PASS"})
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
    monkeypatch.setattr(gate4_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unsigned", *extra]
    _expect(_invoke([*argv, "--key-registry-snapshot-digest", "sha256:" + "ab" * 32]) == 1, "contradictory flags rejected")
    _expect_in("--allow-unsigned contradicts --key-registry-snapshot-digest", capsys.readouterr().err)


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
    monkeypatch.setattr(gate4_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    argv = ["verify-manifest-validation", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
    _expect(_invoke(argv) == 1, "reserved/private params rejected")
    _expect_in(needle, capsys.readouterr().err)


def test_path_errors_malformed_digest_and_output_preflight(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = fx.dummy_env(tmp_path)
    arr, dup = tmp_path / "arr.json", tmp_path / "dup.json"
    arr.write_text("[1]", encoding="utf-8")
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    ok = fx.write_json(tmp_path / "p.json", {})
    base = ["--store-root", str(store), "--allow-unpinned"]
    for bad in (arr, dup):
        _expect(_invoke(["verify-gate4-verification", "--wheel", str(wheel), *base, "--params", str(bad)]) == 1, str(bad))
    for digest in ("sha256:ABC", "sha256:" + "A" * 64, "md5:" + "a" * 32, "sha256:" + "a" * 63):
        argv = ["verify-gate4-verification", "--wheel", str(wheel), "--store-root", str(store), "--params", str(ok)]
        _expect(_invoke([*argv, "--key-registry-snapshot-digest", digest]) == 1, f"malformed digest {digest}")
        _expect_in("expected 'sha256:<64_lowercase_hex>'", capsys.readouterr().err)
    link = tmp_path / "link.whl"
    link.symlink_to(wheel)
    _expect(_invoke(["verify-manifest-validation", "--wheel", str(link), *base, "--params", str(ok)]) == 1, "symlinked wheel")
    _expect(_invoke(["verify-manifest-validation", "--wheel", str(wheel), *base, "--params", str(ok), "--worker-timeout", "1"]) == 1, "bad wheel")
    existing = fx.write_json(tmp_path / "out.json", {"keep": True})
    (out_link := tmp_path / "out_link.json").symlink_to(existing)
    common = ["verify-cutover-execution", "--wheel", str(wheel), *base, "--params", str(ok)]
    _expect(_invoke([*common, "--out", str(existing)]) == 1, "existing output without --allow-overwrite")
    _expect(_invoke([*common, "--out", str(out_link), "--allow-overwrite"]) == 1, "symlinked output")
    _expect(loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}, "existing output untouched")
    _expect_in("error:", capsys.readouterr().err)
    with pytest.raises(ValueError, match="unsupported command"):
        gate4_cli.run_gate4_command(argparse.Namespace(command="verify-other"))


# --- Real-wheel worker behaviour that needs no seeded world ---
def _bypass(wheel: Path, store: Path, params: dict[str, Any], *, action: str = "verify_manifest_validation", require_signed: bool = True) -> None:
    invoke_pr45_worker(wheel_path=wheel, store_root=store, action=action, params=params, require_signed=require_signed, ops_source=_WORKER_SRC)


@pytest.mark.parametrize("cmd", sorted(_ACTIONS))
def test_wheel_worker_rejects_unknown_and_missing_params(cmd: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, store = fx.dummy_env(tmp_path)
    for name, payload, needle in (("unk", {"replay": {}, "not_an_argument": 1}, "unknown arguments"), ("empty", {}, "missing required argument")):
        params = fx.write_json(tmp_path / f"{name}.json", payload)
        _expect(_invoke([cmd, "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]) == 1, name)
        _expect_in(needle, capsys.readouterr().err)


@pytest.mark.parametrize(
    "extra,needle,require_signed",
    [
        *[({name: "x"}, "worker-injected names forbidden", True) for name in _INJECTED],
        ({"_cli_sneaky": True}, "CLI-owned names forbidden", True),
        ({"allow_unpinned": True}, "CLI-owned names forbidden", True),
        ({"_cli_allow_unpinned": "yes"}, "_cli_allow_unpinned: expected bool", True),
        ({"_cli_pinned_registry_digest": "sha256:zz"}, "_cli_pinned_registry_digest: expected", True),
        ({"_cli_allow_unpinned": False}, "key_registry_snapshot_digest: required when signed", True),
        ({"_cli_pinned_registry_digest": "sha256:" + "ab" * 32}, "contradicts unsigned mode", False),
    ],
)
def test_worker_enforces_trust_rules_even_when_the_cli_is_bypassed(
    extra: dict[str, Any], needle: str, require_signed: bool, built_wheel: Path, tmp_path: Path
) -> None:
    _, store = fx.dummy_env(tmp_path)
    params = {"validation_record_locator": fx.loc_dict("manifest_validation_record", "r"), "_cli_allow_unpinned": True, **extra}
    if not require_signed:
        params.pop("_cli_allow_unpinned")
    with pytest.raises(ValueError, match=needle):
        _bypass(built_wheel, store, params, require_signed=require_signed)


_REPLAY_CASES = [
    ({"routing_analyzer": "evil"}, "replay.routing_analyzer: caller override forbidden"),
    *[({name: {}}, "non-JSON callable overrides forbidden") for name in ("canonical_handler", "legacy_projector", "cert_7b_project_native_request")],
    ({"seam_cases_by_surface": {}}, "seam parity replay needs all of"),
    ({"seam_cases_by_surface": {}, "legacy_projections": [], "mcp_index_spec": []}, "replay.mcp_index_spec: expected JSON object"),
    ({"seam_cases_by_surface": {"s": [{"mcp_wire_request_utf8": "{}", "mcp_runtime_context": {"delegation_context": {}}}]},
      "legacy_projections": [], "mcp_index_spec": {}}, "delegation_context: inline form forbidden"),
    ({"seam_cases_by_surface": {}, "legacy_projections": [{}, {}], "mcp_index_spec": None, "seam_raw_bytes_utf8": "x"},
     "seam parity replay needs all of"),
    ({"cert_7b_tolerance_profiles": {"metric:clicks_v1": 1}}, "replay.cert_7b_tolerance_profiles: expected JSON object"),
    ({"seam_raw_bytes_b64": "eA=="}, "provide only one of seam_raw_bytes_b64 or seam_raw_bytes_utf8"),
    ({"seam_raw_bytes_utf8": None}, "missing seam_raw_bytes_b64 or seam_raw_bytes_utf8"),
    ({"conductor_raw_bytes_b64": "%%%"}, "replay.conductor_raw_bytes_b64"),
    ({"adapter_raw_bytes_utf8": 7}, "replay.adapter_raw_bytes_utf8: expected str"),
    ({"cert_7b_algorithm_digests": {"candidate": fx.SHA_A}}, "cert_7b_algorithm_digests: expected exactly"),
    ({"cert_7b_algorithm_digests": [fx.SHA_A, fx.SHA_B]}, "cert_7b_algorithm_digests: expected exactly"),
    ({"cert_7b_algorithm_digests": {**fx.ALGO_DIGESTS, "extra": fx.SHA_C}}, "cert_7b_algorithm_digests: expected exactly"),
    ({"cert_7b_algorithm_digests": {**fx.ALGO_DIGESTS, "reference": "sha256:AB"}}, "cert_7b_algorithm_digests['reference']"),
    ({"cert_7b_algorithm_digests": {**fx.ALGO_DIGESTS, "candidate": 7}}, "cert_7b_algorithm_digests['candidate']: expected str"),
    ({"surprise": 1}, "replay: unknown fields ['surprise']"),
    ({"expected_active_decomposition_head_locator": fx.loc_dict("decomposition_manifest", "h")}, "decomposition_manifest_head"),
]


@pytest.mark.parametrize("over,needle", _REPLAY_CASES)
def test_worker_replay_coercion_is_closed_and_worker_owned(over: dict[str, Any], needle: str, built_wheel: Path, tmp_path: Path) -> None:
    _, store = fx.dummy_env(tmp_path)
    params = {"validation_record_locator": fx.loc_dict("manifest_validation_record", "r"), "_cli_allow_unpinned": True,
              "replay": fx.replay_json(**over)}
    with pytest.raises(ValueError, match=None) as exc:
        _bypass(built_wheel, store, params)
    _expect_in(needle, str(exc.value))


_IDENTITY_CASES = [
    ("verify_manifest_validation", "expected_validator_identity", {"binary_digest": "sha256:" + "a" * 64}, "missing=['build_digest'"),
    ("verify_manifest_validation", "expected_validator_identity", {**fx.validator_identity_json(), "extra": 1}, "unknown=['extra']"),
    ("verify_manifest_validation", "expected_validator_identity", {**fx.validator_identity_json(), "build_digest": "x"}, "build_digest"),
    ("verify_gate4_verification", "expected_gate4_verifier_identity", {"verifier_build_digest": "sha256:" + "a" * 64}, "missing="),
    ("verify_gate4_verification", "expected_gate4_verifier_identity", [], "expected JSON object"),
    ("verify_cutover_execution", "resolved_live_certification", {"head_locator": {}}, "resolved_live_certification: closed field set"),
]


@pytest.mark.parametrize("action,name,value,needle", _IDENTITY_CASES)
def test_worker_identity_and_state_coercions_fail_closed(action: str, name: str, value: Any, needle: str, built_wheel: Path, tmp_path: Path) -> None:
    _, store = fx.dummy_env(tmp_path)
    locs = {"verify_manifest_validation": {"validation_record_locator": fx.loc_dict("manifest_validation_record", "r")},
            "verify_gate4_verification": {"gate4_record_locator": fx.loc_dict("gate4_verification_record", "g")},
            "verify_cutover_execution": {"cutover_result_locator": fx.loc_dict("cutover_execution_result", "c"),
                                         "effect_proof_locator": fx.loc_dict("effect_proof", "p")}}[action]
    params = {**locs, "replay": fx.replay_json(), name: value, "_cli_allow_unpinned": True}
    with pytest.raises(ValueError) as exc:
        _bypass(built_wheel, store, params, action=action)
    _expect_in(needle, str(exc.value))


# --- Real-wheel E2E over the signed S15 world ---
def _run(w: fx.S15World, wheel: Path, params: dict[str, Any], tmp: Path, *, cmd: str, root: Path | None = None,
         digest: str | None = None, extra: tuple[str, ...] = (), pin: bool = True) -> tuple[int, Path]:
    """Run one command; `pin=False` omits the registry digest (needed for `--allow-unsigned`, which contradicts it)."""
    params_path = fx.write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [cmd, "--wheel", str(wheel), "--store-root", str(root or w.root), "--params", str(params_path), "--out", str(out), *extra]
    if pin:
        argv += ["--key-registry-snapshot-digest", digest or w.registry_digest]
    return _invoke(argv), out


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_authenticates_the_signed_head_record_then_fails_closed_downstream(
    cmd: str, world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Registry-pinned signature, role pin and typed contract pass; the first unresolved reference then fails closed."""
    before = fx.store_names(world.root)
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, f"object missing at {world.root.resolve()}/sha256/{world.downstream_digest_hex(cmd)}")
    _expect(fx.store_names(world.root) == before, "store untouched (read-only guard)")
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path / "wrong", cmd=cmd, digest="sha256:" + "0" * 64)
    _expect_fail_closed(rc, out, capsys, "does not match the pinned digest")


@pytest.fixture(scope="module")
def wrong_signer_world(keys: dict[str, fx.Key], tmp_path_factory: pytest.TempPathFactory) -> fx.S15World:
    signer = dict.fromkeys(fx.CLI_COMMANDS, "readiness_builder")  # every head record signed outside its ADR §12.7 role
    return fx.seed_s15_world(tmp_path_factory.mktemp("gate4_wrong_signer"), keys, signer=signer)


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_head_record_signed_by_wrong_role_rejected(cmd: str, wrong_signer_world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(wrong_signer_world, built_wheel, wrong_signer_world.params_for(cmd), tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, f"does not match role_key_ids[{fx.HEAD_RECORDS[cmd][1]!r}]")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_registry_pinned_verifier_bounds_s15_timestamps_by_signer_validity(cmd: str, keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`validated_at_utc` / `attested_at_utc` / `effective_cutover_at_utc` are unknown to the frozen core verifier."""
    w = fx.seed_s15_world(tmp_path / "w", keys, key_until={fx.HEAD_RECORDS[cmd][1]: "2026-12-01T09:00:00Z"})
    rc, out = _run(w, built_wheel, w.params_for(cmd), tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "envelope timestamp outside signer validity interval")


def test_registry_pinned_verifier_bounds_every_action_instant_and_fails_closed_when_timeless(
    keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path
) -> None:
    """B-1: S13/S14 instants, unlisted `*_at_utc` keys and nested 7B / collection instants are bounded; no stamp fails closed."""
    w = fx.seed_s15_world(tmp_path / "w", keys, key_until={fx.EXPIRED_SIGNER: fx.EXPIRED_UNTIL})
    cases = fx.timestamp_probe_cases(w)
    probed = {label.split(".")[0] for label, _, _ in cases}
    _expect({name for name, _ in fx.EXPIRY_CASES} | {"clock_attestation"} <= probed, "S13/S14 schemas and the clock now_utc probed")
    envelopes = [{"envelope": env, "domain_prefix": PR45_CLI_P1_DOMAIN_PREFIXES[env["$schema"]]} for _, env, _ in cases]
    out = invoke_pr45_worker(wheel_path=built_wheel, store_root=w.root, action="probe_registry_pinned", require_signed=True,
                             params={"digest": w.registry_digest, "envelopes": envelopes}, ops_source=fx.probe_ops_source(_WORKER_SRC))
    _expect_eq(len(out["results"]), len(cases), "one probe result per envelope")
    for (label, _, needle), got in zip(cases, out["results"]):
        _expect(got == "PASS" if needle == "PASS" else needle in got, f"{label}: expected {needle!r}, got {got!r}")


_PIN_CASES = [
    ("verify-manifest-validation", lambda w, p: p.pop("role_key_ids"), "role_key_ids / shadow / cert_7b_role_key_ids maps: required"),
    *[(cmd, lambda w, p: p.pop("resolved_live_certification"), "resolved_live_certification: required") for cmd in fx.CLI_COMMANDS],
    *[(cmd, lambda w, p: p.pop("cert_7b_role_key_ids"), "cert_7b_role_key_ids maps: required") for cmd in fx.CLI_COMMANDS],
    ("verify-gate4-verification", lambda w, p: p["cert_7b_role_key_ids"].pop("certification_7b_record"), "cert_7b_role_key_ids"),
    ("verify-cutover-execution", lambda w, p: p["cert_7b_role_key_ids"].update(reference_execution=w.key_id("candidate_execution")),
     "candidate_execution and reference_execution must be distinct keys"),
    ("verify-readiness-attestation", lambda w, p: p.pop("rollback_role_key_ids"), "expected_role_key_ids: required"),
    ("verify-manifest-validation", lambda w, p: p.pop("expected_validator_identity"), "expected_validator_identity: required"),
    ("verify-gate4-verification", lambda w, p: p.pop("expected_gate4_verifier_identity"), "expected_gate4_verifier_identity: required"),
    ("verify-cutover-execution", lambda w, p: p["role_key_ids"].update(gate4_verifier=w.key_id("readiness_builder")), "pairwise distinct"),
    ("verify-gate4-verification", lambda w, p: p["role_key_ids"].pop("cutover_executor"), "must pin exactly the roles"),
    ("verify-readiness-attestation", lambda w, p: p["rollback_role_key_ids"].update(readiness_builder=w.key_id("shadow_operator")),
     "must equal role_key_ids['readiness_builder']"),
    ("verify-manifest-validation", lambda w, p: p.update(clock=w.sign_clock("readiness_builder")), "does not match expected_clock_key_id"),
]


@pytest.mark.parametrize("cmd,mutate,needle", _PIN_CASES)
def test_real_wheel_role_identity_and_clock_pins_fail_closed(cmd: str, mutate: Any, needle: str, world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = world.params_for(cmd)
    mutate(world, params)
    rc, out = _run(world, built_wheel, params, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, needle)


def test_real_wheel_clock_now_utc_past_clock_key_validity_rejected(keys: dict[str, fx.Key], built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """B-1: `issued_at_utc` (T0+10s) is inside the clock key window (until T0+30s) but `now_utc` (T0+70s) is not."""
    w = fx.seed_s15_world(tmp_path / "w", keys, key_until={"clock": "2026-12-01T12:00:30Z"})
    cmd = "verify-manifest-validation"
    rc, out = _run(w, built_wheel, {**w.params_for(cmd), "clock": w.sign_clock()}, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, "envelope timestamp outside signer validity interval")


def test_worker_output_reports_role_and_identity_pinning_honestly(world: fx.S15World, built_wheel: Path) -> None:
    """MAJOR-2: `--allow-unpinned` never reports pinned roles / identities, even next to a pinned registry digest."""
    d, probe = world.registry_digest, fx.probe_ops_source(_WORKER_SRC)
    for digest, unpinned, signed, registry, roles in ((d, False, True, True, True), (d, True, True, True, False),
                                                       (None, True, True, False, False), (None, False, False, False, False)):
        out = invoke_pr45_worker(wheel_path=built_wheel, store_root=world.root, action="probe_run_verifier", require_signed=signed,
                                 params={"_cli_pinned_registry_digest": digest, "_cli_allow_unpinned": unpinned}, ops_source=probe)
        _expect(out["status"] == "PASS" and out["allow_unpinned"] is unpinned and out["require_signed"] is signed, f"probe {out!r}")
        _expect(out["registry_pinned"] is registry and out["roles_and_identities_pinned"] is roles, f"pin flags {out!r}")
    _expect('"roles_and_identities_pinned": bool(require_signed and not allow_unpinned)' in _WORKER_SRC, "worker output field")


def test_real_wheel_signed_pinned_clock_is_coerced_and_accepted(world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd = "verify-manifest-validation"
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), "clock": world.sign_clock()}, tmp_path, cmd=cmd)
    _expect_fail_closed(rc, out, capsys, world.downstream_digest_hex(cmd))


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_rejects_tampered_head_record(cmd: str, world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = fx.copy_store(world, tmp_path / "store_copy")
    fx.tamper_object(root, world.locs[cmd])
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path, cmd=cmd, root=root)
    _expect_fail_closed(rc, out, capsys, "SHA-256 mismatch")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_real_wheel_allow_unsigned_never_passes_and_rejects_a_digest(cmd: str, world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path / "pinned", cmd=cmd, extra=("--allow-unsigned",))
    _expect_fail_closed(rc, out, capsys, "--allow-unsigned contradicts --key-registry-snapshot-digest")
    rc, out = _run(world, built_wheel, world.params_for(cmd), tmp_path / "open", cmd=cmd, extra=("--allow-unsigned",), pin=False)
    err = capsys.readouterr().err
    _expect(rc == 1 and not out.exists() and "error:" in err and "PASS" not in err, f"unsigned run must fail closed: {err!r}")


@pytest.mark.parametrize("cmd", fx.CLI_COMMANDS)
def test_symlinked_store_root_and_params_rejected(cmd: str, world: fx.S15World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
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
