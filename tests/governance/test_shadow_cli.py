"""Tests for the wheel-backed shadow activation / acceptance chain / proof set / acceptance record governance CLI."""
from __future__ import annotations

import argparse
import ast
from dataclasses import replace
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
)
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.shadow_proof_set import ShadowModeActivationResult
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.governance._pr45_fixtures import REPO_ROOT, make_ed25519_signer
from tests.governance._pr45_pr4_fixtures import store_model, store_p1_env
from tests.governance._pr45_pr5_seam_fixtures import sign_model
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5
from tests.unit import test_shadow_acceptance_verification as sav
from tools.governance import cli as gov_cli, gov1_wheel, pr45_worker_shadow_ops, shadow_cli
from tools.governance.jcs import canonicalize, loads_strict

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_INJECTED = ("store", "signature_verifier", "step2_signature_verifier", "require_signed")
_EXPECTED_ACTIONS = {
    "verify-shadow-activation": "verify_shadow_activation",
    "verify-daily-acceptance-chain": "verify_daily_acceptance_chain",
    "verify-weekly-acceptance-chain": "verify_weekly_acceptance_chain",
    "verify-operational-read-proof-set": "verify_operational_read_proof_set",
    "verify-shadow-acceptance": "verify_shadow_acceptance",
}
_NEW_MODULES = tuple(
    f"smart_ads.{m}" for m in (
        "application.non_pr4_effect_verification", "application.shadow_acceptance_verification",
        "application.shadow_proof_verification", "contracts.shadow_acceptance", "contracts.shadow_calendar",
        "contracts.shadow_proof_set",
    )
)
_GIT_ENV = {f"GIT_{r}_{f}": v for r in ("AUTHOR", "COMMITTER") for f, v in (("NAME", "snapshot"), ("EMAIL", "s@example.invalid"))}


def _build_snapshot_wheel(tmp_dir: Path) -> Path:
    """Build the wheel from a throwaway commit of the working tree (the real repo index and HEAD stay untouched)."""
    listing = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=REPO_ROOT, check=True, capture_output=True,
    ).stdout
    names = [n for n in listing.decode("utf-8").split("\0") if n]
    repo = tmp_dir / "snapshot_repo"
    for name in names:
        src = REPO_ROOT / name
        if src.is_file() and not src.is_symlink():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, repo / name)
    env = {**os.environ, **_GIT_ENV}
    for step in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "snapshot"]):
        subprocess.run(["git", *step], cwd=repo, env=env, check=True, capture_output=True)
    wheel, _ = gov1_wheel.build_reproducible_wheel(repo, tmp_dir / "whl")
    return wheel


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _build_snapshot_wheel(tmp_path_factory.mktemp("shadow_whl"))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadow-test")
    sub = parser.add_subparsers(dest="command", required=True)
    shadow_cli.register_shadow_subparsers(sub)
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


def test_ast_invariants_shadow_files_and_worker_source() -> None:
    for name in ("shadow_cli.py", "pr45_worker_shadow_ops.py"):
        path = _TOOLS_GOV / name
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{name} exceeds 550 lines"
        _check_ast_budget(ast.parse(src, filename=str(path)), label=name, forbidden_roots=("smart_ads",), forbid_assert=True)
    tsrc = (_TESTS_GOV / "test_shadow_cli.py").read_text(encoding="utf-8")
    assert len(tsrc.splitlines()) <= 550
    _check_ast_budget(ast.parse(tsrc), label="test_shadow_cli.py", forbidden_roots=(), forbid_assert=False)
    _check_ast_budget(
        ast.parse(pr45_worker_shadow_ops.WORKER_SHADOW_OPS_SOURCE), label="WORKER_SHADOW_OPS_SOURCE",
        forbidden_roots=("tools.governance", "tools"), forbid_assert=True,
    )


def test_no_ai_attribution_in_owned_files() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for path in (_TOOLS_GOV / "shadow_cli.py", _TOOLS_GOV / "pr45_worker_shadow_ops.py", _TESTS_GOV / "test_shadow_cli.py"):
        assert not any(n in path.read_text(encoding="utf-8").lower() for n in needles), path.name


def test_packaged_module_lockstep_is_88() -> None:
    assert len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 88 == len(_EXPECTED_PACKAGED_MODULES)
    assert set(_EXPECTED_PACKAGED_MODULES) == gov1_wheel.EXPECTED_PACKAGED_MODULES
    assert set(_NEW_MODULES) <= gov1_wheel.EXPECTED_PACKAGED_MODULES
    assert list(_EXPECTED_PACKAGED_MODULES) == sorted(_EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8"))


def test_worker_source_defines_own_dispatcher_and_handlers() -> None:
    src = pr45_worker_shadow_ops.WORKER_SHADOW_OPS_SOURCE
    names = {n.name for n in ast.parse(src).body if isinstance(n, ast.FunctionDef)}
    assert {f"_op_{a}" for a in _EXPECTED_ACTIONS.values()} <= names
    assert "SHADOW_ACTION_HANDLERS" in src
    assert "raise SystemExit(_run_worker_main(SHADOW_ACTION_HANDLERS))" in src
    for action in _EXPECTED_ACTIONS.values():
        assert f'"{action}": _op_{action}' in src


def test_command_set_and_parser_registration() -> None:
    assert shadow_cli.SHADOW_CLI_COMMANDS == frozenset(_EXPECTED_ACTIONS)
    parser = _build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(sub_action.choices) == set(_EXPECTED_ACTIONS)
    base = ["verify-shadow-activation", "--wheel", "w", "--store-root", "s", "--params", "p"]
    args = parser.parse_args(base)
    assert args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60
    assert parser.parse_args([*base, "--allow-unsigned"]).require_signed is False
    with pytest.raises(SystemExit) as exc:
        parser.parse_args([*base, "--require-signed", "--allow-unsigned"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["verify-shadow-activation", "--store-root", "s"])
    assert exc.value.code == 2


def test_main_cli_registers_shadow_commands() -> None:
    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(_EXPECTED_ACTIONS) <= set(sub_action.choices)
    args = parser.parse_args(["verify-shadow-acceptance", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.func is shadow_cli._handle_shadow_command
    custom = argparse.ArgumentParser()
    shadow_cli.register_shadow_subparsers(custom.add_subparsers(dest="command", required=True), handler=lambda _a: 7)
    args = custom.parse_args(["verify-weekly-acceptance-chain", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.func(args) == 7


@pytest.mark.parametrize("cmd,action", sorted(_EXPECTED_ACTIONS.items()))
def test_dispatch_maps_command_to_worker_action(
    cmd: str, action: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {"x": 1})
    seen: dict[str, Any] = {}

    def fake_invoke(**kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": "PASS"}

    monkeypatch.setattr(shadow_cli, "invoke_pr45_worker", fake_invoke)
    raw_base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    assert _invoke(raw_base) == 1
    assert "--pubkey-raw-base64" in capsys.readouterr().err
    assert _invoke([*raw_base, "--pubkey-raw-base64", "PUB"]) == 0
    assert seen["action"] == action and seen["params"] == {"x": 1} and seen["require_signed"] is True
    assert _invoke([*raw_base, "--allow-unpinned"]) == 0 and seen["require_signed"] is True
    assert _invoke([*raw_base, "--allow-unsigned"]) == 0 and seen["require_signed"] is False
    capsys.readouterr()
    assert _invoke([*raw_base, "--pubkey-raw-base64", "PUB"]) == 0
    assert seen["ops_source"] is pr45_worker_shadow_ops.WORKER_SHADOW_OPS_SOURCE
    assert loads_strict(capsys.readouterr().out)["status"] == "PASS"


def test_private_key_fields_rejected_before_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    bad = _write_json(tmp_path / "bad.json", {"nested": [{"priv_pem": "SECRET"}]})
    monkeypatch.setattr(shadow_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    rc = _invoke(["verify-shadow-acceptance", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad), "--allow-unpinned"])
    assert rc == 1
    assert "private key field" in capsys.readouterr().err


def test_non_object_duplicate_key_and_path_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    arr, dup = tmp_path / "arr.json", tmp_path / "dup.json"
    arr.write_text("[1]", encoding="utf-8")
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    for bad in (arr, dup):
        assert _invoke(["verify-daily-acceptance-chain", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad), "--allow-unpinned"]) == 1
    link = tmp_path / "link.whl"
    link.symlink_to(wheel)
    ok = _write_json(tmp_path / "p.json", {})
    base = ["--store-root", str(store), "--params", str(ok), "--allow-unpinned"]
    assert _invoke(["verify-shadow-activation", "--wheel", str(link), *base]) == 1
    assert _invoke(["verify-shadow-activation", "--wheel", str(tmp_path / "missing.whl"), *base]) == 1
    assert _invoke(["verify-shadow-activation", "--wheel", str(wheel), *base, "--worker-timeout", "1"]) == 1
    assert capsys.readouterr().err.count("error:") == 5


def test_output_preflight_refuses_overwrite_and_symlink(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    existing = _write_json(tmp_path / "out.json", {"keep": True})
    link = tmp_path / "out_link.json"
    link.symlink_to(existing)
    base = ["--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    assert _invoke(["verify-weekly-acceptance-chain", *base, "--out", str(existing)]) == 1
    assert _invoke(["verify-weekly-acceptance-chain", *base, "--out", str(link), "--allow-overwrite"]) == 1
    assert loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}
    assert capsys.readouterr().err.count("error:") == 2


def test_out_written_atomically_via_stubbed_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="unsupported command"):
        shadow_cli.run_shadow_command(argparse.Namespace(command="verify-other"))
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(shadow_cli, "invoke_pr45_worker", lambda **_k: {"status": "PASS", "verified": "stub"})
    out = tmp_path / "res.json"
    argv = ["verify-shadow-activation", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned", "--out", str(out)]
    first, second = _invoke(argv), _invoke(argv)
    assert (first, second) == (0, 1)
    assert loads_strict(out.read_text(encoding="utf-8"))["verified"] == "stub"


# --- Real-wheel worker behaviour that needs no seeded world ---


def _loc_dict(schema: str, tag: str) -> dict[str, Any]:
    return sav._loc(schema, tag).to_dict()


@pytest.mark.parametrize("cmd", sorted(_EXPECTED_ACTIONS))
def test_wheel_worker_rejects_unknown_injected_and_empty_params(
    cmd: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, store = _dummy_env(tmp_path)
    cases = [("unk", {"definitely_not_an_argument": 1}, "unknown arguments"), ("empty", {}, "missing required argument")]
    cases += [(f"inj_{n}", {n: "x"}, "worker-injected") for n in sorted(_INJECTED)]
    for name, payload, needle in cases:
        params = _write_json(tmp_path / f"{name}.json", payload)
        out = tmp_path / f"{name}_out.json"
        rc = _invoke([cmd, "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned", "--out", str(out)])
        assert rc == 1 and not out.exists()
        assert needle in capsys.readouterr().err


@pytest.mark.parametrize(
    "extra,needle",
    [
        ({"resolved_live_certification": {"head_locator": None}}, "closed field set mismatch"),
        ({"current_live_certification_head_bytes": "!!not-base64!!"}, "current_live_certification_head_bytes"),
    ],
)
def test_wheel_worker_coercion_errors_fail_closed(
    extra: dict[str, Any], needle: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, store = _dummy_env(tmp_path)
    payload = {"record_locator": _loc_dict("smart_ads/shadow_acceptance_record/v1", "r"), **extra}
    params = _write_json(tmp_path / "p.json", payload)
    argv = ["verify-shadow-acceptance", "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"]
    assert _invoke(argv) == 1
    assert needle in capsys.readouterr().err


# --- Real-wheel E2E with a signed Ed25519 store holding a real shadow-mode activation chain ---

_EXPIRES = "2026-11-12T00:00:00.000000Z"
_RESOLVED_TENANT, _RESOLVED_BINDING = "tenant:ibvi", "binding:meta-primary"


def _put(store: FilesystemCellObjectStore, signer: dict[str, Any], obj: Any) -> ArtifactLocator:
    return sign_model(store, signer, obj)[1]


def _seed_consumer_artifacts(store: FilesystemCellObjectStore, signer: dict[str, Any]) -> dict[str, ArtifactLocator]:
    ctx, contract, flag, readback = pr5._build_consumer_stack()
    _, release, parity = pr5._build_seam_stack()
    ctx_loc, dc_loc = _put(store, signer, ctx), _put(store, signer, contract)
    ff_loc = _put(store, signer, replace(flag, ibvi_ads_delegation_contract_locator=dc_loc))
    rb_loc = _put(store, signer, replace(
        readback, capture_replay_digest="", feature_flag_contract_locator=ff_loc, feature_flag_contract_digest=ff_loc.content_digest,
        ibvi_ads_delegation_contract_locator=dc_loc, ibvi_ads_delegation_contract_digest=dc_loc.content_digest,
    ))
    rel_loc = _put(store, signer, release)
    par_loc = _put(store, signer, replace(parity, legacy_seam_release_locator=rel_loc, legacy_seam_release_digest=rel_loc.content_digest))
    return {"ctx": ctx_loc, "flag": ff_loc, "readback": rb_loc, "release": rel_loc, "parity": par_loc}


def _activation_for(locs: dict[str, ArtifactLocator]) -> ShadowModeActivationResult:
    fields = {
        **sav._activation_fields(), "migration_run_context_locator": pr5._RUN_LOC, "tenant_ref": _RESOLVED_TENANT,
        "binding_ref": _RESOLVED_BINDING, "consumer_deployment_readback_locator": locs["readback"],
        "consumer_feature_flag_contract_locator": locs["flag"], "consumer_feature_flag_contract_digest": locs["flag"].content_digest,
        "ibvi_ads_delegation_context_locator": locs["ctx"], "ibvi_ads_delegation_context_digest": locs["ctx"].content_digest,
        "legacy_seam_release_locator": locs["release"], "seam_parity_record_locator": locs["parity"],
        "consumer_commit_sha": "3" * 40, "flag_key": "ibvi_ads.smart_ads_read_v1",
        "activated_at_utc": "2026-11-10T00:02:30.000000Z", "shadow_authorization_expires_at_utc": _EXPIRES,
    }
    return ShadowModeActivationResult(**fields, integrity=pr5._UNSIGNED)


def _shadow_subject(a: ShadowModeActivationResult) -> dict[str, Any]:
    subject: dict[str, Any] = {"subject_kind": "shadow_target"}
    for name in ("consumer_repository", "consumer_commit_sha", "tenant_ref", "binding_ref"):
        subject[name] = getattr(a, name)
    for name in ("migration_run_context_locator", "seam_parity_record_locator", "live_certification_certificate_locator",
                 "legacy_seam_release_locator", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_context_locator"):
        subject[name] = getattr(a, name).to_dict()
    return subject


def _seed_effect_chain(
    store: FilesystemCellObjectStore, signer: dict[str, Any], subject: dict[str, Any], res_loc: ArtifactLocator
) -> ArtifactLocator:
    run, nonce = pr5._RUN_LOC.to_dict(), "nonce-shadow-001"
    base = {"migration_run_context_locator": run, "action": "shadow_mode_enable", "dag_slot": "shadow_mode_effect_proof"}

    def put(schema: str, body: dict[str, Any]) -> ArtifactLocator:
        return store_p1_env(store, signer, schema, {"$schema": schema, **base, **body}, signed=True)[1]

    a = put(AuthorizationReceipt.SCHEMA, {
        "authorization_id": "auth:shadow", "subject": subject, "parameters_digest": "sha256:" + "1" * 64,
        "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "issued_at_utc": "2026-11-10T00:00:00Z",
        "valid_until_utc": _EXPIRES, "single_use_nonce": nonce,
    })
    link = {"authorization_locator": a.to_dict()}
    rv = put(AuthorizationReservationRecord.SCHEMA, {
        "reservation_id": "rv:shadow", **link, "authorization_receipt_digest": a.content_digest, "single_use_nonce": nonce,
        "subject": subject, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-11-10T00:01:00Z",
    })
    ex = put(ExecutionReceipt.SCHEMA, {
        "execution_id": "ex:shadow", **link, "reservation_locator": rv.to_dict(), "single_use_nonce": nonce, "subject": subject,
        "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": "2026-11-10T00:02:00Z",
    })
    cn = put(AuthorizationConsumptionRecord.SCHEMA, {
        "consumption_id": "cn:shadow", **link, "authorization_receipt_digest": a.content_digest, "reservation_locator": rv.to_dict(),
        "execution_locator": ex.to_dict(), "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": "2026-11-10T00:02:00Z",
    })
    return put(EffectProof.SCHEMA, {
        "effect_proof_id": "pf:shadow", **link, "reservation_locator": rv.to_dict(), "execution_locator": ex.to_dict(),
        "consumption_locator": cn.to_dict(), "action_result_locator": res_loc.to_dict(), "verified_at_utc": "2026-11-10T00:03:00Z",
    })


def _resolved_state(a: ShadowModeActivationResult) -> dict[str, Any]:
    return {
        "head_locator": a.live_certification_head_locator.to_dict(), "transition_locator": _loc_dict("smart_ads/live_certification_transition/v1", "tr"),
        "certificate_locator": a.live_certification_certificate_locator.to_dict(), "tenant_ref": a.tenant_ref, "binding_ref": a.binding_ref,
        "resource_scope_ref": "scope:s1", "driver_id": "pipeboard", "driver_contract_digest": sav._SHA, "canonical_query_digest": sav._SHA,
        "schema_bundle_digest": sav._SHA, "resource_mapping_contract_digest": sav._SHA, "certificate_issued_at_utc": "2026-11-01T00:00:00Z",
        "certificate_valid_until_utc": "2027-01-31T00:00:00Z", "certified_fingerprint_digest": a.certified_fingerprint_digest,
        "renewal_selection_role": "operational_renewal", "renewal_fingerprint_digest": sav._SHA,
    }


def _seed_world(tmp: Path, wheel: Path) -> dict[str, Any]:
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    signer = make_ed25519_signer(tmp / "keys", store, issued_at_utc="2026-09-01T00:00:00Z")
    other = make_ed25519_signer(tmp / "other_keys", FilesystemCellObjectStore(tmp / "other_store"), name="other")
    activation = _activation_for(_seed_consumer_artifacts(store, signer))
    act_loc = _put(store, signer, activation)
    proof = _seed_effect_chain(store, signer, _shadow_subject(activation), act_loc)
    clock = store_model(store, signer, ClockAttestation(
        "clock:sh-01", "2026-11-10T00:06:00.000000Z", 250, "2026-11-10T00:05:50Z", "2026-11-10T00:06:30Z", 30), signed=True)[0].to_dict()
    params = {
        "activation_locator": act_loc.to_dict(), "effect_proof_locator": proof.to_dict(), "clock": clock,
        "resolved_live_certification": _resolved_state(activation),
    }
    return {"wheel": wheel, "root": root, "signer": signer, "other_pub": other["pubkey_b64"], "act_loc": act_loc, "params": params}


@pytest.fixture(scope="module")
def world(built_wheel: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _seed_world(tmp_path_factory.mktemp("shadow_world"), built_wheel)


def _store_names(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (root / "sha256").iterdir()}


def _run(
    w: dict[str, Any], params: dict[str, Any], tmp: Path, *, pub: str | None = None, root: Path | None = None,
    cmd: str = "verify-shadow-activation",
) -> tuple[int, Path]:
    params_path = _write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [
        cmd, "--wheel", str(w["wheel"]), "--store-root", str(root or w["root"]), "--params", str(params_path),
        "--require-signed", "--pubkey-raw-base64", pub or w["signer"]["pubkey_b64"], "--out", str(out),
    ]
    return _invoke(argv), out


def test_real_wheel_signed_store_activation_pass_is_read_only(world: dict[str, Any], tmp_path: Path) -> None:
    before = _store_names(world["root"])
    rc, out = _run(world, world["params"], tmp_path)
    assert rc == 0
    data = loads_strict(out.read_text(encoding="utf-8"))
    assert data["status"] == "PASS" and data["verified"] == "shadow_mode_activation"
    assert data["require_signed"] is True and data["pubkey_pinned"] is True
    assert data["pinned_key_id"] == world["signer"]["key_id"]
    result = data["result"]
    assert result["activation_locator"] == world["act_loc"].to_dict()
    assert result["authorization_valid_until_utc"] == _EXPIRES
    assert result["live_certification_semantics_verified"] is True
    assert isinstance(result["clock_lower_us"], int) and isinstance(result["clock_upper_us"], int)
    assert _store_names(world["root"]) == before


def test_real_wheel_without_resolved_state_fails_closed_by_default(world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = {k: v for k, v in world["params"].items() if k != "resolved_live_certification"}
    rc, out = _run(world, params, tmp_path)
    assert rc == 1 and not out.exists()
    assert "resolved_live_certification: required" in capsys.readouterr().err
    relaxed = {**params, "require_live_certification_state": False}
    rc, out = _run(world, relaxed, tmp_path / "relaxed")
    assert rc == 0
    assert loads_strict(out.read_text(encoding="utf-8"))["result"]["live_certification_semantics_verified"] is False


def test_real_wheel_rejects_mismatched_resolved_state(world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    resolved = {**world["params"]["resolved_live_certification"], "tenant_ref": "tenant:other"}
    rc, out = _run(world, {**world["params"], "resolved_live_certification": resolved}, tmp_path)
    assert rc == 1 and not out.exists()
    assert "resolved_live_certification.tenant_ref" in capsys.readouterr().err


def test_real_wheel_rejects_wrong_pubkey(world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, world["params"], tmp_path, pub=world["other_pub"])
    assert rc == 1 and not out.exists()
    assert "key_id mismatch against pubkey" in capsys.readouterr().err


def test_real_wheel_rejects_tampered_store_object(world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    copy_root = tmp_path / "store_copy"
    shutil.copytree(world["root"], copy_root)
    target = copy_root / "sha256" / world["act_loc"].content_digest.split(":", 1)[1]
    raw = bytearray(target.read_bytes())
    raw[-2] ^= 0x01
    os.chmod(target, 0o644)
    target.write_bytes(bytes(raw))
    rc, out = _run(world, world["params"], tmp_path, root=copy_root)
    assert rc == 1 and not out.exists()
    assert "SHA-256 mismatch" in capsys.readouterr().err


def _bad_sig_clock(clock: dict[str, Any]) -> dict[str, Any]:
    integ = dict(clock["integrity"])
    sig = str(integ["signature_base64"])
    integ["signature_base64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    return {**clock, "integrity": integ}


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda c: {k: v for k, v in c.items() if k != "integrity"}, "missing=['integrity']"),
        (lambda c: {**c, "now_utc": "2026-11-10T00:06:30.000000Z"}, "clock_attestation.integrity.content_digest"),
        (_bad_sig_clock, "Ed25519 signature verification failed"),
    ],
    ids=["unsigned", "forged_digest", "bad_signature"],
)
def test_real_wheel_rejects_unsigned_or_forged_clock(
    mutate: Any, needle: str, world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = _run(world, {**world["params"], "clock": mutate(world["params"]["clock"])}, tmp_path)
    assert rc == 1 and not out.exists()
    assert needle in capsys.readouterr().err


def test_real_wheel_allow_unsigned_and_allow_unpinned_reported(world: dict[str, Any], tmp_path: Path) -> None:
    unsigned_params = {k: v for k, v in world["params"].items() if k != "clock"}  # a clock always needs a verifier
    for idx, (flag, expected_signed, payload) in enumerate([("--allow-unsigned", False, unsigned_params), ("--allow-unpinned", True, world["params"])]):
        out = tmp_path / f"result_{idx}.json"
        params = _write_json(tmp_path / f"params_{idx}.json", payload)
        argv = ["verify-shadow-activation", "--wheel", str(world["wheel"]), "--store-root", str(world["root"]),
                "--params", str(params), flag, "--out", str(out)]
        rc = _invoke(argv)
        data = loads_strict(out.read_text(encoding="utf-8"))
        assert rc == 0 and data["require_signed"] is expected_signed
        assert data["pubkey_pinned"] is False and data["pinned_key_id"] is None


@pytest.mark.parametrize("cmd", sorted(set(_EXPECTED_ACTIONS) - {"verify-shadow-activation"}))
def test_real_wheel_unresolvable_locators_fail_closed(cmd: str, world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ghost = {
        "verify-daily-acceptance-chain": {"token_locators": [_loc_dict("smart_ads/daily_acceptance_token/v1", "t")],
                                          "acceptance_profile_locator": _loc_dict("smart_ads/acceptance_profile/v1", "p")},
        "verify-weekly-acceptance-chain": {"token_locators": [_loc_dict("smart_ads/weekly_acceptance_token/v1", "t")],
                                           "acceptance_profile_locator": _loc_dict("smart_ads/acceptance_profile/v1", "p")},
        "verify-operational-read-proof-set": {"proof_set_locator": _loc_dict("smart_ads/operational_read_proof_set/v1", "ps"),
                                              "daily_token_locators": [], "weekly_token_locators": [], "clock": world["params"]["clock"]},
        "verify-shadow-acceptance": {"record_locator": _loc_dict("smart_ads/shadow_acceptance_record/v1", "r"), "clock": world["params"]["clock"]},
    }[cmd]
    before = _store_names(world["root"])
    rc, out = _run(world, ghost, tmp_path, cmd=cmd)
    assert rc == 1 and not out.exists()
    assert "error:" in capsys.readouterr().err
    assert _store_names(world["root"]) == before


def test_symlinked_store_root_and_params_rejected(world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = _write_json(tmp_path / "params.json", world["params"])
    root_link, params_link = tmp_path / "root_link", tmp_path / "params_link.json"
    root_link.symlink_to(world["root"], target_is_directory=True)
    params_link.symlink_to(params)
    rc, out = _run(world, world["params"], tmp_path / "a", root=root_link)
    assert rc == 1 and not out.exists() and "error:" in capsys.readouterr().err
    argv = ["verify-shadow-activation", "--wheel", str(world["wheel"]), "--store-root", str(world["root"]), "--params", str(params_link)]
    assert _invoke(argv) == 1
    assert "error:" in capsys.readouterr().err
