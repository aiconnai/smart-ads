"""Tests for the wheel-backed shadow activation / acceptance chain / proof set / acceptance record governance CLI."""
from __future__ import annotations

import argparse
import ast
import base64
import os
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.reconciliation.certification_7a import _EXPECTED_PACKAGED_MODULES
from tests.governance import _s13_cli_fixtures as fx
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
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
_VERIFIED = {
    "verify-shadow-activation": "shadow_mode_activation", "verify-daily-acceptance-chain": "daily_acceptance_chain",
    "verify-weekly-acceptance-chain": "weekly_acceptance_chain", "verify-operational-read-proof-set": "operational_read_proof_set",
    "verify-shadow-acceptance": "shadow_acceptance_record",
}
_NEW_MODULES = tuple(
    f"smart_ads.{m}" for m in (
        "application.non_pr4_effect_verification", "application.shadow_acceptance_verification",
        "application.shadow_proof_verification", "contracts.shadow_acceptance", "contracts.shadow_calendar",
        "contracts.shadow_proof_set",
    )
)


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("shadow_whl"))


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> fx.S13World:
    return fx.seed_s13_world(tmp_path_factory.mktemp("shadow_world"))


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
    for name in ("test_shadow_cli.py", "_s13_cli_fixtures.py"):
        tsrc = (_TESTS_GOV / name).read_text(encoding="utf-8")
        assert len(tsrc.splitlines()) <= 550, f"{name} exceeds 550 lines"
        _check_ast_budget(ast.parse(tsrc), label=name, forbidden_roots=(), forbid_assert=False)
    _check_ast_budget(
        ast.parse(pr45_worker_shadow_ops.WORKER_SHADOW_OPS_SOURCE), label="WORKER_SHADOW_OPS_SOURCE",
        forbidden_roots=("tools.governance", "tools"), forbid_assert=True,
    )


def test_no_ai_attribution_in_owned_files() -> None:
    needles = ("co-authored" + "-by", "generated" + " with", "claude" + " code")
    for path in (_TOOLS_GOV / "shadow_cli.py", _TOOLS_GOV / "pr45_worker_shadow_ops.py", _TESTS_GOV / "test_shadow_cli.py", _TESTS_GOV / "_s13_cli_fixtures.py"):
        assert not any(n in path.read_text(encoding="utf-8").lower() for n in needles), path.name


def test_packaged_module_lockstep_is_105() -> None:
    assert len(gov1_wheel.EXPECTED_PACKAGED_MODULES) == 105 == len(_EXPECTED_PACKAGED_MODULES)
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
    return fx.dummy_locator(schema, tag).to_dict()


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


# --- Real-wheel E2E: signed Ed25519 store holding a complete shadow-mode acceptance world ---


def _store_names(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (root / "sha256").iterdir()}


def _run(
    w: fx.S13World, wheel: Path, params: dict[str, Any], tmp: Path, *, cmd: str = "verify-shadow-activation",
    pub: str | None = None, root: Path | None = None,
) -> tuple[int, Path]:
    params_path = _write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [
        cmd, "--wheel", str(wheel), "--store-root", str(root or w.root), "--params", str(params_path),
        "--require-signed", "--pubkey-raw-base64", pub or w.pubkey, "--out", str(out),
    ]
    return _invoke(argv), out


def _pass_data(w: fx.S13World, wheel: Path, cmd: str, tmp: Path) -> dict[str, Any]:
    rc, out = _run(w, wheel, w.params_for(cmd), tmp, cmd=cmd)
    assert rc == 0
    data: dict[str, Any] = loads_strict(out.read_text(encoding="utf-8"))
    return data


@pytest.mark.parametrize("cmd", sorted(_EXPECTED_ACTIONS))
def test_real_wheel_signed_pass_for_every_command_is_read_only(cmd: str, world: fx.S13World, built_wheel: Path, tmp_path: Path) -> None:
    before = _store_names(world.root)
    data = _pass_data(world, built_wheel, cmd, tmp_path)
    assert data["status"] == "PASS" and data["verified"] == _VERIFIED[cmd]
    assert data["require_signed"] is True and data["pubkey_pinned"] is True and data["live_certification_required"] is True
    assert data["pinned_key_id"] == world.key_id
    assert data["result"]["live_certification_semantics_verified"] is True
    assert _store_names(world.root) == before


def test_real_wheel_activation_and_chain_results_bind_the_seeded_world(world: fx.S13World, built_wheel: Path, tmp_path: Path) -> None:
    act = _pass_data(world, built_wheel, "verify-shadow-activation", tmp_path / "act")["result"]
    assert act["activation_locator"] == world.activation_loc.to_dict() and act["authorization_valid_until_utc"] == fx.EXPIRES
    assert isinstance(act["clock_lower_us"], int) and isinstance(act["clock_upper_us"], int)
    for cmd, count in (("verify-daily-acceptance-chain", 5), ("verify-weekly-acceptance-chain", 4)):
        chain = _pass_data(world, built_wheel, cmd, tmp_path / cmd)["result"]
        assert len(chain["tokens"]) == count and len(chain["operational_read_evidence_locators"]) == count
        assert chain["head_locator"] == world.head_loc.to_dict() and chain["head_epoch"] == 1


def test_real_wheel_proof_set_and_acceptance_results_bind_nine_token_union(world: fx.S13World, built_wheel: Path, tmp_path: Path) -> None:
    proof_set = _pass_data(world, built_wheel, "verify-operational-read-proof-set", tmp_path / "ps")["result"]
    assert len(proof_set["operational_read_evidence_locators"]) == 9 == len(proof_set["operational_read_effect_proof_locators"])
    assert proof_set["proof_set_locator"] == world.proof_set_loc.to_dict()
    record = _pass_data(world, built_wheel, "verify-shadow-acceptance", tmp_path / "rec")["result"]
    assert record["record_locator"] == world.record_loc.to_dict() and record["head_continuity_verified"] is True
    assert record["activation"]["activation_locator"] == world.activation_loc.to_dict()


def test_real_wheel_without_resolved_state_fails_closed_by_default(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = {k: v for k, v in world.params_for("verify-shadow-activation").items() if k != "resolved_live_certification"}
    rc, out = _run(world, built_wheel, params, tmp_path)
    assert rc == 1 and not out.exists()
    assert "resolved_live_certification: required" in capsys.readouterr().err
    rc, out = _run(world, built_wheel, {**params, "require_live_certification_state": False}, tmp_path / "relaxed")
    data = loads_strict(out.read_text(encoding="utf-8"))
    assert rc == 0 and data["result"]["live_certification_semantics_verified"] is False
    assert data["live_certification_required"] is False


def test_real_wheel_rejects_mismatched_resolved_state(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = world.params_for("verify-shadow-activation")
    params["resolved_live_certification"] = {**world.resolved, "tenant_ref": "tenant:other"}
    rc, out = _run(world, built_wheel, params, tmp_path)
    assert rc == 1 and not out.exists()
    assert "resolved_live_certification.tenant_ref" in capsys.readouterr().err


def test_real_wheel_rejects_wrong_pubkey(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = _run(world, built_wheel, world.params_for("verify-shadow-activation"), tmp_path, pub=world.other_pub)
    assert rc == 1 and not out.exists()
    assert "key_id mismatch against pubkey" in capsys.readouterr().err


def _tamper_copy(world: fx.S13World, dest: Path) -> Path:
    root = fx.copy_store(world, dest)
    target = root / "sha256" / world.activation_loc.content_digest.split(":", 1)[1]
    raw = bytearray(target.read_bytes())
    raw[-2] ^= 0x01
    os.chmod(target, 0o644)
    target.write_bytes(bytes(raw))
    return root


def test_real_wheel_rejects_tampered_store_object(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tamper_copy(world, tmp_path / "store_copy")
    rc, out = _run(world, built_wheel, world.params_for("verify-shadow-activation"), tmp_path, root=root)
    assert rc == 1 and not out.exists()
    assert "SHA-256 mismatch" in capsys.readouterr().err


def test_real_wheel_allow_unsigned_still_rejects_tampered_store_object(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _tamper_copy(world, tmp_path / "store_copy")
    params = {k: v for k, v in world.params_for("verify-shadow-activation").items() if k != "clock"}
    out = tmp_path / "result.json"
    argv = ["verify-shadow-activation", "--wheel", str(built_wheel), "--store-root", str(root),
            "--params", str(_write_json(tmp_path / "params.json", params)), "--allow-unsigned", "--out", str(out)]
    assert _invoke(argv) == 1 and not out.exists()
    err = capsys.readouterr().err
    assert "SHA-256 mismatch" in err and "Ed25519" not in err


def _bad_sig_clock(clock: dict[str, Any]) -> dict[str, Any]:
    integ = dict(clock["integrity"])
    sig = str(integ["signature_base64"])
    integ["signature_base64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    return {**clock, "integrity": integ}


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda c: {k: v for k, v in c.items() if k != "integrity"}, "missing=['integrity']"),
        (lambda c: {**c, "now_utc": "2026-11-30T01:00:30.000000Z"}, "clock_attestation.integrity.content_digest"),
        (_bad_sig_clock, "Ed25519 signature verification failed"),
    ],
    ids=["unsigned", "forged_digest", "bad_signature"],
)
def test_real_wheel_rejects_unsigned_or_forged_clock(
    mutate: Any, needle: str, world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    params = {**world.params_for("verify-shadow-activation"), "clock": mutate(world.clock)}
    rc, out = _run(world, built_wheel, params, tmp_path)
    assert rc == 1 and not out.exists()
    assert needle in capsys.readouterr().err


def test_real_wheel_allow_unsigned_and_allow_unpinned_pass_and_report_downgrade(world: fx.S13World, built_wheel: Path, tmp_path: Path) -> None:
    full = world.params_for("verify-shadow-activation")
    no_pins = {k: v for k, v in full.items() if k != "expected_key_ids"}
    no_clock = {k: v for k, v in no_pins.items() if k != "clock"}  # a clock always needs a verifier
    for idx, (flag, expected_signed, payload) in enumerate([("--allow-unsigned", False, no_clock), ("--allow-unpinned", True, no_pins)]):
        out = tmp_path / f"result_{idx}.json"
        params = _write_json(tmp_path / f"params_{idx}.json", payload)
        argv = ["verify-shadow-activation", "--wheel", str(built_wheel), "--store-root", str(world.root),
                "--params", str(params), flag, "--out", str(out)]
        rc = _invoke(argv)
        data = loads_strict(out.read_text(encoding="utf-8"))
        assert rc == 0 and data["status"] == "PASS" and data["require_signed"] is expected_signed
        assert data["pubkey_pinned"] is False and data["pinned_key_id"] is None and data["live_certification_required"] is True


def test_real_wheel_explicit_allow_unpinned_false_and_pinned_missing_key_ids_fail_closed(
    world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    no_pins = {k: v for k, v in world.params_for("verify-shadow-activation").items() if k != "expected_key_ids"}
    rc, out = _run(world, built_wheel, no_pins, tmp_path / "pinned")  # --pubkey-raw-base64 pins the key: allow_unpinned stays False
    assert rc == 1 and not out.exists() and "expected_key_ids: required for signed chains" in capsys.readouterr().err
    explicit = _write_json(tmp_path / "explicit.json", {**no_pins, "allow_unpinned": False})
    argv = ["verify-shadow-activation", "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(explicit), "--allow-unpinned"]
    assert _invoke(argv) == 1
    assert "expected_key_ids: required for signed chains" in capsys.readouterr().err


def test_real_wheel_acceptance_requires_head_bytes_and_head_schema(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd, full = "verify-shadow-acceptance", world.params_for("verify-shadow-acceptance")
    missing = {k: v for k, v in full.items() if not k.startswith("current_live_certification_head")}
    rc, out = _run(world, built_wheel, missing, tmp_path / "missing", cmd=cmd)
    assert rc == 1 and not out.exists() and "required when require_live_certification_state=True" in capsys.readouterr().err
    wrong = canonicalize_jcs({"$schema": "smart_ads/other_document/v1"})
    wrong_loc = ArtifactLocator.for_canonical_bytes("smart_ads/live_certification_head/v1", wrong)
    params = {**full, "current_live_certification_head_bytes": base64.b64encode(wrong).decode("ascii"),
              "current_live_certification_head_locator": wrong_loc.to_dict()}
    rc, out = _run(world, built_wheel, params, tmp_path / "wrong", cmd=cmd)
    assert rc == 1 and not out.exists() and "expected a JSON object with $schema" in capsys.readouterr().err


def test_real_wheel_rejects_duplicate_daily_report(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = fx.copy_store(world, tmp_path / "store_forged")
    forged = fx.forge_duplicate_report_daily_tokens(world, root)
    cmd = "verify-daily-acceptance-chain"
    rc, out = _run(world, built_wheel, {**world.params_for(cmd), "token_locators": forged}, tmp_path / "run", cmd=cmd, root=root)
    assert rc == 1 and not out.exists()
    assert "duplicate report_execution_locator" in capsys.readouterr().err


def _ghost_params(world: fx.S13World, cmd: str) -> dict[str, Any]:
    ghost = lambda schema, tag: _loc_dict(f"smart_ads/{schema}/v1", tag)  # noqa: E731
    swap = {
        "verify-daily-acceptance-chain": {"token_locators": [ghost("daily_acceptance_token", f"t{i}") for i in range(5)]},
        "verify-weekly-acceptance-chain": {"token_locators": [ghost("weekly_acceptance_token", f"t{i}") for i in range(4)]},
        "verify-operational-read-proof-set": {"proof_set_locator": ghost("operational_read_proof_set", "ps")},
        "verify-shadow-acceptance": {"record_locator": ghost("shadow_acceptance_record", "r")},
    }[cmd]
    return {**world.params_for(cmd), **swap}


@pytest.mark.parametrize("cmd", sorted(set(_EXPECTED_ACTIONS) - {"verify-shadow-activation"}))
def test_real_wheel_unresolvable_locators_fail_closed(cmd: str, world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    before = _store_names(world.root)
    rc, out = _run(world, built_wheel, _ghost_params(world, cmd), tmp_path, cmd=cmd)
    assert rc == 1 and not out.exists()
    assert "error:" in capsys.readouterr().err
    assert _store_names(world.root) == before


def test_symlinked_store_root_and_params_rejected(world: fx.S13World, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    params = _write_json(tmp_path / "params.json", world.params_for("verify-shadow-activation"))
    root_link, params_link = tmp_path / "root_link", tmp_path / "params_link.json"
    root_link.symlink_to(world.root, target_is_directory=True)
    params_link.symlink_to(params)
    rc, out = _run(world, built_wheel, world.params_for("verify-shadow-activation"), tmp_path / "a", root=root_link)
    assert rc == 1 and not out.exists() and "error:" in capsys.readouterr().err
    argv = ["verify-shadow-activation", "--wheel", str(built_wheel), "--store-root", str(world.root), "--params", str(params_link)]
    assert _invoke(argv) == 1
    assert "error:" in capsys.readouterr().err
