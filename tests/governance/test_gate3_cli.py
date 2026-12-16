"""Tests for the wheel-backed Gate 3 / activation / reconciliation / fork governance CLI."""
from __future__ import annotations

import argparse
import ast
import hashlib
import os
from pathlib import Path
import shutil
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.contracts.activation_reconciliation import ReservationReconciliationRecord
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, ProviderCallTarget
from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s12_prereqs import build_s12_prereqs
from tests.governance._pr45_fixtures import (
    REPO_ROOT, build_clean_wheel, make_ed25519_signer, sign_and_store_envelope, signer_for_schema,
)
from tests.governance._pr45_pr4_fixtures import _store_driver_and_registry, store_model, store_p1_env
from tests.governance._pr45_pr5_seam_fixtures import build_real_decomp_artifacts
from tools.governance import decomposition as gov_decomp
from tools.governance import gate3_cli, pr45_worker_gate3_ops
from tools.governance.jcs import canonicalize, loads_strict

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"
_INJECTED = ("store", "signature_verifier", "step2_signature_verifier", "require_signed")
_EXPECTED_ACTIONS = {
    "verify-gate3-selection": "verify_gate3_selection",
    "verify-live-read-activation": "verify_live_read_activation",
    "verify-reservation-reconciliation": "verify_reservation_reconciliation",
    "verify-fork-adjudication": "verify_fork_adjudication",
}


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("gate3_whl"))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gate3-test")
    sub = parser.add_subparsers(dest="command", required=True)
    gate3_cli.register_gate3_subparsers(sub)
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


def _check_ast_budget(
    tree: ast.AST, *, label: str, forbidden_roots: tuple[str, ...], forbid_assert: bool
) -> None:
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


def test_ast_invariants_gate3_files_and_worker_source() -> None:
    for name in ("gate3_cli.py", "pr45_worker_gate3_ops.py"):
        path = _TOOLS_GOV / name
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{name} exceeds 550 lines"
        assert "smart_ads" not in {
            n.module.split(".")[0] for n in ast.walk(ast.parse(src)) if isinstance(n, ast.ImportFrom) and n.module
        }
        _check_ast_budget(ast.parse(src, filename=str(path)), label=name, forbidden_roots=("smart_ads",), forbid_assert=True)
    tpath = _TESTS_GOV / "test_gate3_cli.py"
    tsrc = tpath.read_text(encoding="utf-8")
    assert len(tsrc.splitlines()) <= 550
    _check_ast_budget(ast.parse(tsrc), label="test_gate3_cli.py", forbidden_roots=(), forbid_assert=False)
    _check_ast_budget(
        ast.parse(pr45_worker_gate3_ops.WORKER_GATE3_OPS_SOURCE),
        label="WORKER_GATE3_OPS_SOURCE",
        forbidden_roots=("tools.governance", "tools"),
        forbid_assert=True,
    )


def test_no_ai_attribution_in_owned_files() -> None:
    for path in (_TOOLS_GOV / "gate3_cli.py", _TOOLS_GOV / "pr45_worker_gate3_ops.py", _TESTS_GOV / "test_gate3_cli.py"):
        text = path.read_text(encoding="utf-8").lower()
        for needle in ("co-authored" + "-by", "generated" + " with", "claude" + " code"):
            assert needle not in text, f"{path.name}: {needle}"


def test_worker_source_defines_own_dispatcher_and_handlers() -> None:
    src = pr45_worker_gate3_ops.WORKER_GATE3_OPS_SOURCE
    tree = ast.parse(src)
    names = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
    assert {f"_op_{a}" for a in _EXPECTED_ACTIONS.values()} <= names
    assert "GATE3_ACTION_HANDLERS" in src
    assert "raise SystemExit(_run_worker_main(GATE3_ACTION_HANDLERS))" in src
    for action in _EXPECTED_ACTIONS.values():
        assert f'"{action}": _op_{action}' in src


def test_command_set_and_parser_registration() -> None:
    assert gate3_cli.GATE3_CLI_COMMANDS == frozenset(_EXPECTED_ACTIONS)
    parser = _build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(sub_action.choices) == set(_EXPECTED_ACTIONS)
    args = parser.parse_args(["verify-gate3-selection", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.out is None and args.require_signed is True and args.allow_unpinned is False and args.worker_timeout == 60
    relaxed = parser.parse_args(["verify-gate3-selection", "--wheel", "w", "--store-root", "s", "--params", "p", "--allow-unsigned"])
    assert relaxed.require_signed is False
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["verify-gate3-selection", "--wheel", "w", "--store-root", "s", "--params", "p", "--require-signed", "--allow-unsigned"])
    assert exc.value.code == 2


def test_register_accepts_custom_handler() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    gate3_cli.register_gate3_subparsers(sub, handler=lambda _a: 7)
    args = parser.parse_args(["verify-fork-adjudication", "--wheel", "w", "--store-root", "s", "--params", "p"])
    assert args.func(args) == 7


def test_missing_required_args_exit_two() -> None:
    with pytest.raises(SystemExit) as exc:
        _build_parser().parse_args(["verify-gate3-selection", "--store-root", "s"])
    assert exc.value.code == 2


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

    monkeypatch.setattr(gate3_cli, "invoke_pr45_worker", fake_invoke)
    raw_base = [cmd, "--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    assert _invoke(raw_base) == 1
    assert "--pubkey-raw-base64" in capsys.readouterr().err
    assert _invoke([*raw_base, "--pubkey-raw-base64", "PUB"]) == 0
    assert seen["action"] == action and seen["params"] == {"x": 1} and seen["require_signed"] is True
    assert _invoke([*raw_base, "--allow-unpinned"]) == 0 and seen["require_signed"] is True
    assert _invoke([*raw_base, "--allow-unsigned"]) == 0 and seen["require_signed"] is False
    capsys.readouterr()
    assert _invoke([*raw_base, "--pubkey-raw-base64", "PUB"]) == 0
    assert seen["ops_source"] is pr45_worker_gate3_ops.WORKER_GATE3_OPS_SOURCE
    assert loads_strict(capsys.readouterr().out)["status"] == "PASS"


def test_private_key_fields_rejected_before_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel, store = _dummy_env(tmp_path)
    bad = _write_json(tmp_path / "bad.json", {"nested": [{"priv_pem": "SECRET"}]})
    monkeypatch.setattr(gate3_cli, "invoke_pr45_worker", lambda **_k: pytest.fail("worker must not run"))
    rc = _invoke(["verify-live-read-activation", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad), "--allow-unpinned"])
    assert rc == 1
    assert "private key field" in capsys.readouterr().err


def test_non_object_and_duplicate_key_params_rejected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    arr = tmp_path / "arr.json"
    arr.write_text("[1]", encoding="utf-8")
    dup = tmp_path / "dup.json"
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    for bad in (arr, dup):
        rc = _invoke(["verify-reservation-reconciliation", "--wheel", str(wheel), "--store-root", str(store), "--params", str(bad)])
        assert rc == 1
    assert capsys.readouterr().err.count("error:") == 2


def test_path_validation_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    link = tmp_path / "link.whl"
    link.symlink_to(wheel)
    base = ["--store-root", str(store), "--params", str(params)]
    assert _invoke(["verify-gate3-selection", "--wheel", str(link), *base]) == 1
    assert _invoke(["verify-gate3-selection", "--wheel", str(tmp_path / "missing.whl"), *base]) == 1
    assert _invoke(["verify-gate3-selection", "--wheel", str(wheel), "--store-root", str(wheel), "--params", str(params)]) == 1
    assert _invoke(["verify-gate3-selection", "--wheel", str(wheel), *base, "--worker-timeout", "1"]) == 1
    assert capsys.readouterr().err.count("error:") == 4


def test_output_preflight_refuses_overwrite_and_symlink(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    existing = _write_json(tmp_path / "out.json", {"keep": True})
    link = tmp_path / "out_link.json"
    link.symlink_to(existing)
    base = ["--wheel", str(wheel), "--store-root", str(store), "--params", str(params)]
    assert _invoke(["verify-fork-adjudication", *base, "--out", str(existing)]) == 1
    assert _invoke(["verify-fork-adjudication", *base, "--out", str(link), "--allow-overwrite"]) == 1
    assert loads_strict(existing.read_text(encoding="utf-8")) == {"keep": True}
    assert capsys.readouterr().err.count("error:") == 2


def test_run_gate3_command_rejects_unsupported_command() -> None:
    with pytest.raises(ValueError, match="unsupported command"):
        gate3_cli.run_gate3_command(argparse.Namespace(command="verify-other"))


def test_out_written_atomically_via_stubbed_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "p.json", {})
    monkeypatch.setattr(gate3_cli, "invoke_pr45_worker", lambda **_k: {"status": "PASS", "verified": "stub"})
    out = tmp_path / "res.json"
    argv = ["verify-gate3-selection", "--wheel", str(wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned", "--out", str(out)]
    assert _invoke(argv) == 0
    assert loads_strict(out.read_text(encoding="utf-8"))["verified"] == "stub"
    assert _invoke(argv) == 1


# --- Real-wheel integration (the built wheel carries the Gate 3 verifiers) ---


def test_wheel_worker_rejects_unknown_and_injected_params(built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, store = _dummy_env(tmp_path)
    cases = [("unk", {"definitely_not_an_argument": 1}, "unknown arguments")]
    cases += [(f"inj_{n}", {n: "x"}, "worker-injected") for n in sorted(_INJECTED)]
    for name, payload, needle in cases:
        params = _write_json(tmp_path / f"{name}.json", payload)
        rc = _invoke(["verify-gate3-selection", "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned"])
        assert rc == 1
        assert needle in capsys.readouterr().err


@pytest.mark.parametrize("cmd", sorted(_EXPECTED_ACTIONS))
def test_wheel_worker_fails_closed_on_empty_params(cmd: str, built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, store = _dummy_env(tmp_path)
    params = _write_json(tmp_path / "empty.json", {})
    out = tmp_path / "never.json"
    rc = _invoke([cmd, "--wheel", str(built_wheel), "--store-root", str(store), "--params", str(params), "--allow-unpinned", "--out", str(out)])
    assert rc == 1
    assert "missing required argument" in capsys.readouterr().err
    assert not out.exists()
    assert not (store / "sha256").exists() or not list((store / "sha256").iterdir())


# --- Real-wheel E2E with signed Ed25519 stores (no stubs) ---

_RUN = "smart_ads/migration_run_context/v1"
_ACTION, _SLOT = "provider_call_7b_candidate", "candidate_live_call_7b_effect_proof"
_VERIFIED = {
    "verify-gate3-selection": "gate3_selection_chain",
    "verify-live-read-activation": "live_read_activation_receipt",
    "verify-reservation-reconciliation": "reservation_reconciliation",
    "verify-fork-adjudication": "decomposition_fork_adjudication",
}


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.from_digest(schema, _digest(tag))


def _clock(now: str, lo: str, hi: str) -> ClockAttestation:
    return ClockAttestation("clock:g3-01", now, 250, lo, hi, 30)


def _auth(run: ArtifactLocator, auth_id: str, nonce: str, issued: str, preds: tuple[ArtifactLocator, ...] = ()) -> AuthorizationReceipt:
    subject = ProviderCallTarget(
        run, _loc("smart_ads/admitted_collection/v1", "adm"), "candidate", "provider-target:pipeboard",
        _digest("query"), _loc("smart_ads/private_registry_snapshot/v1", "reg"), "tenant:ibvi",
        "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active",
    )
    return AuthorizationReceipt(
        auth_id, run, _ACTION, _SLOT, subject, _digest("params"), preds, "principal:op-01",
        issued, "2026-11-12T00:00:00Z", nonce,
    )


def _seed_reconciliation(store: FilesystemCellObjectStore, signer: dict[str, Any], run: ArtifactLocator) -> dict[str, Any]:
    def put(obj: Any) -> tuple[Any, ArtifactLocator]:
        return store_model(store, signer, obj, signed=True)

    auth, auth_loc = put(_auth(run, "auth-001", "nonce-001", "2026-11-11T00:00:00Z"))
    reason = "pre_dispatch_freshness_failure"
    _, res_loc = put(AuthorizationReservationRecord(
        "res-001", run, auth_loc, auth_loc.content_digest, "nonce-001", _ACTION, _SLOT, auth.subject,
        "in_doubt", reason, "2026-11-11T00:01:00Z",
    ))
    _, recon_loc = put(ReservationReconciliationRecord(
        "recon-001", run, res_loc, res_loc.content_digest, "res-001", "nonce-001", "in_doubt", reason,
        True, True, "principal:recon-01", "2026-11-11T01:00:00Z",
    ))
    good, _ = put(_auth(run, "auth-002", "nonce-002", "2026-11-11T01:01:00Z", (recon_loc,)))
    bad, _ = put(_auth(run, "auth-003", "nonce-003", "2026-11-11T01:01:00Z"))
    return {"recon": recon_loc, "good": good.to_dict(), "bad": bad.to_dict()}


def _seed_fork(store: FilesystemCellObjectStore, signer: dict[str, Any]) -> dict[str, ArtifactLocator]:
    def put(env: dict[str, Any]) -> ArtifactLocator:
        key = signer_for_schema(signer, env["$schema"])
        return sign_and_store_envelope(
            store, env, key["priv_pem"], registry_locator=key["reg_locator"], key_id=key["key_id"]
        )[1]

    g_loc, m_loc = build_real_decomp_artifacts(store, signer)
    genesis = {k: v for k, v in store.get_json_artifact(g_loc).items() if k != "integrity"}
    manifest = {k: v for k, v in store.get_json_artifact(m_loc).items() if k != "integrity"}

    def tip(tag: str) -> ArtifactLocator:
        man = {**manifest, "supersedes_manifest_locator": m_loc.to_dict(),
               "supersedes_digest": m_loc.content_digest, "correction_reason": tag,
               "generated_at": "2026-09-09T00:00:00Z"}
        man["manifest_digest"] = gov_decomp.manifest_digest(man)
        m = put(man)
        return put({**genesis, "head_epoch": 2, "active_manifest_locator": m.to_dict(),
                    "active_manifest_digest": m.content_digest, "previous_head_locator": g_loc.to_dict(),
                    "previous_head_digest": g_loc.content_digest, "update_kind": "correction",
                    "updated_at_utc": "2026-09-07T01:00:00Z"})

    t1, t2 = tip("m1"), tip("m2")
    competing = tuple(sorted((t1, t2), key=lambda loc: canonicalize_jcs(loc.to_dict())))
    _, adj_loc = store_model(store, signer, DecompositionForkAdjudication(
        "fork-001", genesis["repository"], genesis["commit_sha"], genesis["source_tree_oid"],
        str(genesis["scope_digest"]), g_loc, g_loc.content_digest, competing, t1,
        tuple(t for t in competing if t != t1), "principal:adjudicator-01", "concurrent-successors",
        True, "2026-09-08T00:00:00Z",
    ), signed=True)
    return {"genesis": g_loc, "wrong_active": t1, "adj": adj_loc}


def _seed_world(tmp: Path, wheel: Path, *, make_signer: Any = make_ed25519_signer) -> dict[str, Any]:
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    signer = make_signer(tmp / "keys", store, issued_at_utc="2026-09-01T00:00:00Z")
    other = make_ed25519_signer(tmp / "other_keys", FilesystemCellObjectStore(tmp / "other_store"), name="other")
    _, run = store_p1_env(store, signer, _RUN, {"$schema": _RUN, "run_id": "run:g3-001"}, signed=True)
    _, driver, _ = _store_driver_and_registry(store, signer, signed=True)
    pre = build_s12_prereqs(
        run, signer["reg_locator"], driver,
        put_model=lambda obj: store_model(store, signer, obj, signed=True)[1],
        put_env=lambda sch, body: store_p1_env(store, signer, sch, {"$schema": sch, **body}, signed=True)[1],
        put_bytes=store.put_bytes,
    )
    gate3 = pre["gate3"]
    ok_clock = store_model(store, signer, _clock(
        "2026-11-10T00:06:00.000000Z", "2026-11-10T00:05:50Z", "2026-11-10T00:06:30Z"), signed=True)[0].to_dict()
    stale = store_model(store, signer, _clock(
        "2026-11-13T00:00:00.000000Z", "2026-11-12T23:59:50Z", "2026-11-13T00:00:30Z"), signed=True)[0].to_dict()
    rec, fork = _seed_reconciliation(store, signer, run), _seed_fork(store, signer)
    sel = {"selection_locator": gate3.to_dict(), "expected_run_context_locator": run.to_dict()}
    act = {"activation_locator": pre["act"].to_dict(), "expected_run_context_locator": run.to_dict()}
    rcn = {"reconciliation_locator": rec["recon"].to_dict()}
    frk = {"adjudication_locator": fork["adj"].to_dict()}
    return {
        "wheel": wheel, "root": root, "signer": signer, "other_pub": other["pubkey_b64"],
        "targets": {"verify-gate3-selection": gate3, "verify-live-read-activation": pre["act"],
                    "verify-reservation-reconciliation": rec["recon"], "verify-fork-adjudication": fork["adj"]},
        "ok": {
            "verify-gate3-selection": {**sel, "clock": ok_clock},
            "verify-live-read-activation": {**act, "clock": ok_clock},
            "verify-reservation-reconciliation": {**rcn, "replacement_authorization": rec["good"]},
            "verify-fork-adjudication": {**frk, "active_head_locator": fork["genesis"].to_dict()},
        },
        "bad": [
            ("verify-gate3-selection", {**sel, "clock": stale}, "valid_until_utc"),
            ("verify-live-read-activation", {**act, "clock": stale}, "exceeds valid_until_utc"),
            ("verify-reservation-reconciliation", {**rcn, "replacement_authorization": rec["bad"]}, "predecessor_locators"),
            ("verify-fork-adjudication", {**frk, "active_head_locator": fork["wrong_active"].to_dict()}, "active_head_locator"),
        ],
    }


@pytest.fixture(scope="module")
def world(built_wheel: Path, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _seed_world(tmp_path_factory.mktemp("gate3_world"), built_wheel)


def _store_names(root: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (root / "sha256").iterdir()}


def _run(w: dict[str, Any], cmd: str, params: dict[str, Any], tmp: Path, *, pub: str | None = None, root: Path | None = None) -> tuple[int, Path]:
    params_path = _write_json(tmp / "params.json", params)
    out = tmp / "result.json"
    argv = [
        cmd, "--wheel", str(w["wheel"]), "--store-root", str(root or w["root"]), "--params", str(params_path),
        "--require-signed", "--pubkey-raw-base64", pub or w["signer"]["pubkey_b64"], "--out", str(out),
    ]
    return _invoke(argv), out


@pytest.mark.parametrize("cmd", sorted(_VERIFIED))
def test_real_wheel_signed_store_pass_is_read_only(cmd: str, world: dict[str, Any], tmp_path: Path) -> None:
    before = _store_names(world["root"])
    rc, out = _run(world, cmd, world["ok"][cmd], tmp_path)
    assert rc == 0
    data = loads_strict(out.read_text(encoding="utf-8"))
    assert data["status"] == "PASS" and data["verified"] == _VERIFIED[cmd]
    assert data["require_signed"] is True and data["pubkey_pinned"] is True
    assert data["pinned_key_id"] == world["signer"]["key_id"]
    assert isinstance(data["result"], dict) and data["result"]
    assert _store_names(world["root"]) == before


@pytest.mark.parametrize("idx", range(4))
def test_real_wheel_signed_store_rejects_bad_params(idx: int, world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cmd, params, needle = world["bad"][idx]
    before = _store_names(world["root"])
    rc, out = _run(world, cmd, params, tmp_path)
    err = capsys.readouterr().err
    assert rc == 1 and not out.exists()
    assert "error:" in err and any(n in err for n in needle.split("|"))
    assert _store_names(world["root"]) == before


@pytest.mark.parametrize("cmd", sorted(_VERIFIED))
def test_real_wheel_rejects_wrong_pubkey(
    cmd: str, world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = _run(world, cmd, world["ok"][cmd], tmp_path, pub=world["other_pub"])
    assert rc == 1 and not out.exists()
    assert "key_id mismatch against pubkey" in capsys.readouterr().err


@pytest.mark.parametrize("cmd", sorted(_VERIFIED))
def test_real_wheel_rejects_tampered_store_object(
    cmd: str, world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    copy_root = tmp_path / "store_copy"
    shutil.copytree(world["root"], copy_root)
    target = copy_root / "sha256" / world["targets"][cmd].content_digest.split(":", 1)[1]
    raw = bytearray(target.read_bytes())
    raw[-2] ^= 0x01
    os.chmod(target, 0o644)
    target.write_bytes(bytes(raw))
    rc, out = _run(world, cmd, world["ok"][cmd], tmp_path, root=copy_root)
    assert rc == 1 and not out.exists()
    assert "SHA-256 mismatch" in capsys.readouterr().err


def _forged_clock(clock: dict[str, Any]) -> dict[str, Any]:
    return {**clock, "now_utc": "2026-11-10T00:06:30.000000Z"}


def _bad_sig_clock(clock: dict[str, Any]) -> dict[str, Any]:
    integ = dict(clock["integrity"])
    sig = str(integ["signature_base64"])
    integ["signature_base64"] = ("B" if sig[0] != "B" else "C") + sig[1:]
    return {**clock, "integrity": integ}


@pytest.mark.parametrize("cmd", ["verify-gate3-selection", "verify-live-read-activation"])
@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda c: {k: v for k, v in c.items() if k != "integrity"}, "missing=['integrity']"),
        (_forged_clock, "clock_attestation.integrity.content_digest"),
        (_bad_sig_clock, "Ed25519 signature verification failed"),
    ],
    ids=["unsigned", "forged_digest", "bad_signature"],
)
def test_real_wheel_rejects_unsigned_or_forged_clock(
    cmd: str, mutate: Any, needle: str, world: dict[str, Any], tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    params = {**world["ok"][cmd], "clock": mutate(world["ok"][cmd]["clock"])}
    rc, out = _run(world, cmd, params, tmp_path)
    assert rc == 1 and not out.exists()
    assert needle in capsys.readouterr().err


def test_real_wheel_allow_unsigned_and_allow_unpinned_reported(world: dict[str, Any], tmp_path: Path) -> None:
    cmd = "verify-fork-adjudication"
    params = _write_json(tmp_path / "params.json", world["ok"][cmd])
    for idx, (flag, expected_signed) in enumerate([("--allow-unsigned", False), ("--allow-unpinned", True)]):
        out = tmp_path / f"result_{idx}.json"
        argv = [cmd, "--wheel", str(world["wheel"]), "--store-root", str(world["root"]),
                "--params", str(params), flag, "--out", str(out)]
        assert _invoke(argv) == 0
        data = loads_strict(out.read_text(encoding="utf-8"))
        assert data["require_signed"] is expected_signed
        assert data["pubkey_pinned"] is False and data["pinned_key_id"] is None


def test_symlinked_store_root_and_params_rejected(
    world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cmd = "verify-fork-adjudication"
    params = _write_json(tmp_path / "params.json", world["ok"][cmd])
    root_link, params_link = tmp_path / "root_link", tmp_path / "params_link.json"
    root_link.symlink_to(world["root"], target_is_directory=True)
    params_link.symlink_to(params)
    rc, out = _run(world, cmd, world["ok"][cmd], tmp_path / "a", root=root_link)
    assert rc == 1 and not out.exists() and "error:" in capsys.readouterr().err
    argv = [cmd, "--wheel", str(world["wheel"]), "--store-root", str(world["root"]), "--params", str(params_link)]
    assert _invoke(argv) == 1
    assert "error:" in capsys.readouterr().err
