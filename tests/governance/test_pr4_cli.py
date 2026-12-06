"""End-to-end tests for PR 4 CLI subcommands over isolated wheel worker."""
from __future__ import annotations

import argparse
import ast
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel, sign_and_store_envelope
from tests.governance._pr45_pr4_fixtures import seed_pr4_store
from tests.governance._pr45_ret_fixtures import seed_retention_world
from tools.governance import p1, pr45_worker_ops, pr45_worker_pr4_ops, pr4_cli
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("pr4_whl"))


def _build_pr4_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pr4-test")
    sub = parser.add_subparsers(dest="command", required=True)
    pr4_cli.register_pr4_subparsers(sub)
    return parser


def _invoke_pr4(argv: list[str]) -> int:
    args = _build_pr4_parser().parse_args(argv)
    return int(args.func(args))


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def _store_snapshot_files(store_root: Path) -> set[str]:
    sha_dir = store_root / "sha256"
    return {p.name for p in sha_dir.iterdir()}


def _check_ast_budget(
    tree: ast.AST, *, label: str, forbidden_roots: tuple[str, ...], forbid_assert: bool
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in forbidden_roots and not alias.name.startswith(forbidden_roots), f"{label}: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_roots), f"{label}: {node.module}"
        elif forbid_assert and isinstance(node, ast.Assert):
            pytest.fail(f"{label}:{node.lineno}: ast.Assert forbidden")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 49, f"{label}:{node.name} has {span} lines (> 49)"


def test_ast_invariants_pr4_files_and_worker_sources() -> None:
    tool_paths = [
        _TOOLS_GOV / "pr4_cli.py",
        _TOOLS_GOV / "pr45_worker_pr4_ops.py",
        _TOOLS_GOV / "pr45_worker_ops.py",
    ]
    for path in tool_paths:
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{path.name} exceeds 550 lines"
        _check_ast_budget(ast.parse(src, filename=str(path)), label=path.name, forbidden_roots=("smart_ads",), forbid_assert=True)
    for tname in ("_pr45_pr4_fixtures.py", "_pr45_ret_fixtures.py", "test_pr4_cli.py"):
        tpath = _TESTS_GOV / tname
        tsrc = tpath.read_text(encoding="utf-8")
        assert len(tsrc.splitlines()) <= 550, f"{tname} exceeds 550 lines"
        _check_ast_budget(ast.parse(tsrc, filename=str(tpath)), label=tname, forbidden_roots=(), forbid_assert=False)
    for wname, wsrc in (
        ("WORKER_PR4_OPS_SOURCE", pr45_worker_pr4_ops.WORKER_PR4_OPS_SOURCE),
        ("WORKER_OPS_SOURCE", pr45_worker_ops.WORKER_OPS_SOURCE),
    ):
        _check_ast_budget(ast.parse(wsrc, filename=wname), label=wname, forbidden_roots=("tools.governance", "tools"), forbid_assert=True)


def test_publish_rejects_presigned_integrity_in_params(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    signer = world["signer"]
    bad_params = _write_json(tmp_path / "bad_pub.json", {
        "snapshot_id": "snapshot:cli-bad",
        "created_at": "2026-11-11T03:12:00Z",
        "cut_receipt_locator": world["cut2_loc"].to_dict(),
        "integrity": {
            "key_id": signer["key_id"],
            "key_registry_snapshot_locator": signer["reg_locator"].to_dict(),
            "content_digest": "sha256:" + ("0" * 64),
            "signature_base64": ("A" * 86) + "==",
        },
    })
    assert _invoke_pr4([
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(bad_params),
        "--out", str(tmp_path / "bad_snap_out.json"),
    ]) == 1


def test_publish_and_verify_dataset_snapshot_unsigned_and_signed(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    signer = world["signer"]
    pub_params = _write_json(tmp_path / "pub.json", {
        "snapshot_id": "snapshot:cli-01",
        "created_at": "2026-11-11T03:12:00Z",
        "cut_receipt_locator": world["cut2_loc"].to_dict(),
        "integrity": {
            "key_id": signer["key_id"],
            "key_registry_snapshot_locator": signer["reg_locator"].to_dict(),
        },
    })
    snap_out = tmp_path / "snap_out.json"
    assert _invoke_pr4([
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(pub_params),
        "--out", str(snap_out),
    ]) == 0
    published = loads_strict(snap_out.read_text(encoding="utf-8"))
    unsig_snap_path = _write_json(tmp_path / "unsig_snap.json", published["envelope"])
    assert _invoke_pr4([
        "verify-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--in", str(unsig_snap_path),
    ]) == 0
    assert _invoke_pr4([
        "verify-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--in", str(unsig_snap_path),
        "--require-signed", "--pubkey-raw-base64", signer["pubkey_b64"],
    ]) == 1
    signed_env = p1.sign_envelope(
        published["envelope"], PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/dataset_snapshot/v1"], signer["priv_pem"]
    )
    signed_snap_path = _write_json(tmp_path / "signed_snap.json", signed_env)
    before_files = _store_snapshot_files(world["store_root"])
    verify_out = tmp_path / "verify_out.json"
    assert _invoke_pr4([
        "verify-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--in", str(signed_snap_path),
        "--require-signed", "--pubkey-raw-base64", signer["pubkey_b64"],
        "--out", str(verify_out),
    ]) == 0
    assert _store_snapshot_files(world["store_root"]) == before_files
    vdata = loads_strict(verify_out.read_text(encoding="utf-8"))
    assert vdata["status"] == "PASS" and vdata["snapshot_digest"] == signed_env["snapshot_digest"]


def test_verify_dataset_snapshot_rejects_tampered_parquet_object(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    snap_dict = world["snap2"].to_dict()
    snap_path = _write_json(tmp_path / "snap.json", snap_dict)
    pq_ref = world["gm2"].parquet_object_locators[0].object_ref
    pq_hex = pq_ref.rsplit(":", 1)[1]
    pq_blob_path = world["store_root"] / "sha256" / pq_hex
    orig = bytearray(pq_blob_path.read_bytes())
    orig[-1] ^= 0xFF
    os.chmod(pq_blob_path, 0o644)
    pq_blob_path.write_bytes(bytes(orig))
    assert _invoke_pr4([
        "verify-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--in", str(snap_path),
        "--require-signed", "--pubkey-raw-base64", world["signer"]["pubkey_b64"],
    ]) == 1


def test_publish_refuses_existing_out_without_allow_overwrite(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    pub_params = _write_json(tmp_path / "pub.json", {
        "snapshot_id": "snapshot:cli-ow",
        "created_at": "2026-11-11T03:12:00Z",
        "cut_receipt_locator": world["cut2_loc"].to_dict(),
    })
    out_path = tmp_path / "existing.json"
    out_path.write_text('{"sentinel":true}', encoding="utf-8")
    assert _invoke_pr4([
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(pub_params),
        "--out", str(out_path),
    ]) == 1
    assert out_path.read_text(encoding="utf-8") == '{"sentinel":true}'

    assert _invoke_pr4([
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(pub_params),
        "--out", str(out_path), "--allow-overwrite",
    ]) == 0
    assert loads_strict(out_path.read_text(encoding="utf-8"))["status"] == "PASS"


def _run_replay_and_check(
    built_wheel: Path, world: dict[str, Any], tmp_path: Path, *, tag: str
) -> dict[str, Any]:
    params_path = _write_json(tmp_path / f"replay_{tag}.json", {
        "bundle_locator": world["bundle_loc"].to_dict(),
        "execution_integrity": {
            "key_id": world["signer"]["key_id"],
            "key_registry_snapshot_locator": world["signer"]["reg_locator"].to_dict(),
        },
        "result_integrities": {
            "result:metrics": {
                "key_id": world["signer"]["key_id"],
                "key_registry_snapshot_locator": world["signer"]["reg_locator"].to_dict(),
            },
        },
    })
    out_path = tmp_path / f"replay_out_{tag}.json"
    rc = _invoke_pr4([
        "execute-analysis-replay", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(params_path),
        "--duckdb-timeout", "15", "--require-signed",
        "--pubkey-raw-base64", world["signer"]["pubkey_b64"], "--out", str(out_path),
    ])
    assert rc == 0
    res = loads_strict(out_path.read_text(encoding="utf-8"))
    assert res["status"] == "PASS"
    assert "signature_base64" not in res["execution"]["integrity"]
    assert "signature_base64" not in res["results"][0]["envelope"]["integrity"]
    return res


def test_execute_analysis_replay_with_deterministic_duckdb_blob(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path / "fake", signed=True)
    bad_params = _write_json(tmp_path / "bad_replay.json", {
        "bundle_locator": world["bundle_loc"].to_dict(),
        "execution_integrity": {
            "key_id": world["signer"]["key_id"],
            "key_registry_snapshot_locator": world["signer"]["reg_locator"].to_dict(),
            "content_digest": "sha256:" + ("0" * 64),
            "signature_base64": ("A" * 86) + "==",
        },
    })
    assert _invoke_pr4([
        "execute-analysis-replay", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(bad_params),
        "--out", str(tmp_path / "bad_replay_out.json"),
    ]) == 1

    res = _run_replay_and_check(built_wheel, world, tmp_path, tag="fake")
    assert len(res["results"]) == 1

    real_duck = Path("/opt/homebrew/bin/duckdb")
    if not real_duck.is_file():
        which_duck = shutil.which("duckdb")
        real_duck = Path(which_duck) if which_duck else Path("/nonexistent")
    if real_duck.is_file():
        ver_proc = subprocess.run([str(real_duck), "--version"], capture_output=True, text=True, check=False)
        m = re.match(r"\Av([0-9]+\.[0-9]+\.[0-9]+)(?:\s|\Z)", ver_proc.stdout.strip())
        if ver_proc.returncode == 0 and m is not None:
            real_world = seed_pr4_store(
                tmp_path / "real", signed=True, duckdb_bytes=real_duck.read_bytes(), engine_version=m.group(1)
            )
            real_res = _run_replay_and_check(built_wheel, real_world, tmp_path, tag="real")
            assert real_res["results"][0]["envelope"]["result_projection"]["row_count"] == 2


def _sign_replay_for_report(world: dict[str, Any], replay_out: dict[str, Any]) -> Any:
    from smart_ads.analytics.results import AnalysisExecution, AnalysisResult, CanonicalResultEntry, CanonicalResultSet
    from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity

    store, signer = world["store"], world["signer"]
    res_env = copy.deepcopy(replay_out["results"][0]["envelope"])
    signed_res, _ = sign_and_store_envelope(
        store, res_env, signer["priv_pem"], registry_locator=signer["reg_locator"], key_id=signer["key_id"]
    )
    parsed_res = AnalysisResult.from_dict(signed_res, require_signed=True)
    bundle_loc = ArtifactLocator.from_dict(replay_out["execution"]["analysis_replay_input_bundle_locator"])
    cset = CanonicalResultSet.build(bundle_loc, (CanonicalResultEntry.from_result(parsed_res),))
    exec_obj = AnalysisExecution(
        bundle_loc, cset, P1Integrity(signer["key_id"], signer["reg_locator"])
    )
    _, exec_loc = sign_and_store_envelope(
        store, exec_obj.to_dict(), signer["priv_pem"], registry_locator=signer["reg_locator"], key_id=signer["key_id"]
    )
    return exec_loc


def _build_report_params(world: dict[str, Any], exec_loc: Any) -> dict[str, Any]:
    ec = world["eval_ctx"]
    return {
        "report_id": "report:cli-001",
        "executed_at_utc": "2026-11-11T03:20:00Z",
        "bundle_locator": world["bundle_loc"].to_dict(),
        "execution_locator": exec_loc.to_dict(),
        "expected_resource_inventory_locator": world["inv_loc"].to_dict(),
        "curation_execution_locator": world["gm2"].curation_execution_locator.to_dict(),
        "restatement_history_generation_locators": [],
        "report_template_provenance_locator": world["tmpl_loc"].to_dict(),
        "render_algorithm_identity": world["render_alg"].to_dict(),
        "attested_certification_inputs": [
            {"certification_input": {"status": "VERIFIED", "origin": "phase1_7b_base"}, "independently_validated": True}
        ],
        "evaluation_context": {
            "policy": ec.policy.to_dict(),
            "scope": {
                "tenant_ref": ec.scope.tenant_ref, "resource_scope_ref": ec.scope.resource_scope_ref,
                "resource_level": ec.scope.resource_level, "ad_platform_ref": ec.scope.ad_platform_ref,
                "currency": ec.scope.currency,
            },
            "evaluation_instant_utc": ec.evaluation_instant_utc,
            "window_end_date": ec.window_end_date,
            "curation_restatement_lookback_days": ec.curation_restatement_lookback_days,
            "curation_anchor_date": ec.curation_anchor_date,
            "inventory": ec.inventory.to_dict(),
            "metrics_result_key": ec.metrics_result_key,
            "restatement_history": [r.to_dict() for r in ec.restatement_history],
        },
    }


def test_execute_certified_report_roundtrip(built_wheel: Path, tmp_path: Path) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    replay_out = _run_replay_and_check(built_wheel, world, tmp_path, tag="rep")
    exec_loc = _sign_replay_for_report(world, replay_out)
    params = _build_report_params(world, exec_loc)

    bad_params = copy.deepcopy(params)
    bad_params["report_integrity"] = {
        "key_id": world["signer"]["key_id"],
        "key_registry_snapshot_locator": world["signer"]["reg_locator"].to_dict(),
        "content_digest": "sha256:" + ("0" * 64),
        "signature_base64": ("A" * 86) + "==",
    }
    assert _invoke_pr4([
        "execute-certified-report", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]),
        "--params", str(_write_json(tmp_path / "bad_rep.json", bad_params)),
        "--out", str(tmp_path / "bad_rep_out.json"),
    ]) == 1

    rep_out = tmp_path / "rep_out.json"
    assert _invoke_pr4([
        "execute-certified-report", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]),
        "--params", str(_write_json(tmp_path / "rep_params.json", params)),
        "--require-signed", "--pubkey-raw-base64", world["signer"]["pubkey_b64"],
        "--out", str(rep_out),
    ]) == 0
    res = loads_strict(rep_out.read_text(encoding="utf-8"))
    assert res["status"] == "PASS"
    assert res["report"]["$schema"] == "smart_ads/report_execution/v1"
    assert res["report"]["canonical_report_result"]["detected_finding_count"] == 1
    assert res["certification_record"]["$schema"] == "smart_ads/certification_record/v1"
    assert res["certification_record"]["derived_certification_status"] == "VERIFIED"
    assert "integrity" not in res["report"]
    assert "integrity" not in res["certification_record"]
    assert all("integrity" not in f["envelope"] for f in res["findings"])


def test_verify_retention_closure_all_four_modes_readonly(
    built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    world = seed_pr4_store(tmp_path, signed=True, sign_registry=False)
    ret = seed_retention_world(world)
    before_files = _store_snapshot_files(world["store_root"])
    pub = world["signer"]["pubkey_b64"]

    closure_p = _write_json(tmp_path / "ret_closure.json", {
        "mode": "closure", "target_locators": [ret["rep_loc"].to_dict()],
    })
    assert _invoke_pr4([
        "verify-retention-closure", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(closure_p),
        "--require-signed", "--pubkey-raw-base64", pub,
    ]) == 0
    closure_res = loads_strict(capsys.readouterr().out)
    assert closure_res["status"] == "PASS" and closure_res["mode"] == "closure"

    for tag, payload in (
        ("root_loc", {"mode": "verify_root", "root": ret["root1_loc"].to_dict()}),
        ("root_env", {"mode": "verify_root", "root": ret["root2"].to_dict()}),
        ("head", {"mode": "verify_head", "head": ret["head"].to_dict()}),
        ("proofs", {
            "mode": "verify_proofs",
            "admission_proofs": [ret["adm1_loc"].to_dict(), ret["adm2_loc"].to_dict()],
            "release_proofs": [ret["rel_loc"].to_dict()],
        }),
    ):
        out_f = tmp_path / f"ret_{tag}.json"
        p_f = _write_json(tmp_path / f"p_{tag}.json", payload)
        assert _invoke_pr4([
            "verify-retention-closure", "--wheel", str(built_wheel),
            "--store-root", str(world["store_root"]), "--params", str(p_f),
            "--require-signed", "--pubkey-raw-base64", pub, "--out", str(out_f),
        ]) == 0
        assert loads_strict(out_f.read_text(encoding="utf-8"))["status"] == "PASS"

    assert _store_snapshot_files(world["store_root"]) == before_files

    unsig_root = {k: v for k, v in ret["root1"].to_dict().items() if k != "integrity"}
    bad_p = _write_json(tmp_path / "p_bad_ret.json", {"mode": "verify_root", "root": unsig_root})
    assert _invoke_pr4([
        "verify-retention-closure", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(bad_p),
        "--require-signed", "--pubkey-raw-base64", pub,
    ]) == 1


def _run_gov_cli(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tools.governance.cli", *argv],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_subprocess_pr4_subparsers_and_exit_codes(
    built_wheel: Path, tmp_path: Path
) -> None:
    from tools.governance import cli as gov_cli

    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert pr4_cli.PR4_CLI_COMMANDS.issubset(set(sub_action.choices))
    missing_flag = _run_gov_cli(
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(tmp_path), "--out", str(tmp_path / "o.json"),
    )
    assert missing_flag.returncode == 2
    bad_schema = _run_gov_cli(
        "sign", "--schema", "smart_ads/unknown_schema/v1",
        "--in", str(tmp_path / "x.json"), "--key", str(tmp_path / "k.pem"),
        "--out", str(tmp_path / "o.json"),
    )
    assert bad_schema.returncode == 2


def test_cli_subprocess_pr4_publish_sign_verify_roundtrip(
    built_wheel: Path, tmp_path: Path
) -> None:
    world = seed_pr4_store(tmp_path, signed=True)
    signer = world["signer"]
    pub_params = _write_json(tmp_path / "cli_pub.json", {
        "snapshot_id": "snapshot:e2e-01",
        "created_at": "2026-11-11T03:12:00Z",
        "cut_receipt_locator": world["cut2_loc"].to_dict(),
        "integrity": {"key_id": signer["key_id"], "key_registry_snapshot_locator": signer["reg_locator"].to_dict()},
    })
    pub_out = tmp_path / "cli_pub_out.json"
    res_pub = _run_gov_cli(
        "publish-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--params", str(pub_params), "--out", str(pub_out),
    )
    assert res_pub.returncode == 0, res_pub.stderr
    unsig_path = _write_json(tmp_path / "cli_unsig.json", loads_strict(pub_out.read_text(encoding="utf-8"))["envelope"])
    signed_path = tmp_path / "cli_signed.json"
    res_sign = _run_gov_cli(
        "sign", "--schema", "smart_ads/dataset_snapshot/v1",
        "--in", str(unsig_path), "--key", str(signer["priv_pem"]), "--out", str(signed_path),
    )
    assert res_sign.returncode == 0, res_sign.stderr
    res_ver = _run_gov_cli(
        "verify", "--schema", "smart_ads/dataset_snapshot/v1",
        "--in", str(signed_path), "--pubkey-raw-base64", signer["pubkey_b64"],
    )
    assert res_ver.returncode == 0 and res_ver.stdout.strip() == "PASS"
    res_vds = _run_gov_cli(
        "verify-dataset-snapshot", "--wheel", str(built_wheel),
        "--store-root", str(world["store_root"]), "--in", str(signed_path),
        "--require-signed", "--pubkey-raw-base64", signer["pubkey_b64"],
    )
    assert res_vds.returncode == 0 and loads_strict(res_vds.stdout)["status"] == "PASS"
    tampered = loads_strict(signed_path.read_text(encoding="utf-8"))
    tampered["snapshot_id"] = "snapshot:tampered"
    tampered_path = _write_json(tmp_path / "cli_tampered.json", tampered)
    assert _run_gov_cli("verify", "--schema", "smart_ads/dataset_snapshot/v1", "--in", str(tampered_path), "--pubkey-raw-base64", signer["pubkey_b64"]).returncode == 1
    assert _run_gov_cli("verify-dataset-snapshot", "--wheel", str(built_wheel), "--store-root", str(world["store_root"]), "--in", str(tampered_path), "--require-signed", "--pubkey-raw-base64", signer["pubkey_b64"]).returncode == 1


def test_pr4_verifiers_reject_private_key_fields(built_wheel: Path, tmp_path: Path) -> None:
    (store_root := tmp_path / "store").mkdir()
    bad_in = _write_json(tmp_path / "bad_in.json", {"private_key_pem": "SECRET"})
    bad_ret = _write_json(tmp_path / "bad_ret.json", {"mode": "closure", "private_key": "SECRET"})
    if _invoke_pr4(["verify-dataset-snapshot", "--wheel", str(built_wheel), "--store-root", str(store_root), "--in", str(bad_in)]) != 1: raise AssertionError("bad_in")
    if _invoke_pr4(["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(store_root), "--params", str(bad_ret)]) != 1: raise AssertionError("bad_ret")
def test_r27_retention_epoch_cutoff_root_registry_pin_and_incident_grants(built_wheel: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import base64, datetime; from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec; from smart_ads.application.retention_service import compute_retention_reachability_graph
    from smart_ads.contracts import ArtifactLocator, RetentionRoot, RetentionRootSetHead; from tests.governance import _s16_cli_fixtures as s16; from tests.unit import _s16_readiness_fixtures as s16_r
    keys = s16.make_keys(tmp_path / "k"); w = s16.seed_s16_world(tmp_path / "w", keys, include_completion=False, include_incident=True); st, codec = FilesystemCellObjectStore(w.root), StdlibParquetLandingCodec()
    act1 = {**s16_r.S16_ROLE_ACTIONS, "readiness_builder": (*s16_r.S16_ROLE_ACTIONS["readiness_builder"], (RetentionRoot.SCHEMA, "sign"), (RetentionRootSetHead.SCHEMA, "sign")), "cutover_executor": (*s16_r.S16_ROLE_ACTIONS["cutover_executor"], ("smart_ads/clock_attestation/v1", "sign")), "rollback_executor": (*s16_r.S16_ROLE_ACTIONS["rollback_executor"], ("smart_ads/cutover_execution_result/v1", "sign"))}
    r1 = s16._put_registry(st, keys, epoch=2, issued_at_utc="2026-12-05T00:00:00Z", action_overrides=act1)
    r2 = s16._put_registry(st, keys, epoch=3, issued_at_utc="2026-12-16T00:00:00Z", action_overrides=act1, lifecycle_overrides={keys["clock"].key_id: "revoked"})
    head_12, head_123 = s16.put_key_state_chain(st, keys, [w.registry_loc, r1]), s16.put_key_state_chain(st, keys, [w.registry_loc, r1, r2])
    def chk(tag: str, pl: dict[str, Any], *, reg: str | None = None, head: str | None = None, pub: str | None = None, req: bool = True, err: str | None = None) -> None:
        capsys.readouterr(); pf = _write_json(tmp_path / f"p_{tag}.json", pl)
        args = ["verify-retention-closure", "--wheel", str(built_wheel), "--store-root", str(w.root), "--params", str(pf), *(["--require-signed"] if req else []), *(["--pubkey-raw-base64", pub] if pub else []), *(["--key-registry-snapshot-digest", reg] if reg else []), *(["--current-key-state-head-digest", head] if head else [])]
        rc, eo = _invoke_pr4(args), capsys.readouterr().err
        if not ((rc == 0 and err is None) or (rc == 1 and err is not None and err in eo)): raise AssertionError(f"{tag}: rc={rc} exp={err!r} err={eo!r}")
    tb = int((datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc) - s16._EPOCH).total_seconds() * 1_000_000)
    chk("clk_ok", {"mode": "closure", "target_locators": [(ok_c := s16._make_clk(st, keys, r1, "r27ok", tb - 1_000_000)).to_dict()]}, reg=r2.content_digest, head=head_123.content_digest)
    chk("clk_late", {"mode": "closure", "target_locators": [s16._make_clk(st, keys, r1, "r27lt", tb).to_dict()]}, reg=r2.content_digest, head=head_123.content_digest, err="postdates successor registry epoch issuance")
    cut = st.get_json_artifact(w.locs["cut_loc"]); run_loc = ArtifactLocator.from_dict(cut["migration_run_context_locator"])
    refs = compute_retention_reachability_graph((r1, run_loc), store=st, parquet_codec=codec).reachable_object_refs
    rt_loc = s16._sign_put(st, keys, r1, RetentionRoot("root:r27", "cell:c1", run_loc, r1, refs, "2026-12-07T00:00:00Z").to_dict(), "retention_authority")
    hd_z = s16._sign_put(st, keys, r1, RetentionRootSetHead("head:r27z", "cell:c1", 0, (), None, "2026-12-06T00:00:00Z").to_dict(), "retention_root_set_service")
    hd_doc = st.get_json_artifact(s16._sign_put(st, keys, r1, RetentionRootSetHead("head:r27", "cell:c1", 1, (rt_loc,), hd_z, "2026-12-07T00:00:00Z").to_dict(), "retention_root_set_service"))
    rt_doc, b64 = st.get_json_artifact(rt_loc), lambda role: base64.b64encode(keys[role].raw32).decode("ascii")
    for tag, pl, pr_role, pub_err in (("rt_e", {"mode": "verify_root", "root": rt_doc}, "retention_authority", "--key-registry-snapshot-digest is required"), ("rt_l", {"mode": "verify_root", "root": rt_loc.to_dict()}, "retention_authority", "--key-registry-snapshot-digest is required"), ("hd", {"mode": "verify_head", "head": hd_doc}, "retention_root_set_service", "key_id mismatch")):
        chk(f"{tag}_no", pl, err="--key-registry-snapshot-digest is required"); chk(f"{tag}_pub", pl, pub=b64(pr_role), req=False, err=pub_err)
        chk(f"{tag}_bad", pl, reg=r2.content_digest, err="not in authenticated trust-anchor lineage"); chk(f"{tag}_ok", pl, reg=r1.content_digest, head=head_12.content_digest)
    chk("rt_rb", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, RetentionRoot("root:r27rb", "cell:c1", run_loc, r1, refs, "2026-12-07T00:00:00Z").to_dict(), "readiness_builder").to_dict()]}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'retention_authority'")
    chk("hd_rb", {"mode": "verify_head", "head": st.get_json_artifact(s16._sign_put(st, keys, r1, RetentionRootSetHead("head:r27rb", "cell:c1", 1, (rt_loc,), hd_z, "2026-12-07T00:00:00Z").to_dict(), "readiness_builder"))}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'retention_root_set_service'")
    chk("reg_pub", {"mode": "closure", "target_locators": [r1.to_dict()]}, pub=b64("trust_anchor"), req=False, err="--key-registry-snapshot-digest is required")
    chk("clk_wr", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, st.get_json_artifact(ok_c), "cutover_executor").to_dict()]}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'clock'")
    chk("cut_wr", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, {**cut, "effective_cutover_at_utc": "2026-12-06T00:00:00Z"}, "rollback_executor").to_dict()]}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'cutover_executor'")
    chk("inc_ts", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, {**st.get_json_artifact(w.locs["inc_res"]), "completed_at_utc": "2026-12-06T00:00:00.000000Z"}, "rollback_executor").to_dict()]}, err="registry issued_at_utc is after envelope timestamp")
    auth_raw = st.get_json_artifact(ArtifactLocator.from_dict(st.get_json_artifact(w.locs["cut_proof"])["authorization_locator"]))
    inc_a = {**auth_raw, "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof", "issued_at_utc": "2026-12-06T00:00:00Z", "valid_until_utc": "2026-12-07T00:00:00Z"}
    r_wa = s16._put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z", action_overrides={**act1, "incident_rollback_authorizer": (("smart_ads/authorization_receipt/v1", "cutover_execution"),)})
    chk("bad_role", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, inc_a, "cutover_authorizer").to_dict()]}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'incident_rollback_authorizer'")
    chk("bad_act", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r_wa, inc_a, "incident_rollback_authorizer").to_dict()]}, reg=r_wa.content_digest, err="lacks grant")
    exec_raw = st.get_json_artifact(ArtifactLocator.from_dict(st.get_json_artifact(w.locs["cut_proof"])["execution_locator"]))
    for act, ex_r in (("readiness_attestation_sign", "readiness_attestation_executor"), ("deployment_config_apply", "deployment_verifier"), ("workload_identity_provision", "workload_identity_verifier")):
        ea = {**auth_raw, "action": act, "dag_slot": act, "issued_at_utc": "2026-12-06T00:00:00Z", "valid_until_utc": "2026-12-07T00:00:00Z"}
        ee = {**exec_raw, "action": act, "dag_slot": act, "executed_at_utc": "2026-12-06T00:00:00Z"}
        r_na = s16._put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z", action_overrides={**act1, ex_r: (("smart_ads/execution_receipt/v1", "cutover_execution"),)})
        chk(f"wr_{act}", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r1, ea, "cutover_authorizer").to_dict()]}, reg=r1.content_digest, head=head_12.content_digest, err="!= 'readiness_authorizer'")
        chk(f"wg_{act}", {"mode": "closure", "target_locators": [s16._sign_put(st, keys, r_na, ee, ex_r).to_dict()]}, reg=r_na.content_digest, err="lacks grant")
