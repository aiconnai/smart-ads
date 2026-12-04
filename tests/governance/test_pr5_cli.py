"""End-to-end tests for PR 5 CLI subcommands over isolated wheel worker."""
from __future__ import annotations

import argparse
import ast
import base64
import copy
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from tests.governance._pr45_fixtures import REPO_ROOT, build_clean_wheel
from tests.governance._pr45_pr5_fixtures import seed_pr5_world
from tools.governance import p1, pr45_worker_ops, pr45_worker_pr5_ops, pr5_cli
from tools.governance.jcs import canonicalize, loads_strict
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

_TOOLS_GOV = REPO_ROOT / "tools" / "governance"
_TESTS_GOV = REPO_ROOT / "tests" / "governance"


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_clean_wheel(tmp_path_factory.mktemp("pr5_whl"))


@pytest.fixture(scope="module")
def seeded_world(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return seed_pr5_world(tmp_path_factory.mktemp("pr5_world"))


def _build_pr5_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pr5-test")
    sub = parser.add_subparsers(dest="command", required=True)
    pr5_cli.register_pr5_subparsers(sub)
    return parser


def _invoke_pr5(argv: list[str]) -> int:
    args = _build_pr5_parser().parse_args(argv)
    return int(args.func(args))


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonicalize(payload))
    return path


def _store_files(store_root: Path) -> set[str]:
    return {p.name for p in (store_root / "sha256").iterdir()}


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


def test_ast_invariants_pr5_files_and_worker_sources() -> None:
    for name in ("pr5_cli.py", "pr45_worker_pr5_ops.py", "pr45_worker_ops.py"):
        path = _TOOLS_GOV / name
        src = path.read_text(encoding="utf-8")
        assert len(src.splitlines()) <= 550, f"{name} exceeds 550 lines"
        _check_ast_budget(ast.parse(src, filename=str(path)), label=name, forbidden_roots=("smart_ads",), forbid_assert=True)
    for tname in ("_pr45_pr5_fixtures.py", "_pr45_pr5_seam_fixtures.py", "test_pr5_cli.py"):
        tpath = _TESTS_GOV / tname
        tsrc = tpath.read_text(encoding="utf-8")
        assert len(tsrc.splitlines()) <= 550, f"{tname} exceeds 550 lines"
        _check_ast_budget(ast.parse(tsrc, filename=str(tpath)), label=tname, forbidden_roots=(), forbid_assert=False)
    for wname, wsrc in (
        ("WORKER_PR5_OPS_SOURCE", pr45_worker_pr5_ops.WORKER_PR5_OPS_SOURCE),
        ("WORKER_OPS_SOURCE", pr45_worker_ops.WORKER_OPS_SOURCE),
    ):
        _check_ast_budget(ast.parse(wsrc, filename=wname), label=wname, forbidden_roots=("tools.governance", "tools"), forbid_assert=True)


def _seam_common_params(world: dict[str, Any]) -> dict[str, Any]:
    return {
        "expected_active_decomposition_head_locator": world["head_loc"].to_dict(),
        "seam_raw_bytes_b64": base64.b64encode(world["seam_bytes"]).decode("ascii"),
        "mcp_index_spec": world["mcp_index_spec"],
        "cases_by_surface": world["cases"],
        "legacy_projections": world["projections"],
    }


def _build_signed_seam_rec(
    built_wheel: Path, w: dict[str, Any], tmp_path: Path
) -> Path:
    pub = w["signer"]["pubkey_b64"]
    build_params = {
        **_seam_common_params(w),
        "legacy_seam_release_locator": w["rel_loc"].to_dict(),
        "wheel_build_provenance_locator": w["can"]["prov_loc"].to_dict(),
        "wheel_digest": w["can"]["whl_obj"].wheel_digest,
        "seam_adapter_algorithm_identity": w["seam_alg"].to_dict(),
        "evaluated_at_utc": "2026-11-11T03:25:00Z",
        "integrity": {"key_id": w["signer"]["key_id"], "key_registry_snapshot_locator": w["signer"]["reg_locator"].to_dict()},
    }
    bad_params = copy.deepcopy(build_params)
    bad_params["integrity"]["content_digest"] = "sha256:" + ("0" * 64)
    bad_params["integrity"]["signature_base64"] = ("A" * 86) + "=="
    assert _invoke_pr5([
        "build-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / "bad_bp.json", bad_params)),
        "--out", str(tmp_path / "bad_out.json"),
    ]) == 1

    rec_out = tmp_path / "seam_rec.json"
    assert _invoke_pr5([
        "build-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / "bp.json", build_params)),
        "--require-signed", "--pubkey-raw-base64", pub, "--out", str(rec_out),
    ]) == 0
    built = loads_strict(rec_out.read_text(encoding="utf-8"))
    assert built["status"] == "PASS" and "signature_base64" not in built["envelope"]["integrity"]
    signed_rec = p1.sign_envelope(
        built["envelope"], PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/seam_parity_record/v1"], w["signer"]["priv_pem"]
    )
    return _write_json(tmp_path / "signed_seam_rec.json", signed_rec)


def test_build_and_verify_seam_parity_record_roundtrip_and_tamper(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    in_path = _build_signed_seam_rec(built_wheel, w, tmp_path)
    ver_params = _write_json(tmp_path / "vp.json", _seam_common_params(w))
    before = _store_files(w["store_root"])
    ver_out = tmp_path / "ver_out.json"
    assert _invoke_pr5([
        "verify-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--in", str(in_path), "--params", str(ver_params),
        "--require-signed", "--pubkey-raw-base64", pub, "--out", str(ver_out),
    ]) == 0
    assert _store_files(w["store_root"]) == before
    assert loads_strict(ver_out.read_text(encoding="utf-8")) == {"status": "PASS", "parity_status": "PASS", "surface_count": 5}

    tampered = _seam_common_params(w)
    tampered["legacy_projections"] = copy.deepcopy(w["projections"])
    tampered["legacy_projections"][0]["wire"] = {"jsonrpc": "2.0", "id": "req-0", "error": {"code": -32603, "message": "drift"}}
    assert _invoke_pr5([
        "verify-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--in", str(in_path),
        "--params", str(_write_json(tmp_path / "tvp.json", tampered)),
        "--require-signed", "--pubkey-raw-base64", pub,
    ]) == 1


def test_verify_consumer_delegation_four_modes_readonly(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    cons = w["cons"]
    cond_b64 = base64.b64encode(cons["cond_bytes"]).decode("ascii")
    adp_b64 = base64.b64encode(cons["adp_bytes"]).decode("ascii")
    flg_b64 = base64.b64encode(cons["flag_bytes"]).decode("ascii")
    seam_b64 = base64.b64encode(w["seam_bytes"]).decode("ascii")
    before = _store_files(w["store_root"])
    cases = [
        ("delegation", {"mode": "delegation", "contract_locator": cons["del_loc"].to_dict(), "conductor_raw_bytes_b64": cond_b64}),
        ("feature_flag", {"mode": "feature_flag", "contract_locator": cons["ff_loc"].to_dict(), "adapter_raw_bytes_b64": adp_b64, "feature_flag_raw_bytes_b64": flg_b64, "conductor_raw_bytes_b64": cond_b64}),
        ("readback", {"mode": "readback", "readback_locator": cons["rb_loc"].to_dict(), "max_clock_uncertainty_ms": 500, "max_capture_age_seconds": 60, "conductor_raw_bytes_b64": cond_b64}),
        ("tripartite", {
            "mode": "tripartite", "target": w["target"].to_dict(),
            "expected_run_locator": w["run_loc"].to_dict(), "expected_active_decomposition_head_locator": w["head_loc"].to_dict(),
            "wheel_boundary_report_locator": w["can"]["bound_loc"].to_dict(), "certification_7a_locator": w["can"]["cert7a_loc"].to_dict(),
            "gov1_convergence_locator": w["can"]["conv_loc"].to_dict(), "seam_raw_bytes_b64": seam_b64,
            "conductor_raw_bytes_b64": cond_b64, "adapter_raw_bytes_b64": adp_b64, "feature_flag_raw_bytes_b64": flg_b64,
            "deployment_readback_locator": cons["rb_loc"].to_dict(),
        }),
    ]
    for tag, payload in cases:
        assert _invoke_pr5([
            "verify-consumer-delegation", "--wheel", str(built_wheel),
            "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / f"cons_{tag}.json", payload)),
            "--require-signed", "--pubkey-raw-base64", pub,
        ]) == 0
        out = loads_strict(capsys.readouterr().out)
        assert out["status"] == "PASS" and out["mode"] == tag and out["verified"] is True
    assert _store_files(w["store_root"]) == before


def test_verify_consumer_delegation_ast_default_true_rejection(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    from dataclasses import replace
    from smart_ads.contracts.consumer import TripartiteGitArtifactRef
    from tests.governance._pr45_pr5_seam_fixtures import put_git_prov, sign_model

    w = seeded_world
    cons = w["cons"]
    bad_flag = (
        b"FLAG_KEY = 'ibvi_ads.smart_ads_read_v1'\n"
        b"DEFAULT_ENABLED = True\n"
        b"DISABLED_LEGACY_ROUTE = 'legacy:mbras_direct'\n"
        b"ENABLED_SMART_ADS_ROUTE = '/ibvi-ads'\n"
    )
    flg_p, flg_loc = put_git_prov(
        w["store"], w["signer"], "limaronaldo/hermes-ronaldo", cons["c_sha"], "ibvi_ads/flags.py", bad_flag
    )
    bad_ff_contract = replace(
        cons["ff_s"],
        feature_flag_git_artifact=TripartiteGitArtifactRef(flg_p.path, flg_p.git_blob_oid, flg_p.file_content_sha256, flg_loc),
        integrity=None,
    )
    _, bad_ff_loc = sign_model(w["store"], w["signer"], bad_ff_contract)
    bad_ff = {
        "mode": "feature_flag", "contract_locator": bad_ff_loc.to_dict(),
        "adapter_raw_bytes_b64": base64.b64encode(cons["adp_bytes"]).decode("ascii"),
        "feature_flag_raw_bytes_b64": base64.b64encode(bad_flag).decode("ascii"),
        "conductor_raw_bytes_b64": base64.b64encode(cons["cond_bytes"]).decode("ascii"),
    }
    assert _invoke_pr5([
        "verify-consumer-delegation", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / "bad_ff.json", bad_ff)),
        "--require-signed", "--pubkey-raw-base64", w["signer"]["pubkey_b64"],
    ]) == 1


def test_build_seam_parity_refuses_overwrite_without_flag(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    w = seeded_world
    params = {
        **_seam_common_params(w),
        "legacy_seam_release_locator": w["rel_loc"].to_dict(),
        "wheel_build_provenance_locator": w["can"]["prov_loc"].to_dict(),
        "wheel_digest": w["can"]["whl_obj"].wheel_digest,
        "seam_adapter_algorithm_identity": w["seam_alg"].to_dict(),
        "evaluated_at_utc": "2026-11-11T03:26:00Z",
    }
    p_path = _write_json(tmp_path / "ow_bp.json", params)
    out_path = tmp_path / "ow_out.json"
    out_path.write_text('{"sentinel":true}', encoding="utf-8")
    assert _invoke_pr5([
        "build-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(p_path), "--out", str(out_path),
    ]) == 1
    assert out_path.read_text(encoding="utf-8") == '{"sentinel":true}'
    assert _invoke_pr5([
        "build-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(p_path), "--out", str(out_path),
        "--allow-overwrite",
    ]) == 0
    assert loads_strict(out_path.read_text(encoding="utf-8"))["status"] == "PASS"


def test_run_offline_conductor_readonly_and_require_signed(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    before = _store_files(w["store_root"])
    params = {
        "migration_run_context_locator": w["run_loc"].to_dict(),
        "dataset_snapshot_locator": w["cat_state"]["snap2_loc"].to_dict(),
        "expected_resource_inventory_locator": w["ana"]["inv_loc"].to_dict(),
        "analysis_policy_locator": w["ana"]["policy_loc"].to_dict(),
        "analysis_execution_locator": w["rep_info"]["exec_loc"].to_dict(),
        "evaluation_instant_utc": "2026-11-11T03:15:00.000000Z",
        "window_end_date": "2026-11-10",
        "attested_certification_inputs": [
            {"certification_input": {"status": "VERIFIED", "origin": "phase1_7b_base"}, "independently_validated": True}
        ],
        "resolved_analysis_results": [r.to_dict() for r in w["rep_info"]["results"]],
        "intelligence_algorithm_identity": w["intel_alg"].to_dict(),
        "certification_integrity": {"key_id": w["signer"]["key_id"], "key_registry_snapshot_locator": w["signer"]["reg_locator"].to_dict()},
    }
    out_path = tmp_path / "conductor_out.json"
    assert _invoke_pr5([
        "run-offline-conductor", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / "cond.json", params)),
        "--require-signed", "--pubkey-raw-base64", pub, "--out", str(out_path),
    ]) == 0
    assert _store_files(w["store_root"]) == before
    res = loads_strict(out_path.read_text(encoding="utf-8"))
    assert res["status"] == "PASS"
    assert res["outcome"]["$schema"] == "smart_ads/conductor_run_outcome/v1"
    assert res["certification_record"]["$schema"] == "smart_ads/certification_record/v1"
    assert res["certification_record"]["derived_certification_status"] == "VERIFIED"
    assert "signature_base64" not in res["certification_record"]["integrity"]


def test_verify_mcp_read_handler_valid_and_unauthorized_rejection(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    before = _store_files(w["store_root"])
    params = {"mcp_index_spec": w["mcp_index_spec"], "requests": w["mcp_requests"]}
    assert _invoke_pr5([
        "verify-mcp-read-handler", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(_write_json(tmp_path / "mcp.json", params)),
        "--require-signed", "--pubkey-raw-base64", pub,
    ]) == 0
    assert _store_files(w["store_root"]) == before
    res = loads_strict(capsys.readouterr().out)
    assert res["status"] == "PASS" and len(res["results"]) == 1
    assert res["results"][0]["$schema"] == "smart_ads/mcp_campaign_performance_result/v1"

    from smart_ads.contracts.consumer import IbviAdsDelegationContext
    from tests.governance._pr45_pr5_seam_fixtures import sign_model

    _, evil_del_loc = sign_model(w["store"], w["signer"], IbviAdsDelegationContext(
        "/ibvi-ads", "conductor:hermes", "front:evil", "profile:pinna",
        "tenant:ibvi", "binding:meta-primary", "scope:campaigns-active",
        "smart_ads.queries.get_campaign_performance_v1", "sha256:" + ("8" * 64),
        "2026-11-11T02:55:00Z", "2026-11-11T04:00:00Z", "nonce-evil",
    ))
    bad_req = copy.deepcopy(w["mcp_requests"][0])
    bad_req["delegation_context_locator"] = evil_del_loc.to_dict()
    assert _invoke_pr5([
        "verify-mcp-read-handler", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]),
        "--params", str(_write_json(tmp_path / "mcp_bad.json", {"mcp_index_spec": w["mcp_index_spec"], "requests": [bad_req]})),
        "--require-signed", "--pubkey-raw-base64", pub,
    ]) == 1


def test_verify_mcp_read_handler_rejects_inline_delegation_bypass_under_require_signed(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    from smart_ads.contracts.jcs import ArtifactLocator

    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    del_loc_dict = w["mcp_requests"][0]["delegation_context_locator"]
    stored_env = w["store"].get_json_artifact(ArtifactLocator.from_dict(del_loc_dict))
    unsig_del = {k: v for k, v in stored_env.items() if k != "integrity"}
    unsig_del_loc = w["store"].put_json_artifact("smart_ads/ibvi_ads_delegation_context/v1", unsig_del)
    base_inline = {k: v for k, v in unsig_del.items() if k != "$schema"}
    for tag, inline_del in (
        ("unsigned", {"$schema": "smart_ads/ibvi_ads_delegation_context/v1", **base_inline, "locator": unsig_del_loc.to_dict()}),
        ("mismatch", {"$schema": "smart_ads/ibvi_ads_delegation_context/v1", **base_inline, "front_ref": "front:tampered", "locator": del_loc_dict}),
    ):
        req = {**{k: v for k, v in w["mcp_requests"][0].items() if k != "delegation_context_locator"}, "delegation_context": inline_del}
        assert _invoke_pr5([
            "verify-mcp-read-handler", "--wheel", str(built_wheel),
            "--store-root", str(w["store_root"]),
            "--params", str(_write_json(tmp_path / f"mcp_inline_{tag}.json", {"mcp_index_spec": w["mcp_index_spec"], "requests": [req]})),
            "--require-signed", "--pubkey-raw-base64", pub,
        ]) == 1


def test_verify_mcp_read_handler_rejects_unsigned_snapshot_under_require_signed(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    w = seeded_world
    unsig_snap = {k: v for k, v in w["cat_state"]["snap2"].to_dict().items() if k != "integrity"}
    unsig_snap_loc = w["store"].put_json_artifact("smart_ads/dataset_snapshot/v1", unsig_snap)
    bad_spec = copy.deepcopy(w["mcp_index_spec"])
    bad_spec["active_dataset_snapshot_locator"] = unsig_snap_loc.to_dict()
    assert _invoke_pr5([
        "verify-mcp-read-handler", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]),
        "--params", str(_write_json(tmp_path / "mcp_unsig.json", {"mcp_index_spec": bad_spec, "requests": w["mcp_requests"]})),
        "--require-signed", "--pubkey-raw-base64", w["signer"]["pubkey_b64"],
    ]) == 1


def _run_gov_cli(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tools.governance.cli", *argv],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def test_prefix_parity_pr45_and_legacy_p1() -> None:
    from smart_ads.application.predecessor_validators import PREDECESSOR_P1_DOMAIN_PREFIXES
    from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES
    from tools.governance import cli as gov_cli

    expected_merged = {**ADR_P1_DOMAIN_PREFIXES, **PREDECESSOR_P1_DOMAIN_PREFIXES}
    assert len(PR45_CLI_P1_DOMAIN_PREFIXES) == 103
    assert dict(PR45_CLI_P1_DOMAIN_PREFIXES) == expected_merged
    assert set(p1.DOMAIN_PREFIXES) == {
        "key_authorization_registry/v1",
        "gate2_authority_policy/v1",
        "protected_merge_evidence/v1",
        "gate2_approval_receipt/v1",
        "migration_run_context/v1",
        "delivery_mode_decision_receipt/v1",
        "legacy_step2_implementation_evidence/v1",
    }
    for schema, prefix in expected_merged.items():
        assert gov_cli._resolve_cli_p1_domain_prefix(schema) == prefix
    assert gov_cli._resolve_cli_p1_domain_prefix("smart_ads/nonexistent/v1") is None


def test_cli_subprocess_pr5_subparsers_and_exit_codes(tmp_path: Path) -> None:
    from tools.governance import cli as gov_cli

    parser = gov_cli.build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert pr5_cli.PR5_CLI_COMMANDS.issubset(set(sub_action.choices))
    missing = _run_gov_cli("build-seam-parity-record", "--store-root", str(tmp_path))
    assert missing.returncode == 2


def test_cli_subprocess_pr5_seam_parity_sign_verify_roundtrip(
    built_wheel: Path, seeded_world: dict[str, Any], tmp_path: Path
) -> None:
    w = seeded_world
    pub = w["signer"]["pubkey_b64"]
    bp = _write_json(tmp_path / "cli_bp.json", {
        **_seam_common_params(w),
        "legacy_seam_release_locator": w["rel_loc"].to_dict(),
        "wheel_build_provenance_locator": w["can"]["prov_loc"].to_dict(),
        "wheel_digest": w["can"]["whl_obj"].wheel_digest,
        "seam_adapter_algorithm_identity": w["seam_alg"].to_dict(),
        "evaluated_at_utc": "2026-11-11T03:27:00Z",
        "integrity": {"key_id": w["signer"]["key_id"], "key_registry_snapshot_locator": w["signer"]["reg_locator"].to_dict()},
    })
    rec_out = tmp_path / "cli_seam_out.json"
    res_build = _run_gov_cli(
        "build-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--params", str(bp),
        "--require-signed", "--pubkey-raw-base64", pub, "--out", str(rec_out),
    )
    assert res_build.returncode == 0, res_build.stderr
    unsig_rec = _write_json(tmp_path / "cli_unsig_seam.json", loads_strict(rec_out.read_text(encoding="utf-8"))["envelope"])
    signed_rec = tmp_path / "cli_signed_seam.json"
    res_sign = _run_gov_cli(
        "sign", "--schema", "smart_ads/seam_parity_record/v1",
        "--in", str(unsig_rec), "--key", str(w["signer"]["priv_pem"]), "--out", str(signed_rec),
    )
    assert res_sign.returncode == 0, res_sign.stderr
    res_ver = _run_gov_cli(
        "verify", "--schema", "smart_ads/seam_parity_record/v1",
        "--in", str(signed_rec), "--pubkey-raw-base64", pub,
    )
    assert res_ver.returncode == 0 and res_ver.stdout.strip() == "PASS"
    vp = _write_json(tmp_path / "cli_vp.json", _seam_common_params(w))
    res_vsp = _run_gov_cli(
        "verify-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(w["store_root"]), "--in", str(signed_rec), "--params", str(vp),
        "--require-signed", "--pubkey-raw-base64", pub,
    )
    assert res_vsp.returncode == 0 and loads_strict(res_vsp.stdout)["status"] == "PASS"


def test_pr5_verifiers_reject_private_key_fields(
    built_wheel: Path, tmp_path: Path
) -> None:
    store_root = tmp_path / "store"
    store_root.mkdir()
    bad_params = _write_json(tmp_path / "bad_cd.json", {"mode": "delegation", "priv_pem": "SECRET"})
    assert _invoke_pr5([
        "verify-consumer-delegation", "--wheel", str(built_wheel),
        "--store-root", str(store_root), "--params", str(bad_params),
    ]) == 1
    ok_params = _write_json(tmp_path / "ok_vp.json", {"mode": "verify"})
    bad_in = _write_json(tmp_path / "bad_seam_in.json", {"signing_key": "SECRET"})
    assert _invoke_pr5([
        "verify-seam-parity-record", "--wheel", str(built_wheel),
        "--store-root", str(store_root), "--in", str(bad_in), "--params", str(ok_params),
    ]) == 1
