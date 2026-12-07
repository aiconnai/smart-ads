"""Historical S15 101-module wheel profile and verifier mismatch regression tests."""
from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
from typing import Any
import zipfile

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from smart_ads.reconciliation.certification_7a import (
    _EXPECTED_PACKAGED_MODULES,
    _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST,
    _S16_ONLY_MODULES,
    _S17_ONLY_MODULES,
    _expected_packaged_modules_for_schema_bundle,
    _extract_verified_wheel_members,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_RECORD_REL_PATH = "smart_ads-0.1.0.dist-info/RECORD"


def _build_historical_s15_wheel_bytes() -> tuple[bytes, dict[str, bytes]]:
    hist_excl = {f"{m.replace('.', '/')}.py" for m in (_S16_ONLY_MODULES | _S17_ONLY_MODULES)}
    hist_src = sorted(p for p in (REPO_ROOT / "src" / "smart_ads").rglob("*.py") if p.relative_to(REPO_ROOT / "src").as_posix() not in hist_excl)
    members: dict[str, bytes] = {p.relative_to(REPO_ROOT / "src").as_posix(): p.read_bytes() for p in hist_src}
    members["smart_ads-0.1.0.dist-info/METADATA"] = b"Metadata-Version: 2.1\nName: smart-ads\nVersion: 0.1.0\n"
    members["smart_ads-0.1.0.dist-info/WHEEL"] = b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    rec_lines = [f"{rel},sha256={base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b'=').decode('ascii')},{len(raw)}" for rel, raw in sorted(members.items())]
    rec_lines.append(f"{_RECORD_REL_PATH},,")
    members[_RECORD_REL_PATH] = ("\n".join(rec_lines) + "\n").encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for rel, raw in sorted(members.items()):
            zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0)); zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = 0o100644 << 16; zf.writestr(zi, raw)
    return buf.getvalue(), members


def _fake_mcp_exec_out(schema_bundle_digest: str) -> dict[str, Any]:
    from tools.governance import gov1_mcp
    z = {"audit_calls": 0, "credential_calls": 0, "filesystem_calls": 0, "network_calls": 0, "provider_calls": 0, "registry_calls": 0}
    return {"schema_bundle_digest": schema_bundle_digest, "allowed_methods": list(gov1_mcp._EXPECTED_ALLOWED_MCP_METHODS), "body_64k_boundary_verified": True, "cases": [{"case_id": s["case_id"], "expected_code": s["expected_code"], "observed_code": s["expected_code"], "expected_message": s["expected_message"], "observed_message": s["expected_message"], "expected_id_policy": s["expected_id_policy"], "observed_id_matches_policy": True, "response_shape_valid": True, "io_counters": z} for s in gov1_mcp.EXPECTED_MCP_MATRIX_SPECS]}


def _loc(schema: str, hx: str) -> dict[str, Any]:
    return {"$schema": "smart_ads/artifact_locator/v1", "artifact_type": schema, "store_kind": "cell_immutable_object", "object_ref": f"cell-object:sha256:{hx * 64}", "content_digest": f"sha256:{hx * 64}", "serialization": "rfc8785-json"}


def test_r12_historical_s15_101_module_wheel_replay_and_s16_105_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.governance import gov1_mcp, gov1_oci_supervisor, gov1_sandbox, gov1_wheel
    hist_whl, members = _build_historical_s15_wheel_bytes()
    _, _, _, mods = _extract_verified_wheel_members(hist_whl, expected_modules=_expected_packaged_modules_for_schema_bundle(_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST))
    if len(mods) != 101: raise AssertionError(f"expected 101 S15 modules, got {len(mods)}")
    with pytest.raises(ClosedValidationError, match="114 modules"):
        _extract_verified_wheel_members(hist_whl, expected_modules=_expected_packaged_modules_for_schema_bundle(compute_schema_bundle_digest()))
    if gov1_wheel.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST != _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST or gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES != (frozenset(_EXPECTED_PACKAGED_MODULES) - frozenset(_S16_ONLY_MODULES) - frozenset(_S17_ONLY_MODULES)):
        raise AssertionError("gov1_wheel S15 allowlist mismatch")
    _, rec_e, rec_d, gw_mods = gov1_wheel._read_and_validate_wheel_archive(hist_whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST))
    insp_s15 = {"wheel_digest": "sha256:" + hashlib.sha256(hist_whl).hexdigest(), "schema_bundle_digest": _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, "sorted_record_entries": rec_e, "sorted_record_digest": rec_d, "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True, "packaged_modules": gw_mods}
    if gov1_wheel._validate_inspection_dict(insp_s15)["packaged_modules"] != gw_mods: raise AssertionError("gov1_wheel inspection mismatch for S15 wheel")
    with pytest.raises(ValueError, match="114 modules"):
        gov1_wheel._read_and_validate_wheel_archive(hist_whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(compute_schema_bundle_digest()))
    with pytest.raises(ValueError, match="114 packaged modules"):
        gov1_wheel._validate_inspection_dict({**insp_s15, "schema_bundle_digest": compute_schema_bundle_digest()})
    if len(gov1_oci_supervisor._stage_verified_wheel_extra_files(hist_whl, frozenset(members.keys()), "test", expected_modules=gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES)) != len(members):
        raise AssertionError("oci staging S15 member count mismatch")
    with pytest.raises(ValueError, match="114 modules"):
        gov1_oci_supervisor._stage_verified_wheel_extra_files(hist_whl, frozenset(members.keys()), "test")
    (hist_whl_path := tmp_path / "hist.whl").write_bytes(hist_whl); seen_digs: list[str | None] = []
    def _fake_boundary(whl: Path, *, probe_runner: Any = None, expected_schema_bundle_digest: str | None = None) -> dict[str, Any]:
        seen_digs.append(expected_schema_bundle_digest); return {**insp_s15, "schema_bundle_digest": expected_schema_bundle_digest or compute_schema_bundle_digest()}
    monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", _fake_boundary); monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda *, expected_schema_bundle_digest, **_: _fake_mcp_exec_out(expected_schema_bundle_digest))
    exec_res = gov1_mcp.execute_mcp_rejection_matrix_on_wheel(hist_whl_path, expected_schema_bundle_digest=_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST)
    rpt = gov1_mcp.build_mcp_rejection_matrix_report_candidate(migration_run_context_locator=_loc("smart_ads/migration_run_context/v1", "0"), build_run_id="r12", executed_at_utc="2026-11-11T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "1" * 64, sealed_sandbox_profile_candidate_ref={"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_mcp.SANDBOX_PROFILE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}, execution=exec_res)
    if seen_digs != [_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST] or gov1_mcp.verify_mcp_rejection_matrix_report(rpt, wheel_path=hist_whl_path)["schema_bundle_digest"] != _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST or seen_digs != [_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST]:
        raise AssertionError(f"mcp replay dropped expected_schema_bundle_digest: {seen_digs!r}")


def test_r31_cli_historical_wheel_build_commands_carry_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.governance import cli, gov1_mcp, gov1_sandbox, gov1_wheel
    hist_whl, members = _build_historical_s15_wheel_bytes()
    _, rec_e, rec_d, gw_mods = gov1_wheel._read_and_validate_wheel_archive(hist_whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST))
    insp_s15 = {"wheel_digest": "sha256:" + hashlib.sha256(hist_whl).hexdigest(), "schema_bundle_digest": _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, "sorted_record_entries": rec_e, "sorted_record_digest": rec_d, "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True, "packaged_modules": gw_mods}
    files = {"pyproject.toml": b"[project]\nname='smart-ads'\n", "uv.lock": b"", **{f"src/{k}": v for k, v in members.items() if k.startswith("smart_ads/")}}
    snap = gov1_wheel.GitBuildSnapshot("0" * 40, "1" * 40, files, {k: "100644" for k in files}, gov1_wheel.digest(files["pyproject.toml"]), gov1_wheel.digest(files["uv.lock"]), "hatchling.build", "1.33.0", "sha256:" + "c" * 64)
    seen: list[str | None] = []; (whl_p := tmp_path / "hist.whl").write_bytes(hist_whl)
    def _fake_build(repo_root: Path, out_dir: Path, **_: Any) -> tuple[Path, gov1_wheel.GitBuildSnapshot]:
        out_dir.mkdir(parents=True, exist_ok=True); (p := out_dir / gov1_wheel.EXPECTED_WHEEL_FILENAME).write_bytes(hist_whl); return p, snap
    def _fake_bound(whl: Path, *, probe_runner: Any = None, expected_schema_bundle_digest: str | None = None) -> dict[str, Any]:
        seen.append(expected_schema_bundle_digest); return {**insp_s15, "schema_bundle_digest": expected_schema_bundle_digest or compute_schema_bundle_digest()}
    monkeypatch.setattr(gov1_wheel, "build_reproducible_wheel", _fake_build); monkeypatch.setattr(gov1_wheel, "inspect_wheel_boundary", _fake_bound)
    monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", _fake_bound); monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda *, expected_schema_bundle_digest, **_: _fake_mcp_exec_out(expected_schema_bundle_digest))
    wjson = lambda name, obj: str((p := tmp_path / name).write_text(json.dumps(obj), encoding="utf-8") and False or p)
    run_loc, reg_loc, prov_loc, sbx_loc = _loc("smart_ads/migration_run_context/v1", "0"), _loc("smart_ads/key_authorization_registry/v1", "4"), _loc("smart_ads/wheel_build_provenance/v1", "5"), _loc("smart_ads/sealed_sandbox_profile/v1", "6")
    sbx_ref = {"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_mcp.SANDBOX_PROFILE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}
    rcs = [
        cli.main(["build-wheel-provenance", "--repo", str(REPO_ROOT), "--wheel-out", str(tmp_path / "built.whl"), "--params", wjson("pp.json", {"migration_run_context_locator": run_loc, "build_run_id": "r31-p", "built_at_utc": "2026-11-11T00:00:00Z"}), "--out", str(prov_out := tmp_path / "prov.json")]),
        cli.main(["build-wheel-boundary-report", "--wheel", str(whl_p), "--provenance", str(prov_out), "--params", wjson("bp.json", {"migration_run_context_locator": run_loc, "build_run_id": "r31-b", "verified_at_utc": "2026-11-11T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64}), "--out", str(bc_out := tmp_path / "bc.json")]),
        cli.main(["build-wheel-boundary-report", "--wheel", str(whl_p), "--mode", "envelope", "--provenance-locator", wjson("pl.json", prov_loc), "--signer-key-id", "key:ed25519:" + "9" * 64, "--registry-locator", wjson("rg.json", reg_loc), "--expected-schema-bundle-digest", _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, "--params", wjson("bp2.json", {"migration_run_context_locator": run_loc, "build_run_id": "r31-b2", "verified_at_utc": "2026-11-11T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64}), "--out", str(be_out := tmp_path / "be.json")]),
        cli.main(["build-mcp-rejection-report", "--wheel", str(whl_p), "--expected-schema-bundle-digest", _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, "--params", wjson("mp.json", {"migration_run_context_locator": run_loc, "build_run_id": "r31-m", "executed_at_utc": "2026-11-11T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64, "sealed_sandbox_profile_candidate_ref": sbx_ref}), "--out", str(mc_out := tmp_path / "mc.json")]),
        cli.main(["build-mcp-rejection-report", "--wheel", str(whl_p), "--mode", "envelope", "--sandbox-profile-locator", wjson("sl.json", sbx_loc), "--signer-key-id", "key:ed25519:" + "9" * 64, "--registry-locator", wjson("rg2.json", reg_loc), "--params", wjson("mp2.json", {"migration_run_context_locator": run_loc, "build_run_id": "r31-m2", "executed_at_utc": "2026-11-11T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64, "expected_schema_bundle_digest": _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST}), "--out", str(me_out := tmp_path / "me.json")]),
    ]
    if any(rc != 0 for rc in rcs) or seen != [_HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST] * 5 or any((doc := json.loads(p.read_text(encoding="utf-8"))).get("payload", doc).get("schema_bundle_digest") != _HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST for p in (prov_out, bc_out, be_out, mc_out, me_out)):
        raise AssertionError(f"historical CLI build check failed: rcs={rcs!r}, seen={seen!r}")


def test_r33_verifier_native_schema_digest_mismatch_errors_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.governance import gov1_mcp, gov1_sandbox, gov1_wheel
    hist_whl, _ = _build_historical_s15_wheel_bytes()
    cur_sbd, bad_sbd, seen = compute_schema_bundle_digest(), "sha256:" + "0" * 64, []
    _, rec_e, rec_d, cur_mods = gov1_wheel._read_and_validate_wheel_archive(hist_whl, expected_modules=gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES)
    live_insp = {"wheel_digest": gov1_wheel.digest(hist_whl), "schema_bundle_digest": cur_sbd, "sorted_record_entries": rec_e, "sorted_record_digest": rec_d, "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True, "packaged_modules": sorted(gov1_wheel.EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8"))}
    def _fake_bound(whl: Path, *, probe_runner: Any = None, expected_schema_bundle_digest: str | None = None) -> dict[str, Any]:
        seen.append(expected_schema_bundle_digest); return {**live_insp}
    monkeypatch.setattr(gov1_wheel, "inspect_wheel_boundary", _fake_bound); monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", _fake_bound)
    monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda **_: _fake_mcp_exec_out(cur_sbd))
    (whl_p := tmp_path / "cur.whl").write_bytes(hist_whl)
    run_loc = _loc("smart_ads/migration_run_context/v1", "0")
    cand_ref = {"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_wheel.WHEEL_BUILD_PROVENANCE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}
    snap = gov1_wheel.GitBuildSnapshot("0" * 40, "1" * 40, (sf := {"pyproject.toml": b"[project]\nname='smart-ads'\n", "uv.lock": b"", "src/smart_ads/__init__.py": b""}), {k: "100644" for k in sf}, gov1_wheel.digest(sf["pyproject.toml"]), gov1_wheel.digest(sf["uv.lock"]), "hatchling.build", "1.33.0", "sha256:" + "c" * 64)
    prov = gov1_wheel.build_wheel_build_provenance_candidate(migration_run_context_locator=run_loc, build_run_id="r33-p", built_at_utc="2026-11-11T00:00:00Z", snapshot=snap, source_date_epoch=0, schema_bundle_digest=bad_sbd, wheel_bytes=hist_whl)
    bnd = gov1_wheel.build_wheel_boundary_report_candidate(migration_run_context_locator=run_loc, build_run_id="r33-b", verified_at_utc="2026-11-11T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "c" * 64, wheel_build_provenance_candidate_ref=cand_ref, inspection={**live_insp, "schema_bundle_digest": bad_sbd})
    mcp = gov1_mcp.build_mcp_rejection_matrix_report_candidate(migration_run_context_locator=run_loc, build_run_id="r33-m", executed_at_utc="2026-11-11T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "c" * 64, sealed_sandbox_profile_candidate_ref={**cand_ref, "target_schema": gov1_mcp.SANDBOX_PROFILE_SCHEMA}, execution=_fake_mcp_exec_out(bad_sbd) | {"wheel_digest": live_insp["wheel_digest"]})
    with pytest.raises(ValueError, match="provenance: schema_bundle_digest mismatch against isolated wheel import"): gov1_wheel.verify_wheel_build_provenance(prov, repo_root=REPO_ROOT, wheel_path=whl_p)
    with pytest.raises(ValueError, match="diverges from live wheel boundary inspection"): gov1_wheel.verify_wheel_boundary_report(bnd, wheel_path=whl_p)
    with pytest.raises(ValueError, match="diverges from live wheel matrix execution"): gov1_mcp.verify_mcp_rejection_matrix_report(mcp, wheel_path=whl_p)
    if seen != [None, None, None]: raise AssertionError(f"expected None forwarding for tampered digest, got {seen!r}")
