"""Current S17 schema wheel profile (115 modules), historical S16 (105) / S15 (101) replay, and lockstep tests."""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import io
import json
from pathlib import Path
from typing import Any
import zipfile

import pytest

from smart_ads.application.readiness_manifest_verification import allowed_inventory_digest_pairs, compute_profile_inventory_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from smart_ads.reconciliation import certification_7a as cert7a
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts

REPO_ROOT = Path(__file__).resolve().parents[2]
_RECORD_REL_PATH = "smart_ads-0.1.0.dist-info/RECORD"
_EXPECTED_S16_DIGEST = "sha256:e48582b5753c0ab65cde95315c30bffd2a78660222bc0d6ad107fef84c466086"


def _build_wheel_bytes(excluded_modules: frozenset[str] = frozenset()) -> tuple[bytes, dict[str, bytes]]:
    excluded_rel = {f"{m.replace('.', '/')}.py" for m in excluded_modules}
    src_files = sorted(p for p in (REPO_ROOT / "src" / "smart_ads").rglob("*.py") if p.relative_to(REPO_ROOT / "src").as_posix() not in excluded_rel)
    members: dict[str, bytes] = {p.relative_to(REPO_ROOT / "src").as_posix(): p.read_bytes() for p in src_files}
    members["smart_ads-0.1.0.dist-info/METADATA"] = b"Metadata-Version: 2.1\nName: smart-ads\nVersion: 0.1.0\n"
    members["smart_ads-0.1.0.dist-info/WHEEL"] = b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    rec_lines = [f"{rel},sha256={base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b'=').decode('ascii')},{len(raw)}" for rel, raw in sorted(members.items())]
    rec_lines.append(f"{_RECORD_REL_PATH},,")
    members[_RECORD_REL_PATH] = ("\n".join(rec_lines) + "\n").encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        for rel, raw in sorted(members.items()):
            zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type, zi.external_attr = zipfile.ZIP_DEFLATED, 0o100644 << 16
            zf.writestr(zi, raw)
    return buf.getvalue(), members


def _fake_mcp_exec_out(schema_bundle_digest: str) -> dict[str, Any]:
    from tools.governance import gov1_mcp
    z = {"audit_calls": 0, "credential_calls": 0, "filesystem_calls": 0, "network_calls": 0, "provider_calls": 0, "registry_calls": 0}
    cases = [{"case_id": s["case_id"], "expected_code": s["expected_code"], "observed_code": s["expected_code"], "expected_message": s["expected_message"], "observed_message": s["expected_message"], "expected_id_policy": s["expected_id_policy"], "observed_id_matches_policy": True, "response_shape_valid": True, "io_counters": z} for s in gov1_mcp.EXPECTED_MCP_MATRIX_SPECS]
    return {"schema_bundle_digest": schema_bundle_digest, "allowed_methods": list(gov1_mcp._EXPECTED_ALLOWED_MCP_METHODS), "body_64k_boundary_verified": True, "cases": cases}


def _loc(schema: str, hx: str) -> dict[str, Any]:
    return {"$schema": "smart_ads/artifact_locator/v1", "artifact_type": schema, "store_kind": "cell_immutable_object", "object_ref": f"cell-object:sha256:{hx * 64}", "content_digest": f"sha256:{hx * 64}", "serialization": "rfc8785-json"}


def test_module_hygiene_and_profiles_ast_purity() -> None:
    expect_no_asserts(Path(__file__))
    expect_line_budgets(Path(__file__))
    profiles_path = REPO_ROOT / "tools" / "governance" / "gov1_wheel_profiles.py"
    tree = ast.parse(profiles_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _expect(all(not a.name.startswith("smart_ads") for a in node.names), "gov1_wheel_profiles must not import smart_ads")
        elif isinstance(node, ast.ImportFrom) and node.module:
            _expect(not node.module.startswith("smart_ads"), "gov1_wheel_profiles must not import smart_ads")


def test_profile_counts_digests_and_cross_module_lockstep() -> None:
    from tools.governance import gov1_wheel, gov1_wheel_profiles as prof
    _expect(len(prof.EXPECTED_PACKAGED_MODULES) == 115, f"expected 115 current modules, got {len(prof.EXPECTED_PACKAGED_MODULES)}")
    _expect(len(prof.HISTORICAL_S16_PACKAGED_MODULES) == 105, f"expected 105 S16 modules, got {len(prof.HISTORICAL_S16_PACKAGED_MODULES)}")
    _expect(len(prof.HISTORICAL_S15_PACKAGED_MODULES) == 101, f"expected 101 S15 modules, got {len(prof.HISTORICAL_S15_PACKAGED_MODULES)}")
    _expect(prof.HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST == _EXPECTED_S16_DIGEST, "pinned S16 schema bundle digest")
    _expect(prof.EXPECTED_PACKAGED_MODULES == gov1_wheel.EXPECTED_PACKAGED_MODULES == frozenset(cert7a._EXPECTED_PACKAGED_MODULES), "S17 lockstep")
    _expect(prof.HISTORICAL_S16_PACKAGED_MODULES == gov1_wheel.HISTORICAL_S16_PACKAGED_MODULES == frozenset(cert7a._HISTORICAL_S16_PACKAGED_MODULES), "S16 lockstep")
    _expect(prof.HISTORICAL_S15_PACKAGED_MODULES == gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES == frozenset(cert7a._HISTORICAL_S15_PACKAGED_MODULES), "S15 lockstep")
    _expect(prof.HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST == gov1_wheel.HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST == cert7a._HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST, "S16 digest lockstep")
    _expect(prof.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST == gov1_wheel.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST == cert7a._HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST, "S15 digest lockstep")
    pairs = allowed_inventory_digest_pairs()
    _expect(len(pairs) == 3, f"expected 3 inventory digest pairs, got {len(pairs)}")
    _expect((compute_schema_bundle_digest(), compute_profile_inventory_digest()) in pairs, "S17 pair present")
    _expect({p[0] for p in pairs} == {compute_schema_bundle_digest(), prof.HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST, prof.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST}, "all 3 stage bundle digests covered")


def test_previous_wheel_without_verified_read_is_rejected_by_both_current_allowlists() -> None:
    from tools.governance import gov1_wheel, gov1_wheel_profiles as prof
    reader = "smart_ads.application.verified_read"
    _expect(reader in prof.EXPECTED_PACKAGED_MODULES, "verified read is required")
    _expect(reader not in prof.HISTORICAL_S16_PACKAGED_MODULES | prof.HISTORICAL_S15_PACKAGED_MODULES, "historical sets")
    previous, _ = _build_wheel_bytes(frozenset({reader}))
    with pytest.raises(ClosedValidationError, match="115 modules"):
        cert7a._extract_verified_wheel_members(previous)
    with pytest.raises(ValueError, match="115 modules"):
        gov1_wheel._read_and_validate_wheel_archive(previous)


def test_profile_lookup_helpers_and_post_cutover_cli_resolution() -> None:
    from tools.governance import gov1_wheel_profiles as prof, post_cutover_cli
    cur_sbd, bad_sbd = compute_schema_bundle_digest(), "sha256:" + "0" * 64
    s16_sbd, s15_sbd = prof.HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST, prof.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST
    _expect(prof.resolve_expected_schema_bundle_digest(s15_sbd) == s15_sbd and prof.resolve_expected_schema_bundle_digest(s16_sbd) == s16_sbd, "historical resolved")
    _expect(prof.resolve_expected_schema_bundle_digest(cur_sbd) is None and prof.resolve_expected_schema_bundle_digest(None) is None and prof.resolve_expected_schema_bundle_digest(bad_sbd) is None, "current/None/tampered resolve to None")
    _expect(prof.expected_packaged_modules_for_schema_bundle(s15_sbd) == prof.HISTORICAL_S15_PACKAGED_MODULES, "S15 modules")
    _expect(prof.expected_packaged_modules_for_schema_bundle(s16_sbd) == prof.HISTORICAL_S16_PACKAGED_MODULES, "S16 modules")
    for dig in (cur_sbd, None, bad_sbd):
        _expect(prof.expected_packaged_modules_for_schema_bundle(dig) == prof.EXPECTED_PACKAGED_MODULES, "fallback S17 modules")
        _expect(cert7a._expected_packaged_modules_for_schema_bundle(dig) == cert7a._EXPECTED_PACKAGED_MODULES, "cert7a fallback S17 modules")
    _expect(prof.historical_schema_bundle_digest_for_modules(prof.HISTORICAL_S15_PACKAGED_MODULES) == s15_sbd, "reverse S15")
    _expect(prof.historical_schema_bundle_digest_for_modules(prof.HISTORICAL_S16_PACKAGED_MODULES) == s16_sbd, "reverse S16")
    _expect(prof.historical_schema_bundle_digest_for_modules(prof.EXPECTED_PACKAGED_MODULES) is None, "reverse S17 is None")
    _suffix = lambda m, mods: "/__init__.py" if any(o.startswith(m + ".") for o in mods) else ".py"
    _snap = lambda mods: argparse.Namespace(files={f"src/{m.replace('.', '/')}{_suffix(m, mods)}": b"" for m in mods})
    snap_s16, snap_s15, snap_s17 = _snap(prof.HISTORICAL_S16_PACKAGED_MODULES), _snap(prof.HISTORICAL_S15_PACKAGED_MODULES), _snap(prof.EXPECTED_PACKAGED_MODULES)
    ns_empty = argparse.Namespace(expected_schema_bundle_digest=None)
    _expect(post_cutover_cli.resolve_expected_schema_bundle_digest(ns_empty, {}, "t", snapshot=snap_s16) == s16_sbd, "cli snapshot S16")
    _expect(post_cutover_cli.resolve_expected_schema_bundle_digest(ns_empty, {}, "t", snapshot=snap_s15) == s15_sbd, "cli snapshot S15")
    _expect(post_cutover_cli.resolve_expected_schema_bundle_digest(ns_empty, {}, "t", snapshot=snap_s17) is None, "cli snapshot S17")
    _expect(post_cutover_cli.resolve_expected_schema_bundle_digest(ns_empty, {}, "t", prov_doc={"payload": {"schema_bundle_digest": s16_sbd}}) == s16_sbd, "cli prov S16")
    for args, params, kw in ((argparse.Namespace(expected_schema_bundle_digest=s16_sbd), {"expected_schema_bundle_digest": s15_sbd}, {}), (argparse.Namespace(expected_schema_bundle_digest=s15_sbd), {}, {"snapshot": snap_s16}), (argparse.Namespace(expected_schema_bundle_digest="bad"), {}, {})):
        with pytest.raises(ValueError):
            post_cutover_cli.resolve_expected_schema_bundle_digest(args, params, "t", **kw)


def test_historical_s16_and_s15_wheel_replay_and_s17_115_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.governance import gov1_mcp, gov1_oci_supervisor, gov1_sandbox, gov1_wheel, gov1_wheel_profiles as prof
    s16_whl, s16_members = _build_wheel_bytes(prof._POST_S16_MODULES)
    s15_whl, s15_members = _build_wheel_bytes(prof._S16_ONLY_MODULES | prof._POST_S16_MODULES)
    _, _, _, mods16 = cert7a._extract_verified_wheel_members(s16_whl, expected_modules=cert7a._expected_packaged_modules_for_schema_bundle(_EXPECTED_S16_DIGEST))
    _, _, _, mods15 = cert7a._extract_verified_wheel_members(s15_whl, expected_modules=cert7a._expected_packaged_modules_for_schema_bundle(prof.HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST))
    _expect(len(mods16) == 105 and len(mods15) == 101, "105 S16 and 101 S15 wheel modules extracted")
    for whl in (s16_whl, s15_whl):
        with pytest.raises(ClosedValidationError, match="115 modules"):
            cert7a._extract_verified_wheel_members(whl, expected_modules=cert7a._expected_packaged_modules_for_schema_bundle(compute_schema_bundle_digest()))
        with pytest.raises(ValueError, match="115 modules"):
            gov1_wheel._read_and_validate_wheel_archive(whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(compute_schema_bundle_digest()))
    _, rec_e, rec_d, gw_mods = gov1_wheel._read_and_validate_wheel_archive(s16_whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(_EXPECTED_S16_DIGEST))
    insp_s16 = {"wheel_digest": gov1_wheel.digest(s16_whl), "schema_bundle_digest": _EXPECTED_S16_DIGEST, "sorted_record_entries": rec_e, "sorted_record_digest": rec_d, "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True, "packaged_modules": gw_mods}
    _expect(gov1_wheel._validate_inspection_dict(insp_s16)["packaged_modules"] == gw_mods, "gov1_wheel S16 inspection")
    with pytest.raises(ValueError, match="115 packaged modules"):
        gov1_wheel._validate_inspection_dict({**insp_s16, "schema_bundle_digest": compute_schema_bundle_digest()})
    _expect(len(gov1_oci_supervisor._stage_verified_wheel_extra_files(s16_whl, frozenset(s16_members), "test", expected_modules=gov1_wheel.HISTORICAL_S16_PACKAGED_MODULES)) == len(s16_members), "oci S16")
    _expect(len(gov1_oci_supervisor._stage_verified_wheel_extra_files(s15_whl, frozenset(s15_members), "test", expected_modules=gov1_wheel.HISTORICAL_S15_PACKAGED_MODULES)) == len(s15_members), "oci S15")
    with pytest.raises(ValueError, match="115 modules"):
        gov1_oci_supervisor._stage_verified_wheel_extra_files(s16_whl, frozenset(s16_members), "test")
    (whl_p := tmp_path / "hist_s16.whl").write_bytes(s16_whl)
    seen: list[str | None] = []
    monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", lambda w, *, probe_runner=None, expected_schema_bundle_digest=None: (seen.append(expected_schema_bundle_digest), {**insp_s16, "schema_bundle_digest": expected_schema_bundle_digest or compute_schema_bundle_digest()})[1])
    monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda *, expected_schema_bundle_digest, **_: _fake_mcp_exec_out(expected_schema_bundle_digest))
    exec_res = gov1_mcp.execute_mcp_rejection_matrix_on_wheel(whl_p, expected_schema_bundle_digest=_EXPECTED_S16_DIGEST)
    sbx_ref = {"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_mcp.SANDBOX_PROFILE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}
    rpt = gov1_mcp.build_mcp_rejection_matrix_report_candidate(migration_run_context_locator=_loc("smart_ads/migration_run_context/v1", "0"), build_run_id="r17", executed_at_utc="2026-12-01T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "1" * 64, sealed_sandbox_profile_candidate_ref=sbx_ref, execution=exec_res)
    _expect(gov1_mcp.verify_mcp_rejection_matrix_report(rpt, wheel_path=whl_p)["schema_bundle_digest"] == _EXPECTED_S16_DIGEST and seen == [_EXPECTED_S16_DIGEST, _EXPECTED_S16_DIGEST], "mcp S16 digest forwarded")


def test_cli_historical_s16_wheel_and_tampered_digest_rejection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tools.governance import cli, gov1_mcp, gov1_sandbox, gov1_wheel, gov1_wheel_profiles as prof
    s16_whl, members = _build_wheel_bytes(prof._POST_S16_MODULES)
    _, rec_e, rec_d, gw_mods = gov1_wheel._read_and_validate_wheel_archive(s16_whl, expected_modules=gov1_wheel.expected_packaged_modules_for_schema_bundle(_EXPECTED_S16_DIGEST))
    insp_s16 = {"wheel_digest": gov1_wheel.digest(s16_whl), "schema_bundle_digest": _EXPECTED_S16_DIGEST, "sorted_record_entries": rec_e, "sorted_record_digest": rec_d, "archive_allowlist_passed": True, "ast_boundary_scan_passed": True, "isolated_venv_import_passed": True, "packaged_modules": gw_mods}
    files = {"pyproject.toml": b"[project]\nname='smart-ads'\n", "uv.lock": b"", **{f"src/{k}": v for k, v in members.items() if k.startswith("smart_ads/")}}
    snap = gov1_wheel.GitBuildSnapshot("0" * 40, "1" * 40, files, {k: "100644" for k in files}, gov1_wheel.digest(files["pyproject.toml"]), gov1_wheel.digest(files["uv.lock"]), "hatchling.build", "1.33.0", "sha256:" + "c" * 64)
    seen: list[str | None] = []; (whl_p := tmp_path / "s16.whl").write_bytes(s16_whl)
    monkeypatch.setattr(gov1_wheel, "build_reproducible_wheel", lambda repo, out_d, **_: (out_d.mkdir(parents=True, exist_ok=True), (p := out_d / gov1_wheel.EXPECTED_WHEEL_FILENAME).write_bytes(s16_whl), (p, snap))[2])
    def _fake_bound(whl: Path, *, probe_runner: Any = None, expected_schema_bundle_digest: str | None = None) -> dict[str, Any]:
        seen.append(expected_schema_bundle_digest); return {**insp_s16, "schema_bundle_digest": expected_schema_bundle_digest or compute_schema_bundle_digest()}
    monkeypatch.setattr(gov1_wheel, "inspect_wheel_boundary", _fake_bound); monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", _fake_bound)
    monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda *, expected_schema_bundle_digest, **_: _fake_mcp_exec_out(expected_schema_bundle_digest))
    wjson = lambda name, obj: str((p := tmp_path / name).write_text(json.dumps(obj), encoding="utf-8") and False or p)
    run_loc, reg_loc, prov_loc, sbx_loc = _loc("smart_ads/migration_run_context/v1", "0"), _loc("smart_ads/key_authorization_registry/v1", "4"), _loc("smart_ads/wheel_build_provenance/v1", "5"), _loc("smart_ads/sealed_sandbox_profile/v1", "6")
    sbx_ref = {"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_mcp.SANDBOX_PROFILE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}
    rcs = [
        cli.main(["build-wheel-provenance", "--repo", str(REPO_ROOT), "--wheel-out", str(tmp_path / "b.whl"), "--params", wjson("pp.json", {"migration_run_context_locator": run_loc, "build_run_id": "s17-p", "built_at_utc": "2026-12-01T00:00:00Z"}), "--out", str(prov_out := tmp_path / "prov.json")]),
        cli.main(["build-wheel-boundary-report", "--wheel", str(whl_p), "--provenance", str(prov_out), "--params", wjson("bp.json", {"migration_run_context_locator": run_loc, "build_run_id": "s17-b", "verified_at_utc": "2026-12-01T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64}), "--out", str(bc_out := tmp_path / "bc.json")]),
        cli.main(["build-wheel-boundary-report", "--wheel", str(whl_p), "--mode", "envelope", "--provenance-locator", wjson("pl.json", prov_loc), "--signer-key-id", "key:ed25519:" + "9" * 64, "--registry-locator", wjson("rg.json", reg_loc), "--expected-schema-bundle-digest", _EXPECTED_S16_DIGEST, "--params", wjson("bp2.json", {"migration_run_context_locator": run_loc, "build_run_id": "s17-b2", "verified_at_utc": "2026-12-01T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64}), "--out", str(be_out := tmp_path / "be.json")]),
        cli.main(["build-mcp-rejection-report", "--wheel", str(whl_p), "--expected-schema-bundle-digest", _EXPECTED_S16_DIGEST, "--params", wjson("mp.json", {"migration_run_context_locator": run_loc, "build_run_id": "s17-m", "executed_at_utc": "2026-12-01T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64, "sealed_sandbox_profile_candidate_ref": sbx_ref}), "--out", str(mc_out := tmp_path / "mc.json")]),
        cli.main(["build-mcp-rejection-report", "--wheel", str(whl_p), "--mode", "envelope", "--sandbox-profile-locator", wjson("sl.json", sbx_loc), "--signer-key-id", "key:ed25519:" + "9" * 64, "--registry-locator", wjson("rg2.json", reg_loc), "--params", wjson("mp2.json", {"migration_run_context_locator": run_loc, "build_run_id": "s17-m2", "executed_at_utc": "2026-12-01T00:00:00Z", "source_commit_sha": "0" * 40, "build_backend_digest": "sha256:" + "c" * 64, "expected_schema_bundle_digest": _EXPECTED_S16_DIGEST}), "--out", str(me_out := tmp_path / "me.json")]),
    ]
    _expect(all(rc == 0 for rc in rcs) and seen == [_EXPECTED_S16_DIGEST] * 5, f"CLI historical S16 failed: rcs={rcs!r} seen={seen!r}")
    _expect(all((doc := json.loads(p.read_text(encoding="utf-8"))).get("payload", doc).get("schema_bundle_digest") == _EXPECTED_S16_DIGEST for p in (prov_out, bc_out, be_out, mc_out, me_out)), "CLI schema_bundle_digest mismatch")
    _check_tampered_digest_rejections(tmp_path, monkeypatch, s16_whl, snap, insp_s16, sbx_ref)


def _check_tampered_digest_rejections(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, whl_bytes: bytes, snap: Any, base_insp: dict[str, Any], sbx_ref: dict[str, Any]) -> None:
    from tools.governance import gov1_mcp, gov1_sandbox, gov1_wheel
    cur_sbd, bad_sbd, seen = compute_schema_bundle_digest(), "sha256:" + "0" * 64, []
    live_insp = {**base_insp, "schema_bundle_digest": cur_sbd, "packaged_modules": sorted(gov1_wheel.EXPECTED_PACKAGED_MODULES, key=lambda s: s.encode("utf-8"))}
    monkeypatch.setattr(gov1_wheel, "inspect_wheel_boundary", lambda w, *, probe_runner=None, expected_schema_bundle_digest=None: (seen.append(expected_schema_bundle_digest), live_insp)[1])
    monkeypatch.setattr(gov1_mcp, "inspect_wheel_boundary", lambda w, *, probe_runner=None, expected_schema_bundle_digest=None: (seen.append(expected_schema_bundle_digest), live_insp)[1])
    monkeypatch.setattr(gov1_mcp, "_run_local_clean_venv_mcp_probe", lambda **_: _fake_mcp_exec_out(cur_sbd))
    (whl_p := tmp_path / "cur.whl").write_bytes(whl_bytes)
    run_loc = _loc("smart_ads/migration_run_context/v1", "0")
    cand_ref = {"ref_kind": gov1_sandbox.LOCAL_CANDIDATE_REF_KIND, "target_schema": gov1_wheel.WHEEL_BUILD_PROVENANCE_SCHEMA, "candidate_digest": "sha256:" + "2" * 64, "payload_digest": "sha256:" + "3" * 64, "authority": "none"}
    prov = gov1_wheel.build_wheel_build_provenance_candidate(migration_run_context_locator=run_loc, build_run_id="t-p", built_at_utc="2026-12-01T00:00:00Z", snapshot=snap, source_date_epoch=0, schema_bundle_digest=bad_sbd, wheel_bytes=whl_bytes)
    bnd = gov1_wheel.build_wheel_boundary_report_candidate(migration_run_context_locator=run_loc, build_run_id="t-b", verified_at_utc="2026-12-01T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "c" * 64, wheel_build_provenance_candidate_ref=cand_ref, inspection={**live_insp, "schema_bundle_digest": bad_sbd})
    mcp = gov1_mcp.build_mcp_rejection_matrix_report_candidate(migration_run_context_locator=run_loc, build_run_id="t-m", executed_at_utc="2026-12-01T00:00:00Z", source_commit_sha="0" * 40, build_backend_digest="sha256:" + "c" * 64, sealed_sandbox_profile_candidate_ref=sbx_ref, execution=_fake_mcp_exec_out(bad_sbd) | {"wheel_digest": live_insp["wheel_digest"]})
    with pytest.raises(ValueError, match="provenance: schema_bundle_digest mismatch against isolated wheel import"):
        gov1_wheel.verify_wheel_build_provenance(prov, repo_root=REPO_ROOT, wheel_path=whl_p)
    with pytest.raises(ValueError, match="diverges from live wheel boundary inspection"):
        gov1_wheel.verify_wheel_boundary_report(bnd, wheel_path=whl_p)
    with pytest.raises(ValueError, match="diverges from live wheel matrix execution"):
        gov1_mcp.verify_mcp_rejection_matrix_report(mcp, wheel_path=whl_p)
    _expect(seen == [None, None, None], f"expected None forwarding for tampered digest, got {seen!r}")
