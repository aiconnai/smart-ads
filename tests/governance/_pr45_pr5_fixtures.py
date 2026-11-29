"""Hermetic PR 5 store seeder combining seam, consumer, MCP index, and conductor fixtures."""
from __future__ import annotations

import base64
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smart_ads.adapters.duckdb.cli_engine import CliDuckDbBinaryAdapter
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.analytics.certification import AttestedCertificationInput
from smart_ads.analytics.formulas import CertificationInput, DerivedCertificationStatus
from smart_ads.analytics.results import AnalysisExecution, CanonicalResultEntry, CanonicalResultSet
from smart_ads.application.duckdb_execution import execute_analysis_replay_bundle, execute_certified_report
from smart_ads.application.mcp_read_handler import McpVerifiedReadIndex, VerifiedStoreMcpReadHandler
from smart_ads.contracts.consumer import IbviAdsDelegationContext
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.seam import SeamParityRecord
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.transports.mcp.delegation import McpRuntimeContext, project_delegation_envelope_to_mcp_context
from smart_ads.transports.mcp.gateway import handle_mcp_request_bytes
from smart_ads.transports.mcp.schemas import ALLOWED_MCP_METHODS
from tests.governance._pr45_fixtures import make_ed25519_signer
from tests.governance._pr45_pr4_fixtures import (
    _build_prereqs_and_registry,
    _init_analytics_bundle,
    _init_catalog_cuts,
    default_duckdb_rows,
    fake_duckdb_sh_bytes,
)
from tests.governance._pr45_pr5_seam_fixtures import (
    build_canonical_chain,
    build_consumer_artifacts,
    build_legacy_seam_artifacts,
    build_real_decomp_artifacts,
    build_run_and_merge_artifacts,
    build_tripartite_target,
    put_git_prov,
    sign_model,
)
from tools.governance import p1 as gov_p1


class _FixtureP1Verifier(P1SignatureVerifierPort):
    """Test-side Ed25519 verifier delegating to `tools.governance.p1` for fixture setup."""

    def __init__(self, pubkey_raw32: bytes) -> None:
        self._raw32 = pubkey_raw32

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any
    ) -> None:
        gov_p1.verify_envelope(dict(envelope), domain_prefix, self._raw32)


def _sign_replay(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], ana: Mapping[str, Any],
    codec: StdlibParquetLandingCodec, verifier: P1SignatureVerifierPort,
) -> tuple[Any, ArtifactLocator, tuple[Any, ...]]:
    _, _, u_pairs = execute_analysis_replay_bundle(
        bundle_locator=ana["bundle_loc"], store=store, parquet_codec=codec,
        duckdb_engine=CliDuckDbBinaryAdapter(timeout_seconds=15),
        signature_verifier=verifier, require_signed_inputs=True,
    )
    signed_res = [sign_model(store, signer, res)[0] for res, _ in u_pairs]
    entries = tuple(CanonicalResultEntry.from_result(r) for r in signed_res)
    exec_obj, exec_loc = sign_model(
        store, signer,
        AnalysisExecution(ana["bundle_loc"], CanonicalResultSet.build(ana["bundle_loc"], entries)),
    )
    return exec_obj, exec_loc, tuple(signed_res)


def _sign_replay_and_report(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any],
    cat_state: Mapping[str, Any], ana: Mapping[str, Any],
) -> dict[str, Any]:
    codec = StdlibParquetLandingCodec()
    verifier = _FixtureP1Verifier(signer["raw32"])
    exec_obj, exec_loc, signed_res = _sign_replay(store, signer, ana, codec, verifier)
    att = (AttestedCertificationInput(CertificationInput(DerivedCertificationStatus.VERIFIED, "phase1_7b_base"), True),)
    cur_loc = cat_state["gm2"].curation_execution_locator
    common_kw: dict[str, Any] = {
        "report_id": "rep:pr5-01", "executed_at_utc": "2026-11-11T03:20:00Z",
        "bundle_locator": ana["bundle_loc"], "execution_locator": exec_loc,
        "evaluation_context": ana["eval_ctx"], "expected_resource_inventory_locator": ana["inv_loc"],
        "curation_execution_locator": cur_loc, "restatement_history_generation_locators": (),
        "attested_certification_inputs": att, "report_template_provenance_locator": ana["tmpl_loc"],
        "render_algorithm_identity": ana["render_alg"], "store": store, "parquet_codec": codec,
        "signature_verifier": verifier, "require_signed_inputs": True,
    }
    _, _, _, _, u_f = execute_certified_report(**common_kw)
    f_signed = [sign_model(store, signer, f) for f, _ in u_f]
    f_ints = tuple(f.integrity for f, _ in f_signed)
    f_locs = tuple(fl for _, fl in f_signed)
    _, _, u_c2, _, _ = execute_certified_report(**common_kw, finding_integrities=f_ints)
    cert_s, cert_loc = sign_model(store, signer, u_c2)
    u_r3, _, _, _, _ = execute_certified_report(**common_kw, finding_integrities=f_ints, certification_integrity=cert_s.integrity)
    _, rep_loc = sign_model(store, signer, u_r3)
    return {
        "exec_obj": exec_obj, "exec_loc": exec_loc, "results": signed_res,
        "cert_loc": cert_loc, "f_locs": f_locs, "rep_loc": rep_loc,
        "attested": att, "verifier": verifier,
    }


def _build_mcp_index_spec(
    cat_state: Mapping[str, Any], reg_loc: ArtifactLocator,
    ana: Mapping[str, Any], rep_info: Mapping[str, Any],
) -> dict[str, Any]:
    snap_loc = cat_state["snap2_loc"].to_dict()
    return {
        "active_dataset_snapshot_locator": snap_loc,
        "registry_snapshot_locator": reg_loc.to_dict(),
        "scope_inventory_locators": [
            {
                "tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary",
                "resource_scope_ref": "scope:campaigns-active",
                "inventory_locators": [ana["inv_loc"].to_dict()],
            }
        ],
        "findings_entries": [
            {
                "dataset_snapshot_locator": snap_loc,
                "tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary",
                "resource_scope_ref": "scope:campaigns-active",
                "analysis_execution_locator": rep_info["exec_loc"].to_dict(),
                "certification_record_locator": rep_info["cert_loc"].to_dict(),
                "finding_locators": [fl.to_dict() for fl in rep_info["f_locs"]],
                "eval_spec": rep_info["rep_loc"].to_dict(),
            }
        ],
        "summary_report_entries": [
            {
                "dataset_snapshot_locator": snap_loc,
                "tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary",
                "resource_scope_ref": "scope:campaigns-active",
                "cadence": "daily", "period_start_date": "2026-11-10",
                "period_end_date": "2026-11-10",
                "report_execution_locator": rep_info["rep_loc"].to_dict(),
            }
        ],
    }


def _build_single_surface_case(
    i: int, method: str, *, store: FilesystemCellObjectStore, signer: Mapping[str, Any],
    snap_loc: ArtifactLocator, handler: VerifiedStoreMcpReadHandler,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    del_s, del_loc = sign_model(store, signer, IbviAdsDelegationContext(
        "/ibvi-ads", "conductor:hermes", "front:pinna", "profile:pinna",
        "tenant:ibvi", "binding:meta-primary", "scope:campaigns-active", method,
        "sha256:" + ("8" * 64), "2026-11-11T02:55:00Z", "2026-11-11T04:00:00Z", f"nonce-pr5-{i}",
    ))
    mcp_ctx = project_delegation_envelope_to_mcp_context(del_s, locator=del_loc, require_signed=True)
    rt = McpRuntimeContext("2026-11-11T03:00:00Z", "2026-11-11T03:00:02Z", mcp_ctx)
    scope_d = {"tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "resource_scope_ref": "scope:campaigns-active"}
    if "performance" in method:
        p_raw: dict[str, Any] = {**scope_d, "date_range": {"start_date": "2026-11-08", "end_date": "2026-11-10"}}
    elif "findings" in method:
        p_raw = {**scope_d, "dataset_snapshot_locator": snap_loc.to_dict()}
    else:
        p_raw = {**scope_d, "dataset_snapshot_locator": snap_loc.to_dict(), "cadence": "daily", "period_start_date": "2026-11-10", "period_end_date": "2026-11-10"}
    wire = canonicalize_jcs({"jsonrpc": "2.0", "id": f"req-{i}", "method": method, "params": p_raw})
    expected = loads_strict_json(handle_mcp_request_bytes(wire, rt, handler=handler).wire_bytes)
    cid = f"case-{i:02d}"
    case_d = {
        "case_id": cid, "surface_id": method,
        "mcp_wire_request_b64": base64.b64encode(wire).decode("ascii"),
        "mcp_runtime_context": {"clock_lower_utc": "2026-11-11T03:00:00Z", "clock_upper_utc": "2026-11-11T03:00:02Z", "delegation_context_locator": del_loc.to_dict()},
        "legacy_input_payload": {"req_id": f"req-{i}"},
    }
    proj_d = {"surface_id": method, "mapping_contract_ref": f"mapping:{i}", "case_id": cid, "wire": expected}
    mcp_req = None if method != "smart_ads.queries.get_campaign_performance_v1" else {
        "request_id": f"mcp-{i}", "method": method, "params": p_raw,
        "clock_lower_utc": "2026-11-11T03:00:00Z", "clock_upper_utc": "2026-11-11T03:00:02Z",
        "delegation_context_locator": del_loc.to_dict(),
    }
    return case_d, proj_d, mcp_req


def _build_seam_cases_and_projections(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any],
    cat_state: Mapping[str, Any], reg_loc: ArtifactLocator,
    ana: Mapping[str, Any], rep_info: Mapping[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]], list[dict[str, Any]]]:
    snap_loc = cat_state["snap2_loc"]
    scope_key = ("tenant:ibvi", "binding:meta-primary", "scope:campaigns-active")
    idx = McpVerifiedReadIndex.build(
        snap_loc, reg_loc, {scope_key: (ana["inv_loc"],)},
        findings_entries=((snap_loc, *scope_key, rep_info["exec_loc"], rep_info["cert_loc"], rep_info["f_locs"], rep_info["rep_loc"]),),
        summary_report_entries=((snap_loc, *scope_key, "daily", "2026-11-10", "2026-11-10", rep_info["rep_loc"]),),
        store=store, parquet_codec=StdlibParquetLandingCodec(),
        signature_verifier=rep_info["verifier"], require_signed=True,
    )
    handler = VerifiedStoreMcpReadHandler(idx)
    cases_by_surface: dict[str, list[dict[str, Any]]] = {}
    legacy_projections: list[dict[str, Any]] = []
    mcp_requests: list[dict[str, Any]] = []
    for i, method in enumerate(ALLOWED_MCP_METHODS):
        case_d, proj_d, mcp_req = _build_single_surface_case(
            i, method, store=store, signer=signer, snap_loc=snap_loc, handler=handler
        )
        cases_by_surface[method] = [case_d]
        legacy_projections.append(proj_d)
        if mcp_req is not None:
            mcp_requests.append(mcp_req)
    return cases_by_surface, legacy_projections, mcp_requests


def seed_pr5_world(tmp_dir: Path) -> dict[str, Any]:
    """Seed a full PR 5 `FilesystemCellObjectStore` with Ed25519 signatures for all 5 CLI ops."""
    store_root = tmp_dir / "store"
    store = FilesystemCellObjectStore(store_root)
    signer = make_ed25519_signer(tmp_dir / "keys", store, issued_at_utc="2026-08-01T00:00:00Z")
    head_loc, manifest_loc = build_real_decomp_artifacts(store, signer)
    run_loc, _, _ = build_run_and_merge_artifacts(
        store, signer, release_sha="e" * 40, reviewed_sha="d" * 40
    )
    con_s, con_loc, rel_s, rel_loc, seam_bytes = build_legacy_seam_artifacts(
        store, signer, run_loc, head_loc, manifest_loc
    )
    can = build_canonical_chain(store, signer, run_loc)
    cons = build_consumer_artifacts(store, signer, run_loc)
    target = build_tripartite_target(store, rel_s=rel_s, rel_loc=rel_loc, con_loc=con_loc, can=can, cons=cons)
    prereqs, reg_loc, driver_loc, clock_loc = _build_prereqs_and_registry(store, signer, run_loc, signed=True)
    cat_state = _init_catalog_cuts(store, signer, run_loc, reg_loc, prereqs, driver_loc, clock_loc, signed=True)
    desc, qrows = default_duckdb_rows()
    db_bytes = fake_duckdb_sh_bytes(version="1.2.1", describe_rows=desc, query_rows=qrows)
    ana = _init_analytics_bundle(store, signer, cat_state, run_loc, reg_loc, db_bytes, "1.2.1", signed=True)
    rep_info = _sign_replay_and_report(store, signer, cat_state, ana)
    alg_p, alg_loc = put_git_prov(store, signer, "aiconnai/smart-ads", can["commit_sha"], "src/smart_ads/application/seam_parity.py", b"# seam")
    seam_alg = AlgorithmProvenanceIdentity("algorithm:seam-parity-v1", "1.0.0", alg_loc, alg_p.repository, alg_p.commit_sha, alg_p.path, alg_p.git_blob_oid, alg_p.file_content_sha256, "cpython-3.12", SeamParityRecord.SCHEMA)
    intel_p, intel_loc = put_git_prov(store, signer, "aiconnai/smart-ads", can["commit_sha"], "src/smart_ads/analytics/intelligence.py", b"# intel")
    intel_alg = AlgorithmProvenanceIdentity("algorithm:builtin-intel-v1", "1.0.0", intel_loc, intel_p.repository, intel_p.commit_sha, intel_p.path, intel_p.git_blob_oid, intel_p.file_content_sha256, "cpython-3.12", "smart_ads/finding/v1")
    mcp_index_spec = _build_mcp_index_spec(cat_state, reg_loc, ana, rep_info)
    cases, projections, mcp_reqs = _build_seam_cases_and_projections(store, signer, cat_state, reg_loc, ana, rep_info)
    return {
        "store_root": store_root, "store": store, "signer": signer,
        "head_loc": head_loc, "run_loc": run_loc, "rel_loc": rel_loc,
        "seam_bytes": seam_bytes, "can": can, "cons": cons, "target": target,
        "seam_alg": seam_alg, "intel_alg": intel_alg,
        "cat_state": cat_state, "ana": ana, "rep_info": rep_info,
        "mcp_index_spec": mcp_index_spec, "cases": cases,
        "projections": projections, "mcp_requests": mcp_reqs,
    }
