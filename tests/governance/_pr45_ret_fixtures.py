"""Hermetic signed retention-graph and proof seeders for PR 4 CLI tests."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from smart_ads.adapters.duckdb import CliDuckDbBinaryAdapter
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.analytics.certification import AttestedCertificationInput
from smart_ads.analytics.formulas import CertificationInput, DerivedCertificationStatus
from smart_ads.analytics.results import AnalysisExecution, CanonicalResultEntry, CanonicalResultSet
from smart_ads.application.duckdb_execution import execute_analysis_replay_bundle, execute_certified_report
from smart_ads.application.retention_service import (
    RetentionRootSetService, build_retention_root, compute_retention_reachability_graph, head_pinned_object_refs,
)
from smart_ads.contracts import ArtifactLocator, P1Integrity, jcs_sha256
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, RetentionReleaseTarget, RetentionRootAdmissionTarget,
    sort_artifact_locators, sort_cell_object_refs,
)
from smart_ads.contracts.retention import (
    RetentionReleaseProof, RetentionReleaseResult, RetentionRoot, RetentionRootAdmissionProof,
    RetentionRootAdmissionResult, RetentionRootSetCasReceipt, RetentionRootSetCasRequestProjection,
    RetentionRootSetHead, compute_root_locator_set_digest,
)
from tests.governance._pr45_fixtures import sign_and_store_envelope
from tests.governance._pr45_pr4_fixtures import store_model


def _sign_integrity(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], obj: Any
) -> tuple[Any, P1Integrity]:
    signed_d, _ = sign_and_store_envelope(
        store, obj.to_dict(), signer["priv_pem"],
        registry_locator=signer["reg_locator"], key_id=signer["key_id"],
    )
    parsed = type(obj).from_dict(signed_d, require_signed=True)
    return parsed, parsed.integrity


def _signed_report_for_retention(world: dict[str, Any]) -> ArtifactLocator:
    store, signer = world["store"], world["signer"]
    codec = StdlibParquetLandingCodec()
    _, _, u_res = execute_analysis_replay_bundle(
        bundle_locator=world["bundle_loc"], store=store, parquet_codec=codec,
        duckdb_engine=CliDuckDbBinaryAdapter(), require_signed_inputs=True,
    )
    s_res, _ = store_model(store, signer, u_res[0][0], signed=True)
    s_exec_pre, _ = store_model(store, signer, AnalysisExecution(world["bundle_loc"], CanonicalResultSet.build(world["bundle_loc"], (CanonicalResultEntry.from_result(s_res),))), signed=True)
    _, s_exec_loc, _ = execute_analysis_replay_bundle(
        bundle_locator=world["bundle_loc"], store=store, parquet_codec=codec,
        duckdb_engine=CliDuckDbBinaryAdapter(), result_integrities={"result:metrics": s_res.integrity},
        execution_integrity=s_exec_pre.integrity, require_signed_inputs=True,
    )
    attested = (AttestedCertificationInput(CertificationInput(DerivedCertificationStatus.VERIFIED, "phase1_7b_base"), True),)
    kw: dict[str, Any] = {
        "report_id": "report:ret-001", "executed_at_utc": "2026-11-11T03:20:00Z",
        "bundle_locator": world["bundle_loc"], "execution_locator": s_exec_loc,
        "evaluation_context": world["eval_ctx"], "expected_resource_inventory_locator": world["inv_loc"],
        "curation_execution_locator": world["gm2"].curation_execution_locator,
        "restatement_history_generation_locators": (), "attested_certification_inputs": attested,
        "report_template_provenance_locator": world["tmpl_loc"],
        "render_algorithm_identity": world["render_alg"], "store": store, "parquet_codec": codec,
    }
    _, _, _, _, u_f = execute_certified_report(**kw)
    f_ints = tuple(store_model(store, signer, f, signed=True)[0].integrity for f, _ in u_f)
    _, _, u_cert2, _, _ = execute_certified_report(**kw, finding_integrities=f_ints)
    c_int = store_model(store, signer, u_cert2, signed=True)[0].integrity
    u_rep3, _, _, _, _ = execute_certified_report(**kw, finding_integrities=f_ints, certification_integrity=c_int)
    r_int = store_model(store, signer, u_rep3, signed=True)[0].integrity
    _, rep_loc, _, _, _ = execute_certified_report(
        **kw, finding_integrities=f_ints, certification_integrity=c_int, report_integrity=r_int, require_signed_inputs=True,
    )
    return rep_loc


def _admit_integrities(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], auth_loc: ArtifactLocator,
    auth: AuthorizationReceipt, target: RetentionRootAdmissionTarget, next_roots: tuple[ArtifactLocator, ...], *, tag: str,
) -> dict[str, P1Integrity]:
    run_loc = auth.migration_run_context_locator
    resv, resv_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "reserved", None, "2026-11-11T03:31:00Z"))
    _, ind_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "in_doubt", "pre_mutation_conflict_or_drift", "2026-11-11T03:31:00Z"))
    _, amb_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "in_doubt", "ambiguous_external_effect", "2026-11-11T03:31:00Z"))
    nh, nh_i = _sign_integrity(store, signer, RetentionRootSetHead(f"head:{tag}", "cell:ibvi-primary", target.expected_root_set_head_epoch + 1, next_roots, target.expected_root_set_head_locator, "2026-11-11T03:32:00Z"))
    proj = RetentionRootSetCasRequestProjection("admit_roots", target.expected_root_set_head_epoch, target.expected_root_set_head_digest, target.admitted_root_locators, target.proposed_root_set_digest)
    cas, cas_i = _sign_integrity(store, signer, RetentionRootSetCasReceipt(f"cas:{tag}", "cell:ibvi-primary", "admit_roots", proj, target.expected_root_set_head_locator, target.expected_root_set_head_digest, target.expected_root_set_head_epoch, nh.locator(), nh.locator().content_digest, nh.head_epoch, "committed", f"lin:{tag}", "2026-11-11T03:32:00Z"))
    ares, ares_i = _sign_integrity(store, signer, RetentionRootAdmissionResult(run_loc, "cell:ibvi-primary", cas.locator(), cas.locator().content_digest, f"lin:{tag}", target.expected_root_set_head_locator, target.expected_root_set_head_digest, nh.locator(), nh.locator().content_digest, target.admitted_root_locators, target.admitted_object_refs, "admitted", "2026-11-11T03:32:00Z"))
    ex, ex_i = _sign_integrity(store, signer, ExecutionReceipt(f"exec:{tag}", run_loc, auth_loc, resv.locator(), auth.single_use_nonce, auth.action, auth.dag_slot, target, "succeeded", ares.locator(), "2026-11-11T03:32:00Z"))
    cn, cn_i = _sign_integrity(store, signer, AuthorizationConsumptionRecord(f"cons:{tag}", run_loc, auth_loc, auth_loc.content_digest, resv.locator(), ex.locator(), auth.single_use_nonce, auth.action, auth.dag_slot, "consumed", "2026-11-11T03:32:00Z"))
    ef, ef_i = _sign_integrity(store, signer, EffectProof(f"efp:{tag}", run_loc, auth.action, auth.dag_slot, auth_loc, resv.locator(), ex.locator(), cn.locator(), ares.locator(), "2026-11-11T03:33:00Z"))
    _, pf_i = _sign_integrity(store, signer, RetentionRootAdmissionProof(run_loc, "cell:ibvi-primary", ef.locator(), ares.locator(), cas.locator(), target.expected_root_set_head_locator, nh.locator(), target.admitted_root_locators, target.admitted_object_refs, target.before_reachability_graph_digest, target.after_reachability_graph_digest, "2026-11-11T03:33:00Z"))
    return {
        "reservation": resv_i, "in_doubt_reservation": ind_i, "ambiguous_in_doubt_reservation": amb_i, "new_head": nh_i, "cas_receipt": cas_i,
        "admission_result": ares_i, "execution": ex_i, "consumption": cn_i, "effect_proof": ef_i, "admission_proof": pf_i,
    }


def _release_integrities(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], auth_loc: ArtifactLocator,
    auth: AuthorizationReceipt, target: RetentionReleaseTarget, retained_objs: tuple[str, ...], *, tag: str,
) -> dict[str, P1Integrity]:
    run_loc = auth.migration_run_context_locator
    resv, resv_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "reserved", None, "2026-11-11T03:41:00Z"))
    _, ind_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "in_doubt", "pre_mutation_conflict_or_drift", "2026-11-11T03:41:00Z"))
    _, amb_i = _sign_integrity(store, signer, AuthorizationReservationRecord(f"resv:{tag}", run_loc, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, target, "in_doubt", "ambiguous_external_effect", "2026-11-11T03:41:00Z"))
    nh, nh_i = _sign_integrity(store, signer, RetentionRootSetHead(f"head:{tag}", "cell:ibvi-primary", target.expected_root_set_head_epoch + 1, target.retained_root_locators, target.expected_root_set_head_locator, "2026-11-11T03:42:00Z"))
    proj = RetentionRootSetCasRequestProjection("release_roots", target.expected_root_set_head_epoch, target.expected_root_set_head_digest, target.released_root_locators, target.proposed_root_set_digest)
    cas, cas_i = _sign_integrity(store, signer, RetentionRootSetCasReceipt(f"cas:{tag}", "cell:ibvi-primary", "release_roots", proj, target.expected_root_set_head_locator, target.expected_root_set_head_digest, target.expected_root_set_head_epoch, nh.locator(), nh.locator().content_digest, nh.head_epoch, "committed", f"lin:{tag}", "2026-11-11T03:42:00Z"))
    rres, rres_i = _sign_integrity(store, signer, RetentionReleaseResult(run_loc, "cell:ibvi-primary", cas.locator(), cas.locator().content_digest, f"lin:{tag}", target.expected_root_set_head_locator, target.expected_root_set_head_digest, nh.locator(), nh.locator().content_digest, target.released_root_locators, target.released_object_refs, "logically_unpinned", "2026-11-11T03:42:00Z"))
    ex, ex_i = _sign_integrity(store, signer, ExecutionReceipt(f"exec:{tag}", run_loc, auth_loc, resv.locator(), auth.single_use_nonce, auth.action, auth.dag_slot, target, "succeeded", rres.locator(), "2026-11-11T03:42:00Z"))
    cn, cn_i = _sign_integrity(store, signer, AuthorizationConsumptionRecord(f"cons:{tag}", run_loc, auth_loc, auth_loc.content_digest, resv.locator(), ex.locator(), auth.single_use_nonce, auth.action, auth.dag_slot, "consumed", "2026-11-11T03:42:00Z"))
    ef, ef_i = _sign_integrity(store, signer, EffectProof(f"efp:{tag}", run_loc, auth.action, auth.dag_slot, auth_loc, resv.locator(), ex.locator(), cn.locator(), rres.locator(), "2026-11-11T03:43:00Z"))
    _, pf_i = _sign_integrity(store, signer, RetentionReleaseProof(run_loc, "cell:ibvi-primary", ef.locator(), rres.locator(), cas.locator(), target.expected_root_set_head_locator, nh.locator(), target.released_root_locators, target.retained_root_locators, target.released_object_refs, retained_objs, target.before_reachability_graph_digest, target.after_reachability_graph_digest, True, "2026-11-11T03:43:00Z"))
    return {
        "reservation": resv_i, "in_doubt_reservation": ind_i, "ambiguous_in_doubt_reservation": amb_i, "new_head": nh_i, "cas_receipt": cas_i,
        "release_result": rres_i, "execution": ex_i, "consumption": cn_i, "effect_proof": ef_i, "release_proof": pf_i,
    }


def _admit_signed_root(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], svc: RetentionRootSetService,
    run_loc: ArtifactLocator, root_locs: tuple[ArtifactLocator, ...], *, tag: str,
) -> ArtifactLocator:
    codec = StdlibParquetLandingCodec()
    h_loc, head = svc.current_head()
    _, b_dig = head_pinned_object_refs(head, store=store, parquet_codec=codec)
    adm_cl = compute_retention_reachability_graph(root_locs, store=store, parquet_codec=codec)
    proposed = sort_artifact_locators((*head.live_root_locators, *root_locs), expected_type=RetentionRoot.SCHEMA)
    after_cl = compute_retention_reachability_graph(proposed, store=store, parquet_codec=codec)
    target = RetentionRootAdmissionTarget(
        run_loc, "cell:ibvi-primary", h_loc, head.head_epoch, h_loc.content_digest,
        root_locs, adm_cl.reachable_object_refs, b_dig, after_cl.reachability_graph_digest,
        compute_root_locator_set_digest(proposed, allow_empty=False),
    )
    auth, auth_loc = store_model(store, signer, AuthorizationReceipt(f"auth:{tag}", run_loc, "retention_root_admission", "retention_root_admission_effect_proof", target, jcs_sha256(target.to_dict()), (), "principal:ret-01", "2026-11-11T03:30:00Z", "2026-11-11T04:30:00Z", f"nonce-{tag}"), signed=True)
    ints = _admit_integrities(store, signer, auth_loc, auth, target, proposed, tag=tag)
    _, pf_loc = svc.admit_roots(
        authorization_locator=auth_loc, reservation_id=f"resv:{tag}", reserved_at_utc="2026-11-11T03:31:00Z",
        cas_receipt_id=f"cas:{tag}", cas_linearization_id=f"lin:{tag}", committed_at_utc="2026-11-11T03:32:00Z",
        new_head_id=f"head:{tag}", execution_id=f"exec:{tag}", consumption_id=f"cons:{tag}",
        effect_proof_id=f"efp:{tag}", verified_at_utc="2026-11-11T03:33:00Z", integrities=ints,
    )
    return pf_loc


def _release_signed_root(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], svc: RetentionRootSetService,
    run_loc: ArtifactLocator, rel_locs: tuple[ArtifactLocator, ...], *, tag: str,
) -> ArtifactLocator:
    codec = StdlibParquetLandingCodec()
    h_loc, head = svc.current_head()
    b_objs, b_dig = head_pinned_object_refs(head, store=store, parquet_codec=codec)
    retained = sort_artifact_locators([r for r in head.live_root_locators if r not in set(rel_locs)], expected_type=RetentionRoot.SCHEMA, allow_empty=True)
    after_cl = compute_retention_reachability_graph(retained, store=store, parquet_codec=codec)
    rel_refs = sort_cell_object_refs(b_objs - set(after_cl.reachable_object_refs), allow_empty=True)
    ret_refs = sort_cell_object_refs(after_cl.reachable_object_refs, allow_empty=True)
    target = RetentionReleaseTarget(
        run_loc, "cell:ibvi-primary", h_loc, head.head_epoch, h_loc.content_digest,
        rel_locs, retained, rel_refs, b_dig, after_cl.reachability_graph_digest,
        compute_root_locator_set_digest(retained, allow_empty=True),
    )
    auth, auth_loc = store_model(store, signer, AuthorizationReceipt(f"auth:{tag}", run_loc, "retention_release", "retention_release_effect_proof", target, jcs_sha256(target.to_dict()), (), "principal:ret-01", "2026-11-11T03:40:00Z", "2026-11-11T04:40:00Z", f"nonce-{tag}"), signed=True)
    ints = _release_integrities(store, signer, auth_loc, auth, target, ret_refs, tag=tag)
    _, pf_loc = svc.release_roots(
        authorization_locator=auth_loc, reservation_id=f"resv:{tag}", reserved_at_utc="2026-11-11T03:41:00Z",
        cas_receipt_id=f"cas:{tag}", cas_linearization_id=f"lin:{tag}", committed_at_utc="2026-11-11T03:42:00Z",
        new_head_id=f"head:{tag}", execution_id=f"exec:{tag}", consumption_id=f"cons:{tag}",
        effect_proof_id=f"efp:{tag}", verified_at_utc="2026-11-11T03:43:00Z", integrities=ints,
    )
    return pf_loc


def seed_retention_world(world: dict[str, Any]) -> dict[str, Any]:
    """Build signed `ReportExecution`, `RetentionRoot`, `RetentionRootSetHead`, and admission/release proofs."""
    store, signer, run_loc = world["store"], world["signer"], world["run_loc"]
    rep_loc = _signed_report_for_retention(world)
    codec = StdlibParquetLandingCodec()
    uint = P1Integrity(signer["key_id"], signer["reg_locator"])
    u_r1, _ = build_retention_root(root_id="root:r1", cell_ref="cell:ibvi-primary", migration_run_context_locator=run_loc, target_artifact_locator=world["snap1_loc"], created_at_utc="2026-11-11T03:25:00Z", store=store, parquet_codec=codec, integrity=uint)
    root1, root1_loc = store_model(store, signer, u_r1, signed=True)
    u_r2, _ = build_retention_root(root_id="root:r2", cell_ref="cell:ibvi-primary", migration_run_context_locator=run_loc, target_artifact_locator=rep_loc, created_at_utc="2026-11-11T03:26:00Z", store=store, parquet_codec=codec, integrity=uint)
    root2, root2_loc = store_model(store, signer, u_r2, signed=True)
    _, head0_loc = store_model(store, signer, RetentionRootSetHead("head:0", "cell:ibvi-primary", 0, (), None, "2026-11-11T03:24:00Z"), signed=True)
    svc = RetentionRootSetService(store, head0_loc, parquet_codec=codec, require_signed=True)
    adm1_loc = _admit_signed_root(store, signer, svc, run_loc, (root1_loc,), tag="adm1")
    adm2_loc = _admit_signed_root(store, signer, svc, run_loc, (root2_loc,), tag="adm2")
    rel_loc = _release_signed_root(store, signer, svc, run_loc, (root2_loc,), tag="rel1")
    head_loc, head = svc.current_head()
    return {
        "rep_loc": rep_loc, "root1": root1, "root1_loc": root1_loc, "root2": root2, "root2_loc": root2_loc,
        "head": head, "head_loc": head_loc, "adm1_loc": adm1_loc, "adm2_loc": adm2_loc, "rel_loc": rel_loc,
    }
