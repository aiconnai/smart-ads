"""Signed Subprojeto 17 legacy retirement & migration-completion worlds stored in `FilesystemCellObjectStore`."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.legacy_surface_verification import S17_RETIREMENT_ROLE_KEYS
from smart_ads.application.stabilization_verification import (
    S16_COMPLETION_RETENTION_ROLE_KEYS, S16_INCIDENT_EXEMPTION_ROLE_KEYS, S16_STABILIZATION_ROLE_KEYS,
)
from smart_ads.contracts import ArtifactLocator, StabilizationPeriodCompletionRecord, compute_stabilization_coverage_end_utc
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof,
    ExecutionReceipt, sort_artifact_locators,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.legacy_deployment import (
    PERMITTED_SOURCE_ARTIFACT_TYPES, LegacyDeploymentReadback, LegacyDeploymentStateSnapshot,
    LegacySurfaceEnumerationContract, compute_deployment_source_set_digest,
)
from smart_ads.contracts.legacy_inventory import (
    PLANE_PRESERVE_WRITE, PLANE_RETIRE_READ, PRESERVED_WRITE_CLASSES, LegacyReadEndpointInventory,
    compute_legacy_read_write_disjointness_digest, compute_legacy_static_source_set_digest,
    compute_preserved_write_id_set_digest, compute_retired_read_id_set_digest,
)
from smart_ads.contracts.migration_completion import MigrationCompletionRecord
from smart_ads.contracts.retirement import (
    RETIREMENT_ACTION, RETIREMENT_BUCKET_COUNT, RETIREMENT_DAG_SLOT, RETIREMENT_REQUIRED_GAP_COUNT,
    RetirementExecutionResult, RetirementHourBucket, RetirementTarget, RetirementVerificationRecord,
    compute_retirement_bucket_window, compute_retirement_coverage_end_utc,
)
from tests.governance import _s14_cli_fixtures as s14, _s15_pass_upstream as up, _s15_pass_world as s15w, _s16_cli_fixtures as fx16
from tests.governance._pr45_fixtures import make_ed25519_keypair
from tests.unit._s16_readiness_fixtures import (
    S16_ROLE_ACTIONS, make_completion_retention_head, s16_identity_pins, s16_inc_pins, s16_nested_pins,
    s16_ret_pins, seed_s15_cutover_world,
)

Key, write_json, copy_store, tamper_object = fx16.Key, fx16.write_json, fx16.copy_store, fx16.tamper_object
dummy_env, put_key_state_chain, iso_us = fx16.dummy_env, fx16.put_key_state_chain, fx16.iso_us

RETIREMENT_CLI_COMMANDS: tuple[str, ...] = (
    "verify-legacy-surface-enumeration-contract",
    "verify-legacy-deployment-state-snapshot",
    "verify-legacy-deployment-readback",
    "verify-legacy-read-endpoint-inventory",
    "verify-retirement-effect",
    "verify-retirement-hour-bucket",
    "verify-retirement-verification-record",
    "verify-migration-completion-record",
)
CLI_COMMANDS = RETIREMENT_CLI_COMMANDS

VERIFIED: dict[str, tuple[str, ...]] = {
    "verify-legacy-surface-enumeration-contract": ("legacy_surface_enumeration_contract",),
    "verify-legacy-deployment-state-snapshot": ("legacy_deployment_state_snapshot",),
    "verify-legacy-deployment-readback": ("legacy_deployment_readback",),
    "verify-legacy-read-endpoint-inventory": ("legacy_read_endpoint_inventory",),
    "verify-retirement-effect": ("retirement_effect", "retirement_execution_result"),
    "verify-retirement-hour-bucket": ("retirement_hour_bucket",),
    "verify-retirement-verification-record": ("retirement_verification_record",),
    "verify-migration-completion-record": ("migration_completion_record",),
}

HEAD_PARAM: dict[str, tuple[str, str]] = {
    "verify-legacy-surface-enumeration-contract": ("contract_locator", "legacy_surface_policy_owner"),
    "verify-legacy-deployment-state-snapshot": ("snapshot_locator", "legacy_deployment_control_plane"),
    "verify-legacy-deployment-readback": ("readback_locator", "legacy_deployment_surface_verifier"),
    "verify-legacy-read-endpoint-inventory": ("inventory_locator", "legacy_surface_verifier"),
    "verify-retirement-effect": ("effect_proof_locator", "readiness_builder"),
    "verify-retirement-hour-bucket": ("bucket_locator", "monitoring_verifier"),
    "verify-retirement-verification-record": ("record_locator", "retirement_verifier"),
    "verify-migration-completion-record": ("record_locator", "completion_authority"),
}

CMD_LOC_KEY: dict[str, str] = {
    "verify-legacy-surface-enumeration-contract": "contract",
    "verify-legacy-deployment-state-snapshot": "snap",
    "verify-legacy-deployment-readback": "rb_init",
    "verify-legacy-read-endpoint-inventory": "inv",
    "verify-retirement-effect": "ret_proof",
    "verify-retirement-hour-bucket": "ret_bucket_0",
    "verify-retirement-verification-record": "ret_rec",
    "verify-migration-completion-record": "mig_comp",
}

SIGNER_NAMES: tuple[str, ...] = tuple(dict.fromkeys((*fx16.SIGNER_NAMES, *S17_RETIREMENT_ROLE_KEYS)))
T_STAB_END_US = fx16.T_CUT_US + 336 * 3_600_000_000
T_S17_US = T_STAB_END_US + 60_000_000
SHA_C, SHA_D = fx16.SHA_C, "sha256:" + "d" * 64
_SEC = 1_000_000
# Strictly increasing S17 chronology after the snapshot (T_S17_US): inventory readback +10s, inventory +20s,
# then the target (authorization-boundary) readback, authorization, reservation, reservation-boundary readback,
# pre-effect boundary readback, effective retirement, result completion, execution, consumption, effect proof.
T_RB_INIT_US, T_INV_US = T_S17_US + 10 * _SEC, T_S17_US + 20 * _SEC
T_RB_TARGET_US, T_AUTH_US, T_RESV_US, T_RB_RESV_US, T_RB_PRE_US = (T_S17_US + off * _SEC for off in (180, 190, 200, 210, 220))
T_EFF_US, T_RES_DONE_US, T_EXEC_US, T_CONS_US, T_PROOF_US = (T_S17_US + off * _SEC for off in (240, 300, 360, 420, 480))
_SA = "smart_ads/"


def make_keys(tmp: Path) -> dict[str, Key]:
    return {name: Key(*make_ed25519_keypair(tmp, name)) for name in SIGNER_NAMES}


def s17_action_overrides(
    extra: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
) -> dict[str, tuple[tuple[str, str], ...]]:
    """Build S17 least-privilege grants for the 8 S17 roles plus extended S16/effect roles."""
    grants: dict[str, tuple[tuple[str, str], ...]] = {
        "legacy_deployment_control_plane": ((_SA + "legacy_deployment_state_snapshot/v1", "sign"),),
        "legacy_surface_policy_owner": ((_SA + "legacy_surface_enumeration_contract/v1", "sign"),),
        "legacy_deployment_surface_verifier": ((_SA + "legacy_deployment_readback/v1", "sign"),),
        "legacy_surface_verifier": ((_SA + "legacy_read_endpoint_inventory/v1", "sign"),),
        "retirement_authorizer": ((_SA + "authorization_receipt/v1", RETIREMENT_ACTION),),
        "retirement_executor": ((_SA + "execution_receipt/v1", RETIREMENT_ACTION), (_SA + "retirement_execution_result/v1", "sign")),
        "retirement_verifier": ((_SA + "retirement_verification_record/v1", "sign"),),
        "completion_authority": ((_SA + "migration_completion_record/v1", "sign"),),
        "monitoring_verifier": (*S16_ROLE_ACTIONS["monitoring_verifier"], (_SA + "retirement_hour_bucket/v1", "sign")),
        "reservation_service": (*S16_ROLE_ACTIONS["reservation_service"], (_SA + "authorization_reservation_record/v1", RETIREMENT_ACTION)),
        "consumption_ledger": (*S16_ROLE_ACTIONS["consumption_ledger"], (_SA + "authorization_consumption_record/v1", RETIREMENT_ACTION)),
        "readiness_builder": (*S16_ROLE_ACTIONS["readiness_builder"], (_SA + "effect_proof/v1", RETIREMENT_ACTION)),
    }
    if extra:
        grants.update(extra)
    return grants


def _seed_s16_stabilization(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any]
) -> tuple[ArtifactLocator, ArtifactLocator]:
    bclks = [fx16._make_clk(store, keys, reg, f"s16-bclk-{i}", fx16.T_CUT_US + i * 3_600_000_000) for i in range(337)]
    buckets = [fx16._put_bucket(store, keys, reg, s15, (bclks[i], bclks[i + 1]), i) for i in range(336)]
    end = compute_stabilization_coverage_end_utc(fx16.CUTOVER_TS)
    comp_loc = fx16._sign_put(store, keys, reg, {
        "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-s17",
        "migration_run_context_locator": s15["run"].to_dict(), "cutover_effect_proof_locator": s15["cut_proof"].to_dict(),
        "cutover_execution_result_locator": s15["cut"].to_dict(), "cutover_execution_result_digest": s15["cut"].content_digest,
        "tripartite_cutover_digest": s15["tri_digest"], "consumer_feature_flag_contract_locator": s15["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": s15["del"].to_dict(), "flag_key": s15["flag_key"],
        "routing_target": s15["routing_target"], "effective_cutover_at_utc": fx16.CUTOVER_TS,
        "coverage_start_at_utc": fx16.CUTOVER_TS, "coverage_end_at_utc": end,
        "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0,
        "completed_at_utc": end, "clock_attestation_locator": bclks[336].to_dict(),
    }, "stabilization_verifier")
    ret_head, _ = make_completion_retention_head(
        store, lambda d, r: fx16._sign_put(store, keys, reg, d, r), keys, reg,
        run_loc=s15["run"], comp_loc=comp_loc, issued_at_utc=end,
    )
    return comp_loc, ret_head


def _resolve_wheel_prov_and_seam(
    store: FilesystemCellObjectStore, s15: Mapping[str, Any]
) -> tuple[ArtifactLocator, str, ArtifactLocator, dict[str, Any]]:
    seam_rel = store.get_json_artifact(s15["release"])
    seam_contract_loc = ArtifactLocator.from_dict(seam_rel["seam_contract_locator"])
    man_doc = store.get_json_artifact(s15["manifest"])
    gov1_loc = next(ArtifactLocator.from_dict(s["locator"]) for s in man_doc["prerequisite_locators"] if s["slot"] == "gov1_convergence")
    bound_loc = ArtifactLocator.from_dict(store.get_json_artifact(gov1_loc)["wheel_boundary_report_locator"])
    wheel_prov_loc = ArtifactLocator.from_dict(store.get_json_artifact(bound_loc)["wheel_build_provenance_locator"])
    capture_sha = str(store.get_json_artifact(wheel_prov_loc)["source_commit_sha"])
    return wheel_prov_loc, capture_sha, seam_contract_loc, seam_rel["protected_release_identity"]


def _put_git_prov(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    repo: str, commit_sha: str, path: str, raw: bytes,
) -> ArtifactLocator:
    prov = GitArtifactProvenance(
        repo, commit_sha, path, compute_git_blob_oid(raw),
        "sha256:" + hashlib.sha256(raw).hexdigest(), "2026-11-11T02:58:00Z",
    )
    return fx16._sign_put(store, keys, reg, prov.to_dict(), "git_provenance_verifier")


def _build_operations(
    s15: Mapping[str, Any],
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...], tuple[str, ...], tuple[str, ...]]:
    eff, cls, retired, preserved = [], [], [], []
    for idx in (1, 2):
        op_id = f"op:read:{idx:02d}"
        retired.append(op_id)
        base = {
            "operation_id": op_id, "kind": "http_endpoint", "protocol": "http", "method": "GET",
            "normalized_path_or_selector": f"/legacy/read/{idx:02d}", "resolved_source_refs": [s15["ff"].to_dict()],
        }
        eff.append({**base, "effective_deployment_state": "active"})
        cls.append({**base, "plane": PLANE_RETIRE_READ, "preserved_class": None, "inactive_evidence_locator": None})
    for idx, pcls in enumerate(PRESERVED_WRITE_CLASSES, start=1):
        op_id = f"op:write:{idx:02d}"
        preserved.append(op_id)
        base = {
            "operation_id": op_id, "kind": "http_endpoint", "protocol": "http", "method": "POST",
            "normalized_path_or_selector": f"/legacy/write/{idx:02d}", "resolved_source_refs": [s15["del"].to_dict()],
        }
        eff.append({**base, "effective_deployment_state": "active"})
        cls.append({**base, "plane": PLANE_PRESERVE_WRITE, "preserved_class": pcls, "inactive_evidence_locator": None})
    return tuple(eff), tuple(cls), tuple(retired), tuple(preserved)


def _seed_surface_artifacts(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], swaps: Mapping[str, str], contract_issued_us: int | None = None,
    prov_reg: ArtifactLocator | None = None,
) -> dict[str, Any]:
    wheel_prov_loc, capture_sha, seam_con_loc, rel_id = _resolve_wheel_prov_and_seam(store, s15)
    c_issued_us = T_STAB_END_US - 3_600_000_000 if contract_issued_us is None else contract_issued_us
    cap_git = _put_git_prov(store, keys, prov_reg or reg, "aiconnai/smart-ads", capture_sha, "tools/governance/capture_surface.py", b"# capture\n")
    stat_git = _put_git_prov(store, keys, prov_reg or reg, rel_id["repository"], rel_id["commit_sha"], "legacy/read_routes.py", b"# legacy\n")
    contract_loc = fx16._sign_put(store, keys, reg, {
        "$schema": LegacySurfaceEnumerationContract.SCHEMA, "enumeration_contract_id": "enum-contract-s17-01",
        "root_selectors": ["root:consumer-flag", "root:seam-contract"], "traversal_algorithm_id": "alg:legacy-surface-traverse-v1",
        "traversal_algorithm_digest": SHA_C, "normalization_algorithm_id": "alg:legacy-surface-norm-v1",
        "normalization_algorithm_digest": SHA_C, "operation_id_derivation_id": "alg:legacy-op-id-v1",
        "operation_id_derivation_digest": SHA_C, "completeness_check_ids": ["chk:all-routes", "chk:disjoint-planes"],
        "permitted_source_artifact_types": list(PERMITTED_SOURCE_ARTIFACT_TYPES),
        "issued_at_utc": iso_us(c_issued_us), "valid_until_utc": iso_us(T_S17_US + 300 * 3_600_000_000),
    }, swaps.get("verify-legacy-surface-enumeration-contract", "legacy_surface_policy_owner"))
    snap_roots = sort_artifact_locators((s15["ff"], s15["dep_res"], stat_git, s15["del"], seam_con_loc), field_name="snap_roots")
    snap_loc = fx16._sign_put(store, keys, reg, {
        "$schema": LegacyDeploymentStateSnapshot.SCHEMA, "snapshot_id": "snap-s17-01",
        "migration_run_context_locator": s15["run"].to_dict(), "environment_ref": "env:prod", "cell_ref": "cell:ibvi-primary",
        "captured_at_utc": iso_us(T_S17_US), "clock_attestation_locator": fx16._make_clk(store, keys, reg, "s17-snap", T_S17_US).to_dict(),
        "deployed_release_identity": rel_id, "runtime_binary_digest": SHA_C, "effective_configuration_digest": SHA_D,
        "routing_digest": SHA_C, "service_graph_digest": SHA_C,
        "configured_source_root_locators": [x.to_dict() for x in snap_roots], "linearization_id": "lin:s17-snap-01",
    }, swaps.get("verify-legacy-deployment-state-snapshot", "legacy_deployment_control_plane"))
    dep_sources = sort_artifact_locators((*snap_roots, snap_loc), field_name="dep_sources")
    return {
        "wheel_prov_loc": wheel_prov_loc, "cap_git": cap_git, "stat_git": stat_git, "rel_id": rel_id,
        "contract_loc": contract_loc, "snap_loc": snap_loc, "dep_sources": dep_sources,
        "dep_set_digest": compute_deployment_source_set_digest(dep_sources),
    }


def _put_readback(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], surf: Mapping[str, Any], eff_ops: tuple[dict[str, Any], ...],
    ts_us: int, tag: str, *, signer: str = "legacy_deployment_surface_verifier",
) -> ArtifactLocator:
    clk = fx16._make_clk(store, keys, reg, f"s17-rb-{tag}", ts_us)
    return fx16._sign_put(store, keys, reg, {
        "$schema": LegacyDeploymentReadback.SCHEMA, "migration_run_context_locator": s15["run"].to_dict(),
        "legacy_seam_release_locator": s15["release"].to_dict(), "legacy_seam_release_digest": s15["release"].content_digest,
        "captured_at_utc": iso_us(ts_us), "clock_attestation_locator": clk.to_dict(), "environment_ref": "env:prod",
        "cell_ref": "cell:ibvi-primary", "deployed_release_identity": surf["rel_id"], "runtime_binary_digest": SHA_C,
        "legacy_deployment_state_snapshot_locator": surf["snap_loc"].to_dict(),
        "legacy_surface_enumeration_contract_locator": surf["contract_loc"].to_dict(),
        "capture_tool_git_artifact_provenance_locator": surf["cap_git"].to_dict(),
        "capture_tool_wheel_build_provenance_locator": surf["wheel_prov_loc"].to_dict(),
        "capture_method_version": "s17-capture-v1", "capture_algorithm_digest": SHA_C,
        "deployment_source_locators": [x.to_dict() for x in surf["dep_sources"]],
        "deployment_source_set_digest": surf["dep_set_digest"], "effective_operations": list(eff_ops),
    }, signer)


def _put_readbacks(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], surf: Mapping[str, Any], eff_ops: tuple[dict[str, Any], ...], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    """Four distinct, self-consistent readbacks sharing the inventory readback's deployment and capture tooling."""
    init_signer = swaps.get("verify-legacy-deployment-readback", "legacy_deployment_surface_verifier")
    plan = (("rb_init", T_RB_INIT_US, init_signer), ("rb_target", T_RB_TARGET_US, "legacy_deployment_surface_verifier"),
            ("rb_resv", T_RB_RESV_US, "legacy_deployment_surface_verifier"), ("rb_pre", T_RB_PRE_US, "legacy_deployment_surface_verifier"))
    return {name: _put_readback(store, keys, reg, s15, surf, eff_ops, ts, name, signer=sg) for name, ts, sg in plan}


def _put_inventory(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], surf: Mapping[str, Any], rb_init: ArtifactLocator,
    cls_ops: tuple[dict[str, Any], ...], retired_ids: tuple[str, ...], preserved_ids: tuple[str, ...],
    swaps: Mapping[str, str],
) -> ArtifactLocator:
    t_inv_us = T_INV_US
    stat_git = surf["stat_git"]
    return fx16._sign_put(store, keys, reg, {
        "$schema": LegacyReadEndpointInventory.SCHEMA, "inventory_id": "inv-s17-01",
        "migration_run_context_locator": s15["run"].to_dict(),
        "legacy_deployment_readback_locator": rb_init.to_dict(), "legacy_deployment_readback_digest": rb_init.content_digest,
        "legacy_seam_release_locator": s15["release"].to_dict(), "legacy_seam_release_digest": s15["release"].content_digest,
        "release_commit_sha": surf["rel_id"]["commit_sha"], "static_git_source_locators": [stat_git.to_dict()],
        "static_git_source_set_digest": compute_legacy_static_source_set_digest((stat_git,)),
        "classified_operations": list(cls_ops), "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(retired_ids),
        "preserved_write_operation_ids_digest": compute_preserved_write_id_set_digest(preserved_ids),
        "inventory_disjointness_digest": compute_legacy_read_write_disjointness_digest(retired_ids, preserved_ids),
        "finalized_at_utc": iso_us(t_inv_us), "clock_attestation_locator": fx16._make_clk(store, keys, reg, "s17-inv", t_inv_us).to_dict(),
    }, swaps.get("verify-legacy-read-endpoint-inventory", "legacy_surface_verifier"))


def _seed_retirement_effect(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], comp_loc: ArtifactLocator, ret_head_loc: ArtifactLocator,
    inv_loc: ArtifactLocator, rbs: Mapping[str, ArtifactLocator],
    retired_ids: tuple[str, ...], swaps: Mapping[str, str],
) -> dict[str, Any]:
    rb_target, rb_resv, rb_pre = rbs["rb_target"], rbs["rb_resv"], rbs["rb_pre"]
    subj = RetirementTarget(
        "retirement_target", s15["run"], comp_loc, inv_loc, inv_loc.content_digest,
        rb_target, rb_target.content_digest, SHA_D, "tenant:ibvi", "binding:meta-primary", "resource:legacy-read-gw",
    ).to_dict()
    preds = sort_artifact_locators((ret_head_loc, comp_loc, inv_loc, rb_target), field_name="ret_preds")
    base = {"migration_run_context_locator": s15["run"].to_dict(), "action": RETIREMENT_ACTION, "dag_slot": RETIREMENT_DAG_SLOT}
    nonce = "nonce-ret-s17-01"
    auth = fx16._sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:ret-01", "subject": subj,
        "parameters_digest": SHA_C, "predecessor_locators": [p.to_dict() for p in preds],
        "approving_principal_ref": "principal:ret-01", "single_use_nonce": nonce,
        "issued_at_utc": iso_us(T_AUTH_US, secs=True), "valid_until_utc": iso_us(T_AUTH_US + 3_600_000_000, secs=True),
    }, "retirement_authorizer")
    resv = fx16._sign_put(store, keys, reg, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, "reservation_id": "resv:ret-01",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "single_use_nonce": nonce, "subject": subj, "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": iso_us(T_RESV_US, secs=True),
    }, "reservation_service")
    ret_res = fx16._sign_put(store, keys, reg, {
        "$schema": RetirementExecutionResult.SCHEMA, "retirement_result_id": "ret-res-s17-01",
        "migration_run_context_locator": s15["run"].to_dict(), "legacy_read_endpoint_inventory_locator": inv_loc.to_dict(),
        "legacy_read_endpoint_inventory_digest": inv_loc.content_digest, "decommission_configuration_digest": SHA_D,
        "tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "target_resource_ref": "resource:legacy-read-gw",
        "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(retired_ids),
        "actual_changed_operation_ids": list(retired_ids), "changed_preserved_operation_ids": [],
        "reservation_boundary_readback_locator": rb_resv.to_dict(), "reservation_boundary_readback_digest": rb_resv.content_digest,
        "pre_effect_boundary_readback_locator": rb_pre.to_dict(), "pre_effect_boundary_readback_digest": rb_pre.content_digest,
        "effective_retirement_at_utc": iso_us(T_EFF_US), "completed_at_utc": iso_us(T_RES_DONE_US),
        "clock_attestation_locator": fx16._make_clk(store, keys, reg, "s17-ret-res", T_RES_DONE_US).to_dict(),
        "write_plane_and_ibvi_ads_preserved": True,
    }, "retirement_executor")
    return _finish_retirement_effect(store, keys, reg, base, subj, (nonce, auth, resv, ret_res), swaps)


def _finish_retirement_effect(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    base: Mapping[str, Any], subj: Mapping[str, Any], refs: tuple[str, ArtifactLocator, ArtifactLocator, ArtifactLocator],
    swaps: Mapping[str, str],
) -> dict[str, Any]:
    nonce, auth, resv, ret_res = refs
    exe = fx16._sign_put(store, keys, reg, {
        "$schema": ExecutionReceipt.SCHEMA, **base, "execution_id": "exec:ret-01", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "single_use_nonce": nonce, "subject": subj, "execution_status": "succeeded",
        "action_result_locator": ret_res.to_dict(), "executed_at_utc": iso_us(T_EXEC_US, secs=True),
    }, "retirement_executor")
    cons = fx16._sign_put(store, keys, reg, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:ret-01",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": nonce,
        "consumption_status": "consumed", "consumed_at_utc": iso_us(T_CONS_US, secs=True),
    }, "consumption_ledger")
    ret_proof = fx16._sign_put(store, keys, reg, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:ret-01",
        "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
        "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": ret_res.to_dict(), "verified_at_utc": iso_us(T_PROOF_US, secs=True),
    }, swaps.get("verify-retirement-effect", "readiness_builder"))
    return {"t_eff_us": T_EFF_US, "t_eff_str": iso_us(T_EFF_US), "auth": auth, "resv": resv, "exe": exe, "cons": cons, "ret_res": ret_res, "ret_proof": ret_proof}


def _seed_retirement_buckets_and_records(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], comp_loc: ArtifactLocator, ret_head_loc: ArtifactLocator,
    inv_loc: ArtifactLocator, eff: Mapping[str, Any], retired_ids: tuple[str, ...], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    t_eff_us, t_eff_str = eff["t_eff_us"], eff["t_eff_str"]
    b_clks = [fx16._make_clk(store, keys, reg, f"s17-bc-{i}", t_eff_us + i * 3_600_000_000) for i in range(RETIREMENT_BUCKET_COUNT + 1)]
    hb2_clks = [fx16._make_clk(store, keys, reg, f"s17-hb-{i}", t_eff_us + i * 3_600_000_000 + 1_000_000) for i in range(RETIREMENT_BUCKET_COUNT)]
    obs = [{"operation_id": op_id, "direct_call_count": 0} for op_id in retired_ids]
    ret_dig, buckets = compute_retired_read_id_set_digest(retired_ids), []
    for i in range(RETIREMENT_BUCKET_COUNT):
        start, end = compute_retirement_bucket_window(t_eff_str, i)
        hb2_ts = iso_us(t_eff_us + i * 3_600_000_000 + 1_000_000)
        b_signer = swaps.get("verify-retirement-hour-bucket", "monitoring_verifier") if i == 0 else "monitoring_verifier"
        buckets.append(fx16._sign_put(store, keys, reg, {
            "$schema": RetirementHourBucket.SCHEMA, "bucket_id": f"ret-b-{i:03d}", "migration_run_context_locator": s15["run"].to_dict(),
            "retirement_execution_result_locator": eff["ret_res"].to_dict(), "retirement_execution_result_digest": eff["ret_res"].content_digest,
            "legacy_read_endpoint_inventory_locator": inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": inv_loc.content_digest,
            "retired_read_operation_ids_digest": ret_dig, "effective_retirement_at_utc": t_eff_str,
            "bucket_index": i, "bucket_start_at_utc": start, "bucket_end_at_utc": end,
            "gateway_query_count": 100_001, "direct_legacy_read_call_count": 0, "retired_read_call_observations": obs,
            "routing_coverage_complete": True, "telemetry_source_ref": "telemetry:prom",
            "monitor_heartbeats": [
                {"monitor_ref": "mon:01", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": start, "clock_attestation_locator": b_clks[i].to_dict()},
                {"monitor_ref": "mon:02", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": hb2_ts, "clock_attestation_locator": hb2_clks[i].to_dict()},
            ],
            "retirement_slo_met": True, "evaluated_at_utc": end, "clock_attestation_locator": b_clks[i + 1].to_dict(),
        }, b_signer))
    cov_end = compute_retirement_coverage_end_utc(t_eff_str)
    ret_rec = fx16._sign_put(store, keys, reg, {
        "$schema": RetirementVerificationRecord.SCHEMA, "verification_id": "ret-ver-s17-01",
        "migration_run_context_locator": s15["run"].to_dict(), "retirement_effect_proof_locator": eff["ret_proof"].to_dict(),
        "retirement_execution_result_locator": eff["ret_res"].to_dict(), "retirement_execution_result_digest": eff["ret_res"].content_digest,
        "legacy_read_endpoint_inventory_locator": inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": inv_loc.content_digest,
        "effective_retirement_at_utc": t_eff_str, "coverage_start_at_utc": t_eff_str, "coverage_end_at_utc": cov_end,
        "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": RETIREMENT_BUCKET_COUNT,
        "gap_count": RETIREMENT_REQUIRED_GAP_COUNT, "completed_at_utc": cov_end, "clock_attestation_locator": b_clks[RETIREMENT_BUCKET_COUNT].to_dict(),
    }, swaps.get("verify-retirement-verification-record", "retirement_verifier"))
    mig_comp = _put_migration_completion(store, keys, reg, s15, comp_loc, ret_head_loc, inv_loc, eff, ret_rec, t_eff_us, swaps)
    return {"ret_bucket_0": buckets[0], "ret_rec": ret_rec, "mig_comp": mig_comp}


def _put_migration_completion(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    s15: Mapping[str, Any], comp_loc: ArtifactLocator, ret_head_loc: ArtifactLocator,
    inv_loc: ArtifactLocator, eff: Mapping[str, Any], ret_rec: ArtifactLocator, t_eff_us: int, swaps: Mapping[str, str],
) -> ArtifactLocator:
    cut_ef = store.get_json_artifact(s15["cut_proof"])
    cut_auth = store.get_json_artifact(ArtifactLocator.from_dict(cut_ef["authorization_locator"]))
    t_mig_us = t_eff_us + RETIREMENT_BUCKET_COUNT * 3_600_000_000 + 60_000_000
    return fx16._sign_put(store, keys, reg, {
        "$schema": MigrationCompletionRecord.SCHEMA, "completion_id": "mig-comp-s17-01",
        "migration_run_context_locator": s15["run"].to_dict(), "legacy_seam_release_locator": s15["release"].to_dict(),
        "legacy_seam_release_digest": s15["release"].content_digest, "readiness_manifest_locator": s15["manifest"].to_dict(),
        "readiness_manifest_digest": cut_auth["subject"]["manifest_digest"], "manifest_validation_record_locator": s15["mvr"].to_dict(),
        "readiness_attestation_locator": s15["att"].to_dict(), "readiness_attestation_digest": s15["att"].content_digest,
        "readiness_attestation_effect_proof_locator": s15["att_proof"].to_dict(),
        "cutover_authorization_locator": cut_ef["authorization_locator"], "cutover_reservation_locator": cut_ef["reservation_locator"],
        "cutover_execution_locator": cut_ef["execution_locator"], "cutover_consumption_locator": cut_ef["consumption_locator"],
        "cutover_effect_proof_locator": s15["cut_proof"].to_dict(), "cutover_execution_result_locator": s15["cut"].to_dict(),
        "cutover_execution_result_digest": s15["cut"].content_digest,
        "stabilization_period_completion_record_locator": comp_loc.to_dict(), "stabilization_period_completion_record_digest": comp_loc.content_digest,
        "stabilization_retention_root_set_head_locator": ret_head_loc.to_dict(), "stabilization_retention_root_set_head_digest": ret_head_loc.content_digest,
        "retirement_authorization_locator": eff["auth"].to_dict(), "retirement_reservation_locator": eff["resv"].to_dict(),
        "retirement_execution_locator": eff["exe"].to_dict(), "retirement_consumption_locator": eff["cons"].to_dict(),
        "retirement_effect_proof_locator": eff["ret_proof"].to_dict(), "retirement_execution_result_locator": eff["ret_res"].to_dict(),
        "retirement_execution_result_digest": eff["ret_res"].content_digest, "legacy_read_endpoint_inventory_locator": inv_loc.to_dict(),
        "legacy_read_endpoint_inventory_digest": inv_loc.content_digest, "retirement_verification_record_locator": ret_rec.to_dict(),
        "retirement_verification_record_digest": ret_rec.content_digest, "completed_at_utc": iso_us(t_mig_us),
        "clock_attestation_locator": fx16._make_clk(store, keys, reg, "s17-mig", t_mig_us).to_dict(),
    }, swaps.get("verify-migration-completion-record", "completion_authority"))


@dataclass(frozen=True)
class S17World:
    """Immutable handle on a seeded signed S17 store; `params_for` yields the worker params per CLI command."""

    root: Path
    keys: Mapping[str, Key]
    registry_loc: ArtifactLocator
    locs: Mapping[str, ArtifactLocator]
    replays: Mapping[str, Mapping[str, Any]]
    head_loc: ArtifactLocator
    ret_head_loc: ArtifactLocator
    ref_time_utc: str

    @property
    def registry_digest(self) -> str:
        return self.registry_loc.content_digest

    def profile_dict(self) -> dict[str, Any]:
        """Return the exact 13-key JSON `profile` object expected by `retirement_cli` / S17 worker."""
        return {
            "role_key_ids": {r: self.keys[r].key_id for r in S16_STABILIZATION_ROLE_KEYS},
            **s16_nested_pins(self.keys), **s16_inc_pins(self.keys), **s16_ret_pins(self.keys),
            "retirement_role_key_ids": {r: self.keys[r].key_id for r in S17_RETIREMENT_ROLE_KEYS},
            "expected_clock_key_id": self.keys["clock"].key_id,
            **s16_identity_pins(as_dict=True),
            "stabilization_retention_root_set_head_locator": self.ret_head_loc.to_dict(),
        }

    def params_for(self, cmd: str) -> dict[str, Any]:
        lc = {k: v.to_dict() for k, v in self.locs.items()}
        specific: dict[str, dict[str, Any]] = {
            "verify-legacy-surface-enumeration-contract": {"contract_locator": lc["contract"], "reference_time_utc": self.ref_time_utc},
            "verify-legacy-deployment-state-snapshot": {"snapshot_locator": lc["snap"], "stabilization_completion_locator": lc["comp"]},
            "verify-legacy-deployment-readback": {"readback_locator": lc["rb_init"], "stabilization_completion_locator": lc["comp"]},
            "verify-legacy-read-endpoint-inventory": {"inventory_locator": lc["inv"], "stabilization_completion_locator": lc["comp"]},
            "verify-retirement-effect": {"effect_proof_locator": lc["ret_proof"]},
            "verify-retirement-hour-bucket": {"bucket_locator": lc["ret_bucket_0"], "retirement_effect_proof_locator": lc["ret_proof"]},
            "verify-retirement-verification-record": {"record_locator": lc["ret_rec"]},
            "verify-migration-completion-record": {"record_locator": lc["mig_comp"]},
        }
        if cmd not in specific:
            raise ValueError(f"unsupported S17 CLI command {cmd!r}")
        params: dict[str, Any] = {"profile": self.profile_dict(), **specific[cmd]}
        if cmd not in ("verify-legacy-surface-enumeration-contract", "verify-legacy-deployment-state-snapshot"):
            params["surface_enumerator_replays"] = dict(self.replays)
        return params


def seed_s17_world(
    tmp: Path, keys: Mapping[str, Key], *, signer: Mapping[str, str] | None = None,
    key_until: Mapping[str, str] | None = None, key_from: Mapping[str, str] | None = None,
    role_overrides: Mapping[str, str] | None = None,
    action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None, rotate_at_us: int | None = None,
) -> S17World:
    """Seed a complete signed S17 world (S15 + S16 stabilization + 168 retirement buckets + completion record).

    `rotate_at_us` issues an epoch-2 registry after S16 completion: S15/S16 and the earlier git provenance stay on
    epoch 1, every later S17 artifact is signed under epoch 2 (the pinned registry), and the head links both epochs.
    """
    root = tmp / "store"
    store, swaps = FilesystemCellObjectStore(root), dict(signer or {})
    reg = fx16._put_registry(
        store, keys, tmp / "anchor_keys", key_until=key_until, key_from=key_from,
        role_overrides=role_overrides, action_overrides=s17_action_overrides(action_overrides),
    )
    s15 = seed_s15_cutover_world(tmp / "s15", store, keys, reg)
    comp_loc, ret_head_loc = _seed_s16_stabilization(store, keys, reg, s15)
    regs = [reg]
    if rotate_at_us is not None:
        regs.append(fx16._put_registry(store, keys, epoch=2, issued_at_utc=iso_us(rotate_at_us, secs=True), action_overrides=s17_action_overrides(action_overrides)))
        reg = regs[-1]
    head_loc = put_key_state_chain(store, keys, regs)
    surf = _seed_surface_artifacts(store, keys, reg, s15, swaps, contract_issued_us=rotate_at_us, prov_reg=regs[0])
    eff_ops, cls_ops, retired_ids, preserved_ids = _build_operations(s15)
    rbs = _put_readbacks(store, keys, reg, s15, surf, eff_ops, swaps)
    inv_loc = _put_inventory(store, keys, reg, s15, surf, rbs["rb_init"], cls_ops, retired_ids, preserved_ids, swaps)
    eff = _seed_retirement_effect(store, keys, reg, s15, comp_loc, ret_head_loc, inv_loc, rbs, retired_ids, swaps)
    tail_locs = _seed_retirement_buckets_and_records(store, keys, reg, s15, comp_loc, ret_head_loc, inv_loc, eff, retired_ids, swaps)
    replay_key = f"{surf['snap_loc'].content_digest}|{surf['contract_loc'].content_digest}"
    replays = {replay_key: {"deployment_source_locators": [x.to_dict() for x in surf["dep_sources"]], "effective_operations": list(eff_ops)}}
    locs: dict[str, ArtifactLocator] = {
        "comp": comp_loc, "contract": surf["contract_loc"], "snap": surf["snap_loc"], **rbs,
        "inv": inv_loc, "ret_res": eff["ret_res"], "ret_proof": eff["ret_proof"], **tail_locs,
    }
    return S17World(root, keys, reg, locs, replays, head_loc, ret_head_loc, iso_us(T_S17_US))


def resign_with_wrong_role(world: S17World, tmp_dir: Path, cmd: str, role: str = "clock") -> S17World:
    """Clone `world.root` and re-sign only the target artifact of `cmd` with `role`."""
    dst = copy_store(world.root, tmp_dir / "store")
    st, loc_key = FilesystemCellObjectStore(dst), CMD_LOC_KEY[cmd]
    body = {k: v for k, v in st.get_json_artifact(world.locs[loc_key]).items() if k != "integrity"}
    new_loc = fx16._sign_put(st, world.keys, world.registry_loc, body, role)
    return S17World(dst, world.keys, world.registry_loc, {**world.locs, loc_key: new_loc}, world.replays, world.head_loc, world.ret_head_loc, world.ref_time_utc)
